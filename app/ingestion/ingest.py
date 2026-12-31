"""Event ingestion pipeline: read JSONL, parse, normalize, store in SQLite."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Tuple

from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError

from app.database import SessionLocal, init_db
from app.models import Source, Event
from app.ingestion.linux_parser import parse_linux_event
from app.ingestion.windows_parser import parse_windows_event

DEFAULT_DATA_PATH = Path(__file__).resolve().parent.parent.parent / "data" / "events.jsonl"


def get_or_create_source(db: Session, hostname: str, os_name: str) -> Source:
    source = (
        db.query(Source)
        .filter(Source.hostname == hostname, Source.operating_system == os_name)
        .first()
    )
    if source:
        return source
    source = Source(
        source_name=f"{os_name}:{hostname}",
        operating_system=os_name,
        hostname=hostname,
    )
    db.add(source)
    db.flush()
    return source


def ingest_file(path: Path = DEFAULT_DATA_PATH, db: Session | None = None) -> Tuple[int, int, int]:
    """
    Ingest events from a JSONL file.

    Returns: (events_inserted, sources_created, skipped_or_malformed)
    """
    own_session = db is None
    if own_session:
        init_db()
        db = SessionLocal()

    inserted = 0
    sources_before = db.query(Source).count()
    skipped = 0
    batch: list[Event] = []
    BATCH_SIZE = 500

    # Pre-load existing event_ids to skip duplicates efficiently
    existing_ids = {row[0] for row in db.query(Event.event_id).all()}

    try:
        with open(path, "r", encoding="utf-8") as f:
            for line_no, line in enumerate(f, 1):
                line = line.strip()
                if not line:
                    continue
                try:
                    raw = json.loads(line)
                except json.JSONDecodeError:
                    skipped += 1
                    continue

                os_name = raw.get("operating_system")
                if os_name == "linux":
                    norm = parse_linux_event(raw)
                elif os_name == "windows":
                    norm = parse_windows_event(raw)
                else:
                    skipped += 1
                    continue

                if norm is None:
                    skipped += 1
                    continue

                if norm.event_id in existing_ids:
                    skipped += 1
                    continue

                source = get_or_create_source(db, norm.hostname, norm.operating_system)
                event = Event(
                    source_id=source.id,
                    timestamp=norm.timestamp,
                    operating_system=norm.operating_system,
                    event_id=norm.event_id,
                    event_type=norm.event_type,
                    username=norm.username,
                    source_ip=norm.source_ip,
                    process_name=norm.process_name,
                    raw_log=norm.raw_log,
                    severity=norm.severity,
                )
                batch.append(event)
                existing_ids.add(norm.event_id)

                if len(batch) >= BATCH_SIZE:
                    db.add_all(batch)
                    try:
                        db.commit()
                        inserted += len(batch)
                    except IntegrityError:
                        db.rollback()
                        # Fall back to one-by-one for this batch
                        for ev in batch:
                            try:
                                db.add(ev)
                                db.commit()
                                inserted += 1
                            except IntegrityError:
                                db.rollback()
                                skipped += 1
                    batch = []

        if batch:
            db.add_all(batch)
            try:
                db.commit()
                inserted += len(batch)
            except IntegrityError:
                db.rollback()
                for ev in batch:
                    try:
                        db.add(ev)
                        db.commit()
                        inserted += 1
                    except IntegrityError:
                        db.rollback()
                        skipped += 1

        sources_after = db.query(Source).count()
        sources_created = sources_after - sources_before
        return inserted, sources_created, skipped
    finally:
        if own_session:
            db.close()


def run_ingest(path: str | Path | None = None) -> dict:
    path = Path(path) if path else DEFAULT_DATA_PATH
    if not path.exists():
        return {
            "status": "error",
            "events_ingested": 0,
            "sources_created": 0,
            "message": f"File not found: {path}",
        }
    inserted, sources, skipped = ingest_file(path)
    return {
        "status": "ok",
        "events_ingested": inserted,
        "sources_created": sources,
        "skipped": skipped,
        "message": f"Ingested {inserted} events ({skipped} skipped/duplicates).",
    }


if __name__ == "__main__":
    result = run_ingest()
    print(result)
