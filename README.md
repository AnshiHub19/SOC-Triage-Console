# SOC Triage Console

A lightweight Security Operations Center (SOC) triage platform designed to help small offices identify and investigate suspicious activities in their system logs.

This project is being developed as part of the **AI Engineering Intern – LLM Agents & Tool Use** practical assignment at CEHPOINT.

The first phase focuses on building the foundation of the platform: generating sample security logs, collecting and processing events, identifying suspicious activities through detection rules, and displaying the results in a web dashboard.

The AI-powered investigation agent will be added in the next phase.

## Project Overview

Security teams often have to go through large amounts of system logs to identify potentially harmful activities. This project aims to simplify that initial investigation process by automatically processing security events and highlighting activities that may require attention.

For Day 1, I implemented a basic pipeline that takes synthetic Windows and Linux security logs, processes them, detects predefined suspicious patterns and displays the resulting alerts through a web interface.

### What the current version does

- Generates 20,000 synthetic Windows and Linux security events.
- Includes three predefined security incidents within the generated dataset.
- Parses and normalizes events into a common structure.
- Stores processed events in an SQLite database.
- Applies rule-based detection to identify suspicious activities.
- Creates alerts with references to the original evidence.
- Displays detected alerts and their details through a web dashboard.

## How It Works

The application follows a simple processing pipeline:

```text
       Synthetic Event Generator
          (20,000 Events)
                 |
                 v
          Event Ingestion
       (Windows + Linux Parsers)
                 |
                 v
          SQLite Database
                 |
                 v
          Detection Engine
          (3 Detection Rules)
                 |
                 v
           FastAPI Backend
                 |
                 v
          SOC Web Dashboard
          (Alerts + Evidence)
```

Each component has a separate responsibility, which makes the application easier to maintain and extend as new features are introduced.

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core application development |
| FastAPI | Backend and REST APIs |
| SQLAlchemy | Database operations and ORM |
| SQLite | Storing events, alerts and cases |
| Pydantic | Data validation and response schemas |
| Jinja2 | Rendering dashboard templates |
| HTML, CSS, JavaScript | Frontend development |
| Pytest | Automated testing |

## Project Structure

```text
SOC-Triage-Console/
│
├── app/
│   ├── main.py
│   ├── database.py
│   ├── models.py
│   ├── schemas.py
│   │
│   ├── ingestion/
│   │   ├── linux_parser.py
│   │   ├── windows_parser.py
│   │   └── ingest.py
│   │
│   ├── detection/
│   │   ├── rules.py
│   │   └── engine.py
│   │
│   ├── services/
│   │   └── alert_service.py
│   │
│   ├── templates/
│   │   ├── base.html
│   │   └── alerts.html
│   │
│   └── static/
│       └── style.css
│
├── scripts/
│   └── generate_events.py
│
├── data/
│   └── events.jsonl
│
├── tests/
│   ├── conftest.py
│   ├── test_generator.py
│   ├── test_ingestion.py
│   └── test_detection.py
│
├── requirements.txt
├── README.md
└── .gitignore
```

## Database Design

SQLite is used to keep the application lightweight and easy to run locally.

The database contains five tables:

| Table | Description |
|---|---|
| `sources` | Stores information about the systems generating logs. |
| `events` | Stores the normalized security events. |
| `alerts` | Stores suspicious activities identified by detection rules. |
| `cases` | Provides the initial structure for managing investigations. |
| `agent_runs` | Stores the structure for future AI investigation runs. |

The database models are implemented using SQLAlchemy, with relationships and constraints to maintain data consistency.

## Synthetic Security Events

To test the application without using real client logs, I created a Python-based event generator.

It generates **20,000 synthetic events** using a fixed random seed (`42`), making the dataset reproducible.

The dataset contains normal background activity along with three deliberately planted incidents.

### Detection Scenarios

**1. Brute-force Login Attempts**

Multiple failed SSH login attempts for the same username from the same source IP within a five-minute window, followed by a successful login.

**2. New Administrator Account**

A Windows user account creation event (Event ID 4720), followed by an event indicating that the account was added to the Administrators group (Event ID 4732).

**3. Suspicious PowerShell Execution**

A Windows process creation event (Event ID 4688) containing an encoded PowerShell command-line argument.

These scenarios are used to test whether the detection engine can identify and generate alerts for known suspicious patterns.

## Detection Engine

The detection engine is organized into separate, reusable Python rules.

Currently, it supports:

- `brute_force_login`
- `new_admin_account`
- `suspicious_powershell`

Each rule evaluates stored events and generates an alert when its detection conditions are met.

Alerts retain references to the associated event IDs, allowing an analyst to trace a detection back to its original log records.

Duplicate event ingestion and duplicate alert creation are also handled to avoid repeatedly processing the same data.

## Installation and Setup

The application is designed to run locally.

### Prerequisites

- Python 3.11 or a compatible version.
- pip (Python package manager).
- Git (optional).

### Windows Setup

Open a terminal and navigate to the project directory.

```powershell
cd SOC-Triage-Console
```

Create a virtual environment:

```powershell
python -m venv .venv
```

Activate it:

```powershell
.\.venv\Scripts\Activate.ps1
```

Install the required packages:

```powershell
python -m pip install -r requirements.txt
```

### Linux / macOS Setup

```bash
cd SOC-Triage-Console

python3 -m venv .venv

source .venv/bin/activate

pip install -r requirements.txt
```

## Running the Application

Follow these steps to run the application locally.

### 1. Generate the synthetic dataset

```bash
python scripts/generate_events.py
```

This creates the `data/events.jsonl` file containing 20,000 synthetic security events.

### 2. Ingest the events

```bash
python -c "from app.ingestion.ingest import run_ingest; print(run_ingest())"
```

This reads the generated dataset, processes the events and stores them in SQLite.

### 3. Run the detection engine

```bash
python -c "from app.database import SessionLocal, init_db; from app.detection.engine import run_detection; init_db(); db=SessionLocal(); print(run_detection(db)); db.close()"
```

The detection engine evaluates the stored events and creates alerts for the identified incidents.

Alternatively, ingestion and detection can be triggered through their respective API endpoints after starting the server.

### 4. Start the FastAPI server

```bash
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

Once the server starts, open the dashboard in your browser:

**http://127.0.0.1:8000/**

API documentation is available at:

**http://127.0.0.1:8000/docs**

## API Endpoints

The backend provides the following endpoints:

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/` | Opens the SOC dashboard |
| GET | `/api/health` | Checks application and database health |
| GET | `/api/stats` | Returns event, alert and case statistics |
| GET | `/api/alerts` | Retrieves the alert list |
| GET | `/api/alerts/{id}` | Retrieves alert details and associated evidence |
| POST | `/api/ingest` | Starts event ingestion |
| POST | `/api/detect` | Runs the detection engine |

Interactive API testing is available through FastAPI's Swagger documentation at `/docs`.

## Testing

Automated tests are written using Pytest to check the main components of the application.

Run the test suite with:

```bash
python -m pytest -v
```

The Day 1 implementation was tested for:

- Synthetic event generation.
- Presence of all three planted incidents.
- Windows and Linux event parsing.
- Event ingestion and database storage.
- Duplicate ingestion prevention.
- Detection of all three security scenarios.
- Duplicate alert prevention.

**Reported test result:** 15 tests passed.

## Day 1 Implementation Results

The following results were recorded during the initial implementation:

| Metric | Result |
|---|---:|
| Synthetic events generated | 20,000 |
| Events successfully ingested | 20,000 |
| Sources created | 10 |
| Brute-force alerts | 1 |
| New administrator alerts | 1 |
| Suspicious PowerShell alerts | 1 |
| Total detected alerts | 3 |
| Automated tests passed | 15 |

## Current Limitations and Next Steps

This is the first phase of the project, so some functionality is intentionally left for subsequent development.

The current implementation does not include:

- AI-powered alert investigation.
- Integration with a locally hosted open-weights LLM.
- Agent tool calling and investigation traces.
- Analyst authentication.
- Complete case management workflows.
- Automated incident response actions.

### Planned Development

The next phase will focus on introducing an agentic investigation workflow.

The planned features include:

1. Integrating a locally served open-weights language model.
2. Developing read-only investigation tools for searching logs, checking IP reputation, looking up process trees and retrieving past cases.
3. Adding tool-call limits and execution timeouts.
4. Recording investigation traces and linking agent conclusions to supporting evidence.
5. Providing a fallback workflow when the model is unavailable.

The longer-term goal is to build a locally installable SOC triage application where an AI agent assists with initial investigations while the final decisions remain with the human analyst.

---

**Project Status:** Day 1 Foundation Implemented

**Developed as part of:** CEHPOINT AI Engineering Intern – LLM Agents & Tool Use Practical Project.