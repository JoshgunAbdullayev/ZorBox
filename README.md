<p align="center">
  <img src="https://img.shields.io/badge/ZorBox-Malware%20Analysis%20Platform-0066cc?style=for-the-badge&logo=shield&logoColor=white" alt="ZorBox Badge"/>
</p>

<h1 align="center">ZorBox</h1>
<p align="center">
  <strong>Advanced AI-Powered Malware Analysis Platform</strong><br>
  <em>Static analysis &middot; AST deep audit &middot; YARA scanning &middot; AI chat &middot; Threat intelligence</em>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.10%2B-blue?logo=python&logoColor=white" alt="Python 3.10+"/>
  <img src="https://img.shields.io/badge/FastAPI-0.104%2B-009688?logo=fastapi&logoColor=white" alt="FastAPI"/>
  <img src="https://img.shields.io/badge/Celery-5.3%2B-37814a?logo=celery&logoColor=white" alt="Celery"/>
  <img src="https://img.shields.io/badge/Redis-7%2B-dc382d?logo=redis&logoColor=white" alt="Redis"/>
</p>

---

## Overview

**ZorBox** is a professional-grade malware analysis platform that combines rule-based static analysis, Python AST deep auditing, YARA pattern matching, VirusTotal enrichment, and AI-powered conversational analysis into a single, self-hosted solution.

Upload a supported file to receive a JSON analysis report with risk scoring, static findings, and any configured threat intelligence results.

---

## Features

### Multi-Engine Static Analysis
- **PE Analyzer** — Import/export enumeration, section entropy analysis, TLS callback detection, overlay/appended data inspection, Authenticode signature presence checks
- **Script Analyzer** — Deep regex-based analysis for `.ps1`, `.js`, `.vbs`, `.bat`, `.cmd`, `.py` files covering encoded payloads, obfuscation techniques, suspicious functions, network indicators, file operations, and system interactions
- **Office Analyzer** — Suspicious content detection, with macro extraction when `oletools` is installed, for `.doc`, `.docx`, `.xls`, `.xlsx`, `.ppt`, `.pptx` files
- **Archive Analyzer** — Inspection of `.zip` and `.rar` contents, including PE analysis of executables and DLLs extracted from RAR files

### Python AST Deep Audit
- Full Abstract Syntax Tree parsing for `.py` files via `ZorboxScriptAuditor`
- **Import Graph** — Maps every import with risk classification (low / medium / high)
- **Function Call Analysis** — Identifies dangerous calls (`eval`, `exec`, `subprocess`, `os.system`, etc.) with source line and code context
- **Suspicious String Detection** — Pattern-matched string literals (URLs, IPs, base64, credentials)

### YARA Rule Scanning
- 5 built-in rule files (PowerShell, encoded payloads, obfuscation, registry manipulation, network connections)
- Support for external / community rule directories via `YARA_EXTERNAL_DIRS` env var

### Heuristic Risk Scoring
- **Deterministic Rule-Based Engine** — Weighted scoring based on findings such as YARA hits, entropy, obfuscation, AST findings, and sandbox results
- Score range: 0–100 mapped to five risk levels: *Clean*, *Low*, *Medium*, *High*, *Critical*
- Human-readable score breakdown with per-feature point attribution

### Gemini AI Chat
- Conversational analysis powered by Google Gemini (with local LLaMA fallback)
- Ask the AI to explain threats, suggest remediation, or deep-dive into specific findings
- Gemini can use an available analysis report when a file ID is supplied

### Threat Intelligence Integration
- **VirusTotal** — Optional SHA256 hash lookup with detection ratio, community score, and direct permalink
- **CAPE Sandbox** — Optional dynamic analysis via self-hosted CAPE instance with async result polling
- **Strelka** — Multi-engine scanner integration

### Native String Pattern Engine
- Static string/byte-pattern scanner for PE and script files
- 13 detection categories: syscalls, file operations, network behavior, process creation, registry access, memory operations, suspicious APIs, thread operations, code injection, credential access, defense evasion, security flags, signatures
- Risk scoring with critical/suspicious/benign classification

### Security & Operations
- JWT-based authentication with bcrypt password hashing
- Rate-limited file uploads via Redis
- Temporary sample storage with cleanup. Linux can use a pre-existing `/dev/shm/malware_sandbox_uploads` directory.
- Prometheus metrics endpoint (`/metrics`) for monitoring
- WAL-mode SQLite with busy timeout for concurrent Celery access

---

## Tech Stack

| Layer | Technology |
|-------|-----------|
| **Backend** | Python 3.10+, FastAPI, Pydantic v2 |
| **Task Queue** | Celery 5.3+ with Redis broker |
| **Database** | SQLite (WAL mode, busy_timeout 15s) |
| **File Analysis** | pefile, yara-python, olefile, python-magic, AST module |
| **AI / LLM** | Google Gemini API, local LLaMA (fallback) |
| **Threat Intel** | VirusTotal v3 API |
| **Frontend** | Vanilla JS, Chart.js, Font Awesome |
| **Monitoring** | Prometheus client |
| **Auth** | PyJWT, bcrypt, passlib |

---

## Project Structure

```
ZorBox/
├── .env.example           # Environment template
├── backend/
│   ├── run.py             # Starts Redis, Celery, and Uvicorn
│   ├── requirements.txt   # Backend dependencies
│   ├── app/               # FastAPI, analysis engines, and integrations
│   └── yara_rules/        # Built-in YARA rules
└── frontend/
    ├── index.html         # Landing page
    ├── app.html           # Dashboard
    └── static/            # JavaScript, CSS, and auth pages
```

---

## Installation

### Prerequisites

- **Python 3.10+** with **pip**
- **Redis Server** for the Celery task queue
- **libmagic** for file type detection

Install the system dependencies for your OS:

```bash
# Ubuntu / Debian
sudo apt install redis-server libmagic1

# macOS
brew install redis libmagic
```

### 1. Create a Virtual Environment

From the repository root:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 2. Install Dependencies

```bash
pip install -r backend/requirements.txt
```

For optional Gemini chat or Office macro extraction, install `google-generativeai` or `oletools`, respectively.

### 3. Configure Environment

```bash
cp .env.example backend/.env
python -c "import secrets; print(secrets.token_urlsafe(32))"
```

Set `SECRET_KEY` in `backend/.env` to the generated value so sessions survive restarts. For VirusTotal lookups, set `VIRUSTOTAL_ENABLED=true` and provide `VIRUSTOTAL_API_KEY`. For Gemini chat, provide `GEMINI_API_KEY`. Leave optional credentials blank when you are not using the corresponding service.

---

## Running

From the repository root, with the virtual environment active, start the backend and its worker:

```bash
cd backend
python run.py
```

This will:
1. **Start Redis** (if not already running)
2. **Launch a Celery worker** for background analysis tasks
3. **Start the FastAPI server** on `http://localhost:8000`

All child processes are tracked and gracefully terminated on `Ctrl+C`.

### Manual Startup (Advanced)

Run the Celery and FastAPI commands from `backend/` with the virtual environment active in both terminals.

```bash
# Terminal 1 — Redis
redis-server

# Terminal 2 — Celery worker
celery -A app.celery_app worker --loglevel=info

# Terminal 3 — FastAPI
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

### Access Points

| URL | Description |
|-----|-------------|
| `http://localhost:8000` | Backend status (JSON) |
| `http://localhost:8000/docs` | Interactive API documentation (Swagger UI) |
| `http://localhost:8000/metrics` | Prometheus metrics endpoint |

The browser UI lives in `frontend/`. The backend serves JSON and Swagger UI. To use the dashboard, serve `frontend/` at the web root and proxy requests under `/api` from that origin to the backend on port 8000. The login and registration pages use `http://localhost:8000/api` directly. The backend allows local frontend origins on ports 3000 and 5500 by default.

---

## Usage

1. Register and log in through the API. Use the login token as a bearer token for authenticated requests.
2. Upload a supported file and save the returned file ID.
3. Check the job status, then retrieve the JSON results.
4. Optionally, ask the configured chat provider about the analysis.

---

## API

Open `/docs` for the interactive Swagger UI.

| Method | Endpoint | Description |
|--------|----------|-------------|
| `POST` | `/api/upload` | Upload a file for analysis |
| `GET` | `/api/results/{file_id}` | Retrieve analysis results |
| `GET` | `/api/status/{file_id}` | Check analysis progress |
| `POST` | `/api/chat` | Chat with AI about a file |
| `POST` | `/api/auth/register` | Register a new account |
| `POST` | `/api/auth/login` | Authenticate and get JWT token |
| `GET` | `/health` | Health check |

---

## Supported File Types

| Category | Extensions |
|----------|-----------|
| **Executables** | `.exe`, `.dll`, `.scr`, `.elf`, `.bin` |
| **Scripts** | `.ps1`, `.js`, `.vbs`, `.bat`, `.cmd`, `.py` |
| **Documents** | `.pdf`, `.doc`, `.docx`, `.xls`, `.xlsx`, `.ppt`, `.pptx` |
| **Archives** | `.zip`, `.rar`, `.7z`, `.iso`, `.img` |
| **Mobile / Java** | `.apk`, `.jar` |

Maximum upload size is **100 MB**. Accepted extensions can receive different levels of analysis. PE, script, Office, PDF, ZIP, and RAR files have dedicated analysis paths.

---

## Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `SECRET_KEY` | *(generated on startup)* | JWT signing key |
| `DEBUG` | `false` | Enable Uvicorn reload in the startup orchestrator |
| `LOG_LEVEL` | `INFO` | Backend logging verbosity |
| `REDIS_URL` | `redis://localhost:6379/0` | Celery broker and upload rate limiter |
| `VIRUSTOTAL_ENABLED` | `false` | Enable VirusTotal hash lookups |
| `VIRUSTOTAL_API_KEY` | — | VirusTotal API key |
| `GEMINI_API_KEY` | — | Google Gemini API key |
| `GEMINI_MODEL` | `gemini-2.5-flash` | Gemini model name |
| `LLAMA_URL` | `http://localhost:1337/v1/chat/completions` | OpenAI-compatible local chat endpoint |
| `STRELKA_ENABLED` | `false` | Enable Strelka scans |
| `STRELKA_API_BASE` | `http://localhost:9980/api/strelka` | Strelka API base URL |
| `STRELKA_API_KEY` | — | Strelka API key |
| `CAPE_ENABLED` | `false` | Enable CAPE submission and polling |
| `CAPE_API_BASE` | `http://localhost:8081` | CAPE server URL, without the `/apiv2` path |
| `CAPE_API_TOKEN` | — | CAPE API token |
| `YARA_EXTERNAL_DIRS` | — | Colon-separated directories of extra YARA rules |

---

<p align="center">
  <strong>ZorBox</strong> — Professional Malware Analysis, Simplified.<br>
  <sub>Built with FastAPI, Celery, YARA, and AI.</sub>
</p>
