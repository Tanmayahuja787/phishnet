# PhishNet — AI-Powered Digital Fraud Detection Platform

> **Don't Trust. Verify.**

PhishNet is a full-stack cybersecurity SaaS platform that detects phishing attempts, fraudulent messages, suspicious URLs, brand impersonation, and potentially malicious screenshots **before** users interact with them.

It combines **deterministic security heuristics**, **static URL inspection**, **OCR**, **Google Safe Browsing** (optional), and **Google Gemini AI (`gemini-3.8-flash`)** contextual reasoning into a calibrated, explainable security report.

---

## Key Features

- **Landing Page**: Dark cybersecurity aesthetic with animated radar visualization, platform capabilities, and quick entry into the live workspace.
- **Security Overview & Threat Intelligence Dashboard**: KPI cards, 7-day detection trend chart, threat distribution donut chart, fraud categories bar chart, impersonated brands, recurring phishing patterns, recent activity, and security alerts—strictly distinguishing observed scan data from demo samples.
- **AI Message Scanner**: Analyze SMS, emails, WhatsApp messages, and social DMs for urgency pressure, OTP/credential harvesting, KYC scams, payment fraud, spoofed senders, and prompt injection. Features **explainable phrase highlighting** and **risk factor breakdown bars**.
- **AI URL Scanner**: Safe static analysis of domain structure, HTTPS availability (never equating HTTPS with safety), lookalike/homograph domains, punycode, suspicious TLDs, raw IP hosts, hostname entropy, URL shorteners, optional SSRF-guarded redirect tracing, and Google Safe Browsing API v4.
- **Multimodal Screenshot Scanner**: Upload PNG/JPG/JPEG screenshots (validated via magic bytes, max 5 MB). Extracts text with Tesseract OCR and/or Gemini Vision, pulls embedded URLs and phone numbers, and flags visual fraud cues.
- **Scan History**: Searchable, filterable record log with detailed report modal and per-record deletion.
- **Hackathon Demo Mode**: 5 preloaded scenarios (1 legitimate bank alert + 4 realistic fraud samples) that run through the **live backend pipeline** and are clearly tagged `DEMO`.

---

## Project Structure

```text
phishnet/
├── .env.example
├── .gitignore
├── README.md
├── backend/
│   ├── requirements.txt
│   ├── database/
│   │   └── schema.sql               # Supabase PostgreSQL schema + RLS
│   ├── tests/
│   │   └── test_security_and_heuristics.py
│   └── app/
│       ├── main.py                  # FastAPI entrypoint, CORS, security headers
│       ├── config.py                # Pydantic settings (.env loader)
│       ├── api/
│       │   └── routes.py            # All REST API endpoints
│       ├── models/
│       │   └── schemas.py           # Strict Pydantic v2 schemas
│       ├── security/
│       │   └── sanitizer.py         # Input sanitization, prompt-injection guard, rate limiter
│       └── services/
│           ├── demo_scenarios.py    # 5 preloaded hackathon scenarios
│           ├── gemini_service.py    # Google GenAI Interactions API integration
│           ├── heuristics.py        # Deterministic NLP/fraud rules + safe AI fusion
│           ├── ocr_service.py       # Tesseract OCR wrapper
│           ├── storage_service.py   # Supabase + local JSON fallback persistence
│           └── url_analyzer.py      # Static URL feature extraction + Safe Browsing
└── frontend/
    ├── package.json
    ├── index.html
    ├── tailwind.config.js
    ├── vite.config.ts
    └── src/
        ├── App.tsx
        ├── index.css
        ├── lib/api.ts
        ├── types/phishnet.ts
        ├── components/              # Logo, Sidebar, RiskGauge, ScanReportCard, etc.
        └── pages/                   # Landing, Overview, Scanners, History, Settings
```

---

## Setup Instructions

### Prerequisites

- **Python 3.11+**
- **Node.js 18+** & **npm**
- *(Optional)* **Tesseract OCR** installed on `PATH` for local screenshot OCR
- *(Optional)* **Google Gemini API key** ([Google AI Studio](https://aistudio.google.com/))
- *(Optional)* **Supabase project** for persistent cloud scan history

### 1. Configure Environment Variables

Copy `.env.example` to `backend/.env` and add your keys:

```powershell
Copy-Item .env.example backend\.env
```

> **Note**: Never put API keys inside `frontend/`. If `GEMINI_API_KEY` or `SUPABASE_URL` are omitted, PhishNet still runs gracefully using deterministic security heuristics and local JSON persistence (`backend/data/local_scans.json`), clearly noting the active mode in the UI.

### 2. Optional: Initialize Supabase Database

Open your Supabase project's **SQL Editor** and run [`backend/database/schema.sql`](backend/database/schema.sql).

### 3. Start the Backend (FastAPI)

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

Interactive OpenAPI documentation will be available at:
- Swagger UI: `http://localhost:8000/docs`
- ReDoc: `http://localhost:8000/redoc`

### 4. Start the Frontend (React + Vite)

In a new terminal:

```powershell
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173` in your browser.

---

## API Reference

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/health` | Health check |
| `GET` | `/api/status` | Live diagnostics (Gemini, Supabase, Safe Browsing, OCR status) |
| `POST` | `/api/scan/message` | Analyze SMS/email/WhatsApp/social message |
| `POST` | `/api/scan/url` | Run static URL & domain analysis |
| `POST` | `/api/scan/screenshot` | Upload PNG/JPG/JPEG screenshot for OCR + multimodal analysis |
| `GET` | `/api/demo/scenarios` | List the 5 preloaded hackathon demo scenarios |
| `POST` | `/api/demo/run/{scenario_id}` | Execute a demo scenario through the real pipeline |
| `GET` | `/api/history` | List scans (`classification`, `scan_type`, `search`, `limit`) |
| `GET` | `/api/history/{scan_id}` | Retrieve full scan report |
| `DELETE` | `/api/history/{scan_id}` | Delete an individual scan record |
| `GET` | `/api/analytics/dashboard` | Compute observed metrics and chart series |

---

## Running Backend Tests

```powershell
cd backend
pytest -v
```

---

## Security Design

- **API Key Isolation**: All secret keys live solely in the backend environment.
- **Prompt-Injection Defense**: Untrusted message text and OCR output are wrapped inside `<untrusted_content>` delimiters and scanned for override instructions. High-risk deterministic findings enforce a score floor so an LLM cannot arbitrarily return `SAFE`.
- **Safe URL Handling**: URLs are never opened by the user's browser or executed. Optional server-side HEAD redirect checking blocks private/loopback IP ranges to prevent SSRF.
- **Upload Safety**: Images are checked against both declared MIME types and file magic bytes (`PNG`/`JPEG`) with strict size limits.
- **Rate Limiting**: In-memory sliding-window limiter protects scan endpoints from abuse.
