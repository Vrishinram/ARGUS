<div align="center">

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:070B14,50:0F2922,100:00D4AA&height=210&section=header&text=ARGUS&fontSize=56&fontColor=FFFFFF&fontAlignY=38&desc=Enterprise%20LLM%20Security%20Gateway%20%26%20Defense%20Proxy&descAlignY=58&descSize=16" width="100%" alt="ARGUS Banner"/>

<p>
  <strong>An enterprise-grade FastAPI LLM Security Gateway that blocks prompt attacks, redacts sensitive PII &amp; secrets, and enforces YAML safety policies in real time.</strong>
</p>

<p>
  <img src="https://img.shields.io/badge/Python-3.10+-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.10+"/>
  <img src="https://img.shields.io/badge/FastAPI-Async%20Gateway-009688?style=for-the-badge&logo=fastapi&logoColor=white" alt="FastAPI"/>
  <img src="https://img.shields.io/badge/OWASP-LLM%20Top%2010-00D4AA?style=for-the-badge" alt="OWASP LLM Top 10"/>
  <img src="https://img.shields.io/badge/License-MIT-F59E0B?style=for-the-badge" alt="MIT License"/>
</p>

<p>
  <a href="#-demo">Demo</a> &bull;
  <a href="#-overview">Overview</a> &bull;
  <a href="#-key-features">Features</a> &bull;
  <a href="#-architecture">Architecture</a> &bull;
  <a href="#-tech-stack">Tech Stack</a> &bull;
  <a href="#-quick-start">Quick Start</a> &bull;
  <a href="#-project-structure">Structure</a>
</p>

</div>

---

## 🎬 Demo

<div align="center">
  <img src="docs/assets/argus-demo.svg" alt="ARGUS Demo Preview" width="100%"/>
</div>

---

## 🎯 Overview

**ARGUS** is an async **FastAPI-based defense proxy** positioned between client applications and upstream Large Language Models. It inspects both **inbound prompts** and **outbound completions** in real time to neutralize prompt injections, prevent PII/secret leakage, enforce configurable YAML policies, and log every incident to a forensic SQLite/WAL audit trail.

> [!NOTE]
> Includes a built-in mock upstream provider (`app/upstream/mock_provider.py`), attack scenario scripts (`scripts/demo_attack_scenarios.py`), and a live monitoring dashboard at `/dashboard`.

---

## ✨ Key Features

| Feature | Description |
| :--- | :--- |
| **Prompt Injection &amp; Jailbreak Defense** | Rule-driven inbound threat detection (`injection_inspector.py`) neutralizing instruction overrides &amp; attacks |
| **PII &amp; Secret Redaction** | Bidirectional scanning (`pii_inspector.py`, `secret_inspector.py`) across both user prompts and LLM outputs |
| **Configurable Policy Engine** | YAML-driven policy packs (`policies/default_policy.yaml`, `permissive_policy.yaml`) issuing `ALLOW`, `FLAG`, `REDACT`, or `BLOCK` verdicts |
| **Async Low-Latency Proxy** | Non-blocking `FastAPI` + `HTTPX` gateway with built-in auth (`core/auth.py`) and rate limiting (`core/rate_limit.py`) |
| **Forensic Audit Trail &amp; Dashboard** | SQLite/WAL incident logging (`aiosqlite`) paired with a real-time web admin dashboard and metrics API |

---

## 🏗️ Architecture

```mermaid
flowchart LR
    A["Client App"] --> B["ARGUS Gateway (FastAPI)"]
    B --> C["Inbound Inspectors (PII / Injection / Secrets)"]
    C --> D["Policy Engine (ALLOW | FLAG | REDACT | BLOCK)"]
    D -->|"ALLOW / REDACT"| E["Upstream LLM Provider"]
    D -->|"BLOCK"| F["Rejected Response + Incident ID"]
    E --> G["Outbound Inspectors (PII / Secret Leaks)"]
    G --> H["Sanitized Response"]
    F --> I[("SQLite / WAL Audit Log")]
    G --> I
    I --> J["Admin Dashboard & Metrics API"]
```

---

## 🛠️ Tech Stack

| Layer | Technology |
| :--- | :--- |
| **Gateway &amp; API** | FastAPI, Uvicorn, HTTPX (async proxying) |
| **Validation &amp; Policy** | Pydantic v2, `pydantic-settings`, PyYAML |
| **Storage &amp; UI** | `aiosqlite` (WAL mode), Jinja2 templates, static JS/CSS dashboard |
| **Testing &amp; Tooling** | Pytest, `pytest-asyncio`, `Makefile`, `scripts/verify_gateway.py` |

---

## 🚀 Quick Start

### 1. Clone &amp; Install

```bash
git clone https://github.com/Vrishinram/ARGUS.git
cd ARGUS

python -m venv .venv
source .venv/bin/activate  # Windows PowerShell: .\.venv\Scripts\Activate.ps1

pip install -r requirements.txt
cp .env.example .env
```

### 2. Run the Gateway

```bash
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```

- **Swagger API Docs**: `http://localhost:8000/docs`
- **Admin Dashboard**: `http://localhost:8000/dashboard`
- **Health Check**: `http://localhost:8000/health`

### Minimal Docker Run

```bash
docker run --rm -p 8000:8000 ghcr.io/vrishinram/argus:latest
```

### Run Tests

```bash
python -m pytest -v
```

---

## 📁 Project Structure

```text
ARGUS/
├── app/
│   ├── api/v1/          # Admin, chat & router endpoints
│   ├── core/            # Auth, errors & rate limiting
│   ├── inspectors/      # Injection, PII & secret inspectors
│   ├── policy/          # YAML policy schema & decision engine
│   ├── storage/         # Async SQLite/WAL database & repository
│   ├── upstream/        # Upstream LLM client & mock provider
│   ├── templates/       # Dashboard HTML template
│   ├── static/          # Dashboard CSS & JS
│   └── main.py          # FastAPI entry point
├── policies/            # default_policy.yaml & permissive_policy.yaml
├── scripts/             # init_db, demo_attack_scenarios, verify_gateway
├── examples/client.py   # Sample client integration
├── docs/assets/         # argus-demo.svg visual preview
├── tests/               # Auth, gateway API, inspectors & policy tests
└── pyproject.toml       # Package & pytest configuration
```

---

## 🛣️ Roadmap

- [ ] Provider-specific hardening profiles (OpenAI, Anthropic, Gemini)
- [ ] Tenant-isolated policy packs and scoped API keys
- [ ] SIEM integrations (Splunk, Microsoft Sentinel, Datadog)
- [ ] Expanded adversarial test corpus and benchmark suite
- [ ] Production Helm chart and deployment guides

---

## 🤝 Contributing &amp; License

See [CONTRIBUTING.md](CONTRIBUTING.md) and [CHANGELOG.md](CHANGELOG.md). Distributed under the **MIT License** — see [LICENSE](LICENSE).

## 🌟 Star History

<div align="center">

[![Star History Chart](https://api.star-history.com/svg?repos=Vrishinram/ARGUS&type=Date)](https://star-history.com/#Vrishinram/ARGUS&Date)

<br/>

<p><strong>Built with 🛡️ by Vrishin Ram K</strong></p>

<p>
  <a href="https://github.com/Vrishinram"><img src="https://img.shields.io/badge/GitHub-181717?style=for-the-badge&logo=github&logoColor=white" alt="GitHub"/></a>
  <a href="https://linkedin.com/in/vrishin-ram-k"><img src="https://img.shields.io/badge/LinkedIn-0077B5?style=for-the-badge&logo=linkedin&logoColor=white" alt="LinkedIn"/></a>
  <a href="https://portfolio-vrishinrams-projects.vercel.app"><img src="https://img.shields.io/badge/Portfolio-00D4AA?style=for-the-badge&logo=googlechrome&logoColor=black" alt="Portfolio"/></a>
</p>

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:070B14,50:0F2922,100:00D4AA&height=90&section=footer" width="100%" alt="Footer Wave"/>

</div>
