# ThreatCompass 🔍

**Threat modeling built specifically for AI-enabled products — mapped to OWASP LLM Top 10 + PHANTOM-B**

Describe your AI-powered application in plain English. Answer a few clarifying questions. Get a structured threat model — with confidence-scored findings, system-specific narratives, and exportable reports for developers and GRC teams.

---

## Why This Exists

Most threat modeling tools were built for traditional software. They have no concept of prompt injection, excessive agency, hallucination risk, or training data poisoning. ThreatCompass was built specifically for products that use AI — whether AI is the entire product or just one component of it.

It also solves a problem most AI security advice ignores: **most teams call an external AI API, they don't train their own model.** Generic advice like "secure your training pipeline" is useless if you're calling GPT-4 or Llama via an API. ThreatCompass detects whether you're a **model operator** (you call external AI APIs) or a **model builder** (you train/fine-tune your own models) and tailors every recommendation accordingly.

---

## Frameworks

ThreatCompass evaluates your system against two complementary frameworks:

**🔵 OWASP LLM Top 10 (2025)** — Technical vulnerabilities and control gaps. What can be exploited. Developer-focused remediation.

**🟣 PHANTOM-B (Shostack + Associates, 2026)** — Cognitive and systemic LLM risks. What can go wrong by design. Design and governance focused.

*OWASP tells you what can be exploited. PHANTOM-B tells you what can go wrong by design. You need both.*

---

## What It Does

- **Detects if your system actually has AI components** — gracefully declines to analyze non-AI systems
- **Asks targeted clarifying questions** — only for what's missing from your description, max 5, single round
- **Evaluates all 10 OWASP LLM threats** deterministically against your specific architecture
- **Evaluates 3 PHANTOM-B threats** — Hallucination, Anthropomorphization, Biases
- **Shows confidence per threat** — "4 of 5 signals detected" instead of a black-box severity label
- **Exposes the evidence behind every threat** — see exactly why each threat fired
- **Tailors advice to operator vs builder** — API guardrails vs model-level controls
- **Framework overlap map** — shows where OWASP and PHANTOM-B converge and diverge
- **Generates structured narratives** — OWASP threats get exploitation scenarios, PHANTOM-B threats get systemic failure analysis
- **Lets you override severity** — your judgment matters; overrides require a documented reason
- **Summary and Detailed report views** — summary for a quick scan, detailed for full analysis
- **Exports to PDF and Markdown** — Summary or Detailed, both formats
- **Flags BFSI-specific risk** — RBI guidance, data residency, agentic financial actions

---

## How It Works

```
User describes their AI system (plain text)
                ↓
   AI Component Detection (LLM)
   — confirms the system actually uses AI before proceeding
                ↓
   Clarifying Questions (LLM, single round)
   — identifies what's missing: data types, hosting, agentic actions, etc.
   — "I don't know" answers become flagged assumptions
                ↓
   Structured Extraction (LLM)
   — combines description + answers into a typed system profile
   — detects model_operator vs model_builder
                ↓
   OWASP Rule Engine (deterministic Python — no LLM)
   — 10 evaluators, each checking specific architectural signals
   — confidence score = signals detected / signals possible
                ↓
   PHANTOM-B Rule Engine (deterministic Python — no LLM)
   — 3 evaluators: Hallucination, Anthropomorphization, Biases
   — design and cognitive risk assessment
                ↓
   Risk Scoring (deterministic)
   — severity with BFSI and agentic-action context modifiers
                ↓
   Narrative Generation (LLM, one call per fired threat)
   — OWASP threats: technical exploitation narrative
   — PHANTOM-B threats: systemic failure narrative
   — operator vs builder aware throughout
                ↓
   Report
   — Summary tab + Detailed tab
   — PDF and Markdown export (Summary or Detailed)
   — Severity overrides, GRC checklist, dev checklist
```

**Three LLM calls for detection/clarification/extraction, plus one LLM call per fired threat for narrative generation. Everything else — the actual threat evaluation logic — is deterministic Python you can read, test, and trust.**

---

## Setup

### 1. Clone and install

```bash
git clone https://github.com/rishipalyadav/threatcompass
cd threatcompass
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

### 2. Set your API key

This project uses [Groq](https://console.groq.com) — free tier, fast inference.

```bash
cp .env.example .env
```

Edit `.env`:
```
GROQ_API_KEY=your_groq_api_key_here
GROQ_MODEL=your_model   # I used qwen/qwen3-32b
```

Sometimes the model doesn't generate a response in the expected format — this is the non-deterministic nature of GenAI, not a bug. Just try again.

### 3. Run the app

```bash
streamlit run ui/app.py
```

### 4. Or run from command line (skips clarification step)

```bash
python engine/runner.py tests/test_descriptions/01_bank_chatbot.txt
```

---

## Test Scenarios

BFSI-focused scenarios included in `tests/test_descriptions/`:

1. `01_bank_chatbot.txt` — Customer support chatbot with refund capability
2. `02_loan_underwriting.txt` — AI loan assistant with RAG over lending policies
3. `03_kyc_verification.txt` — GPT-4 Vision KYC with third-party face matching
4. `04_fraud_copilot.txt` — Fraud analyst copilot with account freeze capability
5. `05_autonomous_trading_agent.txt` — Autonomous trading agent
6. `06_internal_banking_knowledge_assistant.txt` — Internal tool for browsing company documents

*(Add your own under `tests/test_descriptions/` and register them in `SAMPLES` in `ui/app.py` to show up as one-click samples in the UI.)*

---

## Coverage

### OWASP LLM Top 10 (2025)

| ID | Threat | Operator-aware advice | Builder-aware advice |
|---|---|---|---|
| LLM01 | Prompt Injection | ✅ | ✅ |
| LLM02 | Insecure Output Handling | ✅ | ✅ |
| LLM03 | Training Data Poisoning | ✅ Monitor provider | ✅ Pipeline integrity |
| LLM04 | Model Denial of Service | ✅ Rate limit your API | ✅ Model-level controls |
| LLM05 | Supply Chain Vulnerabilities | ✅ TPRM + API hardening | ✅ Dependency auditing |
| LLM06 | Sensitive Information Disclosure | ✅ | ✅ |
| LLM07 | Insecure Plugin Design | ✅ | ✅ |
| LLM08 | Excessive Agency | ✅ | ✅ |
| LLM09 | Overreliance | ✅ | ✅ |
| LLM10 | Model Theft | ✅ Protect your prompts/IP | ✅ Protect model weights |

### PHANTOM-B (Shostack + Associates, 2026)

| ID | Threat | Focus |
|---|---|---|
| PB-H | Hallucination | Factual accuracy and output verification |
| PB-A | Anthropomorphization | Design assumptions about LLM intent and judgment |
| PB-B | Biases in AI Decision Making | Fairness, regulatory exposure, demographic risk |

---

## Roadmap

- [x] OWASP LLM Top 10 evaluation
- [x] Operator vs builder threat tailoring
- [x] Confidence scoring per threat
- [x] PHANTOM-B integration (Hallucination, Anthropomorphization, Biases)
- [x] Framework overlap map
- [x] Summary and Detailed report views
- [x] PDF and Markdown export (Summary + Detailed)
- [x] Severity override with documented justification
- [x] JSON export for report persistence
- [ ] Progressive threat modeling — upload previous JSON, describe changes, see delta
- [ ] MITRE ATLAS mapping
- [ ] Healthcare sector evaluators
- [ ] Cloud sync and multi-device access

---

## Disclaimer

ThreatCompass is an experimental tool intended to support, not replace, professional threat modeling and security assessment practices. Outputs are generated using large language models and deterministic heuristics, and should be independently reviewed and validated by qualified security or compliance professionals before being used to inform risk decisions, remediation efforts, or audit evidence.

---

## Stack

- Python 3.11
- Groq API via OpenAI-compatible SDK
- Streamlit
- ReportLab (PDF generation)
- python-dotenv

---

## Author

Made by **NotYourCISO** with ❤️

Rishipal Yadav | CISSP | [@NotYourCISO](https://notyourciso.medium.com) | [linkedin.com/in/rishipalyadav](https://linkedin.com/in/rishipalyadav)
