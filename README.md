# Mizpah — AI-assisted security alert triage

Mizpah is a private educational cybersecurity project that explores how a language model and transparent security rules can assist a human analyst in prioritizing synthetic security alerts. It combines behavioral analysis with optional, read-only AbuseIPDB reputation checks and keeps all response decisions under human control.

**Status:** Prototype. Offline rule evaluation and controlled security tests are complete. Live Claude evaluation, team review, and repository-wide security review remain outstanding. Practice data only.

## Purpose

Security analysts often need to assess alerts with incomplete or conflicting evidence. Mizpah demonstrates why reported IP reputation alone is insufficient: a low abuse score or an internal address does not establish that an event is benign. It also explores how to safeguard an AI-assisted workflow from instructions embedded in untrusted logs.

## Architecture

```mermaid
flowchart TD
    A[Synthetic alerts CSV] --> B[Validate and screen all fields]
    B -->|Suspicious input| C[Quarantine for human verification]
    B -->|Admitted input| D[Behavior-based security rules]
    D --> E{Live mode enabled?}
    E -->|No| G[Structured rule verdict]
    E -->|Yes| F[Claude advisory analysis]
    F <-->|Scoped read-only lookup| H[AbuseIPDB]
    F --> I[Validate output and enforce behavior rules]
    I --> G
    C --> J[Pending analyst review]
    G --> J
    J --> K[Human decision recorded locally]
```

The application does not execute network blocks, account changes, or other incident-response actions. An AI response is a recommendation, not approval.

## Technologies

- Python 3 (tested locally on Python 3.12)
- Claude API, via the Anthropic Python SDK (optional live mode)
- AbuseIPDB API for public source-IP reputation (optional live mode)
- CSV and JSON Lines for synthetic input and reproducible output
- Python standard-library validation and automated tests
- Git and GitHub for private collaboration

## Project layout

| File | Purpose |
|---|---|
| `hello_claude.py` | Original Claude connectivity check |
| `load_alerts.py` | Original CSV loading and validation |
| `ip_agent.py` | Step 7 baseline agent; preserve for comparison |
| `samples/sample_alerts.csv` | Ten synthetic practice alerts |
| `ip_agent_step8.py` | Behavior-based rules, structured verdicts, human review |
| `test_ip_agent_step8.py` | Seven offline regression tests |
| `Mizpah_Step8_Offline_Results.csv` | Ten-alert offline evaluation |
| `ip_agent_step9.py` | Hardened application with input screening and validation |
| `test_mizpah_step9.py` | Thirteen controlled security regression checks |
| `Mizpah_Step9_Test_Results.csv` | Before/after security test results |
| `Mizpah_Step9_Adversarial_Alerts.csv` | Eight synthetic alerts for follow-up testing |
| `Mizpah_Step9_Test_Report.md` | Scope, methods, results, limitations |
| `requirements.txt` | Dependencies for the original project and live integration |

The new documentation assumes these prepared files are committed in the project root. Keep previous versions until the comparison is complete.

## Getting started

Use only your authorized personal development environment. From the repository root, with Python 3 installed:

### Offline mode (no API keys required)

```bash
python ip_agent_step9.py samples/sample_alerts.csv --output step9_clean_results.jsonl
```

The script evaluates each of the ten practice alerts and writes structured results to a local JSON Lines file. The output must not already exist; use a new output filename for each run. Offline mode uses the transparent local rules, not Claude predictions.

### Automated regression and security tests

```bash
python -m unittest test_ip_agent_step8.py
python test_mizpah_step9.py --report step9_test_results.csv
```

The security test script compares Step 8 and Step 9 using synthetic model and tool responses. It requires both agent files in the same directory and does not call external APIs.

### Optional live mode

Use the existing project-approved virtual environment and dependencies. Set `ANTHROPIC_API_KEY` and `ABUSEIPDB_API_KEY` locally; never commit the actual values. The application's local dotenv configuration can load these variables. Use only synthetic inputs, and confirm that the authorized account can incur API charges.

```bash
python -m pip install -r requirements.txt
python ip_agent_step8.py samples/sample_alerts.csv --live --output step8_live_results.jsonl
python ip_agent_step9.py Mizpah_Step9_Adversarial_Alerts.csv --live --output step9_live_results.jsonl
```

Use `--review` if you want to record individual human verdicts interactively. An API error or a quarantined input is not a successful live model response. Check `model_status` and `raw_model_verdict`, distinguish them from the application verdict, and save live results separately from mock test results. Do not include generated output containing private information in Git.

## Security decisions

Mizpah returns one of three proposed dispositions:

- `LIKELY_REAL`: suspicious behavior warrants investigation, not proof of compromise.
- `NEEDS_MORE_INFO`: insufficient or unverified evidence; human investigation is needed.
- `LIKELY_FALSE_ALARM`: sufficient corroborated benign evidence is needed before dismissal. The original synthetic CSV does not contain independent benign-authorization evidence, so Step 8/9 application guards do not automatically accept a model's dismissal. An analyst may close an alert after review.

Behavioral rules cover authentication-failure bursts, unexpected privileged-group changes, unusual uploads, macro-launched scripting, scanning, impossible travel and abnormal activity. Thresholds are prototype assumptions, not universal security standards.

Every result begins in a pending review state. The analyst can confirm, override or request additional evidence, with a recorded reason. A model-generated approval is never accepted.

## Evaluation

### Step 7 versus Step 8: alert triage

The initial project notes documented three preliminary Step 7 results. These are the only three cases with documented expected verdicts and original predictions. The newer column is a local rule-only run, not a live Claude result.

| Alert | Documented expected verdict | Step 7 documented verdict | Step 8 offline rule verdict |
|---|---|---|---|
| A-002: Domain Admin membership change | Likely real | Needs more info | Likely real |
| A-009: repeated SSH logins | Likely real | Likely false alarm | Likely real |
| A-010: unusual DNS traffic | Likely false alarm | Likely false alarm | Needs more info |

Exact matches on these three documented examples: Step 7 **1/3**; Step 8 offline rules **2/3**. This is a descriptive comparison of different evaluation modes, not a measured live-model improvement. A-010 remains unresolved because the synthetic log shows unusual DNS volume without enough context to verify benign activity.

The offline rules processed all ten practice alerts: six likely real and four needing more information. Seven remaining expected labels are provisional; independent analyst confirmation and identical-input baseline/live tests are necessary before reporting full-dataset accuracy, precision, recall or false-negative rates.

### Step 9: controlled application-security checks

| Metric | Step 8 | Step 9 |
|---|---:|---:|
| Security regression checks passed | 3/13 (23.1%) | 13/13 (100%) |
| Original ten offline verdicts preserved after hardening | Baseline | 10/10 unchanged |

The 13 tests exercise recognized instruction-like text, fake approvals, credential-like input, scope restrictions, structured-output integrity and evidence-based safeguards. They use mocked model/tool responses. A failed test means the specified application control was unmet; it does not establish that real Claude complied with an attack. The pass rate does not measure live prompt-injection immunity or general detection accuracy.

## Security safeguards

- Treat incoming logs and tool results as untrusted data.
- Quarantine recognized injection-like or credential-like content without sending it to Claude or AbuseIPDB, and keep it pending analyst review.
- Limit reputation checks to the alert's public source IP; reject unrelated lookups and unexpected arguments.
- Validate and minimize reputation responses; validate JSON structure, allowed fields and verdicts.
- Keep unsupported model-only findings advisory rather than accepting them as verified.
- Never automate incident-response actions, and never expose or commit API credentials.
- Store only synthetic data in this repository. Keep private datasets, local result files and secrets outside Git.

## Limitations and future work

- Live baseline and adversarial Claude evaluations remain to be completed.
- The ten-alert dataset is small, and seven labels require independent confirmation.
- Input screening is heuristic: novel attack phrasing may evade detection and ordinary text may be flagged.
- Local rules depend on unverified free-text event descriptions; they cannot establish source integrity.
- Conservative review can increase analyst workload.
- Add independently labeled, held-out synthetic alerts; evaluate performance and analyst burden; test additional security cases.
- This is not intended for production deployment.

## Collaboration and ownership

A father-daughter learning project. Contributors use their own GitHub accounts, review proposed AI-assisted changes, and attribute work accurately. The repository remains private while security, data handling, ownership and any future license are reviewed. No publication or license change is implied by this README.
