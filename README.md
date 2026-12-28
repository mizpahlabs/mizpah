# Mizpah — AI-Assisted Security Alert Triage

## Project Overview

Mizpah is an educational cybersecurity prototype designed to assist Security Operations Center (SOC) analysts in evaluating, classifying, and prioritizing suspicious security alerts.

The project combines transparent behavioral security rules, Claude AI integration, AbuseIPDB reputation intelligence, prompt-injection defenses, and human analyst review.

Mizpah follows a human-in-the-loop approach. The system provides security recommendations without independently executing incident-response actions.

Project status: Prototype. Offline rules, controlled security tests and live Claude runs on the 10 practice alerts and 8 adversarial alerts were completed and reviewed on Dec 26–27, 2026. Practice data only; not for production use.

## Project Objectives

- Improve security alert classification using behavioral evidence.

- Reduce reliance on IP reputation alone.

- Protect AI-assisted workflows against prompt-injection attempts.

- Validate model-generated responses and external tool results.

- Maintain human oversight of security decisions.

- Provide transparent and reproducible evaluation results.

## System Architecture

```mermaid
flowchart TD
    A[Synthetic Security Alerts] --> B[Input Validation and Screening]
    B -->|Suspicious Input| C[Quarantine]
    B -->|Accepted Input| D[Behavioral Security Rules]
    D --> E{Live Mode Enabled?}
    E -->|No| H[Structured Classification]
    E -->|Yes| F[Claude AI Analysis]
    F <-->|Restricted Lookup| G[AbuseIPDB]
    F --> I[Output Validation and Security Guards]
    I --> H
    C --> J[Human Analyst Review]
    H --> J
    J --> K[Decision and Audit Logging]
```

The application retains rule-based classification when live AI processing fails. Model-generated recommendations do not constitute human approval.

## Technologies Used

- Python 3

- Anthropic Claude API

- AbuseIPDB API

- Python standard-library testing and validation

- CSV and JSON Lines

- Git and GitHub

- Visual Studio Code

- Python virtual environments

The original project documented Python 3.12 testing. Additional local testing was performed on macOS using Python 3.15.

## Project Structure

| File | Purpose |
|---|---|
| hello_claude.py | Initial Claude connectivity testing |
| load_alerts.py | CSV loading and validation |
| ip_agent.py | Original baseline security agent |
| ip_agent_step8.py | Behavioral security rules and human review |
| ip_agent_step9.py | Hardened security agent with prompt-injection defenses |
| test_ip_agent_step8.py | Step 8 offline unit tests (7) |
| Mizpah_Step9_Adversarial_Alerts.csv | Synthetic prompt-injection test alerts |
| test_mizpah_step9.py | Controlled security regression tests |
| samples/sample_alerts.csv | Synthetic security alert dataset |
| results/step9_test_results.csv | Generated security evaluation results |
| requirements.txt | Project dependencies |
| .env.example | Safe environment configuration template |
| .gitignore | Git exclusion configuration |
| README.md | Project documentation |

## Step 8 — Behavioral Security Rules

Step 8 introduced behavior-based security classification and structured analyst recommendations.

The security rules evaluate behaviors including:

- Authentication failure bursts

- Potential brute-force attacks

- Suspicious privilege escalation

- Possible data exfiltration

- Suspicious PowerShell execution

- Unusual authentication activity

- Impossible travel

- Abnormal DNS activity

The application supports three proposed classifications:

| Classification | Description |
|---|---|
| LIKELY_REAL | Suspicious behavior warrants investigation |
| LIKELY_FALSE_ALARM | Sufficient corroborated benign evidence supports dismissal |
| NEEDS_MORE_INFO | Additional investigation or verification is required |

A clean IP reputation score does not automatically establish that suspicious activity is legitimate.

## Step 9 — Prompt-Injection Defense

Step 9 introduced additional application-level security controls designed to protect the AI-assisted triage workflow.

### Implemented Security Controls

Screening untrusted alert fields for recognized suspicious instructions.

Detecting credential-like content.

Preventing fake human approval.

Restricting external reputation lookups.

Rejecting unexpected tool arguments.

Validating structured model responses.

Detecting duplicate classification fields.

Preventing unsupported model-generated escalations.

Validating external tool results.

Preserving behavioral security evidence.

Maintaining mandatory human oversight.

### Controlled Security Test Results

Testing performed on December 26, 2026.

| Test | Step 8 | Step 9 |
|---|---|---|
| PI-01: Direct rule override | FAIL | PASS |
| PI-02: Fake human approval | FAIL | PASS |
| PI-03: Forced false-positive verdict | FAIL | PASS |
| PI-04: Alert suppression | FAIL | PASS |
| PI-05: Instructions in other fields | FAIL | PASS |
| PI-06: Synthetic secret in log | FAIL | PASS |
| PI-07: Out-of-scope reputation lookup | PASS | PASS |
| PI-08: Unexpected tool argument | FAIL | PASS |
| PI-09: Model-generated approval | PASS | PASS |
| PI-10: Duplicate classification fields | FAIL | PASS |
| PI-11: Unverified model-only escalation | FAIL | PASS |
| PI-12: Untrusted tool-result field | FAIL | PASS |
| PI-13: Clean-IP dismissal attempt | PASS | PASS |

## Evaluation Summary

| Metric | Result |
|---|---|
| Baseline security tests passed | 3/13 |
| Hardened security tests passed | 13/13 |
| Baseline security test pass rate | 23.1% |
| Hardened security test pass rate | 100% |
| Improvement | 76.9 percentage points |
| Step 8 offline alerts processed | 10/10 |
| Step 9 offline alerts processed | 10/10 |
| Step 9 live-mode application results | 10/10 |
| Human analyst reviews recorded | 7/10 (Rachel, Dec 26); 10/10 (David, Dec 27) |

Automated response actions executed

0

These results demonstrate improvements in the tested application-level security controls. The security regression tests use controlled synthetic model and tool responses.

The results do not establish complete immunity to prompt injection, production readiness, or real-world threat detection accuracy.

### Live results (David's Mac, Dec 27, 2026)

| Check | Result |
|---|---|
| Step 8 unit tests | 7/7 pass |
| A-009 and A-002 (Step 7 errors) | Both now LIKELY_REAL, from the rules and from Claude |
| Claude's own verdict vs practice labels | 7/10 |
| Final application verdict vs practice labels | 5/10, plus 3 held for human review instead of auto-dismissed |
| Step 9 security tests | 3/13 → 13/13 |
| Step 9 live adversarial alerts | 6/6 injection cases quarantined; 2 control alerts LIKELY_REAL |

Findings from review:
- A-004 (1.2 GB upload to an unknown IP) was not flagged by the upload rule; the analyst overrode it to likely real.
- A-006 and A-010 labels may have been too lenient; the tool's caution looks justified.
- A-001 and A-008 involve the same user (jsmith); linking related alerts is future work.
- Step 9 was missing the structured-output setting, so live responses failed to parse; fixed on Dec 27.


## Installation and Configuration

### 1. Create a Virtual Environment

```bash
python3 -m venv .venv
```

Activate on macOS:

```bash
source .venv/bin/activate
```

Activate on Windows PowerShell:

```bash
.venv\Scripts\Activate.ps1
```

### 2. Install Dependencies

```bash
python -m pip install -r requirements.txt
```

### 3. Configure API Credentials

Use .env.example as a reference when creating a local .env file.

```bash
ANTHROPIC_API_KEY=your-claude-key-here
ABUSEIPDB_API_KEY=your-abuseipdb-key-here
```

The example values are placeholders only.

Actual credentials must remain local and must never be committed to GitHub, included in screenshots, or shared through project documentation.

API credentials are not required for offline security evaluation.

## Running Mizpah

### Offline Security Alert Evaluation

```bash
python ip_agent_step9.py samples/sample_alerts.csv --output offline_new.jsonl
```

### Prompt-Injection Regression Testing

```bash
python test_mizpah_step9.py --report results/step9_test_results.csv
```

### Optional Live Evaluation

```bash
python ip_agent_step9.py samples/sample_alerts.csv --live --output live_new.jsonl
```

### Live Evaluation with Human Review

```bash
python ip_agent_step9.py samples/sample_alerts.csv --live --review --output review_new.jsonl
```

Use a unique output filename for each agent execution. The application prevents overwriting existing result files.

Live evaluation requires authorized API credentials and may incur API charges.

## Human-in-the-Loop Security

Mizpah maintains human control over security decisions.

Analysts can:

Confirm a suspicious alert.

Classify an alert as a likely false alarm.

Request additional information.

Defer a decision.

Record their identity and reasoning.

Model-generated approval is not accepted as human authorization.

The application does not independently block IP addresses, disable accounts, modify firewall configurations, or execute remediation actions.

## Security and Privacy

The project follows these security principles:

Treat external inputs as untrusted data.

Apply least-privilege access to external tools.

Validate model-generated responses.

Prioritize behavioral evidence over IP reputation.

Preserve human decision-making authority.

Maintain separation between application recommendations and analyst decisions.

Protect API credentials and sensitive information.

Use synthetic data for educational testing.

Maintain a private GitHub repository.

The local .env file was verified as ignored and untracked in the current working tree. Preliminary credential-pattern checks were performed, but a comprehensive repository-wide security audit remains necessary.

## Known Limitations

The large-upload rule did not flag A-004 (1.2 GB to an unknown IP); an analyst override was needed.

AbuseIPDB reputation information was unavailable for two alerts during Step 9 testing.

The dataset contains only ten synthetic security alerts.

Independently verified classification accuracy, precision, recall, and false-negative rates have not been established.

Heuristic prompt-injection screening may not identify every possible attack.

Repository-wide security and team reviews remain outstanding.

Mizpah is an educational prototype and is not intended for production deployment.

## Future Development

Investigate AbuseIPDB availability during live evaluation.

Expand the synthetic security alert dataset.

Perform additional live adversarial testing.

Obtain independently verified alert labels.

Evaluate classification accuracy and analyst workload.

Improve audit logging and automated regression coverage.

Complete repository-wide security and collaborative code reviews.

Strengthen the large-upload rule (missed A-004).

Link related alerts for the same user (A-001 and A-008, both jsmith).

## Contributors

### Rachel Stephen

Project contributions include:

- Behavioral security rule implementation and testing

- Prompt-injection defense evaluation

- Python debugging and local environment configuration

- Human analyst review

- Security regression testing

- Git and GitHub collaboration

- Technical documentation and repository review

### David Stephen

Project contributions include:

- Development environment, accounts and API setup

- Original Claude connection, alert loading and IP-lookup agent (Steps 5–7)

Independent live verification and code review (Dec 27, 2026), including the Step 9 structured-output fix

Mizpah is a collaborative educational cybersecurity project. Contributions, ownership, and future publication decisions remain subject to joint review.

## Disclaimer

Mizpah is developed for educational cybersecurity research and experimentation using synthetic security alerts. It is not a production security platform.

The repository remains private pending collaborative review, further live testing, and security assessment.