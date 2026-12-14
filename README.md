# AiDiD Security Research Toolkit — Offline Python SOC Analysis

[![Tests](https://github.com/MH1983-web/aidid-security-research-toolkit/actions/workflows/ci.yml/badge.svg)](https://github.com/MH1983-web/aidid-security-research-toolkit/actions/workflows/ci.yml)

Practical Python tools for turning saved security evidence into repeatable analysis. Built around my work with Kali Linux, Nmap, Wireshark, SIEM investigation, and Python learning. Maintained by [Mohammad M Haque](https://github.com/MH1983-web).

**v0.1.0:** five analysis areas, eight analysis commands, a guided start menu, JSON/Markdown/HTML reports, SHA-256 input fingerprints, synthetic practice evidence, and automated regression tests. Runs offline using Python's standard library. No API keys, administrator access, or runtime package installs are required.

**New to security?** Follow [Start here](docs/START_HERE.md), or run `python3 -m aidid_security start` from the extracted repository folder. The guide uses plain language, offers fictional examples, and can save a browser-readable report. No Git knowledge is required; GitHub's **Code → Download ZIP** also works.

This project has no dependencies on private repositories. Read the [separation boundaries](docs/REPOSITORY_ISOLATION.md).

## What it helps you investigate

| Analysis area | Commands | Useful output | Important boundary |
| --- | --- | --- | --- |
| Authentication | `ssh-triage`, `auth-triage` | Repeated source/host failures in a rolling window; successful authentication after source failures; original line references | A signal needs analyst validation; NAT and retries can mislead |
| Network exposure | `nmap-report`, `nmap-diff` | Open-port inventory, service confidence, newly observed ports, service-label changes | Saved XML only; an absent observation does not prove a port closed |
| Packet inspection | `pcap-summary` | Protocol counts, directional top flows, malformed/unsupported traffic counters | Classic Ethernet/IPv4 PCAP only; no reassembly or payload inspection |
| Web hardening | `headers-review` | Missing, duplicate, invalid, or review-worthy header settings | One saved response; context matters, no vulnerability score |
| Integrity | `integrity-snapshot`, `integrity-compare` | Added, removed, modified, and unchanged files | A SHA-256 baseline detects drift, not malware or authorized intent |

## Start in two minutes

Use Python 3.11 or newer. On Windows, substitute `py` or `python` for `python3` where appropriate.

```bash
git clone https://github.com/MH1983-web/aidid-security-research-toolkit.git
cd aidid-security-research-toolkit
python3 -m aidid_security --help
python3 -m scripts.run_lab
```

The lab runs all eight commands, checks seven expected outcomes, and creates JSON and Markdown reports under `artifacts/demo/`. It generates its own two-packet PCAP and changes only its own temporary lab configuration files. It does not send packets or contact targets. If that output directory already exists, use a fresh one:

```bash
python3 -m scripts.run_lab --output artifacts/demo-2
```

## Run an investigation

```bash
# SSH logs: five failures in 300 seconds, then correlate later successes.
python3 -m aidid_security ssh-triage samples/ssh.log --threshold 5 --window-seconds 300

# The same analysis on normalized SIEM exports.
python3 -m aidid_security auth-triage samples/auth.jsonl

# Inventory observed exposure and compare two completed scans.
python3 -m aidid_security nmap-report samples/nmap-after.xml
python3 -m aidid_security nmap-diff samples/nmap-before.xml samples/nmap-after.xml

# Review saved headers and export a report.
python3 -m aidid_security headers-review samples/headers.txt --scheme https --format markdown

# The quickstart lab creates this synthetic capture.
python3 -m aidid_security pcap-summary artifacts/demo/synthetic.pcap
```

All analysis commands accept `--format markdown` and `--format html`; JSON is the default. Integrity snapshots require JSON. HTML reports explain findings in plain language and work offline without scripts or external resources. To save a report on Bash, Kali or macOS:

```bash
mkdir -p reports
python3 -m aidid_security ssh-triage samples/ssh.log --format markdown > reports/ssh-review.md
```

On Windows PowerShell, use `New-Item -ItemType Directory -Force reports`, then pipe output through `Out-File -Encoding utf8 reports/ssh-review.md`. UTF-8 encoding is also required for saved baseline JSON.

For your own small lab directory, keep the baseline **outside** the monitored directory:

```bash
python3 -m aidid_security integrity-snapshot /path/to/lab-config > baseline.json
# After an intentional lab change:
python3 -m aidid_security integrity-compare /path/to/lab-config baseline.json
```

Exit codes: `0` means analysis completed, including when review signals exist; `2` means an input or usage error. JSON errors go to stderr. Exit status is not a security pass/fail verdict. An input fingerprint identifies the analyzed bytes; it does not establish authenticity or collection time.

## Real evidence and supported formats

- **SSH logs:** ISO 8601 timestamp with timezone, hostname, and `sshd[pid]:` or `sshd-session[pid]:`. Supports Accepted/Failed password, publickey, and keyboard-interactive/pam messages. See [input formats](docs/INPUT_FORMATS.md). Legacy month/day syslog requires explicit normalization; the tool never guesses the year or timezone.
- **SIEM JSONL:** one event per line with `timestamp`, `source_ip`, `host`, `user`, and `outcome`. This is a documented input contract, not an automatic Splunk/Windows converter.
- **Nmap:** an existing `-oX` XML export. Comparison requires successful completion markers in both files. Confirm matching targets, port ranges, and methods before interpreting changes.
- **PCAP:** export Ethernet captures as classic PCAP from Wireshark. pcapng, IPv6, and Linux cooked capture are outside this version's scope and are rejected or counted as unsupported.
- **Headers:** one status line and one response header block. Separate proxy CONNECT, redirect, and interim response blocks before analysis. Specify the collection scheme explicitly.

Inputs are limited to 20 MiB; PCAP to 64 MiB. For larger evidence, use established collection/analysis tools or a carefully scoped export. Read [limitations](docs/LIMITATIONS.md) before using the results in an investigation.

## Practice and portfolio

- [Five hands-on analyst labs](docs/LABS.md) — expected observations and decisions to practice.
- [Sample investigation report](docs/EXAMPLE_INVESTIGATION.md) — separate observations, uncertainty, and actions.
- [Learning and development roadmap](docs/ROADMAP.md) — progress from Python to SOC workflows and future crypto discovery.
- [Primary references](docs/REFERENCES.md) — Nmap, Python, Wireshark, and OWASP documentation.

All supplied logs, addresses, scan observations, and generated packets are synthetic. Use this project only with evidence you are permitted to access. Keep customer logs, captures, credentials, and reports out of this public repository; ignore patterns are a convenience, not a data-loss control.

## Validate or install

```bash
python3 -m unittest discover -s tests -v
```

CI tests Ubuntu with Python 3.11–3.14 and macOS/Windows with Python 3.12. It also exercises every command and checks package installation. The badge reports actual GitHub execution status.

Optional console-command installation inside a virtual environment:

```bash
python3 -m venv .venv
# Bash/Kali/macOS:
source .venv/bin/activate
# Windows PowerShell instead: .venv\Scripts\Activate.ps1
python -m pip install .
aidid-security --help
```

No package has been published to PyPI. This is a small research toolkit, not a SIEM, vulnerability scanner, forensic acquisition tool, or incident-response automation platform. See [contributing](CONTRIBUTING.md), [security reporting](SECURITY.md), and the [MIT license](LICENSE).

## Explore related public projects

Choose by the task you want to practise. Each project documents its own prerequisites, evidence and limitations.

| Project | What you can do |
|---|---|
| [Learn Kali tools](https://github.com/MH1983-web/kali-linux-hands-on-labs) | 18 tool guides, 8 local labs and repeatable checks |
| [Practise Linux recovery](https://github.com/MH1983-web/aidid-linux-recovery-verifier) | Selected-file recovery, rollback and scoped verification |
| [Learn AI training freelance work](https://github.com/MH1983-web/ai-training-freelance-starter-kit) | Annotation, response evaluation and an offline workbook |
| [Clean CSV files privately](https://github.com/MH1983-web/csv-rescue) | A free browser app that works locally |
| [Study post-quantum cryptography](https://github.com/MH1983-web/pqc-tls-learning-lab) | A roadmap and experiment design; no invented measurements |
| [Fix Kali VM connectivity](https://github.com/MH1983-web/-kali-network-recovery-example-) | A Windows-host and VirtualBox diagnosis guide |
| [Plan a VirtualBox lab](https://github.com/MH1983-web/virtualbox-network-playbook) | Networking choices, snapshots and verification |

Found this useful? Star or share the project, and open an issue if a beginner step is unclear. Include the exact step, expected result and actual result using fictional data. Never post credentials, customer material or private repository content.
