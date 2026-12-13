"""Check tracked public-project files for common accidental exposure patterns.

This is a focused guardrail, not a complete secret scanner or account audit.
It reads only files tracked in this repository.
"""

from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
PATTERNS = {
    "GitHub token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{30,}\b"),
    "AWS access identifier": re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    "private key material": re.compile("-----BEGIN " + r"(?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----"),
}


def check() -> list[str]:
    paths = subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT).decode().split("\0")
    problems = []
    for name in filter(None, paths):
        path = ROOT / name
        if path.is_symlink():
            problems.append(f"{name}: tracked symlink requires manual review")
            continue
        if name == ".gitmodules" or path.suffix.lower() in (".pcap", ".pcapng", ".har", ".pem", ".key", ".p12", ".pfx"):
            problems.append(f"{name}: sensitive evidence/key/submodule file type")
        if path.name == ".env" or (path.name.startswith(".env.") and path.name != ".env.example"):
            problems.append(f"{name}: environment configuration")
        text = path.read_text(encoding="utf-8")
        for label, pattern in PATTERNS.items():
            if pattern.search(text):
                problems.append(f"{name}: possible {label}; inspect locally without printing its value")
        if name.startswith(".github/workflows/"):
            if "contents: read" not in text or "persist-credentials: false" not in text:
                problems.append(f"{name}: expected read-only checkout boundary missing")
            if re.search(r"pull_request_target|self-hosted|\$\{\{\s*secrets\.|contents:\s*write|repository:\s*\S+", text):
                problems.append(f"{name}: workflow privilege/private-resource reference needs review")
            for action in re.findall(r"uses:\s*(\S+)", text):
                if not re.fullmatch(r"actions/(?:checkout|setup-python)@[0-9a-f]{40}", action):
                    problems.append(f"{name}: unexpected or unpinned external action")
    return problems


if __name__ == "__main__":
    findings = check()
    for finding in findings:
        print(finding)
    if findings:
        raise SystemExit(1)
    print("Publication checks passed for tracked project files. Review is still required for unrecognized secrets and sensitive data.")
