"""Exercise every workflow on synthetic evidence and save JSON/Markdown reports."""

import argparse
import json
from pathlib import Path
import subprocess
import sys

from aidid_security.report import markdown, html_report
from scripts.make_sample_pcap import sample_bytes

ROOT = Path(__file__).resolve().parents[1]


def run(output: Path) -> dict:
    output = output.resolve()
    output.mkdir(parents=True, exist_ok=False)

    def command(name, *arguments):
        completed = subprocess.run([sys.executable, "-m", "aidid_security", name, *map(str, arguments)],
                                   cwd=ROOT, capture_output=True, text=True, check=True, timeout=30)
        result = json.loads(completed.stdout)
        (output / f"{name}.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        (output / f"{name}.md").write_text(markdown(result), encoding="utf-8")
        (output / f"{name}.html").write_text(html_report(result), encoding="utf-8")
        return result

    auth = command("auth-triage", ROOT / "samples/auth.jsonl")
    ssh = command("ssh-triage", ROOT / "samples/ssh.log")
    scan = command("nmap-report", ROOT / "samples/nmap-after.xml")
    diff = command("nmap-diff", ROOT / "samples/nmap-before.xml", ROOT / "samples/nmap-after.xml")
    header = command("headers-review", ROOT / "samples/headers.txt", "--scheme", "https")
    capture = output / "synthetic.pcap"
    capture.write_bytes(sample_bytes())
    packets = command("pcap-summary", capture)
    lab = output / "integrity-lab"
    lab.mkdir()
    (lab / "service.conf").write_text("enabled=true\n", encoding="utf-8")
    (lab / "retired.conf").write_text("old\n", encoding="utf-8")
    (lab / "unchanged.conf").write_text("unchanged\n", encoding="utf-8")
    command("integrity-snapshot", lab)
    (lab / "service.conf").write_text("enabled=false\n", encoding="utf-8")
    (lab / "retired.conf").unlink()
    (lab / "new.conf").write_text("new\n", encoding="utf-8")
    change = command("integrity-compare", lab, output / "integrity-snapshot.json")
    expected = {
        "auth_signals": len(auth["signals"]) == 2,
        "ssh_events_and_evidence": ssh["events"] == 7 and ssh["signals"][1]["evidence_lines"] == [1, 3, 4, 5, 6, 7],
        "open_port_inventory": scan["open_port_count"] == 2,
        "new_rdp_observation": diff["newly_observed_open"] == [{"address": "192.0.2.25", "port": 3389, "protocol": "tcp"}],
        "hsts_review": any(c["header"] == "strict-transport-security" and c["status"] == "review" for c in header["checks"]),
        "capture_accounting": packets["counters"]["packets"] == 2 and packets["counters"]["ipv4_packets"] == 1,
        "integrity_drift": change["added"] == ["new.conf"] and change["removed"] == ["retired.conf"]
        and change["changed"] == ["service.conf"] and change["unchanged"] == 1,
    }
    summary = {"synthetic_evidence_only": True, "checks": expected, "all_passed": all(expected.values())}
    (output / "lab-summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    if not summary["all_passed"]:
        raise RuntimeError(f"lab output did not match expectations: {summary}")
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("artifacts/demo"), help="new output directory; existing directories are never overwritten")
    args = parser.parse_args()
    print(json.dumps(run(args.output), indent=2))


if __name__ == "__main__":
    main()
