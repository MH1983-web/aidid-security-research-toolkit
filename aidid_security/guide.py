"""Plain-language terminal guide; uses the same validated analysis commands."""

from contextlib import redirect_stdout
import io
import json
from pathlib import Path

from .report import html_report, plain_summary, plain_findings


def run(execute) -> int:
    print("\nAiDiD guided start\n")
    print("Choose what you want to understand. Files stay on your computer.")
    print("1. Review sign-in attempts (includes a practice example)")
    print("2. See network services in a saved scan report (practice example)")
    print("3. Compare two saved scan reports (practice example)")
    print("4. Review website response settings (practice example)")
    print("5. Summarize a saved network capture")
    print("6. Record file fingerprints for a folder")
    print("7. Check which files changed since a previous record")
    print("0. Exit")
    samples = Path(__file__).resolve().parents[1] / "samples"
    if not samples.is_dir() and (Path.cwd() / "samples").is_dir():
        samples = Path.cwd() / "samples"

    def ask_file(description, sample=None):
        default = samples / sample if sample else None
        available = default is not None and default.is_file()
        hint = f" [Enter uses the synthetic {sample} example]" if available else ""
        answer = input(description + hint + ": ").strip().strip('"')
        if not answer and available:
            print("Using practice data. Results describe a fictional example.")
            return str(default)
        if not answer:
            raise ValueError("a file or folder path is required")
        return answer

    try:
        choice = input("Your choice [1]: ").strip() or "1"
        if choice == "0":
            return 0
        if choice == "1":
            args = ["ssh-triage", ask_file("Path to an ISO-timestamped SSH sign-in log", "ssh.log")]
        elif choice == "2":
            args = ["nmap-report", ask_file("Path to an existing Nmap XML report", "nmap-after.xml")]
        elif choice == "3":
            args = ["nmap-diff", ask_file("Earlier XML report", "nmap-before.xml"),
                    ask_file("Later XML report", "nmap-after.xml")]
        elif choice == "4":
            path = ask_file("Path to one saved HTTP response header block", "headers.txt")
            scheme = input("Was the page collected over https or http? [https]: ").strip().lower() or "https"
            if scheme not in ("http", "https"):
                raise ValueError("enter https or http")
            args = ["headers-review", path, "--scheme", scheme]
        elif choice == "5":
            args = ["pcap-summary", ask_file("Path to a classic Ethernet/IPv4 .pcap file")]
        elif choice == "6":
            print("Keep the baseline outside the folder being checked. Symlinks and special files are skipped.")
            args = ["integrity-snapshot", ask_file("Folder to record")]
        elif choice == "7":
            args = ["integrity-compare", ask_file("Folder to check"), ask_file("Earlier baseline JSON file")]
        else:
            raise ValueError("choose a menu number from 0 to 7")
        output = io.StringIO()
        with redirect_stdout(output):
            status = execute(args)
        if status:
            print("The file could not be analyzed. Check the error above and docs/INPUT_FORMATS.md.")
            return status
        result = json.loads(output.getvalue())
        observation, action = plain_summary(result)
        print("\nWhat was found: " + observation)
        for finding in plain_findings(result)[:10]:
            print("- " + finding)
        print("What to do next: " + action)
        if choice == "6":
            destination = input("Save baseline JSON to a new file outside the checked folder (blank cancels): ").strip().strip('"')
            if destination:
                if Path(destination).resolve().is_relative_to(Path(args[1]).resolve()):
                    raise ValueError("choose a baseline location outside the checked folder")
                with Path(destination).open("x", encoding="utf-8") as stream:
                    stream.write(output.getvalue())
                print(f"Baseline saved to {destination}")
        else:
            destination = input("Save a readable HTML report to a new file (blank skips): ").strip().strip('"')
            if destination:
                with Path(destination).open("x", encoding="utf-8") as stream:
                    stream.write(html_report(result))
                print(f"Report saved to {destination}. Open it in your browser.")
        return 0
    except (ValueError, OSError) as exc:
        print(f"Could not continue: {exc}")
        return 2
    except (EOFError, KeyboardInterrupt):
        print("\nGuided start closed. Run it again when ready.")
        return 0
