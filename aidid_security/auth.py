"""Time-window triage of explicitly normalized authentication events."""

from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
import json
import re
from itertools import islice

MAX_EVIDENCE_LINES = 20
MAX_SUCCESS_SIGNALS = 1000


def analyze(text: str, threshold: int = 5, window_seconds: int = 300) -> dict:
    if threshold < 1 or window_seconds < 1:
        raise ValueError("threshold and window must be positive")
    events = []
    for line_number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            event = json.loads(line)
            if not isinstance(event, dict):
                raise ValueError("event must be an object")
            for key in ("timestamp", "source_ip", "user", "host", "outcome"):
                if not isinstance(event.get(key), str) or not event[key].strip():
                    raise ValueError(f"{key} must be a nonempty string")
            timestamp = datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00"))
            if timestamp.utcoffset() is None:
                raise ValueError("timestamp requires a timezone")
            source = str(ip_address(event["source_ip"]))
            if event["outcome"] not in ("failure", "success"):
                raise ValueError("outcome must be failure or success")
            events.append((timestamp.astimezone(timezone.utc), line_number, source,
                           event["host"], event["user"], event["outcome"]))
        except (ValueError, TypeError, OverflowError) as exc:
            raise ValueError(f"auth line {line_number}: {exc}") from exc

    # Sorting supports out-of-order exports; equal timestamps retain input order.
    windows = defaultdict(deque)
    users_in_window = defaultdict(Counter)
    failure_history = defaultdict(list)
    peaks = {}
    successes = []
    suppressed_successes = 0
    duration = timedelta(seconds=window_seconds)
    for time, line, source, host, user, outcome in sorted(events):
        key = (source, host)
        queue = windows[key]
        while queue and time - queue[0][0] > duration:
            expired = queue.popleft()
            users_in_window[key][expired[1]] -= 1
        if outcome == "failure":
            failure = (time, user, line)
            queue.append(failure)
            failure_history[key].append(failure)
            users_in_window[key][user] += 1
            if len(queue) >= threshold and len(queue) > peaks.get(key, {}).get("failures", 0):
                peaks[key] = {
                    "signal": "repeated_failures", "source_ip": source, "host": host,
                    "failures": len(queue),
                    "first_seen": queue[0][0].isoformat(), "last_seen": time.isoformat(),
                    "bounds": (len(failure_history[key]) - len(queue), len(failure_history[key])),
                }
        elif len(queue) >= threshold:
            if len(successes) >= MAX_SUCCESS_SIGNALS:
                suppressed_successes += 1
                continue
            successes.append({
                "signal": "success_after_source_failures", "source_ip": source,
                "host": host, "user": user, "time": time.isoformat(),
                "prior_failures": len(queue), "evidence_lines": [x[2] for x in islice(queue, MAX_EVIDENCE_LINES)] + [line],
                "evidence_lines_omitted": max(0, len(queue) - MAX_EVIDENCE_LINES),
                "same_user_prior_failures": users_in_window[key][user],
            })
    for key, peak in peaks.items():
        first, last = peak.pop("bounds")
        failures = failure_history[key][first:last]
        peak["users"] = sorted({x[1] for x in failures})
        peak["evidence_lines"] = [x[2] for x in failures[:MAX_EVIDENCE_LINES]]
        peak["evidence_lines_omitted"] = max(0, len(failures) - MAX_EVIDENCE_LINES)
    return {
        "tool": "auth-triage", "events": len(events), "threshold": threshold,
        "window_seconds": window_seconds,
        "signals": [peaks[k] for k in sorted(peaks)] + successes,
        "success_signals_omitted": suppressed_successes,
        "interpretation": "Review signals, not proof of compromise. NAT, retries and shared hosts can inflate counts.",
    }


def analyze_ssh(text: str, threshold: int = 5, window_seconds: int = 300) -> dict:
    """Convert ISO-timestamped OpenSSH syslog messages, retaining line numbers."""
    prefix = re.compile(r"^(\S+)\s+(\S+)\s+sshd(?:-session)?\[\d+\]:\s+(.*)$")
    message = re.compile(
        r"^(Failed|Accepted) (?:password|publickey|keyboard-interactive/pam) for "
        r"(?:invalid user )?(\S+) from (\S+) port \d+(?:\s|$)"
    )
    normalized = []
    ignored = 0
    for number, line in enumerate(text.splitlines(), 1):
        match = prefix.match(line)
        detail = message.match(match[3]) if match else None
        if detail:
            normalized.append(json.dumps({
                "timestamp": match[1], "host": match[2], "outcome":
                "failure" if detail[1] == "Failed" else "success",
                "user": detail[2], "source_ip": detail[3],
            }))
        else:
            # Fail visibly on likely auth messages we cannot interpret instead
            # of quietly returning a clean report for an unsupported log format.
            if re.search(r"sshd(?:-session)?\[\d+\]: (?:Failed|Accepted) ", line):
                raise ValueError(f"SSH line {number}: unsupported format; use ISO timestamps with timezone and a documented authentication method")
            normalized.append("")
            if line.strip():
                ignored += 1
    result = analyze("\n".join(normalized), threshold, window_seconds)
    if result["events"] == 0:
        raise ValueError("no supported SSH authentication events found")
    result["tool"] = "ssh-triage"
    result["ignored_non_auth_lines"] = ignored
    return result
