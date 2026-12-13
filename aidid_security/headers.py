"""Conservative review of one saved HTTP response header block."""

import re


def analyze(text: str, scheme: str = "https") -> dict:
    if scheme not in ("http", "https"):
        raise ValueError("scheme must be http or https")
    lines = text.splitlines()
    if not lines or not re.fullmatch(r"HTTP/(?:1\.[01]|2(?:\.0)?|3(?:\.0)?) [1-5]\d\d(?: .*)?", lines[0]):
        raise ValueError("expected one HTTP response status line followed by headers")
    headers = {}
    for line in lines[1:]:
        if not line:
            break
        if line[0].isspace() or ":" not in line:
            raise ValueError("malformed or folded header line")
        name, value = line.split(":", 1)
        if not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name):
            raise ValueError("invalid header name")
        headers.setdefault(name.lower(), []).append(value.strip())
    checks = []

    def record(name, status, detail):
        # Do not echo values: saved responses may contain cookies or tokens.
        checks.append({"header": name, "status": status, "detail": detail})

    for name in ("content-security-policy", "strict-transport-security", "x-content-type-options",
                 "referrer-policy", "x-frame-options"):
        values = headers.get(name, [])
        if name == "strict-transport-security" and scheme == "http":
            record(name, "not_applicable", "HSTS is only honored over HTTPS; review HTTPS separately.")
        elif not values or not values[0]:
            record(name, "review", "Missing or empty. Applicability depends on resource type and application behavior.")
        elif len(values) > 1:
            record(name, "review", "Multiple values; check browser combination rules and intended policy.")
        elif name == "x-content-type-options":
            record(name, "observed" if values[0].lower() == "nosniff" else "review",
                   "Expected token: nosniff.")
        elif name == "x-frame-options":
            record(name, "observed" if values[0].upper() in ("DENY", "SAMEORIGIN") else "review",
                   "Check DENY/SAMEORIGIN or a suitable CSP frame-ancestors directive.")
        elif name == "strict-transport-security":
            match = re.search(r"(?:^|;)\s*max-age\s*=\s*(\d+)\s*(?:;|$)", values[0], re.I)
            record(name, "observed" if match and int(match[1]) > 0 else "review",
                   "Check a positive max-age and intentional subdomain coverage.")
        elif name == "content-security-policy":
            record(name, "manual_review", "Policy present. Evaluate directives, nonces and application compatibility manually.")
        else:
            valid = {"no-referrer", "no-referrer-when-downgrade", "origin", "origin-when-cross-origin",
                     "same-origin", "strict-origin", "strict-origin-when-cross-origin", "unsafe-url"}
            tokens = [v.strip().lower() for v in values[0].split(",")]
            recognized = [t for t in tokens if t in valid]
            record(name, "review" if not recognized or recognized[-1] in (
                "unsafe-url", "no-referrer-when-downgrade") else "observed",
                "Review the last recognized policy against required referrer privacy.")
    return {"tool": "headers-review", "scheme": scheme, "checks": checks,
            "interpretation": "Presence checks are not a security grade. No live request or TLS validation was performed."}
