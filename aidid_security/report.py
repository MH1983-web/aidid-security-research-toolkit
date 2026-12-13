"""Portable Markdown reports that preserve every JSON result field."""

import json
import re
import html


def cell(value) -> str:
    value = html.escape(str(value)).replace("\n", " ").replace("\r", " ")
    return re.sub(r"([\\`*_\[\]|])", r"\\\1", value)


def table(columns, rows) -> list[str]:
    return ["| " + " | ".join(cell(c) for c in columns) + " |",
            "| " + " | ".join("---" for _ in columns) + " |"] + [
                "| " + " | ".join(cell(c) for c in row) + " |" for row in rows] + [""]


def plain_summary(result: dict) -> tuple[str, str]:
    """Observation and next step, without asking the reader to decode JSON."""
    tool = result.get("tool", "integrity-snapshot")
    if tool in ("auth-triage", "ssh-triage"):
        count = len(result["signals"])
        return (f"Read {result['events']} login events. Found {count} patterns to review.",
                "Check whether the logins were expected. Repeated mistakes or shared connections can look suspicious; this does not confirm a break-in.")
    if tool == "nmap-report":
        return (f"Found {result['open_port_count']} open service observations across {len(result['hosts'])} computer records.",
                "Ask the system owner whether each service is needed and who should be able to reach it. An open service is not automatically unsafe.")
    if tool == "nmap-diff":
        return (f"Found {len(result['newly_observed_open'])} newly visible services and {len(result['no_longer_observed_open'])} previously visible services no longer observed open.",
                "Confirm that both reports checked the same computers and service numbers. A missing result can mean blocked or untested, rather than closed.")
    if tool == "headers-review":
        review = sum(c["status"] in ("review", "manual_review") for c in result["checks"])
        return (f"Found {review} website response settings needing a closer look.",
                "Share the report with the website maintainer. These settings affect browser behavior; they do not prove that the website has been hacked.")
    if tool == "pcap-summary":
        return (f"Read {result['counters'].get('packets', 0)} saved network packets and identified {result['directional_flow_count']} directional conversations.",
                "Check the unsupported and malformed packet counts. This is a limited traffic summary, not a malware or attack verdict.")
    if tool == "integrity-compare":
        return (f"Found {len(result['added'])} added, {len(result['removed'])} removed and {len(result['changed'])} changed files.",
                "Compare these changes with approved work. A changed file can be normal maintenance; the result does not identify malware.")
    return (f"Recorded fingerprints for {len(result['files'])} files; skipped {len(result['skipped'])} entries.",
            "Keep the baseline outside the checked folder and protect a trusted copy. Compare it later to find file-content changes.")


def plain_findings(result: dict) -> list[str]:
    tool = result.get("tool", "integrity-snapshot")
    findings = []
    if tool in ("auth-triage", "ssh-triage"):
        for signal in result["signals"][:50]:
            if signal["signal"] == "repeated_failures":
                findings.append(f"{signal['source_ip']} had {signal['failures']} failed sign-ins to {signal['host']} in the selected time window.")
            else:
                findings.append(f"A successful sign-in for {signal['user']} on {signal['host']} followed {signal['prior_failures']} failures from {signal['source_ip']}.")
    elif tool == "headers-review":
        names = {"strict-transport-security": "HTTPS-only browser rule (HSTS)",
                 "content-security-policy": "Browser content rules (CSP)",
                 "x-content-type-options": "File-type protection", "referrer-policy": "Referrer privacy rule",
                 "x-frame-options": "Page embedding rule"}
        for check in result["checks"]:
            status = {"observed": "Expected value observed", "review": "Needs review",
                      "manual_review": "Needs manual review", "not_applicable": "Not applicable to this response"}[check["status"]]
            findings.append(f"{names[check['header']]}: {status}. {check['detail']}")
    elif tool == "nmap-report":
        for host in result["hosts"]:
            address = ", ".join(str(a["address"]) for a in host["addresses"])
            for port in host["open_ports"]:
                findings.append(f"{address}: service number {port['port']} over {port['protocol'].upper()} was open. {port['review_note']}")
    elif tool == "nmap-diff":
        for kind, label in (("newly_observed_open", "Newly visible"),
                            ("no_longer_observed_open", "No longer observed open"),
                            ("service_label_changes", "Service label changed")):
            for row in result[kind]:
                findings.append(f"{label}: {row['address']}, service number {row['port']} over {row['protocol'].upper()}.")
    elif tool == "integrity-compare":
        for kind in ("added", "removed", "changed"):
            findings.extend(f"File {kind}: {path}" for path in result[kind])
    elif tool == "pcap-summary":
        for flow in result["top_flows"]:
            findings.append(f"{flow['packets']} packet(s) from {flow['source_ip']}:{flow['source_port']} to {flow['destination_ip']}:{flow['destination_port']} over {flow['protocol']}.")
        findings.append("Packets with unsupported network types: " + str(result["counters"].get("unsupported_ethertype_packets", 0)) + ".")
    if len(findings) > 50:
        return findings[:50] + ["More observations are in the technical evidence."]
    return findings or ["No matching observations in this analysis. This does not establish that the system is safe."]


def html_report(result: dict) -> str:
    observation, action = plain_summary(result)
    evidence = html.escape(json.dumps(result, indent=2, sort_keys=True, ensure_ascii=True))
    items = "".join("<li>" + html.escape(finding) + "</li>" for finding in plain_findings(result))
    return """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>AiDiD security analysis report</title>
<style>body{margin:0;background:#f2f5fa;color:#15263c;font:17px/1.65 system-ui,sans-serif}main{max-width:960px;margin:48px auto;padding:24px}h1{font-size:2.2rem;line-height:1.2}h2{font-size:1.15rem}article{background:white;border:1px solid #d9e1eb;border-radius:16px;padding:24px;margin:20px 0}small{color:#425674}pre{white-space:pre-wrap;overflow-wrap:anywhere;font:13px/1.5 monospace;background:#eef2f7;padding:20px;border-radius:10px}summary{cursor:pointer;font-weight:600}p{max-width:78ch}.label{color:#205b85;font-weight:700;letter-spacing:.08em;font-size:.8rem}@media print{body{background:white}main{margin:0}article{break-inside:avoid}}</style>
</head><body><main><p class="label">AiDiD / LOCAL EVIDENCE REVIEW</p><h1>Understand what needs a closer look</h1>
<p>This report describes the supplied files. It does not give your whole computer or website a clean bill of health.</p>
<article><h2>What the tool found</h2><p>""" + html.escape(observation) + """</p></article>
<article><h2>Key observations</h2><ul>""" + items + """</ul></article>
<article><h2>What to do next</h2><p>""" + html.escape(action) + """</p></article>
<article><h2>A few terms, in plain language</h2><p><strong>Login event:</strong> a record of an attempt to sign in. <strong>Port:</strong> a numbered entry point for a network service. <strong>Fingerprint (SHA-256):</strong> a value used to recognize the exact contents of a file. <strong>Review signal:</strong> something worth checking, not proof of an attack.</p></article>
<article><details><summary>Technical evidence for your IT or security contact</summary><pre>""" + evidence + """</pre></details></article>
<small>Generated locally. This HTML has no scripts, remote resources, telemetry, or upload feature. Keep reports private when they contain real evidence.</small>
</main></body></html>"""


def markdown(result: dict) -> str:
    payload = json.dumps(result, indent=2, sort_keys=True, ensure_ascii=True)
    # An input string containing backticks must not escape the code fence.
    fence = "`" * max(3, max((len(m[0]) + 1 for m in re.finditer(r"`+", payload)), default=0))
    tool = result.get("tool", "integrity-snapshot")
    lines = [f"# AiDiD analysis: {tool}", ""]
    observation, action = plain_summary(result) if tool in (
        "auth-triage", "ssh-triage", "nmap-report", "nmap-diff", "headers-review",
        "pcap-summary", "integrity-compare", "integrity-snapshot") else ("", "")
    if observation:
        lines.extend([observation, "", action, ""])
    for field in ("interpretation",):
        if field in result:
            lines.extend([result[field], ""])
    if "signals" in result:
        lines.extend([f"Events analyzed: {result['events']}. Review signals: {len(result['signals'])}.", ""])
    if "open_port_count" in result:
        lines.extend([f"Hosts: {len(result['hosts'])}. Open ports: {result['open_port_count']}.", ""])
    if tool in ("auth-triage", "ssh-triage"):
        lines += table(["Signal", "Source", "Host", "Failures", "Evidence lines"], [
            [s["signal"], s["source_ip"], s["host"], s.get("failures", s.get("prior_failures")),
             ", ".join(map(str, s["evidence_lines"]))] for s in result["signals"]])
    elif tool == "nmap-report":
        lines += table(["Host addresses", "Protocol", "Port", "Service label", "Review"], [
            [", ".join(str(a["address"]) for a in h["addresses"]), p["protocol"], p["port"],
             p["service"].get("name", "unknown"), p["review_note"]]
            for h in result["hosts"] for p in h["open_ports"]])
    elif tool == "nmap-diff":
        lines += table(["Observation change", "Address", "Protocol", "Port"], [
            [kind, row["address"], row["protocol"], row["port"]]
            for kind in ("newly_observed_open", "no_longer_observed_open", "service_label_changes")
            for row in result[kind]])
    elif tool == "headers-review":
        lines += table(["Header", "Status", "Review"], [
            [c["header"], c["status"], c["detail"]] for c in result["checks"]])
    elif tool == "integrity-compare":
        lines += table(["Change", "Path"], [[kind, path]
                       for kind in ("added", "removed", "changed") for path in result[kind]])
    elif tool == "pcap-summary":
        lines += table(["Source", "Destination", "Protocol", "Packets"], [
            [f"{f['source_ip']}:{f['source_port']}", f"{f['destination_ip']}:{f['destination_port']}",
             f["protocol"], f["packets"]] for f in result["top_flows"]])
    lines.extend(["## Evidence and results", "", fence + "json", payload, fence, "",
                  "## Analyst follow-up", "",
                  "Record the evidence source and collection time, verify each observation, and document the decision and any follow-up action.", ""])
    return "\n".join(lines)
