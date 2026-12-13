# Five analyst labs

Start with `python3 -m scripts.run_lab`. All evidence in these exercises is synthetic. The script checks expected outputs, writes reports, and creates its own integrity lab. Use a new `--output` folder for another run.

## 1. Authentication investigation

Run `python3 -m aidid_security ssh-triage samples/ssh.log --format markdown`.

Expected: seven accepted/failed events, one ignored non-auth line, five failures from `192.0.2.10` to `lab-ssh`, then a successful `admin` authentication. The success evidence is on original lines `1, 3, 4, 5, 6, 7`; four failures involve `admin`, one involves `root`. Two review signals appear.

Repeat with `--window-seconds 30`. No five-failure signal should remain. Explain how the window changes coverage and false negatives. A successful login after failures can be a user correcting credentials, shared NAT, or malicious activity. Propose corroboration: source ownership, expected login times, SSH key fingerprint, session commands, and endpoint telemetry. Do not block an IP solely because of this report.

Deliverable: a short triage note with observation, confidence, missing evidence, and recommended next step.

## 2. Exposure drift

Run `python3 -m aidid_security nmap-diff samples/nmap-before.xml samples/nmap-after.xml --format markdown`.

Expected: TCP/3389 newly observed open on `192.0.2.25`; TCP/443 no longer observed open. Inspect the XML: 443 is now filtered, so a statement that HTTPS was closed would be unjustified. Inventory the second scan to see the RDP access-control review note.

Deliverable: an exposure change ticket that verifies scan scope, identifies the service owner, asks whether RDP is expected, and proposes appropriate access restrictions. Review service authentication/MFA separately; open RDP alone does not establish a vulnerability.

## 3. Packet visibility

Run `python3 -m aidid_security pcap-summary artifacts/demo/synthetic.pcap`.

Expected: two packets, one IPv4 UDP observation `192.0.2.10:53000 -> 198.51.100.53:53`, and one unsupported EtherType packet. The UDP payload is empty, so describe this as UDP destination port 53 rather than confirmed DNS. Open the file in Wireshark and compare packet details with the report.

Deliverable: an explanation of what is visible, which packet is excluded from flow extraction, and why neither a port number nor a packet count proves malicious behavior.

## 4. Web hardening

Run `python3 -m aidid_security headers-review samples/headers.txt --scheme https --format markdown`.

Expected: missing CSP, HSTS `max-age=0` needing review, and `unsafe-url` referrer policy needing review. `nosniff` and `SAMEORIGIN` are observed. No score or confirmed exploit is generated.

Deliverable: a remediation proposal scoped to an HTML page. Consider application behavior, framing requirements, referrer privacy, and CSP rollout/testing. A JSON API can have different requirements. Avoid claiming that adding every header automatically makes an application secure.

## 5. Configuration integrity

Inspect `artifacts/demo/integrity-compare.md` and its baseline.

Expected: `new.conf` added, `retired.conf` removed, `service.conf` changed, `unchanged.conf` unchanged. Re-run comparison against the same baseline and verify the results remain consistent.

Deliverable: classify each change against an approved change record. Explain why a modified hash cannot identify malware, who should protect the baseline, and what evidence would be needed to attribute the change.

## Portfolio completion checklist

- [ ] Run all five labs and explain each output in your own words.
- [ ] Modify a copy of a synthetic input and predict the result before running it.
- [ ] Document one benign explanation and one malicious hypothesis for an auth signal.
- [ ] Explain why scan absence, header presence, and hash changes need context.
- [ ] Add an original regression test for a new edge case.
- [ ] Record a 10–15 minute walkthrough showing the commands, original evidence, validation, and analyst judgment.
