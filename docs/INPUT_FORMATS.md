# Input contracts

## OpenSSH logs

```text
2026-12-13T08:00:00+00:00 lab-ssh sshd[100]: Failed password for invalid user admin from 192.0.2.10 port 50001 ssh2
2026-12-13T08:01:30+00:00 lab-ssh sshd[105]: Accepted publickey for admin from 192.0.2.10 port 50006 ssh2
```

Supported process prefixes are `sshd[PID]:` and `sshd-session[PID]:`. Methods: password, publickey, keyboard-interactive/pam. A prefix must contain a full timestamp with explicit timezone followed by a hostname. The parser ignores unrelated lines and reports their count. Likely Accepted/Failed messages in an unsupported format produce an error. An export without supported events also produces an error.

For systemd journals, an ISO timestamped plain-text export may fit this contract; inspect its first lines before use. The tool does not automatically convert journal JSON or traditional `Dec 13 08:00:00` syslog. If you normalize legacy logs, document the source year, timezone, DST ambiguity, and your conversion procedure rather than guessing.

## Normalized authentication JSONL

```json
{"timestamp":"2026-12-13T08:00:00Z","source_ip":"192.0.2.10","host":"lab-ssh","user":"admin","outcome":"failure"}
```

One object per line. All five keys are required, nonempty strings. `outcome` is exactly `failure` or `success`; `source_ip` must be IPv4 or IPv6; `timestamp` must be ISO 8601 with timezone. Additional fields are ignored. Blank lines are allowed and count toward source line numbers. Malformed events abort the analysis with a line reference; they are never silently counted as benign.

Events sort by timestamp, retaining file order for equal timestamps. Failures are grouped by canonical source IP **and** target hostname. At each event the inclusive trailing window is `[event time - window_seconds, event time]`. Successes do not clear failures. The repeated-failure signal records the earliest highest-count window for each source/host. A later success is associated with source/host failures; `same_user_prior_failures` makes account-level overlap explicit. No claim is made that the successful account was compromised.

For bounded reports, each signal includes at most 20 failure evidence lines, plus the success line where applicable. Omitted evidence-line counts are explicit. At most 1,000 success signals are returned; `success_signals_omitted` reports any further matches. Retain the full source file to investigate omitted details.

## Nmap XML

Use an existing XML export with an `nmaprun` root and `scanner="nmap"`. The toolkit never starts scans. A bare `<!DOCTYPE nmaprun>` is accepted, but internal DTD subsets, external DTDs, and declared entities are rejected, including UTF-16 input. Processing instructions such as a stylesheet reference are not executed or fetched. Nesting is limited to 64 levels.

Only explicit `state="open"` ports are inventoried. States such as `open|filtered` remain uncertain and are excluded from that inventory. Host addresses, hostnames, service name/product/version, probe/table method, confidence, and tunnel metadata are retained where present. NSE script output, OS guesses, CPEs, and extraports are not analyzed.

Diff input must include `<runstats><finished exit="success"/></runstats>` in both documents. Hosts need an IPv4/IPv6 address. Diffs compare `(address, transport protocol, port)` observations and service labels. Equivalent scan coverage is the analyst's responsibility.

## Saved HTTP headers

```text
HTTP/2 200
Content-Type: text/html
X-Content-Type-Options: nosniff
Strict-Transport-Security: max-age=31536000

```

Supply exactly one response block and specify `--scheme https` or `--scheme http` based on how it was collected. Parsing stops at the first blank line. Headers are case-insensitive; duplicates are preserved internally and flagged for review. Folded or malformed header lines fail. Raw values, cookies, and bodies are not emitted. The check does not validate a complete CSP or HSTS grammar, cookie policy, CORS, or TLS.

## Packet captures

Classic PCAP version 2.4; plain Ethernet link type 1; both byte orders; microsecond or nanosecond timestamps. IPv4 TCP/UDP flows are extracted, and other IPv4 protocols are counted. Up to two VLAN tags are handled. IPv6 and other EtherTypes are counted as unsupported. Fragmented packets are counted but excluded from flows. Corrupt container lengths fail; malformed frame/header counts are reported. No checksum validation is performed.

## Integrity manifest

`integrity-snapshot` produces UTF-8 JSON with `schema="aidid-integrity-v1"`, `algorithm="sha256"`, relative file paths, lowercase SHA-256 digests, and skipped-entry records. The baseline must be stored outside the monitored root. Symlinks and special files are skipped and reported. File-read failures abort the snapshot rather than creating an apparently complete partial baseline.

Use the same root and keep it quiet while snapshotting. Compare never follows baseline paths to open files; it inventories the current root and compares the two maps. Manifest tampering is outside this format's protection; store a trusted copy separately.
