# Analysis boundaries

This version is suitable for small research exports, analyst practice, and supporting manual triage. It is not a continuously running detector or a substitute for incident response, forensic acquisition, or specialist packet analysis.

| Area | Limitation | Practical consequence |
| --- | --- | --- |
| Authentication | Fixed source/host count heuristic; no enrichment or allowlists | Shared NAT, user retries, distributed attacks, and slow attacks need separate investigation |
| Authentication | Only documented JSONL and OpenSSH formats | Normalize other platforms explicitly; preserve raw evidence and conversion records |
| Authentication | At most 20 failure evidence lines per signal and 1,000 success signals | Omission counters must be reviewed; source logs retain full detail |
| Time | Input timestamps are trusted, converted to UTC, and sorted | Clock drift and forged timestamps can affect correlations |
| XML | 20 MiB input and 64-level depth bounds; entities/DTD subsets rejected | Keep Python/Expat patched; parser hardening is not an OS resource sandbox |
| Nmap | Only explicit open observations; service labels may be guesses | Do not infer verified vulnerabilities, exploitability, or patch status |
| Scan comparison | No automatic target/range/method equivalence check | A removed observation may be unscanned, filtered, offline, or closed |
| Packets | Classic PCAP Ethernet/IPv4 with limited header parsing | Use Wireshark/Scapy for IPv6, pcapng, reassembly, payloads, TLS, or DNS decoding |
| Headers | Limited syntax/presence review of one saved block | Inspect application context; CSP presence does not mean an effective policy |
| Integrity | Content hashing only, no owner/mode/ACL/xattr or baseline signature checks | Protect baselines independently; permission changes may be missed |
| Integrity | Basic symlink avoidance and change checks, not a race-proof walker | Use a quiet lab directory or filesystem snapshot; do not use this as forensic acquisition in a hostile writable tree |
| Integrity | Read errors abort; symlinks/special files are explicitly skipped | Inspect skipped records; no claim of complete host coverage |
| Output | Reports can contain usernames, IPs, hostnames, and filenames | Handle reports as sensitive; never commit real evidence to the public repository |
| Provenance | Input SHA-256 fingerprints do not authenticate source or time | Record collection method/time and retain originals independently |
| Scale | Files are loaded into memory; sorting/maps add overhead | Use scoped exports; this version does not process full SIEM datasets |

CLI exit code 0 means successful execution, even if signals exist. It does not mean a system is safe. There is no automatic blocking, remediation, credential handling, remote scanning, or network collection.
