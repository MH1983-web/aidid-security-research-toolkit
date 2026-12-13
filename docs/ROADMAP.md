# Learning and development roadmap

Checked items are implemented capabilities. Unchecked items are future work, not promised features.

## Phase 1: Understand the evidence

- [x] Runnable standard-library CLI with validation and structured errors.
- [x] Authentication correlation with timestamps and source-line evidence.
- [x] Nmap observation inventory and change comparison.
- [x] Limited PCAP summaries and visibility counters.
- [x] Header review and SHA-256 integrity baselines.
- [x] Reproducible synthetic labs and regression tests.
- [ ] Complete the five analyst write-ups in LABS.md in your own words.
- [ ] Explain dictionaries, lists, functions, exceptions, sorting, deque windows, and hashing using these modules.

Milestone: demonstrate all five workflows and defend what each result does and does not establish.

## Phase 2: Integrate actual analyst workflows

- [ ] Add tested Windows Event 4624/4625 normalization with explicit logon types and field mapping.
- [ ] Add a documented Splunk export adapter without embedding credentials.
- [ ] Add allowlists and per-environment thresholds with visible suppression records.
- [ ] Add password-spray/low-and-slow patterns with false-positive regression cases.
- [ ] Extend packet support through an optional Scapy adapter with dependency/version testing.
- [ ] Record scan coverage and compare targets, protocols, and ranges before labeling drift.

Milestone: use sanitized, authorized lab exports and measure analyst usefulness, false positives, and missed scenarios. Synthetic tests alone do not establish production detection accuracy.

## Phase 3: Deeper security research

- [ ] Add a crypto inventory of certificate metadata and repository references with explicit confidence.
- [ ] Keep algorithm-reference discovery distinct from validated runtime cryptography usage.
- [ ] Build a separate OpenSSL/liboqs lab for ML-KEM, ML-DSA, and hybrid TLS benchmarks.
- [ ] Record handshake bytes, latency methodology, dependency versions, and repeated measurements.
- [ ] Add signed baseline handling and stronger filesystem snapshot integration.

Milestone: publish a reproducible research report based on measurements. This release has no PQC scanner, TLS benchmarker, or claim of quantum readiness.
