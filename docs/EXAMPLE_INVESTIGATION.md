# Synthetic authentication investigation

**Status:** review required. This is a training case, not a real incident.

**Evidence:** `samples/ssh.log`. Obtain the exact input SHA-256 from `input_evidence` in the CLI output. The fingerprint identifies the bytes but does not authenticate the log source.

**Method:** `python3 -m aidid_security ssh-triage samples/ssh.log --threshold 5 --window-seconds 300 --format markdown`.

| Observation | Supporting evidence | What it establishes |
| --- | --- | --- |
| Five failures from one source to one host between 08:00:00 and 08:01:20 UTC | Lines 1, 3, 4, 5, 6 | A repeated-failure pattern within five minutes |
| Successful publickey authentication for admin at 08:01:30 UTC | Line 7 | The log reports an accepted login from the same source |
| Four preceding failures name admin, one names root | Lines 1, 3, 4, 5, 6 | Source-level overlap and partial account-level overlap |
| Another source logs in as analyst | Line 8 | A separate successful authentication with no matching failure threshold |

**Assessment:** high confidence in the pattern within this supplied file; insufficient evidence to determine whether a login was unauthorized. The report is not evidence of password compromise: the successful event uses publickey authentication. Shared egress, legitimate troubleshooting, or automation can produce similar patterns. The synthetic key marker is not a real fingerprint.

**Next evidence:** verify ownership of the source IP, expected user activity, actual authorized key fingerprint, session start/end records, command execution, privilege changes, and endpoint alerts. Confirm collection integrity and timezone. Preserve the original log and collection record separately.

**Decision:** send to an analyst for corroboration. Apply containment only through the organization's incident process after evaluating evidence and business impact. Record the decision, approver when applicable, and follow-up outcome.

**Limitations:** the five-minute window and five-failure threshold are local heuristics, not a universal detection standard. Earlier or later activity, other hosts, unsupported log methods, and distributed sources are outside the evidence in this case.
