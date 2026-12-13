"""Meaningful regressions for detection boundaries and untrusted evidence."""

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

from aidid_security import auth, headers, integrity, nmap_report, pcap, report
from aidid_security.__main__ import main
from aidid_security.common import read_bytes
from scripts.make_sample_pcap import sample_bytes

ROOT = Path(__file__).resolve().parents[1]


def event(time="08:00:00", outcome="failure", user="admin", host="lab", source="192.0.2.10"):
    return {"timestamp": f"2026-12-13T{time}Z", "source_ip": source,
            "host": host, "user": user, "outcome": outcome}


def analyze_events(events, **kwargs):
    return auth.analyze("\n".join(json.dumps(e) for e in events), **kwargs)


class AuthTests(unittest.TestCase):
    def test_sample_has_two_signals(self):
        result = auth.analyze((ROOT / "samples/auth.jsonl").read_text())
        self.assertEqual(result["events"], 7)
        self.assertEqual([s["signal"] for s in result["signals"]],
                         ["repeated_failures", "success_after_source_failures"])
        self.assertEqual(result["signals"][1]["same_user_prior_failures"], 4)

    def test_inclusive_window_boundary(self):
        result = analyze_events([event(), event("08:05:00")], threshold=2)
        self.assertEqual(result["signals"][0]["failures"], 2)

    def test_old_failure_expires(self):
        self.assertEqual(analyze_events([event(), event("08:05:01")], threshold=2)["signals"], [])

    def test_out_of_order_and_timezone_normalization(self):
        early = event()
        early["timestamp"] = "2026-12-13T14:00:00+06:00"
        result = analyze_events([event("08:00:01"), early], threshold=2)
        self.assertEqual(result["signals"][0]["evidence_lines"], [2, 1])

    def test_hosts_and_sources_are_separate(self):
        events = [event(), event(host="other"), event(source="192.0.2.20")]
        self.assertEqual(analyze_events(events, threshold=2)["signals"], [])

    def test_success_without_failure_is_not_flagged(self):
        self.assertEqual(analyze_events([event(outcome="success")])["signals"], [])

    def test_success_before_failure_is_not_correlated(self):
        events = [event(outcome="success")] + [event("08:00:01") for _ in range(5)]
        self.assertEqual(len(analyze_events(events)["signals"]), 1)

    def test_bad_rows_fail_with_line_number(self):
        for bad in ("[]", "not json", '{"timestamp": 2}'):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "auth line 1"):
                auth.analyze(bad)

    def test_invalid_ip_and_naive_time_rejected(self):
        for key, value in (("source_ip", "999.1.1.1"), ("timestamp", "2026-12-13T08:00:00"),
                           ("outcome", "blocked")):
            row = event()
            row[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                analyze_events([row])

    def test_ssh_preserves_original_line_numbers(self):
        result = auth.analyze_ssh((ROOT / "samples/ssh.log").read_text())
        self.assertEqual(result["ignored_non_auth_lines"], 1)
        self.assertEqual(result["signals"][1]["evidence_lines"], [1, 3, 4, 5, 6, 7])

    def test_legacy_syslog_does_not_silently_pass(self):
        with self.assertRaisesRegex(ValueError, "unsupported format"):
            auth.analyze_ssh("Dec 13 08:00:00 lab sshd[1]: Failed password for admin from 192.0.2.10 port 22 ssh2")

    def test_empty_ssh_export_is_rejected(self):
        with self.assertRaises(ValueError):
            auth.analyze_ssh("unrelated service entry")

    def test_large_burst_evidence_is_bounded_without_losing_counts(self):
        result = analyze_events([event() for _ in range(100)] + [event("08:00:01", "success")])
        self.assertEqual(result["signals"][0]["failures"], 100)
        self.assertEqual(len(result["signals"][0]["evidence_lines"]), 20)
        self.assertEqual(result["signals"][0]["evidence_lines_omitted"], 80)
        self.assertEqual(result["signals"][1]["same_user_prior_failures"], 100)

    def test_success_signal_limit_is_explicit(self):
        events = [event() for _ in range(5)] + [event("08:00:01", "success") for _ in range(1002)]
        result = analyze_events(events)
        self.assertEqual(len(result["signals"]), 1001)
        self.assertEqual(result["success_signals_omitted"], 2)

    def test_expired_users_do_not_inflate_success_correlation(self):
        events = [event(user="old")] + [event("08:05:01", user="new") for _ in range(5)]
        events.append(event("08:05:02", "success", user="old"))
        result = analyze_events(events)
        self.assertEqual(result["signals"][1]["same_user_prior_failures"], 0)


class NmapTests(unittest.TestCase):
    def setUp(self):
        self.before = (ROOT / "samples/nmap-before.xml").read_bytes()
        self.after = (ROOT / "samples/nmap-after.xml").read_bytes()

    def test_only_explicit_open_ports(self):
        result = nmap_report.analyze(self.after)
        self.assertEqual(result["open_port_count"], 2)
        self.assertEqual([p["port"] for p in result["hosts"][0]["open_ports"]], [22, 3389])
        self.assertIn("RDP", result["hosts"][0]["open_ports"][1]["review_note"])

    def test_changes_preserve_uncertainty(self):
        result = nmap_report.compare(self.before, self.after)
        self.assertEqual(result["newly_observed_open"][0]["port"], 3389)
        self.assertEqual(result["no_longer_observed_open"][0]["port"], 443)

    def test_incomplete_scan_rejected_for_diff(self):
        with self.assertRaises(ValueError):
            nmap_report.compare(self.before.replace(b'exit="success"', b'exit="error"'), self.after)

    def test_service_changes_detected(self):
        changed = self.before.replace(b'name="ssh"', b'name="other"')
        self.assertEqual(len(nmap_report.compare(self.before, changed)["service_label_changes"]), 1)

    def test_entities_external_dtd_and_utf16_entities_rejected(self):
        documents = ['<!DOCTYPE nmaprun SYSTEM "file:///etc/passwd"><nmaprun scanner="nmap"/>',
                     '<!DOCTYPE nmaprun [<!ENTITY x "secret">]><nmaprun scanner="nmap">&x;</nmaprun>']
        for doc in documents:
            for encoding in ("utf-8", "utf-16"):
                with self.subTest(encoding=encoding), self.assertRaises(ValueError):
                    nmap_report.analyze(doc.encode(encoding))

    def test_malformed_wrong_root_and_depth_rejected(self):
        docs = [b"<nmaprun", b"<other/>",
                b'<nmaprun scanner="nmap">' + b"<x>" * 65 + b"</x>" * 65 + b"</nmaprun>"]
        for doc in docs:
            with self.subTest(doc=doc[:30]), self.assertRaises(ValueError):
                nmap_report.analyze(doc)


class HeaderTests(unittest.TestCase):
    def test_sample_findings(self):
        result = headers.analyze((ROOT / "samples/headers.txt").read_text())
        statuses = {c["header"]: c["status"] for c in result["checks"]}
        self.assertEqual(statuses["x-content-type-options"], "observed")
        self.assertEqual(statuses["strict-transport-security"], "review")
        self.assertEqual(statuses["content-security-policy"], "review")

    def test_case_and_duplicate_handling(self):
        text = "HTTP/2 200\nX-CONTENT-TYPE-OPTIONS: nosniff\nx-content-type-options: nosniff\n"
        result = headers.analyze(text)
        self.assertEqual(next(c for c in result["checks"] if c["header"] == "x-content-type-options")["status"], "review")

    def test_hsts_http_not_applicable(self):
        result = headers.analyze("HTTP/1.1 200 OK\n", scheme="http")
        self.assertEqual(result["checks"][1]["status"], "not_applicable")

    def test_secrets_and_body_not_echoed(self):
        result = headers.analyze("HTTP/1.1 200 OK\nSet-Cookie: secret-token\n\nbody-secret")
        self.assertNotIn("secret", json.dumps(result))

    def test_folded_and_invalid_headers_rejected(self):
        for line in (" folded: value", "Bad Name: value", "broken"):
            with self.subTest(line=line), self.assertRaises(ValueError):
                headers.analyze("HTTP/1.1 200 OK\n" + line)


class PcapTests(unittest.TestCase):
    def test_endianness_and_timestamp_variants(self):
        for endian in ("<", ">"):
            for nano in (True, False):
                with self.subTest(endian=endian, nano=nano):
                    result = pcap.analyze(sample_bytes(endian, nano))
                    self.assertEqual(result["counters"]["packets"], 2)
                    self.assertEqual(result["counters"]["unsupported_ethertype_packets"], 1)
                    self.assertEqual(result["top_flows"][0]["destination_port"], 53)

    def test_container_truncation_rejected(self):
        for data in (b"", sample_bytes()[:23], sample_bytes()[:-1], sample_bytes() + b"x"):
            with self.subTest(length=len(data)), self.assertRaises(ValueError):
                pcap.analyze(data)

    def test_unsupported_linktype(self):
        data = bytearray(sample_bytes())
        struct.pack_into("<I", data, 20, 101)
        with self.assertRaises(ValueError):
            pcap.analyze(bytes(data))

    def test_invalid_record_size(self):
        data = bytearray(sample_bytes())
        struct.pack_into("<I", data, 32, 999999)
        with self.assertRaises(ValueError):
            pcap.analyze(bytes(data))

    def test_fragments_excluded_from_flows(self):
        data = bytearray(sample_bytes())
        struct.pack_into("!H", data, 40 + 14 + 6, 0x2000)
        result = pcap.analyze(bytes(data))
        self.assertEqual(result["counters"]["fragmented_ipv4_packets"], 1)
        self.assertEqual(result["top_flows"], [])

    def test_malformed_transport_counted(self):
        data = bytearray(sample_bytes())
        struct.pack_into("!H", data, 40 + 14 + 20 + 4, 7)
        result = pcap.analyze(bytes(data))
        self.assertEqual(result["counters"]["invalid_udp_lengths"], 1)
        self.assertEqual(result["top_flows"], [])


class IntegrityTests(unittest.TestCase):
    def test_added_removed_changed_and_unchanged(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name in ("same", "change", "remove"):
                (root / name).write_text("original")
            baseline = integrity.snapshot(root)
            (root / "change").write_text("new")
            (root / "remove").unlink()
            (root / "added").write_text("hello")
            result = integrity.compare(root, baseline)
            self.assertEqual((result["added"], result["removed"], result["changed"], result["unchanged"]),
                             (["added"], ["remove"], ["change"], 1))

    def test_symlink_is_skipped(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "file").write_text("x")
            try:
                (root / "link").symlink_to(root / "file")
            except OSError:
                self.skipTest("symlinks unavailable")
            result = integrity.snapshot(root)
            self.assertNotIn("link", result["files"])
            self.assertEqual(result["skipped"][0]["path"], "link")

    def test_invalid_manifest_never_accepted(self):
        for manifest in ([], {}, {"schema": "aidid-integrity-v1", "algorithm": "sha256",
                                  "files": {"../secret": "a" * 64}, "skipped": []}):
            with self.subTest(manifest=manifest), self.assertRaises(ValueError):
                integrity.validate(manifest)


class CLITests(unittest.TestCase):
    def run_cli(self, argv):
        out, error = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(error):
            status = main(argv)
        return status, out.getvalue(), error.getvalue()

    def test_cli_valid_and_markdown(self):
        for command, file in (("auth-triage", "auth.jsonl"), ("ssh-triage", "ssh.log"),
                               ("nmap-report", "nmap-after.xml")):
            with self.subTest(command=command):
                status, output, error = self.run_cli([command, str(ROOT / "samples" / file), "--format", "markdown"])
                self.assertEqual((status, error), (0, ""))
                self.assertIn("## Evidence and results", output)

    def test_missing_input_returns_machine_readable_error(self):
        status, output, error = self.run_cli(["nmap-report", "/nonexistent/evidence.xml"])
        self.assertEqual((status, output), (2, ""))
        self.assertIn("error", json.loads(error))

    def test_cli_reports_hash_of_exact_evidence_bytes(self):
        import hashlib
        path = ROOT / "samples/auth.jsonl"
        status, output, error = self.run_cli(["auth-triage", str(path)])
        self.assertEqual((status, error), (0, ""))
        self.assertEqual(json.loads(output)["input_evidence"][0]["sha256"],
                         hashlib.sha256(path.read_bytes()).hexdigest())

    def test_snapshot_must_remain_machine_readable(self):
        with tempfile.TemporaryDirectory() as temp:
            status, output, error = self.run_cli(["integrity-snapshot", temp, "--format", "markdown"])
        self.assertEqual((status, output), (2, ""))
        self.assertIn("JSON", json.loads(error)["error"])

    def test_input_size_limit(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "input"
            path.write_bytes(b"12345")
            with self.assertRaises(ValueError):
                read_bytes(path, limit=4)

    def test_markdown_fence_cannot_be_closed_by_evidence(self):
        output = report.markdown({"tool": "test", "value": "```\n# untrusted"})
        self.assertIn("````json", output)

    def test_markdown_table_cells_escape_untrusted_markup(self):
        self.assertEqual(report.cell("a|[link]\n<script>"), "a\\|\\[link\\] &lt;script&gt;")

    def test_html_report_escapes_evidence_and_loads_no_scripts(self):
        result = auth.analyze((ROOT / "samples/auth.jsonl").read_text())
        result["signals"][0]["host"] = "</pre><script>alert(1)</script>"
        output = report.html_report(result)
        self.assertNotIn("<script>", output)
        self.assertIn("&lt;script&gt;", output)
        self.assertIn("default-src 'none'", output)
        self.assertIn("What the tool found", output)

    def test_guide_sample_and_save_readable_report(self):
        with tempfile.TemporaryDirectory() as temp:
            destination = Path(temp) / "report.html"
            with patch("builtins.input", side_effect=["1", "", str(destination)]):
                status, output, error = self.run_cli(["start"])
            self.assertEqual((status, error), (0, ""))
            self.assertIn("fictional example", output)
            self.assertIn("7 login events", output)
            self.assertIn("Key observations", destination.read_text())

    def test_guide_never_overwrites_existing_report(self):
        with tempfile.TemporaryDirectory() as temp:
            destination = Path(temp) / "report.html"
            destination.write_text("keep this")
            with patch("builtins.input", side_effect=["1", "", str(destination)]):
                status, _, _ = self.run_cli(["start"])
            self.assertEqual(status, 2)
            self.assertEqual(destination.read_text(), "keep this")

    def test_guide_rejects_baseline_inside_monitored_folder(self):
        with tempfile.TemporaryDirectory() as temp:
            with patch("builtins.input", side_effect=["6", temp, str(Path(temp) / "baseline.json")]):
                status, output, _ = self.run_cli(["start"])
            self.assertEqual(status, 2)
            self.assertIn("outside", output)


if __name__ == "__main__":
    unittest.main()
