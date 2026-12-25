import errno
import io
import json
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
import loglens

HERE = pathlib.Path(__file__).resolve().parent


def analyze(data, limit=loglens.DEFAULT_MAX):
    return loglens.analyze(io.BytesIO(data), limit)


class TestAnalysis(unittest.TestCase):
    def test_demo_expected(self):
        with (HERE / "examples" / "demo.log").open("rb") as stream:
            report = loglens.analyze(stream)
        expected = json.loads((HERE / "examples" / "expected.json").read_text(encoding="utf-8"))
        self.assertEqual(report, expected)

    def test_demo_reference_counts(self):
        with (HERE / "examples" / "demo.log").open("rb") as stream:
            report = loglens.analyze(stream)
        self.assertEqual(report["physical_lines"], 11)
        self.assertEqual(report["parsed_records"], 8)
        self.assertEqual(report["line_kinds"]["malformed_json"], 1)
        self.assertEqual(report["timestamp"]["known"], 6)
        self.assertEqual(report["severity"]["error"], 3)
        self.assertEqual([row["count"] for row in report["actionable_signatures"]], [2, 1, 1, 1])
        self.assertEqual(sum(report["line_kinds"].values()), report["physical_lines"])
        self.assertEqual(sum(report["severity"].values()), report["parsed_records"])

    def test_explicit_json_depth_boundary(self):
        def obj(depth):
            return b'{"unused":' + b'[' * (depth - 1) + b']' * (depth - 1) + b'}\n'
        a = analyze(obj(loglens.MAX_JSON_DEPTH) + obj(loglens.MAX_JSON_DEPTH + 1))
        self.assertEqual(a["line_kinds"]["json"], 1)
        self.assertEqual(a["line_kinds"]["malformed_json"], 1)

    def test_quoted_brackets_and_escapes_not_depth(self):
        data = json.dumps({"level": "error", "message": 'timeout escaped: "' + "\\" + "[" * 1500}).encode()
        a = analyze(data)
        self.assertEqual(a["line_kinds"]["json"], 1)
        self.assertEqual(a["actionable_signatures"][0]["signature"], "timeout")

    def test_huge_integer_ignored(self):
        a = analyze(b'{"unused":' + b'9' * 20000 + b',"level":"ERROR","message":"timeout"}')
        self.assertEqual(a["line_kinds"]["json"], 1)
        self.assertEqual(a["actionable_signatures"][0]["signature"], "timeout")

    def test_levels_json_and_text(self):
        data = b'{"level":"WARN","message":"timeout"}\n2026-01-02T01:02:03Z [CRITICAL] disk full\nDEBUG hello\nno level\n'
        a = analyze(data)
        self.assertEqual(a["severity"], dict(trace=0, debug=1, info=0, warning=1, error=0, fatal=1, unknown=1))
        self.assertEqual([r["signature"] for r in a["actionable_signatures"]], ["disk_full", "timeout"])

    def test_fixed_taxonomy_no_secrets(self):
        sample = b'ERROR token=supersecret-abc987 email=private@example.test connection refused\n{"level":"error","message":"Authorization: Bearer q1w2e3","user":"sensitive_user"}\n'
        a = analyze(sample)
        result = json.dumps(a) + loglens.text_report(a)
        for secret in ("supersecret-abc987", "private@example.test", "q1w2e3", "sensitive_user", "Authorization", "connection refused"):
            self.assertNotIn(secret, result)
        self.assertEqual(a["actionable_signatures"][0]["signature"], "connection_refused")

    def test_grouping_counts_and_severity(self):
        a = analyze(b'WARN timeout id=1\nERROR timeout id=2\nERROR permission denied\nFATAL TIMEOUT\n')
        self.assertEqual(a["actionable_signatures"][0], {"signature":"timeout","count":3,"severity":{"warning":1,"error":1,"fatal":1}})

    def test_priority_one_signature(self):
        a = analyze(b'ERROR timeout connection refused\n')
        self.assertEqual(a["actionable_signatures"][0]["signature"], "connection_refused")
        self.assertEqual(len(a["actionable_signatures"]), 1)

    def test_unknown_not_inferred(self):
        a = analyze(b'ConnectionRefusedError\nINFO timeout configured\nERROR strange\n')
        self.assertEqual(a["severity"]["unknown"], 1)
        self.assertEqual(a["actionable_signatures"], [{"signature":"unclassified","count":1,"severity":{"warning":0,"error":1,"fatal":0}}])

    def test_timestamp_range_utc_and_unsorted(self):
        a = analyze(b'2026-01-03T10:00:00+03:00 INFO test\n{"time":"2026-01-03T04:00:00Z","severity":"error"}\n2026-01-03 05:00:00-01:00 WARN sample\n')
        self.assertEqual(a["timestamp"], {"known":3,"unknown":0,"first_utc":"2026-01-03T04:00:00.000000Z","last_utc":"2026-01-03T07:00:00.000000Z"})

    def test_invalid_timestamps(self):
        a = analyze(b'{"time":"2026-02-30T04:00:00Z","level":"error"}\n{"timestamp":"2026-02-01T04:00:00","level":"info"}\n{"time":123456,"level":"info"}\n')
        self.assertEqual(a["timestamp"], {"known":0,"unknown":3,"first_utc":None,"last_utc":None})

    def test_invalid_timezone_offsets_preserve_severity_not_coverage(self):
        data = (
            b"2026-01-03T10:00:00+00:99 INFO invalid offset\n"
            b'{"timestamp":"2026-01-03T10:00:00-01:60","level":"error","message":"timeout"}\n'
            b"2026-01-03T10:00:00+24:00 WARN invalid offset\n"
            b"2026-01-03T10:00:00+02:30 INFO valid offset\n"
            b'{"timestamp":"2026-01-03T10:00:00-00:59","level":"error","message":"timeout"}\n'
        )
        a = analyze(data)
        self.assertEqual(a["parsed_records"], 5)
        self.assertEqual(a["severity"]["info"], 2)
        self.assertEqual(a["severity"]["error"], 2)
        self.assertEqual(a["severity"]["warning"], 1)
        self.assertEqual(a["timestamp"], {"known":2,"unknown":3,
            "first_utc":"2026-01-03T07:30:00.000000Z",
            "last_utc":"2026-01-03T10:59:00.000000Z"})
    def test_json_malformed_and_arrays(self):
        a = analyze(b'{"x":}\n[1]\n{"level":"info","level":"error"}\n{"x":NaN}\n{}')
        self.assertEqual(a["line_kinds"]["malformed_json"], 4)
        self.assertEqual(a["parsed_records"], 1)
        self.assertEqual(a["severity"]["unknown"], 1)

    def test_deep_json(self):
        a = analyze(b'{"x":' + b'[' * 1500 + b']' * 1500 + b'}\n')
        self.assertEqual(a["line_kinds"]["malformed_json"], 1)

    def test_bad_utf8_and_crlf_and_blank(self):
        a = analyze(b'\xef\xbb\xbfINFO hello\r\n\xffERROR secret\r\n \t\r\nWARN timeout\r\n')
        self.assertEqual(a["line_kinds"], {"json":0,"text":2,"blank":1,"malformed_json":0,"invalid_utf8":1,"oversized":0})
        self.assertEqual(a["physical_lines"], 4)

    def test_exact_limit_and_crossing_chunk(self):
        a = analyze(b'X' * 15 + b'\n' + b'Y' * 16 + b'\n' + b'Z' * 72 + b'\nERROR fail\n', 16)
        self.assertEqual(a["physical_lines"], 4)
        self.assertEqual(a["line_kinds"]["oversized"], 2)
        self.assertEqual(a["parsed_records"], 2)

    def test_oversized_final_unterminated(self):
        a = analyze(b'INFO ok\n' + b'Q' * 1000, 16)
        self.assertEqual(a["physical_lines"], 2)
        self.assertEqual(a["line_kinds"]["oversized"], 1)

    def test_empty_and_no_trailing_newline(self):
        a = analyze(b"")
        self.assertEqual(a["physical_lines"], 0)
        self.assertEqual(a["timestamp"]["first_utc"], None)
        self.assertEqual(analyze(b"ERROR fail")["severity"]["error"], 1)

    def test_bounded_reads(self):
        class Bounded(io.BytesIO):
            def readline(self, n=-1):
                if not 0 < n <= 33:
                    raise AssertionError("unbounded read")
                return super().readline(n)
        report = loglens.analyze(Bounded(b'X'*100000+b'\nINFO ok\n'), 32)
        self.assertEqual(report["physical_lines"], 2)
        self.assertEqual(report["line_kinds"]["oversized"], 1)

    def test_invalid_limit_api(self):
        for limit in (0, -1, loglens.HARD_MAX + 1):
            with self.assertRaises(ValueError):
                analyze(b"", limit)

    def test_non_string_json_values(self):
        a = analyze(b'{"level":3,"message":{"secret":"NEVER_ECHO"},"timestamp":[]} \n')
        self.assertEqual(a["severity"]["unknown"], 1)
        self.assertNotIn("NEVER_ECHO", json.dumps(a))

    def test_unknown_level_preserves_counts(self):
        a = analyze(b'INFO hello\n[DEBUG] hello\nERROR: failure\n{"severity":"NOTICE"}\n{"level":"other"}')
        self.assertEqual(a["severity"]["info"], 2)
        self.assertEqual(a["severity"]["debug"], 1)
        self.assertEqual(a["severity"]["error"], 1)
        self.assertEqual(a["severity"]["unknown"], 1)


class TestCLI(unittest.TestCase):
    def cli(self, *args, input_data=None):
        return subprocess.run([sys.executable, str(HERE / "loglens.py"), *args],
                              input=input_data, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              check=False, timeout=10)

    def test_cli_json_stdio(self):
        r = self.cli("-", "--format", "json", input_data=b'ERROR timeout secret=PRIVATE_TOKEN\n')
        self.assertEqual(r.returncode, 0)
        self.assertNotIn(b"PRIVATE_TOKEN", r.stdout+r.stderr)
        self.assertEqual(json.loads(r.stdout)["actionable_signatures"][0]["signature"], "timeout")

    def test_cli_file_path_unicode_spaces(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = pathlib.Path(tmp) / "Türkçe sample log.txt"
            f.write_bytes(b'ERROR disk full\n')
            r = self.cli(str(f))
        self.assertEqual(r.returncode, 0)
        self.assertIn(b"disk_full: 1", r.stdout)
        self.assertNotIn(b"sample log", r.stdout+r.stderr)

    def test_cli_missing_file_no_path_echo(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(pathlib.Path(tmp) / "PRIVATE_CUSTOMER_FILENAME")
            r = self.cli(path)
        self.assertEqual(r.returncode, 2)
        self.assertNotIn(b"PRIVATE_CUSTOMER_FILENAME", r.stdout+r.stderr)
        self.assertEqual(r.stdout, b"")

    def test_cli_argument_error_no_secret_echo(self):
        r = self.cli("-", "--format", "SECRET_ARGUMENT")
        self.assertEqual(r.returncode, 2)
        self.assertNotIn(b"SECRET_ARGUMENT", r.stdout+r.stderr)

    def test_cli_maxline(self):
        r = self.cli("-", "--format", "json", "--max-line-bytes", "16", input_data=b'X'*500+b'\nERROR fail\n')
        self.assertEqual(r.returncode, 0)
        self.assertEqual(json.loads(r.stdout)["line_kinds"]["oversized"], 1)

    def test_closed_pipe_classification_does_not_swallow_other_errors(self):
        stream = Mock()
        stream.fileno.return_value = 9
        with patch.object(loglens.os, "name", "nt"), patch.object(loglens.os, "fstat") as fstat:
            fstat.return_value.st_mode = stat.S_IFIFO
            self.assertTrue(loglens.is_closed_output_pipe(OSError(errno.EINVAL, ""), stream))
            self.assertFalse(loglens.is_closed_output_pipe(OSError(errno.ENOSPC, ""), stream))
            fstat.return_value.st_mode = stat.S_IFREG
            self.assertFalse(loglens.is_closed_output_pipe(OSError(errno.EINVAL, ""), stream))
            fstat.side_effect = OSError(errno.EBADF, "")
            self.assertFalse(loglens.is_closed_output_pipe(OSError(errno.EINVAL, ""), stream))
        with patch.object(loglens.os, "name", "posix"):
            self.assertFalse(loglens.is_closed_output_pipe(OSError(errno.EINVAL, ""), stream))
        self.assertTrue(loglens.is_closed_output_pipe(BrokenPipeError(errno.EPIPE, ""), stream))

    def test_cli_broken_pipe_returns_1_without_traceback(self):
        for report_format in ("text", "json"):
            with self.subTest(report_format=report_format):
                reader, writer = os.pipe()
                try:
                    os.close(reader)
                    r = subprocess.run(
                        [sys.executable, str(HERE / "loglens.py"), "-", "--format", report_format],
                        input=b"ERROR timeout secret=PRIVATE_TOKEN\n", stdout=writer,
                        stderr=subprocess.PIPE, check=False, timeout=10,
                    )
                    self.assertEqual(r.returncode, 1)
                    self.assertEqual(r.stderr, b"")
                finally:
                    os.close(writer)

    def test_cli_invalid_offset_not_in_utc_range(self):
        r = self.cli("-", "--format", "json", input_data=(
            b"2026-01-03T10:00:00+00:99 INFO invalid offset\n"
            b'{"timestamp":"2026-01-03T10:00:00-01:60","level":"error","message":"timeout"}\n'
            b"2026-01-03T10:00:00+02:30 INFO valid offset\n"
        ))
        self.assertEqual(r.returncode, 0)
        report = json.loads(r.stdout)
        self.assertEqual(report["timestamp"], {"known":1,"unknown":2,
            "first_utc":"2026-01-03T07:30:00.000000Z",
            "last_utc":"2026-01-03T07:30:00.000000Z"})
        self.assertEqual(report["severity"]["error"], 1)
    def test_cli_fractional_timestamp_widths(self):
        # The accepted grammar supports 1–6 digits; 3.9's native parser
        # previously rejected the non-3/6 lengths.
        lines = []
        for fraction in ("1", "12", "123", "1234", "12345", "123456"):
            for zone in ("Z", "+03:00", "-03:00"):
                stamp = f"2026-01-02T03:04:05.{fraction}{zone}"
                lines.extend((
                    f"{stamp} ERROR timeout",
                    json.dumps({"timestamp": stamp, "level": "error", "message": "timeout"}),
                ))
        data = ("\n".join(lines) + "\n").encode()
        r = self.cli("-", "--format", "json", input_data=data)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(r.stderr, b"")
        report = json.loads(r.stdout)
        self.assertEqual(report["parsed_records"], 36)
        self.assertEqual(report["line_kinds"]["text"], 18)
        self.assertEqual(report["line_kinds"]["json"], 18)
        self.assertEqual(report["severity"]["error"], 36)
        self.assertEqual(report["timestamp"], {
            "known": 36, "unknown": 0,
            "first_utc": "2026-01-02T00:04:05.100000Z",
            "last_utc": "2026-01-02T06:04:05.123456Z",
        })
        self.assertEqual(report["actionable_signatures"][0]["count"], 36)
        r = self.cli("-", "--format", "text", input_data=data)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(r.stderr, b"")
        self.assertIn(b"Timestamp coverage: 36 known / 0 unknown", r.stdout)
        self.assertIn(b"2026-01-02T00:04:05.100000Z to 2026-01-02T06:04:05.123456Z", r.stdout)

    def test_cli_fractional_timestamp_boundaries(self):
        data = (
            b"2026-01-02t03:04:05.01z INFO valid lower-case separators\n"
            b"2026-01-02 03:04:05.0123+00:00 INFO valid space separator\n"
            b"2026-01-02T03:04:05Z ERROR no fraction\n"
            b"2026-01-02T03:04:05.1234567Z INFO too many digits\n"
            b"2026-01-02T03:04:05.Z INFO missing fraction digits\n"
            b"2026-01-02T03:04:05.1+00:99 INFO invalid offset minutes\n"
            b"2026-01-02T03:04:05.1 INFO missing time zone\n"
        )
        r = self.cli("-", "--format", "json", input_data=data)
        self.assertEqual(r.returncode, 0)
        report = json.loads(r.stdout)
        self.assertEqual(report["parsed_records"], 7)
        self.assertEqual(report["timestamp"], {
            "known": 3, "unknown": 4,
            "first_utc": "2026-01-02T03:04:05.000000Z",
            "last_utc": "2026-01-02T03:04:05.012300Z",
        })

    def test_cli_deterministic(self):
        path = str(HERE / "examples" / "demo.log")
        r1 = self.cli(path, "--format", "json")
        r2 = self.cli(path, "--format", "json")
        self.assertEqual(r1.returncode, 0)
        self.assertEqual(r1.stdout, r2.stdout)


if __name__ == "__main__":
    unittest.main()

