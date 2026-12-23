"""Unit tests for the IIS-log scanner (NemesIIS + IIS2Bleed): classifier, parser, correlation."""

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import iis_log_scan as s  # noqa: E402


class ClassifyTest(unittest.TestCase):
    def test_benign_request_has_no_markers(self):
        markers, sev = s.classify("/app/default.aspx?id=42")
        self.assertEqual(markers, [])
        self.assertEqual(sev, "info")

    def test_benign_cookieless_session_is_not_flagged(self):
        # A normal cookieless ASP.NET session token with no smuggling must not alert.
        markers, sev = s.classify("/(S(abc123xyz))/home/default.aspx")
        self.assertEqual(markers, [])
        self.assertEqual(sev, "info")

    def test_encoded_curly_quote_is_critical(self):
        markers, sev = s.classify("/(X(A))/:%E2%80%9CX-Marker%E2%80%9D/foo.aspx")
        self.assertIn("unicode_quote_breakout", markers)
        self.assertEqual(sev, "critical")

    def test_percent_u_curly_quote_is_critical(self):
        markers, sev = s.classify("/x/%u201CX%u201D/y.aspx")
        self.assertIn("unicode_quote_breakout", markers)
        self.assertEqual(sev, "critical")

    def test_raw_line_separator_is_critical(self):
        markers, sev = s.classify("/x/ /y.aspx")
        self.assertIn("unicode_quote_breakout", markers)
        self.assertEqual(sev, "critical")

    def test_winsxs_aspnet_webadmin_target_is_critical(self):
        uri = "/a/Windows/WinSxS/x86_netfx4-aspnet_webadmin_b03f5f7f_none_x/default.aspx"
        markers, sev = s.classify(uri)
        self.assertIn("winsxs_aspnet_webadmin", markers)
        self.assertEqual(sev, "critical")

    def test_three_dot_traversal_is_high(self):
        markers, sev = s.classify("/.../.../.../foo.aspx")
        self.assertIn("three_dot_traversal", markers)
        self.assertEqual(sev, "high")

    def test_cookieless_plus_threedot_is_critical(self):
        markers, sev = s.classify("/(X(A))/.../.../bar.aspx")
        self.assertIn("cookieless_smuggle", markers)
        self.assertIn("three_dot_traversal", markers)
        self.assertEqual(sev, "critical")

    def test_backslash_traversal_is_high(self):
        markers, sev = s.classify("/(X(A))/p/ssss/..?%5c..%5c..?q=1")
        self.assertIn("backslash_traversal", markers)
        self.assertIn(sev, ("high", "critical"))

    def test_assembled_exploit_shape_is_critical(self):
        uri = ("/(X(A))/:%E2%80%9Ccode%E2%80%9D/.../.../.../.../.../.../.../.../"
               "Windows/WinSxS/x86_netfx4-aspnet_webadmin_b03f5f7f/default.aspx/"
               "ssss/..?%5c..%5c..?x")
        markers, sev = s.classify(uri)
        self.assertEqual(sev, "critical")
        for m in ("unicode_quote_breakout", "winsxs_aspnet_webadmin",
                  "three_dot_traversal", "cookieless_smuggle", "backslash_traversal"):
            self.assertIn(m, markers)


class Status2xxTest(unittest.TestCase):
    def test_2xx_is_true(self):
        self.assertTrue(s.is_2xx("200"))
        self.assertTrue(s.is_2xx(" 204 "))

    def test_non_2xx_is_false(self):
        for st in ("404", "500", "302", "", "-", "20", "2000"):
            self.assertFalse(s.is_2xx(st), st)


class ParserTest(unittest.TestCase):
    FIELDS = "#Fields: date time c-ip cs-method cs-uri-stem cs-uri-query sc-status cs(User-Agent)"

    def test_fields_header_then_benign_row(self):
        p = s.W3CParser()
        self.assertIsNone(p.parse(self.FIELDS))
        row = p.parse("2026-12-09 10:00:00 10.0.0.9 GET /default.aspx id=42 200 Mozilla/5.0")
        self.assertIsNotNone(row)
        self.assertEqual(row["uri"], "/default.aspx?id=42")
        self.assertEqual(row["c_ip"], "10.0.0.9")
        self.assertEqual(row["method"], "GET")

    def test_dash_query_is_omitted(self):
        p = s.W3CParser()
        p.parse(self.FIELDS)
        row = p.parse("2026-12-09 10:00:01 10.0.0.9 GET /a/b.aspx - 200 curl/8.0")
        self.assertEqual(row["uri"], "/a/b.aspx")

    def test_comment_lines_return_none(self):
        p = s.W3CParser()
        self.assertIsNone(p.parse("#Software: Microsoft Internet Information Services 10.0"))
        self.assertIsNone(p.parse(""))

    def test_malicious_row_classifies_critical(self):
        p = s.W3CParser()
        p.parse(self.FIELDS)
        row = p.parse("2026-12-09 10:00:02 45.9.9.9 GET "
                      "/x/Windows/WinSxS/x86_netfx4-aspnet_webadmin_b/default.aspx - 200 -")
        markers, sev = s.classify(row["uri"])
        self.assertEqual(sev, "critical")
        self.assertIn("winsxs_aspnet_webadmin", markers)


class IIS2BleedTest(unittest.TestCase):
    FIELDS = ("#Fields: date time c-ip cs-method cs-uri-stem cs-uri-query "
              "sc-status sc-win32-status cs(User-Agent)")

    def test_shortname_config_probe_is_high(self):
        markers, sev = s.classify("/WEB~1.config")
        self.assertIn("iis2bleed_shortname_config", markers)
        self.assertEqual(sev, "high")

    def test_cve_attribution(self):
        self.assertEqual(s.cves_for(["iis2bleed_shortname_config"]), ["CVE-2026-145705"])
        self.assertEqual(s.cves_for(["winsxs_aspnet_webadmin"]), ["CVE-2026-142748"])
        self.assertEqual(
            s.cves_for(["winsxs_aspnet_webadmin", "iis2bleed_shortname_config"]),
            ["CVE-2026-142748", "CVE-2026-145705"],
        )

    def test_benign_config_is_not_flagged(self):
        markers, sev = s.classify("/web.config")  # full name, not the 8.3 short name
        self.assertNotIn("iis2bleed_shortname_config", markers)

    def test_parser_captures_win32(self):
        p = s.W3CParser()
        p.parse(self.FIELDS)
        row = p.parse("2026-12-23 10:00:00 45.9.9.9 GET /WEB~1.config - 404 0 -")
        self.assertEqual(row["win32"], "0")
        self.assertEqual(row["status"], "404")

    def _scan(self, lines):
        tmp = tempfile.NamedTemporaryFile("w", suffix=".log", delete=False)
        tmp.write("\n".join([self.FIELDS, *lines]) + "\n")
        tmp.close()
        buf = io.StringIO()
        with redirect_stdout(buf):
            s.scan([tmp.name])
        return [json.loads(l) for l in buf.getvalue().splitlines() if l.strip()]

    def test_overread_chain_correlation(self):
        events = self._scan([
            "2026-12-23 10:00:00 45.9.9.9 GET /WEB~1.config - 404 0 -",   # staging short-name 404
            "2026-12-23 10:00:01 45.9.9.9 GET /images/logo.png - 206 998 -",  # over-read 206
        ])
        chain = [e for e in events if "iis2bleed_overread_chain" in e.get("markers", [])]
        self.assertEqual(len(chain), 1)
        self.assertEqual(chain[0]["severity"], "critical")
        self.assertEqual(chain[0]["cves"], ["CVE-2026-145705"])
        self.assertEqual(chain[0]["c_ip"], "45.9.9.9")

    def test_no_chain_without_both_halves(self):
        events = self._scan([
            "2026-12-23 10:00:00 45.9.9.9 GET /WEB~1.config - 404 0 -",   # short-name 404 only
            "2026-12-23 10:00:02 10.0.0.9 GET /ok.aspx - 206 998 -",      # 206 from a DIFFERENT ip
        ])
        self.assertFalse(any("iis2bleed_overread_chain" in e.get("markers", []) for e in events))


if __name__ == "__main__":
    unittest.main()
