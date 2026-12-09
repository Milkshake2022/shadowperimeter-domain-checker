import argparse
import io
import json
import ssl
import unittest
from unittest.mock import patch, MagicMock
import checker as c


class Checks(unittest.TestCase):
    def code(self, k, *rows):
        return c.classify(k, ("ok", rows))[1]

    def test_domain(self):
        self.assertEqual(c.domain_name("EXAMPLE.org."), "example.org")

    def test_reject(self):
        for name in ("127.0.0.1", "https://example.org", "bad..org", "-bad.org", "local", "a.org:443"):
            with self.assertRaises(argparse.ArgumentTypeError):
                c.domain_name(name)

    def test_duplicate(self):
        self.assertEqual(self.code("SPF", "v=spf1 -all", "V=SPF1 ~all"), "multiple")

    def test_unrelated(self):
        self.assertEqual(self.code("SPF", "v=spf10", "private verification"), "spf_missing")

    def test_allow(self):
        self.assertEqual(self.code("SPF", "v=spf1 +all"), "allow_all")

    def test_order(self):
        self.assertEqual(self.code("SPF", "v=spf1 -all mx"), "unreachable")

    def test_modifier(self):
        self.assertEqual(self.code("SPF", "v=spf1 -all exp=example.org"), "spf")

    def test_monitor(self):
        self.assertEqual(self.code("DMARC", "v=DMARC1; p=none"), "monitor")

    def test_reject_policy(self):
        self.assertEqual(self.code("DMARC", "v=DMARC1; p=reject"), "enforce")

    def test_duplicate_policy(self):
        self.assertEqual(self.code("DMARC", "v=DMARC1;p=none;p=reject"), "policy")

    def test_null(self):
        self.assertEqual(self.code("MX", "0 ."), "null_mx")

    def test_conflict(self):
        self.assertEqual(self.code("MX", "0 .", "10 mail.example.org."), "mixed_mx")

    def dns(self, obj):
        with patch.object(c, "urlopen", return_value=io.BytesIO(json.dumps(obj).encode())):
            return c.lookup("example.org", "TXT")

    def test_split_txt(self):
        self.assertEqual(self.dns({"Status":0,"Answer":[{"type":16,"data":'"v=spf1 " "-all"'}]}), ("ok", ["v=spf1 -all"]))

    def test_servfail(self):
        self.assertEqual(self.dns({"Status":2})[0], "unknown")

    def test_truncated(self):
        self.assertEqual(self.dns({"Status":0,"TC":True})[0], "unknown")

    def test_missing(self):
        self.assertEqual(self.dns({"Status":3})[0], "absent")

    def test_timeout(self):
        with patch.object(c, "urlopen", side_effect=TimeoutError):
            self.assertEqual(c.classify("DMARC", c.lookup("example.org","TXT"))[0], "unknown")

    def test_demo_offline(self):
        with patch.object(c, "lookup", side_effect=AssertionError), patch.object(c, "certificate", side_effect=AssertionError):
            r = c.audit("example.org", demo=True, lang="es")
            self.assertEqual(len(r["checks"]), 3)
            self.assertIn("registros", r["checks"][0]["guidance"])

    def test_tls_failure(self):
        with patch.object(c.socket, "create_connection", side_effect=TimeoutError):
            self.assertEqual(c.certificate("example.org")[0], "unknown")

    def test_expiry(self):
        context = MagicMock()
        context.wrap_socket.return_value.__enter__.return_value.getpeercert.return_value = {"notAfter":"Jan 20 00:00:00 2030 GMT"}
        with patch.object(c.socket, "create_connection"), patch.object(ssl, "create_default_context", return_value=context), patch.object(c.time,"time",return_value=ssl.cert_time_to_seconds("Jan  1 00:00:00 2030 GMT")):
            self.assertEqual(c.certificate("example.org")[1], "renew")
