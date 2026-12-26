"""Release policy for the two OpenSSL libraries in a frozen Desktop build."""

from datetime import date
import json
import os
from pathlib import Path
import runpy
import sys
import unittest
from unittest.mock import patch

from scripts import check_tls


class PackagedTLSTests(unittest.TestCase):
    def setUp(self):
        self.today = date(2026, 12, 26)
        self.report = dict(ssl="OpenSSL 3.5.10 1 Dec 2026", backend="OpenSSL 3.5.10 1 Dec 2026",
                           legacy=False, certificates=True, flow=True, av=True)

    def test_current_and_newer_lts_patches(self):
        check_tls.validate(self.report, self.today)
        check_tls.validate(dict(self.report, backend="OpenSSL 3.5.11"), self.today)

    def test_checks_both_copies_independently(self):
        for name in ("ssl", "backend"):
            for version in ("3.0.13", "3.6.3", "3.5.9", "3.5.10-dev", "3.5.10x", "4.0.3"):
                with self.subTest(name=name, version=version), self.assertRaisesRegex(ValueError, name):
                    check_tls.validate(dict(self.report, **{name: "OpenSSL " + version}), self.today)

    def test_fails_closed_on_missing_evidence(self):
        for field in self.report:
            incomplete = self.report.copy()
            del incomplete[field]
            with self.subTest(field=field), self.assertRaises(ValueError):
                check_tls.validate(incomplete, self.today)

    def test_requires_certificates_flow_and_legacy_off(self):
        for field in ("certificates", "flow", "legacy", "av"):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, field):
                check_tls.validate(dict(self.report, **{field: not self.report[field]}), self.today)

    def test_expiry_requires_review_even_for_new_patches(self):
        check_tls.validate(self.report, date(2030, 4, 7))
        with self.assertRaisesRegex(ValueError, "support"):
            check_tls.validate(self.report, date(2030, 4, 8))

    def test_normal_startup_sets_opt_out_before_app_imports(self):
        hook = Path(__file__).resolve().parents[1] / "scripts/openssl_runtime.py"
        with patch.dict(os.environ, CRYPTOGRAPHY_OPENSSL_NO_LEGACY="0"), patch.object(sys, "argv", ["PiNT"]):
            runpy.run_path(str(hook))
            self.assertEqual(os.environ["CRYPTOGRAPHY_OPENSSL_NO_LEGACY"], "1")

    def test_checker_cannot_inherit_a_passing_setting(self):
        def execute(command, *, env, cwd, check, timeout):
            self.assertNotIn("CRYPTOGRAPHY_OPENSSL_NO_LEGACY", env)
            self.assertEqual(env["PINT_FLOW_OFFLINE"], "1")
            self.assertEqual(command[1:], ["--check-tls"])
            self.assertTrue(check)
            self.assertGreater(timeout, 0)
            Path(cwd, "pint-tls.json").write_text(json.dumps(self.report), encoding="utf-8")

        with patch.dict(os.environ, CRYPTOGRAPHY_OPENSSL_NO_LEGACY="1"), \
                patch.object(check_tls.subprocess, "run", side_effect=execute), patch("builtins.print"):
            check_tls.check(Path("PiNT"))
