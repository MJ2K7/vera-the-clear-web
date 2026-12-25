"""Comprehensive unit & integration tests for VERA 3.0 Python edition."""

from __future__ import annotations

import base64
import json
import secrets
import threading
import unittest
import urllib.error
import urllib.request

from vera_py import (
    analyze_labs,
    analyze_scam,
    audit_subscriptions,
    build_invoice,
    check_password,
    clean_url,
    compute_playbook_progress,
    decrypt_string,
    encrypt_string,
    format_json_text,
    generate_passphrase,
    get_playbooks,
    simulate_ev_vs_petrol,
    simulate_rent_vs_buy,
    simulate_solar,
    strip_invisible,
)
from vera_py.server import create_server


class TestShield(unittest.TestCase):
    def test_empty_scan(self) -> None:
        res = analyze_scam("   ")
        self.assertIsNone(res["score"])
        self.assertEqual(res["verdict"], "READY TO SCAN")

    def test_kyc_scam_high_risk(self) -> None:
        msg = "URGENT: Your SBI account will be BLOCKED within 2 hours. Update KYC at http://sbi-kyc-update.top/verify-pan — final warning!"
        res = analyze_scam(msg)
        self.assertGreaterEqual(res["score"], 90)
        self.assertEqual(res["verdict"], "HIGH SCAM RISK")
        self.assertEqual(len(res["sha256"]), 64)
        self.assertTrue(any("SBI impersonation" in s["message"] for s in res["signals"]))
        # Verify highlight ranges are non-overlapping and sorted
        for a, b in zip(res["highlights"], res["highlights"][1:]):
            self.assertLessEqual(a["end"], b["start"])

    def test_upi_and_punycode(self) -> None:
        upi = analyze_scam("Approve upi://pay?pa=scam@okaxis&am=5000 and enter your UPI PIN")
        self.assertEqual(upi["verdict"], "HIGH SCAM RISK")
        xn = analyze_scam("Login at https://xn--pypal-4ve.com/signin immediately")
        self.assertTrue(any("Punycode" in s["message"] for s in xn["signals"]))

    def test_genuine_receipt_low_risk(self) -> None:
        msg = "Order confirmed #BK-88412 for ₹649. We will never ask for your OTP, PIN, or password."
        res = analyze_scam(msg)
        self.assertEqual(res["verdict"], "LOOKS LOW RISK")

    def test_password_and_passphrase(self) -> None:
        weak = check_password("password123")
        self.assertEqual(weak["rating"], "WEAK")
        phrase = generate_passphrase(4)
        parts = phrase.split("-")
        self.assertEqual(len(parts), 5)
        self.assertTrue(parts[-1].isdigit())
        self.assertEqual(check_password(phrase)["rating"], "STRONG")


class TestFinance(unittest.TestCase):
    def test_subscriptions_sum_to_100(self) -> None:
        subs = [
            {"name": "Netflix", "price": 499, "cat": "Entertainment", "on": True},
            {"name": "AI Pro", "price": 1650, "cat": "AI & Work", "on": True},
            {"name": "Cloud", "price": 650, "cat": "Cloud & Tech", "on": True},
            {"name": "Gym", "price": 1800, "cat": "Health & Food", "on": True},
            {"name": "Paused", "price": 999, "cat": "Entertainment", "on": False},
        ]
        res = audit_subscriptions(subs)
        self.assertEqual(res["active_count"], 4)
        self.assertEqual(res["monthly"], 4599)
        self.assertEqual(sum(c["percent"] for c in res["categories"]), 100)
        self.assertGreater(res["opportunity_cost"], res["yearly"] * 5)

    def test_simulators(self) -> None:
        ev = simulate_ev_vs_petrol(km_per_month=1800, fuel_price=105, ev_premium=300000)
        self.assertEqual(len(ev["ev_series"]), 11)
        self.assertIsNotNone(ev["breakeven_year"])

        solar = simulate_solar(monthly_bill=6000, system_cost=220000, subsidy=78000)
        self.assertIsNotNone(solar["breakeven_year"])

        rent = simulate_rent_vs_buy(monthly_rent=32000, home_price=8500000, mortgage_rate=8.5)
        self.assertEqual(len(rent["own_series"]), 11)


class TestCivicAndHealth(unittest.TestCase):
    def test_playbooks_progress(self) -> None:
        pbs = get_playbooks()
        self.assertEqual(len(pbs), 4)
        prog = compute_playbook_progress("lockdown", [0, 2, 2, 99])
        self.assertEqual(prog["done_count"], 2)
        self.assertEqual(prog["total"], 5)
        self.assertEqual(prog["percent"], 40)

    def test_labs(self) -> None:
        res = analyze_labs({"vitd": 18, "hba1c": 6.8})
        by_id = {r["id"]: r for r in res["results"]}
        self.assertEqual(by_id["vitd"]["status"], "LOW")
        self.assertEqual(by_id["hba1c"]["status"], "HIGH")
        self.assertGreaterEqual(res["flagged_count"], 2)


class TestUtils(unittest.TestCase):
    def test_clean_url_and_blocks(self) -> None:
        ok = clean_url("https://shop.example.com/item?sku=9&utm_source=ig&fbclid=abc&keep=1")
        self.assertTrue(ok["ok"])
        self.assertIn("keep=1", ok["clean_url"])
        self.assertNotIn("utm_source", ok["clean_url"])
        self.assertNotIn("fbclid", ok["clean_url"])

        bad = clean_url("javascript:alert(1)")
        self.assertFalse(bad["ok"])
        self.assertTrue(bad.get("blocked"))

    def test_json_and_invisible(self) -> None:
        self.assertEqual(strip_invisible("a\u200bb\ufeffc"), {"text": "abc", "removed_count": 2})
        self.assertTrue(format_json_text('{"a":1}', indent=2)["ok"])
        self.assertFalse(format_json_text("{bad}", indent=2)["ok"])

    def test_invoice(self) -> None:
        inv = build_invoice([{"description": "Audit", "qty": 2, "rate": 1000}], tax_percent=18)
        self.assertEqual(inv["subtotal"], 2000)
        self.assertEqual(inv["tax_amount"], 360)
        self.assertEqual(inv["total"], 2360)


class TestVault(unittest.TestCase):
    def test_vera3_roundtrip_and_aad_tamper(self) -> None:
        secret = "Wi-Fi: Aurora-5G · Recovery: 4912-8841-2049"
        pw = "cedar-prism-cobalt-42"
        env = encrypt_string(secret, pw, iterations=100_000)
        self.assertTrue(env.startswith("VERA3:100000:"))
        self.assertEqual(decrypt_string(env, pw), secret)

        # Wrong passphrase rejected
        with self.assertRaises(Exception):
            decrypt_string(env, "wrong-passphrase")

        # Tampered header iteration count rejected by AAD authentication
        parts = env.split(":")
        parts[1] = "100001"
        with self.assertRaises(Exception):
            decrypt_string(":".join(parts), pw)

    def test_vera2_backwards_compatibility(self) -> None:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

        salt = secrets.token_bytes(16)
        iv = secrets.token_bytes(12)
        pw = "legacy-pass-123"
        key = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=120_000).derive(pw.encode())
        ct = AESGCM(key).encrypt(iv, b"hello legacy", None)
        env = f"VERA2:{base64.b64encode(salt).decode()}:{base64.b64encode(iv).decode()}:{base64.b64encode(ct).decode()}"
        self.assertEqual(decrypt_string(env, pw), "hello legacy")


class TestServerSecurity(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.httpd = create_server("127.0.0.1", 0)
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def _url(self, path: str) -> str:
        return f"http://127.0.0.1:{self.port}{path}"

    def test_health_and_security_headers(self) -> None:
        with urllib.request.urlopen(self._url("/api/health")) as resp:
            self.assertEqual(resp.status, 200)
            self.assertIn("script-src 'self'", resp.headers.get("Content-Security-Policy", ""))
            self.assertEqual(resp.headers.get("X-Frame-Options"), "DENY")
            self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
            self.assertEqual(resp.headers.get("Referrer-Policy"), "strict-origin-when-cross-origin")
            self.assertEqual(resp.headers.get("Cross-Origin-Opener-Policy"), "same-origin-allow-popups")
            data = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(data["status"], "ok")

    def test_scan_api_endpoint(self) -> None:
        body = json.dumps({"text": "URGENT KYC blocked at http://sbi-kyc.top"}).encode("utf-8")
        req = urllib.request.Request(self._url("/api/shield/scan"), data=body, headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(data["verdict"], "HIGH SCAM RISK")

    def test_blocks_path_traversal_and_non_allowlisted_files(self) -> None:
        for path in ("/vera_py/core.py", "/../../etc/passwd", "/SECURITY.md"):
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(self._url(path))
            self.assertEqual(ctx.exception.code, 404)

    def test_rejects_oversized_body(self) -> None:
        body = b"x" * 70_000
        req = urllib.request.Request(self._url("/api/shield/scan"), data=body, headers={"Content-Type": "application/json"}, method="POST")
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req)
        self.assertEqual(ctx.exception.code, 413)


if __name__ == "__main__":
    unittest.main()
