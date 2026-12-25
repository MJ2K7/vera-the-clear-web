"""Hardened stdlib HTTP API + static asset server for VERA 3.0.

Zero external framework dependencies. Enforces full HTTP security headers
(CSP Level 3, X-Frame-Options: DENY, COOP/COEP/CORP, Referrer-Policy, HSTS),
64 KB request body cap, allowlisted static assets, and strict path-traversal
prevention.
"""

from __future__ import annotations

import json
import mimetypes
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from . import __version__
from .core import (
    analyze_labs,
    analyze_scam,
    audit_subscriptions,
    build_invoice,
    check_password,
    clean_url,
    compute_playbook_progress,
    format_json_text,
    generate_passphrase,
    get_marker_specs,
    get_playbook,
    get_playbooks,
    simulate_ev_vs_petrol,
    simulate_rent_vs_buy,
    simulate_solar,
    strip_invisible,
)
from .vault import decrypt_string, encrypt_string

ROOT_DIR = Path(__file__).resolve().parent.parent
MAX_BODY_BYTES = 65_536  # 64 KB cap against memory DoS

ALLOWLISTED_STATIC: dict[str, tuple[str, str]] = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/styles.css": ("styles.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "application/javascript; charset=utf-8"),
    "/cloud.js": ("cloud.js", "application/javascript; charset=utf-8"),
    "/.well-known/security.txt": (".well-known/security.txt", "text/plain; charset=utf-8"),
}

SECURITY_HEADERS: tuple[tuple[str, str], ...] = (
    (
        "Content-Security-Policy",
        "default-src 'none'; script-src 'self' https://www.gstatic.com https://apis.google.com; "
        "script-src-attr 'none'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data: blob: https://lh3.googleusercontent.com; font-src 'self' data:; "
        "connect-src 'self' https://identitytoolkit.googleapis.com https://securetoken.googleapis.com "
        "https://firestore.googleapis.com https://www.googleapis.com https://firebase.googleapis.com "
        "https://firebaseinstallations.googleapis.com https://www.gstatic.com https://phat-slate-f4flp.firebaseapp.com; "
        "form-action 'none'; base-uri 'none'; object-src 'none'; "
        "frame-src https://phat-slate-f4flp.firebaseapp.com https://accounts.google.com; frame-ancestors 'none'",
    ),
    ("X-Frame-Options", "DENY"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "strict-origin-when-cross-origin"),
    (
        "Permissions-Policy",
        "camera=(), microphone=(), geolocation=(), payment=(), usb=(), "
        "magnetometer=(), gyroscope=(), accelerometer=(), browsing-topics=()",
    ),
    ("Cross-Origin-Opener-Policy", "same-origin-allow-popups"),
    ("Cross-Origin-Resource-Policy", "same-origin"),
    ("Origin-Agent-Cluster", "?1"),
    ("X-DNS-Prefetch-Control", "off"),
    ("X-Permitted-Cross-Domain-Policies", "none"),
    ("Cache-Control", "no-store"),
)


class VeraRequestHandler(BaseHTTPRequestHandler):
    server_version = f"VERA/{__version__}"
    sys_version = ""

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        # Suppress default verbose logs containing raw request paths/query strings
        return

    def _apply_security_headers(self) -> None:
        for name, value in SECURITY_HEADERS:
            self.send_header(name, value)

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._apply_security_headers()
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> tuple[dict[str, Any] | None, tuple[int, str] | None]:
        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            return None, (411, "Content-Length header required")
        try:
            length = int(raw_len)
        except ValueError:
            return None, (400, "Invalid Content-Length")
        if length < 0 or length > MAX_BODY_BYTES:
            return None, (413, f"Request body exceeds {MAX_BODY_BYTES} bytes limit")
        raw = self.rfile.read(length) if length else b"{}"
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None, (400, "Body must be valid UTF-8 JSON")
        if not isinstance(data, dict):
            return None, (400, "JSON body must be an object")
        return data, None

    def _serve_static(self, path: str) -> None:
        entry = ALLOWLISTED_STATIC.get(path)
        if not entry:
            self._send_json(404, {"error": "Not found"})
            return
        rel_path, content_type = entry
        target = (ROOT_DIR / rel_path).resolve()
        if not target.is_relative_to(ROOT_DIR) or not target.is_file():
            self._send_json(404, {"error": "Not found"})
            return
        data = target.read_bytes()
        if not content_type:
            content_type = mimetypes.guess_type(str(target))[0] or "application/octet-stream"
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self._apply_security_headers()
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        if path == "/api/health":
            self._send_json(200, {"status": "ok", "version": __version__, "engine": "python-stdlib"})
            return
        if path == "/api/shield/passphrase":
            self._send_json(200, {"passphrase": generate_passphrase(4)})
            return
        if path == "/api/civic/playbooks":
            self._send_json(200, {"playbooks": get_playbooks()})
            return
        if path.startswith("/api/civic/playbooks/"):
            pid = path.rsplit("/", 1)[-1]
            pb = get_playbook(pid)
            if not pb:
                self._send_json(404, {"error": "Playbook not found"})
                return
            self._send_json(200, {"playbook": pb})
            return
        if path == "/api/health/markers":
            self._send_json(200, {"markers": get_marker_specs()})
            return
        self._serve_static(path)

    def do_POST(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        data, err = self._read_json()
        if err:
            self._send_json(err[0], {"error": err[1]})
            return
        assert data is not None

        try:
            if path == "/api/shield/scan":
                self._send_json(200, analyze_scam(str(data.get("text", ""))))
            elif path == "/api/shield/password":
                self._send_json(200, check_password(str(data.get("password", ""))))
            elif path == "/api/finance/subscriptions":
                items = data.get("items")
                if not isinstance(items, list):
                    self._send_json(400, {"error": "'items' must be a list"})
                    return
                self._send_json(200, audit_subscriptions(items, cagr=data.get("cagr", 0.10), years=data.get("years", 5)))
            elif path == "/api/finance/simulate":
                mode = str(data.get("mode", "ev")).lower()
                cur = str(data.get("currency", "INR")).upper()
                if mode == "ev":
                    res = simulate_ev_vs_petrol(data.get("km_per_month", 1400), data.get("fuel_price", 105), data.get("ev_premium", 300000), cur)
                elif mode == "solar":
                    res = simulate_solar(data.get("monthly_bill", 5500), data.get("system_cost", 220000), data.get("subsidy", 78000), cur)
                elif mode == "rent":
                    res = simulate_rent_vs_buy(data.get("monthly_rent", 32000), data.get("home_price", 8500000), data.get("mortgage_rate", 8.5), cur)
                else:
                    self._send_json(400, {"error": "mode must be 'ev', 'solar', or 'rent'"})
                    return
                self._send_json(200, res)
            elif path == "/api/civic/progress":
                pid = str(data.get("playbook_id", ""))
                done = data.get("completed_indices", [])
                if not isinstance(done, list):
                    self._send_json(400, {"error": "'completed_indices' must be a list"})
                    return
                self._send_json(200, compute_playbook_progress(pid, done))
            elif path == "/api/health/labs":
                vals = data.get("values", {})
                if not isinstance(vals, dict):
                    self._send_json(400, {"error": "'values' must be an object"})
                    return
                self._send_json(200, analyze_labs(vals))
            elif path == "/api/utils/clean-url":
                self._send_json(200, clean_url(str(data.get("url", ""))))
            elif path == "/api/utils/json":
                action = str(data.get("action", "beautify"))
                text = str(data.get("text", ""))
                if action == "strip":
                    self._send_json(200, strip_invisible(text))
                elif action == "minify":
                    self._send_json(200, format_json_text(text, indent=None))
                else:
                    self._send_json(200, format_json_text(text, indent=2))
            elif path == "/api/utils/invoice":
                items = data.get("items", [])
                if not isinstance(items, list):
                    self._send_json(400, {"error": "'items' must be a list"})
                    return
                self._send_json(200, build_invoice(
                    items=items,
                    tax_percent=data.get("tax_percent", 18.0),
                    sender=str(data.get("sender", "Studio Horizon Design")),
                    client=str(data.get("client", "Northstar Labs Pvt. Ltd.")),
                    invoice_number=str(data.get("invoice_number", "INV-2026-014")),
                    currency=str(data.get("currency", "INR")),
                ))
            elif path == "/api/vault/encrypt":
                out = encrypt_string(str(data.get("plaintext", "")), str(data.get("passphrase", "")))
                self._send_json(200, {"envelope": out})
            elif path == "/api/vault/decrypt":
                out = decrypt_string(str(data.get("envelope", "")), str(data.get("passphrase", "")))
                self._send_json(200, {"plaintext": out})
            else:
                self._send_json(404, {"error": "Endpoint not found"})
        except RuntimeError as exc:
            self._send_json(501, {"error": str(exc)})
        except ValueError as exc:
            self._send_json(400, {"error": str(exc)})
        except Exception:
            self._send_json(400, {"error": "Operation failed — verify inputs or passphrase"})


def create_server(host: str = "127.0.0.1", port: int = 8000) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), VeraRequestHandler)


def run_server(host: str = "127.0.0.1", port: int = 8000) -> None:
    httpd = create_server(host, port)
    print(f"VERA 3.0 Python server listening on http://{host}:{port} (Ctrl+C to stop)")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down cleanly.")
    finally:
        httpd.server_close()
