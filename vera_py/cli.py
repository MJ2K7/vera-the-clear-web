"""Command-line interface for VERA 3.0 (`python3 -m vera_py`)."""

from __future__ import annotations

import argparse
import getpass
import json
import sys

from . import __version__
from .core import (
    analyze_labs,
    analyze_scam,
    check_password,
    clean_url,
    generate_passphrase,
    get_playbook,
    get_playbooks,
)
from .server import run_server
from .vault import decrypt_string, encrypt_string


def _print_json(obj: object) -> None:
    print(json.dumps(obj, indent=2, ensure_ascii=False))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="vera",
        description="VERA 3.0 — The Clear Web (Zero-Trust Python CLI & Server)",
    )
    parser.add_argument("-v", "--version", action="version", version=f"VERA {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_scan = sub.add_parser("scan", help="Analyze a suspicious SMS, UPI deep-link, or URL")
    p_scan.add_argument("text", help="Message or URL to inspect")

    sub.add_parser("password", help="Measure password entropy securely (hidden prompt)")

    p_phrase = sub.add_parser("passphrase", help="Generate an unbiased CSPRNG passphrase")
    p_phrase.add_argument("-w", "--words", type=int, default=4)

    p_url = sub.add_parser("clean-url", help="Strip tracking parameters from a URL")
    p_url.add_argument("url")

    p_enc = sub.add_parser("encrypt", help="Encrypt text into browser-compatible VERA3 AES-256-GCM")
    p_enc.add_argument("text", nargs="?", help="Plaintext (omit to read from stdin)")

    p_dec = sub.add_parser("decrypt", help="Decrypt a VERA3/VERA2 AES-256-GCM envelope")
    p_dec.add_argument("envelope", nargs="?", help="Ciphertext envelope (omit to read from stdin)")

    p_pb = sub.add_parser("playbooks", help="List or inspect civic checklists")
    p_pb.add_argument("id", nargs="?", help="Optional playbook ID (passport, lockdown, tax, elder)")

    p_labs = sub.add_parser("labs", help="Analyze sample or JSON blood marker values")
    p_labs.add_argument("--json", dest="raw_json", default="{}", help='e.g. \'{"vitd":18,"hba1c":5.9}\'')

    p_srv = sub.add_parser("serve", help="Run the hardened local HTTP API + static server")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8000)

    args = parser.parse_args(argv)

    if args.cmd == "scan":
        _print_json(analyze_scam(args.text))
    elif args.cmd == "password":
        pw = getpass.getpass("Password (hidden): ")
        _print_json(check_password(pw))
    elif args.cmd == "passphrase":
        print(generate_passphrase(args.words))
    elif args.cmd == "clean-url":
        _print_json(clean_url(args.url))
    elif args.cmd == "encrypt":
        pt = args.text if args.text is not None else sys.stdin.read().rstrip("\n")
        pw = getpass.getpass("Passphrase (hidden): ")
        print(encrypt_string(pt, pw))
    elif args.cmd == "decrypt":
        env = args.envelope if args.envelope is not None else sys.stdin.read().strip()
        pw = getpass.getpass("Passphrase (hidden): ")
        print(decrypt_string(env, pw))
    elif args.cmd == "playbooks":
        if args.id:
            pb = get_playbook(args.id)
            if not pb:
                print(f"Unknown playbook: {args.id}", file=sys.stderr)
                return 1
            _print_json(pb)
        else:
            _print_json([{"id": p["id"], "title": p["title"], "steps": len(p["steps"])} for p in get_playbooks()])
    elif args.cmd == "labs":
        vals = json.loads(args.raw_json)
        _print_json(analyze_labs(vals))
    elif args.cmd == "serve":
        run_server(args.host, args.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
