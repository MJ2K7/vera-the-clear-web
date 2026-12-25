"""VERA 3.0 — The Clear Web (Python Core, Hardened API Server & CLI)."""

__version__ = "3.0.0"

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

__all__ = [
    "__version__",
    "analyze_labs",
    "analyze_scam",
    "audit_subscriptions",
    "build_invoice",
    "check_password",
    "clean_url",
    "compute_playbook_progress",
    "decrypt_string",
    "encrypt_string",
    "format_json_text",
    "generate_passphrase",
    "get_marker_specs",
    "get_playbook",
    "get_playbooks",
    "simulate_ev_vs_petrol",
    "simulate_rent_vs_buy",
    "simulate_solar",
    "strip_invisible",
]
