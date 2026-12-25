"""Pure-stdlib Python implementation of all 5 VERA 3.0 modules.

Zero external dependencies. Mirrors the exact heuristics, cryptography digests,
and financial formulas used in the static browser edition (app.js).
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import secrets
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

# ---------------------------------------------------------------------------
# Immutable Constants (mirrors Object.freeze tables in app.js)
# ---------------------------------------------------------------------------

VALID_CATEGORIES: tuple[str, ...] = (
    "Entertainment",
    "AI & Work",
    "Cloud & Tech",
    "Health & Food",
)

PASSPHRASE_WORDS: tuple[str, ...] = (
    "amber", "cedar", "orbit", "linen", "quartz", "river", "cobalt", "meadow",
    "prism", "harbor", "velvet", "canyon", "lotus", "willow", "breeze", "timber",
    "silver", "falcon", "solstice", "mosaic", "pebble", "summit", "lantern", "ripple",
)

@dataclass(frozen=True)
class ScamRule:
    pattern: re.Pattern[str]
    weight: int
    severity: str
    message: str

SCAM_RULES: tuple[ScamRule, ...] = (
    ScamRule(
        re.compile(r"\b(otp|upi pin|cvv|seed phrase|collect request|enter (?:your )?pin|share (?:your )?(?:code|otp|password))\b", re.I),
        34, "high",
        "Requests secret credentials (OTP / UPI PIN / CVV) — legitimate banks never ask for these.",
    ),
    ScamRule(
        re.compile(r"\b(anydesk|teamviewer|rustdesk|quicksupport|screen ?share)\b", re.I),
        36, "high",
        "Mentions remote-access tools often used to drain bank apps live.",
    ),
    ScamRule(
        re.compile(r"\b(blocked|suspended|frozen|legal action|arrest warrant|final warning|last warning|within \d+ ?(?:hour|hr|min))\b", re.I),
        22, "med",
        "Applies panic/countdown urgency to prevent verification.",
    ),
    ScamRule(
        re.compile(r"\b(won|winner|lottery|cashback|guaranteed return|earn ₹?\d[\d,]*|part-?time wfh|telegram|double your money)\b", re.I),
        26, "high",
        "Contains unrealistic earning/refund lures.",
    ),
    ScamRule(
        re.compile(r"\b(kyc|verify[-_ ]?pan|reactivate|update immediately|claim now)\b", re.I),
        16, "med",
        "Common account-verification bait phrasing.",
    ),
    ScamRule(
        re.compile(r"upi://pay\?[^\s]+", re.I),
        38, "high",
        "Contains a UPI PAY deep-link — approving it SENDS money out, never receives refunds.",
    ),
    ScamRule(
        re.compile(r"(?:javascript|data|vbscript):[^\s]+", re.I),
        45, "high",
        "Contains an executable pseudo-URI scheme (script injection trap).",
    ),
    ScamRule(
        re.compile(r"https?://[^\s]*xn--[^\s]*", re.I),
        42, "high",
        "Punycode (xn--) homograph link detected — commonly mimics trusted brands using lookalike letters.",
    ),
    ScamRule(
        re.compile(r"https?://[^\s]*\.(?:top|xyz|click|zip|club|live|monster|cfd|tk|ml|ga|buzz)(?:/[^\s]*)?", re.I),
        32, "high",
        "High-risk disposable domain extension frequently used in phishing.",
    ),
    ScamRule(
        re.compile(r"https?://\d{1,3}(?:\.\d{1,3}){3}", re.I),
        35, "high",
        "Raw numeric IP URL instead of a verified company domain.",
    ),
    ScamRule(
        re.compile(r"(?:bit\.ly|tinyurl\.com|cutt\.ly|is\.gd)/\S+", re.I),
        18, "med",
        "Shortened link hides the true destination.",
    ),
    ScamRule(
        re.compile(r"http://[^\s]+", re.I),
        12, "med",
        "Unencrypted http:// link rather than https://.",
    ),
)

OFFICIAL_BRANDS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("sbi", ("sbi.co.in", "onlinesbi.sbi")),
    ("hdfc", ("hdfcbank.com",)),
    ("icici", ("icicibank.com",)),
    ("phonepe", ("phonepe.com",)),
    ("paytm", ("paytm.com",)),
    ("paypal", ("paypal.com",)),
    ("amazon", ("amazon.in", "amazon.com")),
    ("apple", ("apple.com", "icloud.com")),
    ("fedex", ("fedex.com",)),
)

URL_RE = re.compile(r"https?://[^\s/$.?#].[^\s]*", re.I)
SAFE_REMINDER_RE = re.compile(r"\bnever ask for (?:your )?(?:otp|pin|password)\b", re.I)
COMMON_PW_RE = re.compile(r"(?:password|1234|qwerty|admin|welcome|india|letmein)", re.I)
TRACKING_PARAM_RE = re.compile(
    r"^(?:utm_|fbclid|gclid|msclkid|mc_eid|mc_cid|igsh|igshid|ref|ref_|spm|si|feature|mkt_tok)",
    re.I,
)
INVISIBLE_CHARS_RE = re.compile(r"[\u200B-\u200D\uFEFF\u00AD]")
DANGEROUS_SCHEME_RE = re.compile(r"^(javascript|data|vbscript|file):", re.I)

PLAYBOOKS: tuple[dict[str, Any], ...] = (
    {
        "id": "passport",
        "icon": "🛂",
        "tag": "IDENTITY & TRAVEL",
        "title": "Passport Application / Renewal",
        "desc": "Clean checklist with zero agent markups.",
        "meta": ["⏱ 2–4 wks", "💰 Official portal only", "⚠ Beware lookalike sites"],
        "steps": [
            {"title": "Use strictly the official government portal", "detail": "Confirm .gov.in or your official national domain — never pay third-party fee wrappers.", "trap": "SEO-ad sites mimic government colors and charge 3× more."},
            {"title": "Match Name & DOB identically across all IDs", "detail": "Cross-check initials and spellings across Aadhaar/PAN/Voter ID or national ID.", "trap": "Even one mismatched letter triggers a re-appointment."},
            {"title": "Carry originals + 1 self-attested copy set", "detail": "Bundle address proof, DOB proof, and old passport booklet if renewing.", "trap": "Missing the expired original booklet stalls dispatch."},
            {"title": "Pick an early morning appointment slot", "detail": "Morning slots process faster and leave time for re-verification.", "trap": "Confirm Tatkaal eligibility before paying higher fees."},
            {"title": "Track police verification & SMS alerts", "detail": "Keep originals ready for local address verification.", "trap": "Never share OTPs or pay personal UPI numbers during checks."},
        ],
    },
    {
        "id": "lockdown",
        "icon": "🚨",
        "tag": "EMERGENCY SECURITY",
        "title": "Lost Phone / Account Lockdown",
        "desc": "First-15-minute ordered recovery plan.",
        "meta": ["⏱ Act fast", "🛡 Stop SIM & UPI drain"],
        "steps": [
            {"title": "Trigger Find My / Find My Device lock", "detail": "Lock the screen remotely from a trusted laptop with a callback number.", "trap": "Wait before remote-erasing if you want last-known location logs."},
            {"title": "Freeze your SIM via telecom carrier", "detail": "Stops OTP hijacking, SIM swaps & WhatsApp re-registration.", "trap": "An active SIM is the #1 way thieves bypass bank apps."},
            {"title": "Freeze cards, UPI & net banking", "detail": "Call the number printed on a card or official site only.", "trap": "Scammers plant fake “bank helpline” numbers in search ads."},
            {"title": "Revoke sessions & change email password first", "detail": "Your primary email controls resets for everything else.", "trap": "Rotate email first → banking → social accounts."},
            {"title": "File official IMEI block / cyber report", "detail": "Block IMEI via CEIR/official portal using your purchase invoice.", "trap": "Save the acknowledgement number for insurance."},
        ],
    },
    {
        "id": "tax",
        "icon": "📑",
        "tag": "FREELANCERS",
        "title": "Freelancer Money & Tax Hygiene",
        "desc": "Five calm steps to avoid year-end panic.",
        "meta": ["⏱ 1 hr setup", "📊 Audit-ready"],
        "steps": [
            {"title": "Dedicated account for client income", "detail": "Route all invoices through one account for clean tracking.", "trap": "Mixing personal groceries & wires makes audits messy."},
            {"title": "Auto-park 25–30% into a tax reserve", "detail": "Move taxes aside the day each invoice clears.", "trap": "Spending gross revenue causes painful advance-tax crunches."},
            {"title": "Number invoices sequentially", "detail": "Keep clean PDFs using VERA’s watermark-free Invoice Builder.", "trap": "Duplicate invoice numbers stall accounting & wire payouts."},
            {"title": "Archive deductible software & hardware bills", "detail": "Save PDFs by Year/Month immediately after buying.", "trap": "Bank lines alone often lack required tax details."},
            {"title": "Calendar GST/VAT & quarterly deadlines", "detail": "Watch annual turnover thresholds before crossing them.", "trap": "Retroactive registration invites late penalties."},
        ],
    },
    {
        "id": "elder",
        "icon": "❤️",
        "tag": "FAMILY READINESS",
        "title": "Elder Parent Care Binder",
        "desc": "One calm sheet the whole family can find.",
        "meta": ["⏱ 45 min once", "👨‍👩‍👧 Share with siblings"],
        "steps": [
            {"title": "Post a 1-page Fridge Emergency Card", "detail": "Blood group, allergies, chronic conditions, doctor & 2 contacts.", "trap": "Phone-locked medical IDs can slow down responders."},
            {"title": "Photograph every prescription & pill strip", "detail": "Keep generic name, mg strength, and exact daily timing.", "trap": "Families often guess dosages under ER stress."},
            {"title": "Store insurance policy & cashless TPA desk", "detail": "Keep offline PDFs, e-card & pre-auth numbers handy.", "trap": "Verify room-rent limits before planned procedures."},
            {"title": "Confirm nominees across banks & deposits", "detail": "Ensure exact ID-matching spellings for all nominees.", "trap": "Missing nominees freeze family funds for months."},
            {"title": "Set a family anti-scam code word", "detail": "Agree never to send urgent money or OTP without a callback.", "trap": "Fake “digital arrest” calls specifically target polite seniors."},
        ],
    },
)

LAB_MARKERS: tuple[dict[str, Any], ...] = (
    {"id": "hba1c", "name": "HbA1c", "unit": "%", "min": 4.0, "max": 9.0, "step": 0.1, "default": 5.4, "opt_low": 4.5, "opt_high": 5.6, "warn_high": 6.4, "info": "3-month average blood sugar.", "question": "Should we repeat HbA1c in 3 months alongside fasting insulin or meal adjustments?"},
    {"id": "glucose", "name": "Fasting Glucose", "unit": "mg/dL", "min": 60, "max": 180, "step": 1, "default": 92, "opt_low": 70, "opt_high": 99, "warn_high": 125, "info": "Sugar after 8–12 hr fast.", "question": "Could sleep or dinner timing shift my fasting glucose, and what target fits me?"},
    {"id": "vitd", "name": "Vitamin D3", "unit": "ng/mL", "min": 5, "max": 100, "step": 1, "default": 22, "opt_low": 30, "opt_high": 60, "warn_high": 85, "info": "Bone strength, immunity & mood.", "question": "What safe D3 maintenance dose fits my level and when should we retest?"},
    {"id": "b12", "name": "Vitamin B12", "unit": "pg/mL", "min": 100, "max": 900, "step": 10, "default": 380, "opt_low": 300, "opt_high": 750, "warn_high": 880, "info": "Nerve health, red cells & energy.", "question": "Is my B12 truly optimal for my diet or should we supplement?"},
    {"id": "hb", "name": "Hemoglobin", "unit": "g/dL", "min": 8.0, "max": 18.0, "step": 0.1, "default": 14.1, "opt_low": 12.0, "opt_high": 16.5, "warn_high": 17.5, "info": "Oxygen carrier in blood.", "question": "Should we pair hemoglobin with iron/ferritin stores?"},
    {"id": "ldl", "name": "LDL Cholesterol", "unit": "mg/dL", "min": 40, "max": 210, "step": 1, "default": 108, "opt_low": 40, "opt_high": 100, "warn_high": 159, "info": "Read alongside HDL & heart risk.", "question": "How does my LDL look relative to HDL, triglycerides & family history?"},
    {"id": "tsh", "name": "TSH (Thyroid)", "unit": "mIU/L", "min": 0.1, "max": 10.0, "step": 0.1, "default": 2.1, "opt_low": 0.5, "opt_high": 4.0, "warn_high": 6.5, "info": "Thyroid metabolism signal.", "question": "Do we need Free T3/T4 or symptom tracking alongside TSH?"},
    {"id": "creat", "name": "Creatinine", "unit": "mg/dL", "min": 0.3, "max": 2.2, "step": 0.05, "default": 0.9, "opt_low": 0.6, "opt_high": 1.2, "warn_high": 1.5, "info": "Kidney filtration marker.", "question": "How does this creatinine map to eGFR and hydration?"},
)


def _clamp(value: Any, low: float, high: float, fallback: float) -> float:
    try:
        num = float(value)
    except (TypeError, ValueError):
        return fallback
    if not math.isfinite(num):
        return fallback
    return min(high, max(low, num))


# ---------------------------------------------------------------------------
# Module 1: Scam, Homograph & UPI Shield + Password Hygiene
# ---------------------------------------------------------------------------

def analyze_scam(text: str) -> dict[str, Any]:
    """Analyze suspicious text, SMS, UPI deep-link, or URL offline."""
    raw = str(text or "")
    if not raw.strip():
        return {
            "score": None,
            "verdict": "READY TO SCAN",
            "signals": [],
            "highlights": [],
            "sha256": None,
            "summary": "Provide text or a URL to scan.",
        }

    risk = 0
    signals: list[dict[str, str]] = []
    spans: list[dict[str, Any]] = []

    for rule in SCAM_RULES:
        found = list(rule.pattern.finditer(raw))
        if found:
            risk += rule.weight + min(10, (len(found) - 1) * 5)
            signals.append({
                "severity": rule.severity,
                "message": rule.message,
                "sample": found[0].group(0)[:32],
            })
            for m in found:
                if m.end() > m.start():
                    spans.append({"start": m.start(), "end": m.end(), "severity": rule.severity})

    for match in URL_RE.finditer(raw):
        try:
            host = (urlparse(match.group(0)).hostname or "").lower()
        except ValueError:
            continue
        for brand, official_domains in OFFICIAL_BRANDS:
            if brand in host and not any(host == d or host.endswith("." + d) for d in official_domains):
                risk += 40
                signals.append({
                    "severity": "high",
                    "message": f'Possible {brand.upper()} impersonation: "{host}" is not an official domain.',
                    "sample": host[:40],
                })

    if SAFE_REMINDER_RE.search(raw):
        risk = max(0, risk - 28)

    score = min(99, max(4, risk))
    verdict = (
        "HIGH SCAM RISK" if score >= 65
        else "VERIFY CAREFULLY" if score >= 30
        else "LOOKS LOW RISK"
    )
    summary = (
        "Multiple fraud signatures found. Do not tap links, share OTPs, or approve payment requests."
        if score >= 65
        else "Caution flags spotted. Verify through the official app independently."
        if score >= 30
        else "No major phishing patterns spotted — still avoid unexpected login links."
    )

    # Merge overlapping highlight ranges safely
    spans.sort(key=lambda s: (s["start"], 0 if s["severity"] == "high" else 1))
    merged: list[dict[str, Any]] = []
    for seg in spans:
        if not merged or seg["start"] >= merged[-1]["end"]:
            merged.append(dict(seg))
        else:
            merged[-1]["end"] = max(merged[-1]["end"], seg["end"])
            if seg["severity"] == "high":
                merged[-1]["severity"] = "high"

    return {
        "score": score,
        "verdict": verdict,
        "summary": summary,
        "signals": signals,
        "highlights": merged,
        "sha256": hashlib.sha256(raw.encode("utf-8")).hexdigest(),
    }


def check_password(password: str) -> dict[str, Any]:
    """Estimate entropy bits and offline crack time without storing secrets."""
    pw = str(password or "")
    has_lower = bool(re.search(r"[a-z]", pw))
    has_upper = bool(re.search(r"[A-Z]", pw))
    has_digit = bool(re.search(r"\d", pw))
    has_sym = bool(re.search(r"[^a-zA-Z0-9]", pw))
    pool = (26 if has_lower else 0) + (26 if has_upper else 0) + (10 if has_digit else 0) + (32 if has_sym else 0)
    bits = round(len(pw) * math.log2(max(pool, 1))) if pw else 0
    is_common = bool(COMMON_PW_RE.search(pw))
    if is_common:
        bits = max(0, bits - 28)
    if pw and len(set(pw)) == 1:
        bits = min(bits, 8)

    rating = "EMPTY" if not pw else "STRONG" if bits >= 75 else "MODERATE" if bits >= 48 else "WEAK"
    secs = (2 ** bits) / 1e11 if pw else 0
    if not pw:
        crack_time = "—"
    elif secs < 1:
        crack_time = "Instant"
    elif secs < 60:
        crack_time = f"{round(secs)} s"
    elif secs < 3600:
        crack_time = f"{round(secs / 60)} m"
    elif secs < 86400:
        crack_time = f"{round(secs / 3600)} h"
    elif secs < 31536000:
        crack_time = f"{round(secs / 86400)} d"
    elif secs < 3.15e10:
        crack_time = f"{round(secs / 31536000)} yrs"
    else:
        crack_time = "Centuries+"

    return {
        "bits": bits,
        "rating": rating,
        "crack_time": crack_time,
        "checks": {
            "length_12_plus": len(pw) >= 12,
            "mixed_case": has_lower and has_upper,
            "has_digit": has_digit,
            "has_symbol": has_sym,
            "avoids_common_words": bool(pw) and not is_common,
        },
    }


def generate_passphrase(words: int = 4) -> str:
    """Generate an unbiased CSPRNG passphrase using Python's secrets module."""
    count = int(_clamp(words, 3, 8, 4))
    chosen = [secrets.choice(PASSPHRASE_WORDS) for _ in range(count)]
    suffix = 10 + secrets.randbelow(90)
    return "-".join(chosen) + f"-{suffix}"


# ---------------------------------------------------------------------------
# Module 2: True-Cost & Subscription Lab
# ---------------------------------------------------------------------------

def audit_subscriptions(items: list[dict[str, Any]], cagr: float = 0.10, years: int = 5) -> dict[str, Any]:
    """Compute recurring burn, compounded opportunity cost, and 100%-sum category shares."""
    active: list[dict[str, Any]] = []
    for item in items[:60]:
        if not isinstance(item, dict) or not item.get("on", True):
            continue
        price = _clamp(item.get("price"), 0, 1_000_000, 0)
        cat = str(item.get("cat") or "Entertainment")
        if cat not in VALID_CATEGORIES:
            cat = "Entertainment"
        active.append({"name": str(item.get("name") or "Item")[:40], "price": price, "cat": cat})

    monthly = sum(x["price"] for x in active)
    yearly = monthly * 12
    months = int(_clamp(years, 1, 30, 5)) * 12
    r = _clamp(cagr, 0.001, 0.40, 0.10) / 12
    opportunity_cost = monthly * ((math.pow(1 + r, months) - 1) / r) if monthly > 0 else 0.0

    by_cat: dict[str, float] = {}
    for x in active:
        by_cat[x["cat"]] = by_cat.get(x["cat"], 0.0) + x["price"]
    ordered = sorted(by_cat.items(), key=lambda kv: kv[1], reverse=True)

    # Largest-remainder rounding so percentages sum to 100%
    shares: list[dict[str, Any]] = []
    if monthly > 0 and ordered:
        raw_pcts = [(cat, val, (val / monthly) * 100.0) for cat, val in ordered]
        floors = [math.floor(p) for _, _, p in raw_pcts]
        rem = 100 - sum(floors)
        order_idx = sorted(range(len(raw_pcts)), key=lambda i: raw_pcts[i][2] - floors[i], reverse=True)
        for i in order_idx[:rem]:
            floors[i] += 1
        shares = [
            {"cat": raw_pcts[i][0], "monthly": round(raw_pcts[i][1], 2), "percent": floors[i]}
            for i in range(len(raw_pcts))
        ]

    return {
        "active_count": len(active),
        "monthly": round(monthly, 2),
        "yearly": round(yearly, 2),
        "opportunity_cost": round(opportunity_cost, 2),
        "years": months // 12,
        "categories": shares,
    }


def simulate_ev_vs_petrol(km_per_month: float = 1400, fuel_price: float = 105, ev_premium: float = 300000, currency: str = "INR") -> dict[str, Any]:
    factor = 1.0 if currency != "USD" else 0.012
    km = _clamp(km_per_month, 100, 10000, 1400)
    fuel = _clamp(fuel_price, 40, 300, 105)
    prem = _clamp(ev_premium, 0, 2_000_000, 300000)

    petrol_mo = (km / 15.0) * fuel + 1100.0
    ev_mo = (km / 7.5) * 9.0 + 400.0
    ev_series: list[float] = []
    petrol_series: list[float] = []
    breakeven: int | None = None
    for y in range(11):
        ev_cost = prem * factor + ev_mo * factor * 12 * y
        pet_cost = petrol_mo * factor * 12 * y
        ev_series.append(round(ev_cost, 2))
        petrol_series.append(round(pet_cost, 2))
        if breakeven is None and y > 0 and ev_cost <= pet_cost:
            breakeven = y
    return {
        "mode": "ev",
        "currency": "USD" if currency == "USD" else "INR",
        "breakeven_year": breakeven,
        "ev_series": ev_series,
        "petrol_series": petrol_series,
        "net_10yr_ev_savings": round(petrol_series[10] - ev_series[10], 2),
    }


def simulate_solar(monthly_bill: float = 5500, system_cost: float = 220000, subsidy: float = 78000, currency: str = "INR") -> dict[str, Any]:
    factor = 1.0 if currency != "USD" else 0.012
    bill = _clamp(monthly_bill, 100, 200000, 5500)
    cost = _clamp(system_cost, 10000, 5_000_000, 220000)
    sub = _clamp(subsidy, 0, 2_000_000, 78000)

    grid_sum = 0.0
    solar_sum = max(0.0, (cost - sub) * factor)
    solar_series = [round(solar_sum, 2)]
    grid_series = [0.0]
    breakeven: int | None = None
    for y in range(1, 11):
        annual_bill = bill * factor * 12 * math.pow(1.05, y - 1)
        grid_sum += annual_bill
        solar_sum += annual_bill * 0.15 + 1500.0 * factor
        solar_series.append(round(solar_sum, 2))
        grid_series.append(round(grid_sum, 2))
        if breakeven is None and solar_sum <= grid_sum:
            breakeven = y
    return {
        "mode": "solar",
        "currency": "USD" if currency == "USD" else "INR",
        "breakeven_year": breakeven,
        "solar_series": solar_series,
        "grid_series": grid_series,
        "net_10yr_savings": round(grid_series[10] - solar_series[10], 2),
    }


def simulate_rent_vs_buy(monthly_rent: float = 32000, home_price: float = 8500000, mortgage_rate: float = 8.5, currency: str = "INR") -> dict[str, Any]:
    factor = 1.0 if currency != "USD" else 0.012
    rent = _clamp(monthly_rent, 1000, 2_000_000, 32000)
    price = _clamp(home_price, 100_000, 500_000_000, 8500000)
    rate = _clamp(mortgage_rate, 0.5, 25.0, 8.5)

    loan = price * 0.8 * factor
    rent_out = 0.0
    own_out = price * 0.06 * factor
    own_series = [round(own_out, 2)]
    rent_series = [0.0]
    breakeven: int | None = None
    for y in range(1, 11):
        rent_out += rent * factor * 12 * math.pow(1.06, y - 1)
        own_out += loan * (rate / 100.0) * (1.0 - y * 0.035) + price * 0.01 * factor
        own_series.append(round(own_out, 2))
        rent_series.append(round(rent_out, 2))
        if breakeven is None and own_out <= rent_out:
            breakeven = y
    return {
        "mode": "rent",
        "currency": "USD" if currency == "USD" else "INR",
        "breakeven_year": breakeven,
        "own_series": own_series,
        "rent_series": rent_series,
        "net_10yr_buy_advantage": round(rent_series[10] - own_series[10], 2),
    }


# ---------------------------------------------------------------------------
# Module 3: Civic & Life Playbooks
# ---------------------------------------------------------------------------

def get_playbooks() -> list[dict[str, Any]]:
    return [dict(p) for p in PLAYBOOKS]


def get_playbook(playbook_id: str) -> dict[str, Any] | None:
    pid = str(playbook_id or "").strip().lower()
    for p in PLAYBOOKS:
        if p["id"] == pid:
            return dict(p)
    return None


def compute_playbook_progress(playbook_id: str, completed_indices: list[int]) -> dict[str, Any]:
    pb = get_playbook(playbook_id)
    if not pb:
        raise ValueError(f"Unknown playbook: {playbook_id}")
    total = len(pb["steps"])
    done = sorted({i for i in completed_indices if isinstance(i, int) and 0 <= i < total})
    pct = round((len(done) / total) * 100) if total else 0
    return {"id": pb["id"], "done_count": len(done), "total": total, "percent": pct, "completed_indices": done}


# ---------------------------------------------------------------------------
# Module 4: Care & Lab Translator
# ---------------------------------------------------------------------------

def get_marker_specs() -> list[dict[str, Any]]:
    return [dict(m) for m in LAB_MARKERS]


def analyze_labs(values: dict[str, float]) -> dict[str, Any]:
    results: list[dict[str, Any]] = []
    questions: list[str] = []
    for m in LAB_MARKERS:
        val = _clamp(values.get(m["id"], m["default"]), m["min"], m["max"], m["default"])
        if val < m["opt_low"]:
            status = "LOW"
        elif val > m["warn_high"]:
            status = "HIGH"
        elif val > m["opt_high"]:
            status = "BORDERLINE"
        else:
            status = "OPTIMAL"
        if status != "OPTIMAL":
            questions.append(m["question"])
        results.append({
            "id": m["id"],
            "name": m["name"],
            "value": val,
            "unit": m["unit"],
            "status": status,
            "optimal_range": f'{m["opt_low"]}–{m["opt_high"]}',
            "info": m["info"],
        })
    if not questions:
        questions = [
            "How often should I repeat this baseline panel?",
            "Any diet/sleep habits worth tuning for prevention?",
        ]
    flagged = [r for r in results if r["status"] != "OPTIMAL"]
    return {
        "disclaimer": "Educational guide only — reference ranges vary by lab, age, and sex.",
        "flagged_count": len(flagged),
        "results": results,
        "doctor_questions": questions,
    }


# ---------------------------------------------------------------------------
# Module 5: Utilities (URL Cleaner, JSON Tool, Invisible Chars, Invoices)
# ---------------------------------------------------------------------------

def clean_url(raw_url: str) -> dict[str, Any]:
    raw = str(raw_url or "").strip()
    if not raw:
        return {"ok": False, "error": "Empty URL"}
    if DANGEROUS_SCHEME_RE.match(raw):
        scheme = raw.split(":", 1)[0]
        return {"ok": False, "blocked": True, "error": f"Blocked dangerous URI scheme ({scheme}:)"}
    candidate = raw if re.match(r"^https?://", raw, re.I) else "https://" + raw
    parsed = urlparse(candidate)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        return {"ok": False, "error": "Invalid HTTP/HTTPS URL"}

    removed: list[str] = []
    kept: list[tuple[str, str]] = []
    for k, v in parse_qsl(parsed.query, keep_blank_values=True):
        if TRACKING_PARAM_RE.match(k):
            removed.append(k)
        else:
            kept.append((k, v))
    cleaned = urlunparse(parsed._replace(query=urlencode(kept, doseq=True)))
    return {"ok": True, "clean_url": cleaned, "removed": removed}


def strip_invisible(text: str) -> dict[str, Any]:
    raw = str(text or "")
    cleaned, count = INVISIBLE_CHARS_RE.subn("", raw)
    return {"text": cleaned, "removed_count": count}


def format_json_text(text: str, indent: int | None = 2) -> dict[str, Any]:
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        return {"ok": False, "error": str(exc)}
    formatted = (
        json.dumps(parsed, indent=indent, ensure_ascii=False)
        if indent
        else json.dumps(parsed, separators=(",", ":"), ensure_ascii=False)
    )
    return {"ok": True, "text": formatted}


def build_invoice(
    items: list[dict[str, Any]],
    tax_percent: float = 18.0,
    sender: str = "Studio Horizon Design",
    client: str = "Northstar Labs Pvt. Ltd.",
    invoice_number: str = "INV-2026-014",
    currency: str = "INR",
) -> dict[str, Any]:
    tax_rate = _clamp(tax_percent, 0.0, 50.0, 0.0)
    rows: list[dict[str, Any]] = []
    for item in items[:100]:
        qty = _clamp(item.get("qty", 1), 0, 1_000_000, 1)
        rate = _clamp(item.get("rate", 0), 0, 1_000_000_000, 0)
        rows.append({
            "description": str(item.get("description") or "Item")[:120],
            "qty": qty,
            "rate": round(rate, 2),
            "amount": round(qty * rate, 2),
        })
    subtotal = sum(r["amount"] for r in rows)
    tax = subtotal * (tax_rate / 100.0)
    return {
        "invoice_number": str(invoice_number)[:40],
        "sender": str(sender)[:80],
        "client": str(client)[:80],
        "currency": "USD" if currency == "USD" else "INR",
        "items": rows,
        "subtotal": round(subtotal, 2),
        "tax_percent": tax_rate,
        "tax_amount": round(tax, 2),
        "total": round(subtotal + tax, 2),
    }
