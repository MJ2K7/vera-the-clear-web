# VERA 2.0 — The Clear Web

A calm, ad-free, zero-login, zero-trust web utility suite packed into a single self-contained HTML file (`index.html`, ~41 KB gzipped, **0 external requests**).

## What's New in VERA 2.0

### Security (Hardened by Architecture)
- **Strict Content Security Policy (CSP):** `default-src 'none'`, `connect-src 'none'`, `frame-src 'none'`, `object-src 'none'`, `base-uri 'none'`, `form-action 'none'` — blocks outbound exfiltration by browser policy.
- **Native Web Crypto AES-256-GCM Vault:** Encrypt & decrypt sensitive notes locally using `PBKDF2-SHA256` (120,000 iterations), random 16-byte salt, and 12-byte IV.
- **Zero-Trust State & DOM:** Zero inline `onclick`/`oninput` handlers (full event delegation), strict `esc()` escaping, non-overlapping highlight engine, prototype-pollution-safe `localStorage` schema validation, `referrer="no-referrer"`, and unbiased CSPRNG passphrase generation.
- **Live Security & Speed Telemetry Modal:** Click `CSP · ZERO-NET` in the topbar to inspect external requests (`0`), storage size, boot time, export JSON backup, wipe all local data, or run a live exfiltration-block probe.

### Design & Motion
- Dual **Obsidian Dark** & **Warm Alabaster Light** themes
- **3D-tilt holographic bento cards** with rotating conic border sheen & spotlight tracking
- **Morphing sliding nav pill**, animated hero mask reveal, scroll laser bar, rotating marquee ticker, radar sweep on Scam Shield, breathing opportunity-cost bars, and live ECG waveform
- Respects `prefers-reduced-motion` + manual **Calm Motion** toggle

### Performance
- **0 external network requests** (no Google Fonts/CDN latency, no IP leakage, offline-ready)
- DPR-capped (`<= 1.5`) aurora constellation canvas using `dist²` math & `visibilitychange` idle pause
- Single `rAF`-coalesced pointer/tilt handler & Blob URL revocation on image compression

## Included Modules
1. **Scam, Homograph & UPI Shield** (`xn--` punycode, `upi://pay`, `javascript:` traps, SHA-256 evidence hash, unbiased CSPRNG password generator)
2. **True-Cost & Subscription Lab** (5-year CAGR burn, largest-remainder 100% donut legend, EV vs. Petrol / Solar / Rent vs. Buy curves)
3. **Civic & Life Playbooks** (Passport, Lost Phone Lockdown, Freelancer Tax, Elder Care Binder)
4. **Care & Lab Translator** (8 interactive blood markers + Family Med Board)
5. **Private Utilities & AES-256 Vault** (AES-256-GCM Vault, UTM/Tracker Stripper, JSON/Invisible Char Cleaner, Canvas Image Compressor, Clean PDF Invoice)

## How to Open
Open `index.html` directly in any modern browser, or deploy with zero build steps to **Cloudflare Pages** (includes `_headers` for HTTP-level CSP, HSTS, `X-Frame-Options: DENY`, `COOP`, `CORP`, and `Permissions-Policy`), GitHub Pages, Netlify, or Vercel.

### Cloudflare Pages Settings
- **Framework preset:** `None`
- **Build command:** *(leave empty)*
- **Build output directory:** `/` *(or `.`)*
