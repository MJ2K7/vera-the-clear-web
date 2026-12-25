# VERA 3.0 — The Clear Web

A calm, ad-free, zero-login, zero-trust web utility suite — **zero npm dependencies, zero external requests, zero inline JavaScript, SHA-384 Subresource Integrity, and OWASP 600k-iteration AES-256-GCM encryption**.

## Live Site
- **GitHub Pages:** https://mj2k7.github.io/vera-the-clear-web/
- **Disclosure:** `/.well-known/security.txt` · see [`SECURITY.md`](SECURITY.md)

## Security Architecture (VERA 3.0)
- **CSP Level 3:** `default-src 'none'; script-src 'self'; script-src-attr 'none'; connect-src 'none'; object-src 'none'; frame-src 'none'; base-uri 'none'; form-action 'none'`
- **Subresource Integrity (SHA-384):** Pinned `integrity="sha384-..."` hashes on `styles.css` and `app.js`
- **`VERA3` Vault Encryption:** Native Web Crypto `AES-256-GCM` + `PBKDF2-SHA256` (**600,000 iterations**) + **AAD** header binding (backwards-compatible with `VERA2`)
- **Encrypted-at-Rest Storage Lock:** Lock & encrypt all `localStorage` state and purge plaintext inside the `CSP-L3 · SRI` Security Inspector
- **Runtime Guards:** Anti-clickjacking frame guard, live `securitypolicyviolation` monitor, `MutationObserver` script-injection sentinel, `Object.freeze` on fraud-detection rule tables, prototype-safe schema validation, and `pagehide` passphrase clearing
- **CI Security Gate:** `.github/workflows/security.yml` checks syntax, SRI hashes, CSP rules, inline handlers, and unsafe sinks on every push

## Included Modules
1. **Scam, Homograph & UPI Shield** (`xn--` punycode, `upi://pay`, `javascript:` traps, SHA-256 digest, unbiased CSPRNG passphrase generator)
2. **True-Cost & Subscription Lab** (5-year CAGR burn, 100% largest-remainder donut legend, EV / Solar / Rent vs. Buy break-even curves)
3. **Civic & Life Playbooks** (Passport, Lost Phone Lockdown, Freelancer Tax, Elder Care Binder)
4. **Care & Lab Translator** (8 interactive blood markers + Family Med Board)
5. **Private Utilities & `VERA3` Vault** (AES-256-GCM Vault, UTM/Tracker Stripper, JSON/Invisible Char Cleaner, Canvas Image Compressor, Clean PDF Invoice)

## Files
- `index.html`, `styles.css`, `app.js` — zero-build static app
- `_headers` — HTTP-level isolation headers for Cloudflare Pages / Netlify (`frame-ancestors 'none'`, `HSTS preload`, `COOP`, `COEP`, `CORP`, `Origin-Agent-Cluster`, `Permissions-Policy`)
- `.nojekyll`, `.well-known/security.txt`, `SECURITY.md`, `.github/workflows/security.yml`

### Cloudflare Pages Settings
- **Framework preset:** `None`
- **Build command:** *(leave empty)*
- **Build output directory:** `/` *(or `.`)*
