# Security Policy & Architecture — VERA 3.0

VERA is engineered as a **zero-backend, zero-telemetry, local-first** web utility suite. All sensitive processing happens strictly inside the user's browser tab.

## Implemented Controls

- **CSP Level 3 (No `'unsafe-inline'` scripts):** `default-src 'none'; script-src 'self'; script-src-attr 'none'; connect-src 'none'; object-src 'none'; frame-src 'none'; base-uri 'none'; form-action 'none'`.
- **Subresource Integrity (SHA-384):** Both `styles.css` and `app.js` carry pinned `integrity="sha384-..."` hashes verified automatically by CI on every push.
- **Cryptography (`VERA3` Envelope):** Native Web Crypto `AES-256-GCM` with `PBKDF2-HMAC-SHA256` (**600,000 iterations** per OWASP guidance), random 16-byte salt, random 12-byte IV, and **AAD** binding the header (`VERA3:<iters>:<salt>`) to block iteration-downgrade tampering. Backwards-compatible decryption for `VERA2`.
- **Encrypted-at-Rest Storage Lock:** Users can lock all `localStorage` data under `AES-256-GCM` and purge plaintext storage via the `CSP-L3 · SRI` Security Inspector.
- **Runtime Defenses:** Anti-clickjacking frame guard (`window.top !== window.self`), live `securitypolicyviolation` counter, `MutationObserver` DOM injection sentinel (strips injected `<script>`, `<iframe>`, `<object>`, `<embed>`, and inline `on*` attributes), `Object.freeze` on fraud-detection rule tables, prototype-pollution-safe JSON schema validation, and `pagehide` passphrase clearing.
- **HTTP Isolation (`_headers`):** Prepared for Cloudflare Pages / Netlify with `frame-ancestors 'none'`, `X-Frame-Options: DENY`, `HSTS preload`, `COOP: same-origin`, `COEP: require-corp`, `CORP: same-origin`, `Origin-Agent-Cluster: ?1`, `Referrer-Policy: no-referrer`, and `Permissions-Policy`.
- **Zero Supply-Chain Bloat:** `0` npm dependencies, `0` CDNs, `0` analytics, `0` cookies, `0` inline JS event handlers.
- **CI Security Gate:** `.github/workflows/security.yml` validates JS syntax, SRI hashes, CSP strictness, and absence of unsafe sinks on every commit.

## Honest Threat Model Limits

No static website can protect against a **compromised device/OS**, a **malicious browser extension**, or a **weak user-chosen passphrase**. Always use strong passphrases and keep your browser updated. Note also that GitHub Pages does not apply `_headers` (use Cloudflare Pages/Netlify for full HTTP-level headers like `frame-ancestors` and `HSTS`).

## Reporting a Vulnerability

Please report security issues privately via [GitHub Security Advisories](https://github.com/MJ2K7/vera-the-clear-web/security/advisories/new) instead of opening a public issue.
