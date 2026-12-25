# VERA 3.0 — The Clear Web

A calm, ad-free, zero-login, zero-trust web utility suite — **available in both a live static browser edition (GitHub Pages) and a full Python 3.12 edition (`vera_py/`) with CLI, hardened HTTP API server, and unit tests.**

## Live Site
- **GitHub Pages:** https://mj2k7.github.io/vera-the-clear-web/
- **Disclosure:** `/.well-known/security.txt` · see [`SECURITY.md`](SECURITY.md)

## Python Edition (`vera_py/`)

Pure Python standard library for all 5 modules, the CLI, and the hardened HTTP server. Only the `VERA3` AES-256-GCM vault uses `cryptography` (`pip install -r requirements.txt`).

```bash
# Scan a suspicious SMS or URL
python3 -m vera_py scan "URGENT: SBI KYC blocked at http://sbi-kyc.top"

# Strip tracking params safely
python3 -m vera_py clean-url "https://shop.example.com/item?id=9&utm_source=ig&fbclid=abc"

# Generate an unbiased CSPRNG passphrase
python3 -m vera_py passphrase

# Encrypt/decrypt browser-compatible VERA3 AES-256-GCM envelopes
python3 -m vera_py encrypt "my secret note"
python3 -m vera_py decrypt "VERA3:600000:..."

# Run the hardened local HTTP API + static server (CSP Level 3 headers, 64 KB body cap)
python3 -m vera_py serve --port 8000

# Run the full Python test suite
python3 -m unittest discover -s tests -v
```

### API Endpoints (`vera_py/server.py`)
- `GET /api/health`
- `POST /api/shield/scan` · `POST /api/shield/password` · `GET /api/shield/passphrase`
- `POST /api/finance/subscriptions` · `POST /api/finance/simulate`
- `GET /api/civic/playbooks` · `POST /api/civic/progress`
- `GET /api/health/markers` · `POST /api/health/labs`
- `POST /api/utils/clean-url` · `POST /api/utils/json` · `POST /api/utils/invoice`
- `POST /api/vault/encrypt` · `POST /api/vault/decrypt`

## Static Browser Edition (Zero-Build Security)
- **CSP Level 3:** `default-src 'none'; script-src 'self'; script-src-attr 'none'; connect-src 'none'; object-src 'none'; frame-src 'none'; base-uri 'none'; form-action 'none'`
- **Subresource Integrity (SHA-384):** Pinned `integrity="sha384-..."` hashes on `styles.css` and `app.js`
- **`VERA3` Vault Encryption:** Byte-compatible between Web Crypto (browser) and `vera_py/vault.py` (`AES-256-GCM`, **600,000 PBKDF2-SHA256 iterations**, **AAD** header binding)
- **Encrypted-at-Rest Storage Lock**, anti-clickjacking frame guard, live CSP violation monitor, `MutationObserver` DOM injection sentinel, and `pagehide` passphrase clearing
- **CI Security Gate:** `.github/workflows/security.yml` validates SRI hashes, CSP rules, JS syntax, and the full Python test suite on every push
