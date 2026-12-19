# SecureShop (CET431 Software Security, Fall 2026)
## Setup
    python3 -m venv .venv && source .venv/bin/activate
    pip install -r requirements.txt
    # If upgrading an older copy, delete shop.db first (schema changed)
    python app.py            # http://127.0.0.1:5000 (secure mode)
    NAIVE=1 DB=naive.db python app.py   # deliberately vulnerable build, localhost only, for attack evidence
## Test accounts
- User: user@secureshop.test / Passw0rd!Test
- Admin: admin@secureshop.test / Adm1n!Passw0rd  (change before any shared deployment)
New-account confirmation links and newsletter coupons are printed to the server console (dev mailer).
## Architecture (one page)
Flask + SQLite, server-rendered Jinja templates (`templates_data.py`). `app.py` sections: security helpers (CSRF, headers, auth decorators, validators) -> auth -> catalogue -> cart (session) -> coupons/newsletter -> checkout (single DB transaction) -> account -> admin. Prices/roles/ownership are always decided server-side.
## Team workflow
Split by area so every member has commits and their own part to explain: auth/session, catalogue/cart, checkout/coupons, admin/access control, reports/matrix, red-team tests. Cite any external source in code comments.
## Reports
Fill `SECURITY_MATRIX.md`; write the Design, Evidence and Pen-test reports from it.

## Phase 1 tests
    python test_phase1.py   # 38 checks: Argon2id, HOTP/TOTP, MFA, location, 2FA logic, business rules, workflow, anomaly detection
    python test_naive.py    # naive build: shows each attack working (VULNERABLE)
One-time codes (email confirm, new-location HOTP) print in the server console. MFA: Account -> Enable (TOTP), add the key to Google Authenticator/Authy.
