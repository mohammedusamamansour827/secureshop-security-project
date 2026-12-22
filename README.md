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
Without SMTP credentials, account-confirmation links and new-location codes are printed to the server console for local development. Newsletter coupons are not emailed.
### Gmail SMTP (optional)
Use a Gmail account with 2-Step Verification enabled, then create a Google App Password. Do not use your normal Gmail password or commit SMTP credentials.

In PowerShell, set the values for the current terminal session before starting the app:

    $env:SMTP_USERNAME = "your-sender@gmail.com"
    $env:SMTP_APP_PASSWORD = [System.Net.NetworkCredential]::new("", (Read-Host "Gmail App Password" -AsSecureString)).Password
    $env:SMTP_HOST = "smtp.gmail.com"
    $env:SMTP_PORT = "587"
    $env:APP_BASE_URL = "http://127.0.0.1:5000"
    .\.venv\Scripts\python.exe app.py

`MAIL_FROM` is optional and defaults to `SMTP_USERNAME`. Set `APP_BASE_URL` to the public HTTPS origin when deployed; a localhost confirmation link works only on the machine running the app. SMTP sending uses STARTTLS. If email delivery fails, the app logs the failure and shows a retry message; failed account registration is removed so the address can be registered again. The development console fallback is only for when both SMTP credential variables are unset.
## Architecture (one page)
Flask + SQLite, server-rendered Jinja templates (`templates_data.py`). `app.py` sections: security helpers (CSRF, headers, auth decorators, validators) -> auth -> catalogue -> cart (session) -> coupons/newsletter -> checkout (single DB transaction) -> account -> admin. Prices/roles/ownership are always decided server-side.
## Team workflow
Split by area so every member has commits and their own part to explain: auth/session, catalogue/cart, checkout/coupons, admin/access control, reports/matrix, red-team tests. Cite any external source in code comments.
## Reports
Fill `SECURITY_MATRIX.md`; write the Design, Evidence and Pen-test reports from it.

## Phase 1 tests
    python test_phase1.py   # 38 checks: Argon2id, HOTP/TOTP, MFA, location, 2FA logic, business rules, workflow, anomaly detection
    python test_naive.py    # naive build: shows each attack working (VULNERABLE)
    python test_email.py    # SMTP integration paths with mocked SMTP; no real email is sent
MFA: Account -> Enable (TOTP), add the key to Google Authenticator/Authy.
