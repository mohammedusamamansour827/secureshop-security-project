# SecureShop (CET431 Software Security, Fall 2026)
## Setup
For a fresh Windows PowerShell environment with Python installed, use the following commands from the repository root.
```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe check_demo.py
.\.venv\Scripts\python.exe app.py
```
Open http://127.0.0.1:5000 locally. The checks use temporary data. Run the server from a clean copy without an existing shop.db for seeded test accounts. Preserve existing databases.

See the [security design report](SECURITY_DESIGN.pdf).
## Test accounts
- User: user@secureshop.test / Passw0rd!Test
- Admin: admin@secureshop.test / Adm1n!Passw0rd  (change before any shared deployment)
New-account confirmation links and newsletter coupons are printed to the server console (dev mailer).
## Architecture (one page)
Flask + SQLite, server-rendered Jinja templates (`templates_data.py`). `app.py` sections: security helpers (CSRF, headers, auth decorators, validators) -> auth -> catalogue -> cart (session) -> coupons/newsletter -> checkout (single DB transaction) -> account -> admin. Prices/roles/ownership are always decided server-side.
## Team workflow
Split by area so every member has commits and their own part to explain: auth/session, catalogue/cart, checkout/coupons, admin/access control, reports/matrix, red-team tests. Cite any external source in code comments.
## Reports
See the [coverage matrix](SECURITY_MATRIX.md), [attack evidence report](ATTACK_EVIDENCE_REPORT.md) and [preliminary Red Team report](RED_TEAM_REPORT.md). The timed exercise and paired lab evidence remain outstanding.

## Local Phase 2 demo checks
With project dependencies installed, run `python check_demo.py` from the repository root. It uses a disposable database. Compare the ten checks with the [recorded results](DEMO_RESULTS.txt). These checks cover normal application behavior.

## Paired attack evidence (naive vs secure)
    $env:NAIVE="1"; .\.venv\Scripts\python.exe attack_evidence.py; Remove-Item Env:NAIVE   # naive build: attacks succeed
    .\.venv\Scripts\python.exe attack_evidence.py                                            # secure build: attacks fail
Each run writes its JSON record to `evidence/`. See the [evidence report](ATTACK_EVIDENCE_REPORT.md). Local test client only; never run with `NAIVE=1` on a real deployment.

## Phase 1 tests
    python test_phase1.py   # 38 checks: Argon2id, HOTP/TOTP, MFA, location, 2FA logic, business rules, workflow, anomaly detection
    python test_naive.py    # naive build: shows each attack working (VULNERABLE)
One-time codes (email confirm, new-location HOTP) print in the server console. MFA: Account -> Enable (TOTP), add the key to Google Authenticator/Authy.
