# SecureShop attack evidence report

**CET431 · Phase 2 · Paired naive vs secure results**

## Summary

The same attack set was run against two builds of the same code:

- **Naive build** (`NAIVE=1`): the deliberately vulnerable paths enabled in `app.py`.
- **Secure build** (default): the defended application.

Raw records: [evidence/attack_naive.json](evidence/attack_naive.json) and [evidence/attack_secure.json](evidence/attack_secure.json).

| Topic group | Naive build | Secure build |
|---|---|---|
| Attack rows with a naive variant (S01, S03, S05, S09–S13, S15–S18; S16 has two rows) | 13 of 13 succeed | 0 of 13 succeed |
| Attack rows with no naive variant (S14 role access, S19 headers) | not varied in naive build | blocked / no difference |

Totals from the two runs: **naive, 13 of 13 attack rows succeed; secure, 0 of 13 succeed.** S14 and S19 are explained below.

## How to reproduce

From the repository root, with dependencies installed:

```powershell
$env:NAIVE="1"; .\.venv\Scripts\python.exe attack_evidence.py; Remove-Item Env:NAIVE
.\.venv\Scripts\python.exe attack_evidence.py
```

Each run uses a new temporary database, so it does not touch `shop.db`. Each run writes its JSON record to `evidence/`.

## Results

| Topic | Attack | Naive result | Secure result | Defense location |
|---|---|---|---|---|
| S01 Password storage | Inspect stored credential | Unsalted MD5 hex (32 chars) | Argon2id | `hash_pw`, `check_pw` |
| S03 TOTP | 25 wrong OTP guesses in one session | Not locked | Locked after 5 failures (server-side counter) | `verify`, `otp_locked` |
| S05 MFA | Logged-in session disables MFA with no password or code | MFA disabled | MFA stays enabled | `mfa_disable` |
| S09 Business rules | Checkout with quantity -5 | Store credit rises 10000 → 22500 | Quantity rejected, credit unchanged | `cart_set`, `checkout` |
| S10 Workflow | Cancel an order after it shipped | Status becomes `cancelled` | Status stays `shipped` | `order_cancel`, `FLOW` |
| S11 SQL injection | Search `' OR '1'='1` | 12 products returned (all) | 0 products returned | `index` (bound parameters) |
| S12 XSS | Store `<script>` in display name | Rendered unescaped | Escaped | Jinja autoescape, `account.html` |
| S13 CSRF | Cart change with no token | Cart changed (HTTP 302) | HTTP 400, cart unchanged | `csrf_protect` |
| S15 Order ownership | Read victim's order by ID | HTTP 200, order shown | HTTP 404 | `order` (user_id bound) |
| S16 Concurrent updates | Cancel one order twice, sequentially | Refund 5000 on a 2500 order | Refund 2500 (one refund) | `order_cancel` transaction |
| S16 Concurrent updates | Two simultaneous cancels, two threads | Refund 5000 on a 2500 order | Refund 2500 (one refund) | `order_cancel` transaction |
| S17 Mass assignment | Submit `role=admin` and `credit=999999` | role=admin, credit=999999 | role=user, credit=10000 | `account` (name only) |
| S18 Redirects | Login with `next=https://evil.example/` | Redirects to evil.example | Redirects to `/` | `safe_next` |
| S14 Role access | Ordinary user opens `/admin` | Not separately varied in naive build | HTTP 403 | `admin_required` |
| S19 Configuration | Security headers and 404 page | Same as secure | Same as naive | `headers`, `err`, `crash` |

Notes:
- **S16:** the naive double refund shows as 5000 on a 2500 order. The secure build's 2500 is one legitimate refund, so it is recorded as failed. The concurrent test uses two threads with a barrier; with SQLite and the Python GIL, the interleaving is not guaranteed, so the sequential case is the stronger evidence.
- **S14 and S19:** the naive build has no separate branch for these. The secure result is recorded because the defense is the same in both builds. Such a comparison shows no difference, which is expected: these defenses are not switched by `NAIVE`.
- **S05 and S03:** the naive MFA-disable test uses a session that is fully logged in with a valid TOTP. The earlier version of the script attempted it from a half-logged-in session, which is not a fair comparison, and was corrected.

## Changes made for the paired comparison

Two naive-only branches were added to `app.py`, following the existing `NAIVE` pattern:

- `safe_next`: when `NAIVE=1`, any destination is accepted (open redirect).
- `account`: when `NAIVE=1`, submitted `role` and `credit` fields are bound to the user row (mass assignment).

The secure path is unchanged. Phase 1 and demo checks were re-run after the change: Phase 1 38/38, demo checks D01–D10 pass.

## Not yet covered by the script

These topics are in the matrix but have no paired attack run yet:

- **S02 Authentication lifecycle, S04 HOTP expiry, S06 location, S07 pending state, S08 anomaly alerts:** the secure controls are verified by `test_phase1.py`. Naive counterparts exist only for some of them.
- **Browser-level CSRF:** the script removes the token server-side. It does not host a cross-site page, so it does not test SameSite behavior in a real browser.
- **Browser-level XSS and clickjacking:** the script checks the stored payload in the HTML response, not execution in a browser.
- **Lab tool evidence:** exercises from the course labs were not run here.

## Evidence still needed from the team

- Screenshots of the paired results (naive and secure), taken with Win + Shift + S.
- Any lab-exercise records, with the same request for both builds.
- Browser-based XSS and CSRF evidence, if the course requires it.

Link confirmed deviations to the [Red Team report](RED_TEAM_REPORT.md).
