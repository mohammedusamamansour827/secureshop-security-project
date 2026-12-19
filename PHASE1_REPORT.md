# SecureShop - Phase 1 Report (CET431 Software Security, Fall 2026)
Team: _<names, Red/Blue roles>_  |  Repo: _<link>_

## 1. Requirements and design
Small e-commerce site (Flask + SQLite): registration with email confirmation, login/logout, catalogue with search, session cart, coupons and newsletter, checkout with store credit, order history, account page, admin panel. Phase 1 scope: password storage (Argon2id), authentication, TOTP/HOTP, MFA, location-based authentication, 2FA broken logic, flawed enforcement of business rules, insufficient workflow validation, and anomaly behaviour detection. See README for architecture.

## 2. Threat model
**Assets:** user accounts and credentials; store credit (money); coupons; order state; security event log; order history and personal data; admin panel; TOTP secrets and HOTP keys; session cookies.
**Entry points:** /register, /confirm/<token>, /login, /verify (OTP input), /mfa/setup, /mfa/disable, /logout, /cart/set (qty, pid), /checkout (coupon), /order/<id>/cancel, /admin/order/<id>/status, session cookie, `next` parameter, request source IP.
**Attackers:**
| Attacker | Goal | Capability |
|---|---|---|
| Anonymous remote | Take over accounts | Password guessing, credential stuffing, user enumeration |
| Attacker with leaked password | Log in as victim | Knows correct password (phishing/breach), different location |
| Attacker with leaked DB | Recover passwords | Offline cracking (GPU) |
| Network attacker | Replay / hijack | Observes one OTP code or session |
| Malicious customer | Free goods / extra credit | Tampers with quantities, coupons, request order and timing, replays or races requests |
| Malicious insider/admin | Read secrets | Read access to the DB |

## 3. Security Coverage Matrix (Phase 1 topics)
| Topic | Attack scenario in SecureShop | Root cause | Defense implemented | Where (app.py) | Evidence |
|---|---|---|---|---|---|
| Passwords: Argon2id | Attacker dumps `users` table and cracks hashes offline | Fast/unsalted hash (naive build uses MD5) | Argon2id, t=3, m=64 MiB, p=4, random salt, auto-rehash on login | `ph`, `hash_pw`, `check_pw`, `login` | test 3-4; NAIVE=1 shows MD5 |
| Authentication | Brute force, credential stuffing, user enumeration, timing, session fixation | Unlimited attempts, distinct errors, reused session | Lockout after 5 failures (5 min), generic error, dummy hash for unknown emails, 10+ char password policy, `session.clear()` on login, HttpOnly/SameSite cookies, email confirmation | `login`, `register`, `finish_login` | test 5, 17 |
| TOTP (RFC 6238) | Guess code; replay a sniffed code | No expiry / no replay tracking | 30 s steps, +/-1 drift window, constant-time compare, last-used step stored (replay rejected), enrolment must be confirmed with a valid code | `totp_verify`, `mfa_setup` | RFC vector, tests 11-16 |
| HOTP (RFC 4226) | Reuse an emailed code; desync | Static or reusable code | Counter-based code, counter advances on success (single use), 5 tries then login restarts, 5 min expiry | `hotp`, `verify` | RFC vector, tests 6-10 |
| MFA | Attacker with the correct password logs in | Single factor | TOTP required after password; half-logged-in state kept in `session["pre"]` (no `uid` until all steps pass); disabling MFA needs a valid TOTP | `login`, `verify`, `mfa_disable` | tests 13-16 |
| Location-based auth | Stolen password used from another place | No context check | Per-user known locations; unfamiliar location triggers HOTP step-up; uses TCP peer address (X-Forwarded-For ignored so it cannot be spoofed); optional GeoIP country mode | `location`, `login` | tests 5-9 |
| Business rules | Negative/oversized quantity (credit increases), reuse or sharing of coupons, coupon below minimum order | Server trusts client values / rules not enforced | Qty 0-10 per product, max 30 items, total must be > 0, coupon bound to owner email, minimum order, one use per user, generic coupon error; price only from DB | `cart_set`, `checkout` | test 22-26; naive: negative qty |
| Workflow validation | Checkout with empty cart, cancel after shipping, cancel twice (double refund), admin skipping states | No state machine | Order states `paid -> shipped -> delivered`; cancel only from `paid`, state change + refund in one DB transaction; admin transitions validated against `FLOW`; ownership checks | `order_cancel`, `admin_order_status`, `FLOW` | tests 27-33; naive: double refund |
| 2FA broken logic | Skip the OTP step, brute-force the 6-digit code with new sessions, disable MFA after session hijack | Attempt counter in client cookie, no re-auth, partial login treated as logged in | No `uid` in session until all steps pass (`session["pre"]`, signed cookie); attempt counter and 10-min lock stored in DB; replay protection; disabling MFA needs password AND TOTP; step location fixed at password stage | `verify`, `mfa_disable`, `finish_login` | tests 16-21; naive: 25 guesses |
| Anomaly behaviour detection | Credential stuffing, OTP brute force, coupon guessing, rapid ordering, login from two places minutes apart | No monitoring or rate rules | `events` table; rules: 10 failed logins/IP/10 min -> block (429), 5 wrong OTPs -> lock, 5 bad coupons -> block, 3 orders/min -> block, impossible travel (< 10 min, different location) -> forced HOTP step; alerts shown in the admin panel | `log_event`, `recent`, `login`, `checkout` | tests 34-38 |

## 4. Evidence (attack works on naive, fails on secure)
Run `python test_phase1.py` (secure build): expect **38/38 PASS**; paste the output as evidence. Then run `python test_naive.py` (naive build, prints VULNERABLE for each attack that works: MD5, negative quantity, double refund, cancel after shipping, unlimited OTP guesses, MFA disabled without re-auth). For screenshots by hand:
- **Argon2id:** `NAIVE=1 DB=naive.db python app.py`, register a user, open `naive.db` in DB Browser: hash is 32 hex chars (MD5), crackable with hashcat `-m 0`. Secure DB: `$argon2id$v=19$m=65536,t=3,p=4$...`.
- **Authentication:** Burp Intruder / script on /login: secure build locks the account after 5 attempts.
- **TOTP/HOTP/MFA:** submit a used code again; submit wrong codes 5 times; show rejection.
- **Business rules / workflow:** `NAIVE=1`: set quantity -5 in the cart and pay: credit goes up. Cancel the same order twice: refunded twice. Secure build: rejected with an error.
- **Anomaly detection:** secure build: fail 10 logins, place 4 orders quickly, or guess coupons; then open Admin -> Anomaly alerts.
- **Location:** log in from a different network (phone hotspot) and show the step-up prompt and console code.

## 5. Limitations / Phase 2
Dev mailer prints codes to console (SMTP in Phase 2); no recovery codes yet; location uses /24 network unless GeoLite2 is configured; alerts are logged and shown to admins, but there is no email/SMS alerting; remaining course topics (SQLi, XSS, CSRF, IDOR, races) are implemented but fully documented in Phase 2.
