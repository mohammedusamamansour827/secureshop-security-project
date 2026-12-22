# SecureShop security coverage matrix

Scope comes from the [Phase 1 report](PHASE1_REPORT.md) and the project's Phase 2 topic list. Lecture coverage still needs confirmation. Function names refer to app.py unless indicated. Root causes describe the risk model. They are not findings.

Evidence key:
- **Paired** = the same attack run against the naive build (attack should succeed) and the secure build (attack should fail), using [attack_evidence.py](attack_evidence.py). Records are in [evidence/](evidence/). Details in the [evidence report](ATTACK_EVIDENCE_REPORT.md).
- **D01–D10** = ordinary-use checks in [check_demo.py](check_demo.py) and [DEMO_RESULTS.txt](DEMO_RESULTS.txt).
- **Code only** = the control is identified in source, with no attack run yet.

| ID and topic | Feature and potential impact | Root cause | Defense and implementation | Current evidence |
|---|---|---|---|---|
| S01 Password storage | Registration and login credentials exposed in storage | Unsuitable password storage | Argon2id in hash_pw, check_pw and login | Paired: naive stores unsalted MD5; secure stores Argon2id |
| S02 Authentication | Unconfirmed account access or retained login | Incomplete identity or session lifecycle | register, confirm, login, finish_login and logout handle confirmation, locks and session changes | D02, D07; valid-login sanity check in both builds |
| S03 TOTP | Repeated acceptance of a previously used verification step, or unlimited guessing | Missing freshness tracking and attempt limits | totp_verify compares time steps and records use; verify locks after 5 failures | Paired: 25 guesses not locked in naive, locked in secure. Replay not yet tested |
| S04 HOTP | Obsolete location approval accepted | Stale counter or expired challenge | hotp and verify handle counter and challenge expiry | D10 reference values only; expiry not yet attacked |
| S05 MFA | Account loses second-factor protection | Unverified enrollment or removal | mfa_disable requires password and valid TOTP | Paired: naive disables MFA from a logged-in session with no password or code; secure keeps MFA enabled |
| S06 Location | Unfamiliar sign-in goes unnoticed | Missing location history | location, login and finish_login track known locations and require step-up as applicable | Code only |
| S07 Two-factor workflow | Incomplete authentication grants access | Pending and authenticated states confused | login, verify and finish_login separate pending state from uid | Code only; not yet attacked |
| S08 Anomaly detection | Suspicious login, verification, coupon or order activity goes unnoticed | No event history or thresholds | log_event, recent, login, verify, checkout and admin | D02 login event; Phase 1 tests |
| S09 Business rules | Invalid cart, discount or account balance | Client controls prices or eligibility | cart_set, cart_items, newsletter and checkout enforce quantities, pricing, coupon ownership and credit | Paired: negative quantity raises credit in naive (10000 → 22500), not in secure; D04–D06 |
| S10 Workflow | Refund or shipping inconsistent with order state | Unchecked transitions | checkout, order_cancel, FLOW and admin_order_status restrict transitions | Paired: cancel after shipped succeeds in naive, status stays `shipped` in secure |
| S11 SQL injection | Search or database operations change query meaning | Data treated as SQL syntax | Bound values in index, account, login, order, checkout and admin handlers | Paired: `' OR '1'='1` returns 12 products in naive, 0 in secure |
| S12 XSS | Profile, catalogue, search or admin text interpreted as markup | Missing output encoding | Jinja HTML escaping in templates_data.py and headers policy | Paired: `<script>` rendered unescaped in naive, escaped in secure |
| S13 CSRF | Unintended account, cart, newsletter, order or admin change | Missing request authenticity checks | csrf_token and global csrf_protect on POST forms | Paired: cart change with no token succeeds in naive, HTTP 400 in secure. Browser cross-site page not yet tested |
| S14 Role access | Unauthorized management of users, products, coupons or orders | Missing role checks | admin_required on dashboard and admin actions, login_required on private views | Secure: ordinary user gets HTTP 403 on /admin. No separate naive variant; D08–D09 for authorized admin |
| S15 Order ownership | Another customer's order viewed or changed | Missing owner scope | account, order and order_cancel bind records to user ID | Paired: naive returns another user's order (HTTP 200), secure returns 404 |
| S16 Concurrent updates | Stock, credit, coupons or refunds become inconsistent | Nonatomic updates | checkout and order_cancel use immediate transactions, admin_order_status checks previous state | Paired: naive double refund (5000 on 2500) sequential and two-thread; secure refunds once. Thread interleaving not guaranteed |
| S17 Mass assignment | Profile changes affect privileges or balance | Unrestricted field binding | account updates name only, register uses database defaults | Paired: naive accepts role=admin and credit; secure ignores both |
| S18 Redirects | Login completion sends user outside the shop | Unvalidated destination | finish_login delegates destination selection to safe_next | Paired: naive redirects to evil.example; secure redirects to `/` |
| S19 Configuration | Browser exposure or internal error disclosure | Missing response policy or diagnostic controls | headers, session configuration, err and crash | Secure: headers present, no internals on 404. Same in both builds, so no naive variant; D01 |
