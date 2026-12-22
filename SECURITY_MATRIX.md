# SecureShop security coverage matrix

Scope comes from the [Phase 1 report](PHASE1_REPORT.md) and the project's Phase 2 topic list. Lecture coverage still needs confirmation. Function names refer to app.py unless indicated. Root causes describe the risk model. They are not findings.

[D01–D10](DEMO_RESULTS.txt) are observations from ordinary use. “Code only” means the control was identified in source. All rows still need paired lab evidence. See the [evidence report](ATTACK_EVIDENCE_REPORT.md) for limitations.

| ID and topic | Feature and potential impact | Root cause | Defense and implementation | Current evidence |
|---|---|---|---|---|
| S01 Password storage | Registration and login credentials exposed in storage | Unsuitable password storage | Argon2id in hash_pw, check_pw and login | D02 format only |
| S02 Authentication | Unconfirmed account access or retained login | Incomplete identity or session lifecycle | register, confirm, login, finish_login and logout handle confirmation, locks and session changes | D02, D07 |
| S03 TOTP | Repeated acceptance of a previously used verification step | Missing freshness tracking | totp_verify and verify compare time steps and record use | D10 reference values only |
| S04 HOTP | Obsolete location approval accepted | Stale counter or expired challenge | hotp and verify handle counter and challenge expiry | D10 reference values only |
| S05 MFA | Account loses second-factor protection | Unverified enrollment or removal | mfa_setup verifies enrollment and mfa_disable checks password and code | Code only |
| S06 Location | Unfamiliar sign-in goes unnoticed | Missing location history | location, login and finish_login track known locations and require step-up as applicable | Code only |
| S07 Two-factor workflow | Incomplete authentication grants access | Pending and authenticated states confused | login, verify and finish_login separate pending state from uid | Code only |
| S08 Anomaly detection | Suspicious login, verification, coupon or order activity goes unnoticed | No event history or thresholds | log_event, recent, login, verify, checkout and admin | D02 login event only |
| S09 Business rules | Invalid cart, discount or account balance | Client controls prices or eligibility | cart_set, cart_items, newsletter and checkout enforce quantities, pricing, coupon ownership and credit | D04–D06 |
| S10 Workflow | Refund or shipping inconsistent with order state | Unchecked transitions | checkout, order_cancel, FLOW and admin_order_status restrict transitions | D06 paid state only |
| S11 SQL injection | Search or database operations change query meaning | Data treated as SQL syntax | Bound values in index, account, login, order, checkout and admin handlers | D04 ordinary search only |
| S12 XSS | Profile, catalogue, search or admin text interpreted as markup | Missing output encoding | Jinja HTML escaping in templates_data.py and headers policy | D03 profile text only |
| S13 CSRF | Unintended account, cart, newsletter, order or admin change | Missing request authenticity checks | csrf_token and global csrf_protect on POST forms | D02–D08 include valid form submissions only |
| S14 Role access | Unauthorized management of users, products, coupons or orders | Missing role checks | admin_required on dashboard and admin actions, login_required on private views | D08 and D09 authorized admin only |
| S15 Order ownership | Another customer's order viewed or changed | Missing owner scope | account, order and order_cancel bind records to user ID | D06 own order only |
| S16 Concurrent updates | Stock, credit, coupons or refunds become inconsistent | Nonatomic updates | checkout and order_cancel use immediate transactions, admin_order_status checks previous state | D06 single transaction only |
| S17 Mass assignment | Profile changes affect privileges or balance | Unrestricted field binding | account updates name only, register uses database defaults | D03 ordinary name change only |
| S18 Redirects | Login completion sends user outside the shop | Unvalidated destination | finish_login delegates destination selection to safe_next | Code only |
| S19 Configuration | Browser exposure or internal error disclosure | Missing response policy or diagnostic controls | headers, session configuration, err and crash | D01 homepage only |
