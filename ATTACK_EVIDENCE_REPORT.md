# SecureShop attack evidence report

**Status — Partial.** Ten defensive checks passed. No paired attack result has been verified for this report. The [coverage matrix](SECURITY_MATRIX.md) identifies the scope of each observation. The Phase 1 report describes expected results, which require supporting records before they can count as observed results.

## Method and provenance

The Flask test client ran in secure mode against a new temporary SQLite database. The [run record](DEMO_RESULTS.txt) identifies the local time, base revision, Python version and exact working files by SHA-256. The working files include changes beyond that revision. From the repository root in PowerShell, run `.\.venv\Scripts\python.exe check_demo.py` with the project dependencies installed. Compare the output with the saved record. Assertions stop execution on failure.

| ID | Observation | Boundary of the evidence |
|---|---|---|
| D01 | Homepage returned nosniff, DENY, no-store, same-origin referrer policy and a frame-ancestors restriction. Cookie included HttpOnly and SameSite=Lax. | Local HTTP response only. Browser enforcement and TLS were outside scope. |
| D02 | A new customer confirmed the account, cleared the confirmation token, logged in and generated a login event. Stored password had the Argon2id prefix. | No lockout, step-up or alert behavior measured. |
| D03 | The profile displayed an encoded ampersand. Role and balance remained unchanged. | One ordinary profile update. |
| D04 | Catalogue and detail showed Laptop Stand. Cart quantities followed 1, 2, 0 and 1. | Normal cart operations. |
| D05 | The development console supplied the new subscriber's coupon. | Local development delivery only. |
| D06 | A 10% discount reduced 2,500 minor units to 2,250. The debit matched, remaining coupon uses reached zero and the customer's paid order appeared in history. | One customer and one sequential checkout. |
| D07 | Logout removed uid from the test client's session. | Current session only. |
| D08 | A signed-in administrator created a product and coupon visible on the dashboard. | Authorized operations only. |
| D09 | Admin removed a disposable user from the dashboard and database. | Synthetic user without orders. |
| D10 | HOTP counters 0 and 1 and the SHA-1 TOTP reference at 59 seconds matched. | Reference vectors only. |

## Evidence outstanding

For each applicable feature under S01–S19, retain the original course-lab records linking the naive and secure observations to the same requirement. Record the build, time, expected outcome, actual outcome and artifact reference for each side. Mark unobserved or inconclusive cases explicitly. Remove session values, passwords, codes and personal data from shared copies. Link confirmed deviations to the [Red Team report](RED_TEAM_REPORT.md).

The presence of a control or a build switch does not establish that both outcomes were demonstrated. No attack success rate or overall security rating can be calculated from this run.

## Installation and layout observations

A fresh Python 3.14 virtual environment installed requirements.txt and passed D01 through D10 using the working copy. The database was temporary. This does not verify a separate Git clone.

Edge rendered the [desktop catalogue](catalogue-1366.png) at 1366 by 900. A [390 by 844 layout fixture](catalogue-390.png) used the rendered storefront HTML and local assets. Both the document width and scroll width measured 390 CSS pixels. The navigation wraps and decorative copy overlaps the monitor illustration. This covers the catalogue only, without touch interaction or other devices.
