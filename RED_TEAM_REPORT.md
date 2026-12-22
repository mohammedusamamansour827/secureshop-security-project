# SecureShop Red Team penetration test report

**CET431 · Phase 2 · 21 December 2026 · Preliminary**

## Executive summary

The local review verified ten ordinary application behaviors. A newsletter delivery defect was corrected and the customer checkout flow passed on retest. The available evidence cannot establish whether the application resisted attacks. The fixed-window Red Team exercise remains unverified.

## Scope and responsibility

The project owner reports one Red Team member. The assignment specifies three. Approval for the alternative arrangement is undocumented here. The intended target is the team's SecureShop deployment in the authorized course environment during the agreed window. No window, participant roster, target build identifier or lab-tool exports were supplied for that exercise.

The separate local review used Python, the Flask test client and temporary SQLite data. The [run record](DEMO_RESULTS.txt) identifies the working files. The [matrix](SECURITY_MATRIX.md) maps 19 topics to the application. The [evidence report](ATTACK_EVIDENCE_REPORT.md) describes what the checks established. No external target was contacted by these checks.

## Findings and remediation

**Formal security findings — undetermined.** No timed exercise records were available for assessment. Severity counts and closure rates are therefore unavailable.

### QA-01 · Newsletter coupon missing from development delivery · Closed locally

- **Classification** — Functional defect. Security severity unassigned.
- **Observed behavior** — A normal newsletter signup issued a coupon in SQLite. The development mailer printed the recipient alone, preventing the demonstrator from obtaining the code through the documented channel.
- **Impact** — A new subscriber could not complete the advertised discount flow using the local mailer.
- **Correction** — The newsletter handler in app.py prints the generated coupon for a newly inserted subscription in the development console. Keep that console private.
- **Retest** — D05 retrieved the code from the development mailer. D06 verified the discounted charge and consumed coupon. The original failure was observed locally without an archived pre-fix log. The correction remains in the working tree.

## Formal exercise record still required

Record the agreed window, actual participants, target revision and lab tools with the original session evidence. For each finding, document the following fields. Keep inconclusive observations separate from confirmed findings.

| Record | Required information |
|---|---|
| Identity | Finding ID, matrix row, timestamp, affected feature and role |
| Observation | What was tried, sanitized request reference, expected result, observed result and supporting response |
| Impact | Affected data or operation, scope, severity and rationale |
| Blue Team review | Validation decision, owner, correction and revision |
| Closure | Retest date, build, observed result, evidence reference and remaining risk |

## Demo and discussion

Show the D05–D06 flow from subscription through order history. Explain how the test observes the debit independently of the displayed confirmation. Then show S16 in the matrix and explain why one correct transaction cannot establish behavior under concurrency. Present the timed exercise separately using its own records.
