# SecureShop Red Team penetration test report

**CET431 · Phase 2 · Status: self-test complete; formal Red Team session not yet held**

## Executive summary

An attacker-perspective self-test was run against SecureShop using the paired attack script ([attack_evidence.py](attack_evidence.py)). Its 13 attack rows all succeed against the naive build and all fail against the secure build. The test was run on the local test client against a temporary database.

No findings were raised against the secure build in this self-test. One defect was found and fixed during the work (QA-01), and it is not a security finding.

The formal Red Team exercise, in which the three Red Team members attack the Blue Team's build within a fixed window, has **not yet taken place**. Its records are in the table at the end and must be completed by the team. This report does not claim its results.

## Scope and target

- **Target:** SecureShop, secure build (default) and naive build (`NAIVE=1`) for comparison.
- **Environment:** local Flask test client, temporary SQLite database. No external host was contacted.
- **Authorization:** course environment, own team's application.
- **Tools:** Python 3, Flask test client, `threading` for concurrency, `attack_evidence.py`.

## Self-test results (secure build)

| Ref | Attack | Result | Evidence |
|---|---|---|---|
| S01 | Inspect stored password format | Argon2id, not MD5 | [attack_secure.json](evidence/attack_secure.json) |
| S03 | 25 wrong OTP guesses | Locked after 5 failures | same |
| S05 | Logged-in session disables MFA without password or code | MFA stays enabled | same |
| S09 | Negative quantity at checkout | Rejected; credit unchanged | same |
| S10 | Cancel after shipped | Rejected; status stays `shipped` | same |
| S11 | SQL injection in search | No products returned for injection | same |
| S12 | Stored XSS in display name | Escaped | same |
| S13 | Cart change without CSRF token | HTTP 400; cart unchanged | same |
| S14 | Ordinary user opens `/admin` | HTTP 403 | same |
| S15 | Read another user's order by ID | HTTP 404 | same |
| S16 | Double cancel, sequential and concurrent | One refund only | same |
| S17 | Mass assignment of `role` and `credit` | Ignored; role and credit unchanged | same |
| S18 | Open redirect via `next` | Redirects to `/` | same |
| S19 | Headers and 404 page | Headers set; no internals in 404 | same |

## Findings

### QA-01 · Newsletter coupon missing from development delivery · Closed

- **Classification:** functional defect. Security severity: none.
- **Observed:** a new newsletter signup issued a coupon in the database, but the development mailer did not print it, so the coupon could not be used through the documented channel.
- **Correction:** the newsletter handler in `app.py` prints the generated coupon to the development console for a new subscription. Keep that console private.
- **Retest:** demo checks D05 and D06 pass (coupon retrieved, discounted checkout, coupon consumed).

### Security findings against the secure build

None raised by the self-test. The naive-build results above show what each attack does when the defense is absent.

## Formal Red Team session (to be completed by the team)

The fields below are required by the course. They are blank because the session has not been held, and must not be filled in from the self-test.

| Field | Value |
|---|---|
| Tester(s) | _to be completed: names of the 3 Red Team members_ |
| Date | _to be completed_ |
| Start and end time | _to be completed_ |
| Target and build | _to be completed: SecureShop build identifier (git commit) that the Blue Team delivered_ |
| Environment | _to be completed: authorized course environment_ |
| Tools used | _to be completed: tools actually used_ |
| Findings | _to be completed: one row per finding_ |
| Severity and rationale | _to be completed_ |
| Evidence | _to be completed: sanitized requests and responses, screenshots_ |
| Blue Team remediation | _to be completed_ |
| Retest results | _to be completed_ |

If the session finds no vulnerabilities, record that plainly along with the scope and limits of the test: the attacks tried, the attacks not tried, and the time window.

## Demo and discussion

Show the paired results from [ATTACK_EVIDENCE_REPORT.md](ATTACK_EVIDENCE_REPORT.md): run the naive build and then the secure build against the same script. Explain that the double-refund check measures the refund amount, not just the request outcome.
