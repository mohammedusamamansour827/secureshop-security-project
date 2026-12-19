"""Phase 1 evidence (secure build): python test_phase1.py"""
import os, re, sqlite3, tempfile, base64, time
os.environ["DB"] = tempfile.mktemp(suffix=".db"); os.environ.pop("NAIVE", None)
import app as a
a.init_db(); ok = []
def check(n, c): ok.append(bool(c)); print("PASS" if c else "FAIL", "-", n)
def q(sql, *p):
    c = sqlite3.connect(a.DB); r = c.execute(sql, p).fetchall(); c.commit(); c.close(); return r
def tok(c): return re.search(r'name=csrf value="([^"]+)"', c.get("/").get_data(as_text=True)).group(1)
def login(c, pw="Passw0rd!Test", email="user@secureshop.test", ip="127.0.0.1"):
    return c.post("/login", data={"email": email, "password": pw, "csrf": tok(c)}, environ_overrides={"REMOTE_ADDR": ip})
def post(c, path, **d): return c.post(path, data={**d, "csrf": tok(c)})
def out(c): return post(c, "/logout")
loc = lambda r: r.headers.get("Location", "")
def mkuser(e, role="user"): q("INSERT INTO users(email,pw,name,role,confirmed) VALUES(?,?,?,?,1)", e, a.hash_pw("Passw0rd!Test"), e, role)
def credit(e): return q("SELECT credit FROM users WHERE email=?", e)[0][0]
def norders(e): return q("SELECT COUNT(*) FROM orders WHERE user_id=(SELECT id FROM users WHERE email=?)", e)[0][0]
def lastorder(e): return q("SELECT id,status FROM orders WHERE user_id=(SELECT id FROM users WHERE email=?) ORDER BY id DESC LIMIT 1", e)[0]
def events(kind): return q("SELECT COUNT(*) FROM events WHERE kind=?", kind)[0][0]
def buy(c, pid, qty=1, coupon=""): post(c, "/cart/set", pid=pid, qty=qty); return post(c, "/checkout", coupon=coupon)
IP2 = "203.0.113.9"

print("== Passwords / HOTP / TOTP ==")
k = b"12345678901234567890"
check("HOTP matches RFC 4226 vectors", a.hotp(k, 0) == "755224" and a.hotp(k, 1) == "287082")
check("TOTP (RFC 6238, T=59, 8 digits) vector", a.hotp(k, 59 // 30, 8) == "94287082")
h = q("SELECT pw FROM users WHERE email='user@secureshop.test'")[0][0]
check("Passwords stored as salted Argon2id", h.startswith("$argon2id$") and a.check_pw(h, "Passw0rd!Test") and not a.check_pw(h, "wrong"))
check("Same password hashes differently (random salt)", a.hash_pw("same-pass-123") != a.hash_pw("same-pass-123"))

print("== Location-based auth, MFA ==")
c = a.app.test_client()
check("First login records location, no step-up", "/verify" not in loc(login(c))); out(c)
check("New location triggers step-up (HOTP)", "/verify" in loc(login(c, ip=IP2))); c.get("/verify")
check("Wrong HOTP code rejected", "Invalid code" in post(c, "/verify", code="000000").get_data(as_text=True))
key, cnt = q("SELECT hotp_key,hotp_counter FROM users WHERE email='user@secureshop.test'")[0]
r = post(c, "/verify", code=a.hotp(bytes.fromhex(key), cnt)); check("Correct HOTP code completes login", r.status_code == 302 and c.get("/account").status_code == 200)
check("HOTP counter advanced (code is single-use)", q("SELECT hotp_counter FROM users WHERE email='user@secureshop.test'")[0][0] == cnt + 1)
c.get("/mfa/setup")
with c.session_transaction() as s: sec = s["mfa_pending"]
post(c, "/mfa/setup", code="123456"); check("MFA enrolment rejects wrong code", q("SELECT mfa_enabled FROM users WHERE email='user@secureshop.test'")[0][0] == 0)
post(c, "/mfa/setup", code=a.hotp(base64.b32decode(sec), a.totp_step()))
check("MFA enrolment with valid TOTP", q("SELECT mfa_enabled FROM users WHERE email='user@secureshop.test'")[0][0] == 1); out(c)
check("Password alone no longer logs in (MFA required)", "/verify" in loc(login(c, ip=IP2)) and c.get("/account").status_code == 302)
check("Wrong TOTP rejected", "Invalid code" in post(c, "/verify", code="000000").get_data(as_text=True))
code = a.hotp(base64.b32decode(sec), a.totp_step() + 1)
check("Valid TOTP (clock-drift window) accepted", post(c, "/verify", code=code).status_code == 302 and c.get("/account").status_code == 200); out(c)
login(c, ip=IP2); check("TOTP replay rejected", "Invalid code" in post(c, "/verify", code=code).get_data(as_text=True))

print("== 2FA broken logic ==")
c5 = a.app.test_client(); login(c5, ip=IP2)
for _ in range(5): post(c5, "/verify", code="000000")
check("5 wrong OTPs lock verification server-side", q("SELECT otp_locked FROM users WHERE email='user@secureshop.test'")[0][0] > time.time())
c6 = a.app.test_client(); login(c6, ip=IP2)
check("New session cannot bypass the OTP lock", "/login" in loc(c6.get("/verify")) and c6.get("/account").status_code == 302)
mkuser("mfauser@secureshop.test"); ms = base64.b32encode(b"0123456789abcdefghij").decode()
q("UPDATE users SET totp_secret=?, mfa_enabled=1 WHERE email='mfauser@secureshop.test'", ms)
cm = a.app.test_client(); login(cm, email="mfauser@secureshop.test")
post(cm, "/verify", code=a.hotp(base64.b32decode(ms), a.totp_step() - 1)); check("MFA user logged in after TOTP", cm.get("/account").status_code == 200)
post(cm, "/mfa/disable", password="wrong-password", code=a.hotp(base64.b32decode(ms), a.totp_step()))
check("Disabling MFA with valid TOTP but wrong password rejected", q("SELECT mfa_enabled FROM users WHERE email='mfauser@secureshop.test'")[0][0] == 1)
post(cm, "/mfa/disable", password="Passw0rd!Test", code=a.hotp(base64.b32decode(ms), a.totp_step()))
check("Disabling MFA needs password AND TOTP (both given)", q("SELECT mfa_enabled FROM users WHERE email='mfauser@secureshop.test'")[0][0] == 0)

print("== Business rules ==")
mkuser("buyer@secureshop.test"); cb = a.app.test_client(); login(cb, email="buyer@secureshop.test")
post(cb, "/cart/set", pid=1, qty=11); post(cb, "/cart/set", pid=1, qty=-5)
with cb.session_transaction() as s: check("Quantity > 10 and negative quantity rejected", not s.get("cart"))
buy(cb, 2, 1, "WELCOME10"); check("Coupon minimum order value enforced", norders("buyer@secureshop.test") == 0)
post(cb, "/newsletter", email="other@example.com"); oc = q("SELECT code FROM coupons WHERE owner='other@example.com'")[0][0]
buy(cb, 1, 1, oc); check("Another subscriber's coupon cannot be used", norders("buyer@secureshop.test") == 0)
buy(cb, 1, 1, "WELCOME10"); check("Valid coupon applies correctly (EGP 27.00, credit deducted)", norders("buyer@secureshop.test") == 1 and credit("buyer@secureshop.test") == 7300)
buy(cb, 1, 1, "WELCOME10"); check("Same coupon cannot be reused by the same user", norders("buyer@secureshop.test") == 1)

print("== Workflow validation ==")
mkuser("flow@secureshop.test"); mkuser("admin2@secureshop.test", "admin")
cf, ca = a.app.test_client(), a.app.test_client(); login(cf, email="flow@secureshop.test"); login(ca, email="admin2@secureshop.test")
post(cf, "/checkout"); check("Checkout with empty cart rejected", norders("flow@secureshop.test") == 0)
buy(cf, 1); oid, st = lastorder("flow@secureshop.test"); check("Order created in 'paid' state, credit deducted", st == "paid" and credit("flow@secureshop.test") == 7500)
post(cf, f"/order/{oid}/cancel"); check("Cancel from 'paid' refunds once", credit("flow@secureshop.test") == 10000 and lastorder("flow@secureshop.test")[1] == "cancelled")
post(cf, f"/order/{oid}/cancel"); check("Second cancel does not refund again", credit("flow@secureshop.test") == 10000)
buy(cf, 1); oid2 = lastorder("flow@secureshop.test")[0]; post(ca, f"/admin/order/{oid2}/status", status="shipped")
post(cf, f"/order/{oid2}/cancel"); check("Cancel after 'shipped' rejected (no refund)", lastorder("flow@secureshop.test")[1] == "shipped" and credit("flow@secureshop.test") == 7500)
buy(cf, 2); oid3 = lastorder("flow@secureshop.test")[0]; post(ca, f"/admin/order/{oid3}/status", status="delivered")
check("Admin cannot skip workflow steps (paid -> delivered)", lastorder("flow@secureshop.test")[1] == "paid")
check("Other users cannot open someone else's order", cb.get(f"/order/{oid2}").status_code == 404)

print("== Anomaly behaviour detection ==")
mkuser("speedy@secureshop.test"); cs = a.app.test_client(); login(cs, email="speedy@secureshop.test")
for _ in range(4): buy(cs, 2)
check("Order velocity limit (4th order in a minute blocked)", norders("speedy@secureshop.test") == 3 and events("anomaly_velocity") >= 1)
mkuser("guesser@secureshop.test"); cg = a.app.test_client(); login(cg, email="guesser@secureshop.test")
for i in range(5): buy(cg, 1, 1, f"BAD{i}CODE")
buy(cg, 1, 1, "WELCOME10"); check("Coupon guessing blocked after 5 bad codes (even a valid one)", norders("guesser@secureshop.test") == 0 and events("anomaly_coupon_guessing") >= 1)
ci = a.app.test_client(); login(ci, ip="127.0.0.1")
check("Impossible travel (two locations < 10 min) forces extra step + alert", events("anomaly_impossible_travel") >= 1)
cx = a.app.test_client()
for i in range(10): login(cx, email=f"nobody{i}@example.com", pw="Wrong-pass-1", ip="198.51.100.7")
check("Credential stuffing: IP blocked after 10 failures (HTTP 429)", login(cx, ip="198.51.100.7").status_code == 429)
check("Admin dashboard lists anomaly alerts", "anomaly_velocity" in ca.get("/admin").get_data(as_text=True))
c2 = a.app.test_client()
for _ in range(5): login(c2, pw="bad-password-1", email="admin@secureshop.test")
login(c2, pw="Adm1n!Passw0rd", email="admin@secureshop.test")
check("Account lockout after 5 failures (even correct password)", c2.get("/admin").status_code == 302)
print(f"\n{sum(ok)}/{len(ok)} checks passed")
