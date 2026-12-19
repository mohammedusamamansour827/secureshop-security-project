"""Naive-build evidence (attacks WORK): python test_naive.py  - local use only"""
import os, re, sqlite3, tempfile, base64, time
os.environ["DB"] = tempfile.mktemp(suffix=".db"); os.environ["NAIVE"] = "1"
import app as a
a.init_db()
def q(sql, *p):
    c = sqlite3.connect(a.DB); r = c.execute(sql, p).fetchall(); c.commit(); c.close(); return r
def tok(c): return re.search(r'name=csrf value="([^"]+)"', c.get("/").get_data(as_text=True)).group(1)
def post(c, path, **d): return c.post(path, data={**d, "csrf": tok(c)})
def mk(e, role="user"): q("INSERT INTO users(email,pw,name,role,confirmed) VALUES(?,?,?,?,1)", e, a.hash_pw("Passw0rd!Test"), e, role)
def cl(e): c = a.app.test_client(); post(c, "/login", email=e, password="Passw0rd!Test"); return c
credit = lambda e: q("SELECT credit FROM users WHERE email=?", e)[0][0]
def vuln(n, c): print("VULNERABLE" if c else "not exploitable", "-", n)
mk("v@x.test"); mk("adm@x.test", "admin"); c, ca = cl("v@x.test"), cl("adm@x.test")
vuln("Passwords stored as unsalted MD5", len(q("SELECT pw FROM users WHERE email='v@x.test'")[0][0]) == 32)
post(c, "/cart/set", pid=1, qty=-5); post(c, "/checkout"); vuln("Negative quantity increases store credit (10000 -> %d)" % credit("v@x.test"), credit("v@x.test") > 10000)
mk("w@x.test"); cw = cl("w@x.test"); post(cw, "/cart/set", pid=1, qty=1); post(cw, "/checkout")
oid = q("SELECT MAX(id) FROM orders")[0][0]; post(cw, f"/order/{oid}/cancel"); post(cw, f"/order/{oid}/cancel")
vuln("Cancelling twice refunds twice (credit %d)" % credit("w@x.test"), credit("w@x.test") > 10000)
mk("y@x.test"); cy = cl("y@x.test"); post(cy, "/cart/set", pid=1, qty=1); post(cy, "/checkout")
oid = q("SELECT MAX(id) FROM orders")[0][0]; post(ca, f"/admin/order/{oid}/status", status="shipped"); post(cy, f"/order/{oid}/cancel")
vuln("Order cancelled and refunded after it shipped", q("SELECT status FROM orders WHERE id=?", oid)[0][0] == "cancelled")
mk("m@x.test"); ms = base64.b32encode(b"0123456789abcdefghij").decode(); q("UPDATE users SET totp_secret=?, mfa_enabled=1 WHERE email='m@x.test'", ms)
cm = a.app.test_client(); post(cm, "/login", email="m@x.test", password="Passw0rd!Test")
for _ in range(25): post(cm, "/verify", code="000000")
vuln("25 wrong OTP guesses allowed, no lockout (6-digit code brute-forceable)", q("SELECT otp_locked FROM users WHERE email='m@x.test'")[0][0] == 0 and "/verify" in cm.get("/verify").request.path)
post(cm, "/verify", code=a.hotp(base64.b32decode(ms), a.totp_step())); post(cm, "/mfa/disable")
vuln("MFA disabled with no password and no code", q("SELECT mfa_enabled FROM users WHERE email='m@x.test'")[0][0] == 0)
