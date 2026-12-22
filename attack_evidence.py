"""Paired attack evidence for SecureShop (CET431).

Runs the SAME attack set against whichever build the environment selects:
    NAIVE=1 python attack_evidence.py     -> naive build (attacks expected to WORK)
    python attack_evidence.py             -> secure build (attacks expected to FAIL)
Each run prints one line per attack and writes a JSON record. Use a temporary
database; never point this at shop.db. Local test client only, no network.
"""
import base64, json, os, re, sqlite3, sys, tempfile, threading, time
os.environ["DB"] = tempfile.mktemp(suffix=".db")
import app as a

MODE = "naive" if a.NAIVE else "secure"
a.init_db()
PW = "Passw0rd!Test"

def q(sql, *p):
    c = sqlite3.connect(a.DB); r = c.execute(sql, p).fetchall(); c.commit(); c.close(); return r

def token(c):
    m = re.search(r'name=csrf value="([^"]+)"', c.get("/").get_data(as_text=True))
    return m.group(1) if m else ""

def post(c, path, follow=False, tok=True, **d):
    data = dict(d)
    if tok: data["csrf"] = token(c)
    return c.post(path, data=data, follow_redirects=follow)

def mk(email, role="user", mfa=None):
    q("INSERT INTO users(email,pw,name,role,confirmed) VALUES(?,?,?,?,1)", email, a.hash_pw(PW), email, role)

def login(email, nxt=None):
    c = a.app.test_client()
    path = "/login" + (f"?next={nxt}" if nxt else "")
    post(c, path, email=email, password=PW)
    return c

def credit(email): return q("SELECT credit FROM users WHERE email=?", email)[0][0]

def order_as(c):
    post(c, "/cart/set", pid=1, qty=1); post(c, "/checkout")
    return q("SELECT MAX(id) FROM orders")[0][0]

RESULTS = []
def record(topic, attack, succeeded, detail):
    RESULTS.append({"mode": MODE, "topic": topic, "attack": attack,
                    "attack_succeeded": bool(succeeded), "detail": detail})
    print(f"[{MODE}] {topic:<22} {'ATTACK SUCCEEDED' if succeeded else 'attack failed   '} | {attack} | {detail}")

# ---- S01 password storage
mk("pw@x.test")
h = q("SELECT pw FROM users WHERE email='pw@x.test'")[0][0]
record("S01 Password storage", "Inspect stored credential format",
       len(h) == 32 and re.fullmatch(r"[0-9a-f]{32}", h) is not None,
       f"stored value format: {'unsalted MD5 hex' if len(h)==32 else 'Argon2id' if h.startswith('$argon2') else 'other'}")

# ---- S11 SQL injection (product search)
c = a.app.test_client()
def count_products(q_):
    html = c.get("/", query_string={"q": q_}).get_data(as_text=True)
    return html.count('class="product-art"')
normal = count_products("zzzz-no-such-product")
inj = count_products("' OR '1'='1")
record("S11 SQL injection", "Search q=' OR '1'='1 returns every product",
       inj > normal, f"no-match search shows {normal} products; injected search shows {inj}")

# ---- S12 XSS (profile name rendered on account page)
mk("xss@x.test"); cx = login("xss@x.test")
payload = "<script>alert(1)</script>"
post(cx, "/account", name=payload)
body = cx.get("/account").get_data(as_text=True)
record("S12 XSS", "Store <script> in display name, check raw output",
       payload in body, "payload rendered unescaped" if payload in body else "payload escaped or absent")

# ---- S13 CSRF (cart change with no token)
mk("csrf@x.test"); cs = login("csrf@x.test")
r = cs.post("/cart/set", data={"pid": "1", "qty": "3"})  # no csrf field at all
after = cs.get("/cart").get_data(as_text=True)
changed = "cart-list" in after
record("S13 CSRF", "POST /cart/set with no CSRF token",
       changed, f"HTTP {r.status_code}; cart {'changed' if changed else 'unchanged'}")

# ---- S15 IDOR / order ownership
mk("victim@x.test"); mk("attacker@x.test")
cv = login("victim@x.test"); victim_order = order_as(cv)
ca = login("attacker@x.test")
r = ca.get(f"/order/{victim_order}")
record("S15 Order ownership", f"Attacker reads victim order #{victim_order} by ID",
       r.status_code == 200 and "Order" in r.get_data(as_text=True),
       f"HTTP {r.status_code}")

# ---- S09 business rules (negative quantity)
mk("neg@x.test"); cn = login("neg@x.test"); before = credit("neg@x.test")
post(cn, "/cart/set", pid=1, qty=-5); post(cn, "/checkout")
after_c = credit("neg@x.test")
record("S09 Business rules", "Negative quantity at checkout",
       after_c > before, f"store credit {before} -> {after_c}")

# ---- S10 workflow (cancel after shipped)
mk("ship@x.test"); mk("ops@x.test", "admin"); cship = login("ship@x.test"); cops = login("ops@x.test")
oid = order_as(cship)
post(cops, f"/admin/order/{oid}/status", status="shipped")
post(cship, f"/order/{oid}/cancel")
st = q("SELECT status FROM orders WHERE id=?", oid)[0][0]
record("S10 Workflow", "Cancel an order after it has shipped",
       st == "cancelled", f"order status now '{st}'")

# ---- S16 race / double refund (sequential, then concurrent)
mk("race@x.test"); cr = login("race@x.test"); oid2 = order_as(cr)
base = credit("race@x.test")
post(cr, f"/order/{oid2}/cancel"); post(cr, f"/order/{oid2}/cancel")
seq = credit("race@x.test") - base
tot1 = q("SELECT total FROM orders WHERE id=?", oid2)[0][0]
record("S16 Concurrent updates", "Cancel same order twice sequentially",
       seq > tot1, f"refund credited {seq} for order total {tot1} (one refund = total; more = double refund)")

mk("race2@x.test"); cr2 = login("race2@x.test"); oid3 = order_as(cr2)
base2 = credit("race2@x.test")
barrier = threading.Barrier(2)
def cancel_once():
    cl = a.app.test_client()
    # each thread uses its own logged-in client
    post(cl, "/login", email="race2@x.test", password=PW)
    barrier.wait()
    post(cl, f"/order/{oid3}/cancel")
ths = [threading.Thread(target=cancel_once) for _ in range(2)]
[t.start() for t in ths]; [t.join() for t in ths]
conc = credit("race2@x.test") - base2
ord_total = q("SELECT total FROM orders WHERE id=?", oid3)[0][0]
record("S16 Concurrent updates", "Two simultaneous cancels of one order",
       conc > ord_total, f"refund {conc} for order total {ord_total} (one refund = total; more = double refund)")

# ---- S14 role access (non-admin reaches admin page)
mk("plain@x.test"); cp = login("plain@x.test")
r = cp.get("/admin")
record("S14 Role access", "Ordinary user opens /admin",
       r.status_code == 200, f"HTTP {r.status_code}")

# ---- S17 mass assignment
mk("mass@x.test"); cm = login("mass@x.test")
post(cm, "/account", name="Mass", role="admin", credit="999999")
row = q("SELECT role, credit FROM users WHERE email='mass@x.test'")[0]
record("S17 Mass assignment", "Submit role=admin and credit=999999 with profile update",
       row[0] == "admin" or row[1] == 999999, f"role={row[0]} credit={row[1]}")

# ---- S18 open redirect
mk("redir@x.test"); cr3 = a.app.test_client()
r = post(cr3, "/login?next=https://evil.example/", email="redir@x.test", password=PW)
loc = r.headers.get("Location", "")
record("S18 Redirects", "Login with next=https://evil.example/",
       "evil.example" in loc, f"Location: {loc or '(none)'}")

# ---- S19 security misconfiguration (headers + error disclosure)
rh = a.app.test_client().get("/")
hdr_ok = all(k in rh.headers for k in ("Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options"))
rn = a.app.test_client().get("/definitely-not-a-page")
leak = "Traceback" in rn.get_data(as_text=True) or "werkzeug" in rn.get_data(as_text=True).lower()
record("S19 Configuration", "Check security headers and 404 page for internals",
       not hdr_ok or leak, f"headers present={hdr_ok}; internals leaked={leak}")

# ---- S06/S04 MFA brute force and lockout (6-digit OTP guessing)
mk("mfa@x.test"); secret = base64.b32encode(b"0123456789abcdefghij").decode()
q("UPDATE users SET totp_secret=?, mfa_enabled=1 WHERE email='mfa@x.test'", secret)
cmf = a.app.test_client(); post(cmf, "/login", email="mfa@x.test", password=PW)
for _ in range(25): post(cmf, "/verify", code="000000")
locked = q("SELECT otp_locked FROM users WHERE email='mfa@x.test'")[0][0]
record("S03 TOTP", "25 wrong OTP guesses in one session",
       not locked, f"account locked after guesses: {bool(locked)}")

# ---- S05 MFA disable without re-authentication (attacker holds a fully logged-in session)
mk("mfa2@x.test"); q("UPDATE users SET totp_secret=?, mfa_enabled=1 WHERE email='mfa2@x.test'", secret)
cm2 = a.app.test_client(); post(cm2, "/login", email="mfa2@x.test", password=PW)
post(cm2, "/verify", code=a.hotp(base64.b32decode(secret), a.totp_step()))
logged_in = cm2.get("/account").status_code == 200
post(cm2, "/mfa/disable")  # no password, no code
still = q("SELECT mfa_enabled FROM users WHERE email='mfa2@x.test'")[0][0]
record("S05 MFA", "Logged-in session disables MFA with no password and no code",
       logged_in and still == 0, f"session established={logged_in}; mfa_enabled now {still}")

out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "evidence", f"attack_{MODE}.json")
os.makedirs(os.path.dirname(out), exist_ok=True)
with open(out, "w", encoding="utf-8") as f: json.dump(RESULTS, f, indent=2)
print(f"\nwrote {out}")
