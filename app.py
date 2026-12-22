"""SecureShop - CET431 project. Set NAIVE=1 to enable deliberately vulnerable
code paths (search SQLi, order IDOR, unescaped name, no CSRF) for the
"attack works on naive implementation" evidence. NEVER deploy with NAIVE=1."""
import os, re, secrets, smtplib, sqlite3, ssl, time
from functools import wraps
from urllib.parse import urlparse
from email.message import EmailMessage
from flask import (Flask, g, request, session, redirect, url_for, flash, abort,
                   render_template)
from jinja2 import DictLoader, ChoiceLoader
from markupsafe import Markup

NAIVE = os.environ.get("NAIVE") == "1"
DB = os.environ.get("DB", "shop.db")
app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                  SESSION_COOKIE_SECURE=os.environ.get("HTTPS") == "1",
                  PERMANENT_SESSION_LIFETIME=1800, MAX_CONTENT_LENGTH=64 * 1024)

def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB, isolation_level=None)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys=ON")
    return g.db

@app.teardown_appcontext
def close(_):
    d = g.pop("db", None)
    if d: d.close()

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, email TEXT UNIQUE, pw TEXT, name TEXT,
 role TEXT DEFAULT 'user', confirmed INTEGER DEFAULT 0, token TEXT, credit INTEGER DEFAULT 10000,
 fails INTEGER DEFAULT 0, locked_until REAL DEFAULT 0, totp_secret TEXT, mfa_enabled INTEGER DEFAULT 0, totp_last INTEGER DEFAULT 0, hotp_key TEXT, hotp_counter INTEGER DEFAULT 0, otp_fails INTEGER DEFAULT 0, otp_locked REAL DEFAULT 0);
CREATE TABLE IF NOT EXISTS user_locations(user_id INTEGER REFERENCES users(id) ON DELETE CASCADE, loc TEXT, first_seen REAL, PRIMARY KEY(user_id, loc));
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, ts REAL, kind TEXT, uid INTEGER, ip TEXT, detail TEXT);
CREATE TABLE IF NOT EXISTS products(id INTEGER PRIMARY KEY, name TEXT, descr TEXT, price INTEGER, stock INTEGER);
CREATE TABLE IF NOT EXISTS coupons(code TEXT PRIMARY KEY, pct INTEGER, uses_left INTEGER, owner TEXT, min_total INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS used_coupons(user_id INTEGER, code TEXT, PRIMARY KEY(user_id, code));
CREATE TABLE IF NOT EXISTS newsletter(email TEXT PRIMARY KEY, code TEXT);
CREATE TABLE IF NOT EXISTS orders(id INTEGER PRIMARY KEY, user_id INTEGER, total INTEGER, created REAL, status TEXT DEFAULT 'paid');
CREATE TABLE IF NOT EXISTS order_items(order_id INTEGER, product_id INTEGER, qty INTEGER, price INTEGER);
"""

def init_db():
    c = sqlite3.connect(DB); c.executescript(SCHEMA)
    if not c.execute("SELECT 1 FROM users").fetchone():
        for e, n, r in (("user@secureshop.test", "Test User", "user"), ("admin@secureshop.test", "Admin", "admin")):
            c.execute("INSERT INTO users(email,pw,name,role,confirmed) VALUES(?,?,?,?,1)",
                      (e, hash_pw("Passw0rd!Test" if r == "user" else "Adm1n!Passw0rd"), n, r))
        c.execute("INSERT INTO coupons(code,pct,uses_left,min_total) VALUES('WELCOME10',10,1000,2000)")
    for n, d, p, s in (
        ("Laptop Stand", "Aluminium stand", 2500, 20),
        ("USB-C Cable", "1m braided", 500, 100),
        ("Mechanical Keyboard", "Brown switches", 7500, 10),
        ("Webcam", "1080p", 4000, 15),
        ("Wireless Mouse", "Comfortable wireless mouse with precise tracking", 2200, 32),
        ("USB-C Hub", "Compact 6-in-1 hub for your everyday setup", 3200, 18),
        ("Noise-Cancelling Headphones", "Comfortable over-ear headphones for focused listening", 8900, 12),
        ("Desk Mat", "Soft, durable surface for a more considered workspace", 1600, 25),
        ("Portable SSD", "Fast, pocket-sized 1TB solid-state storage", 6900, 9),
        ("Monitor Light Bar", "Space-saving adjustable light for your desk", 2800, 14),
        ("Phone Stand", "Adjustable aluminium stand for your phone", 900, 40),
        ("Wireless Keyboard", "Slim wireless keyboard for work and home", 5400, 16),
    ):
        c.execute(
            "INSERT INTO products(name,descr,price,stock) "
            "SELECT ?,?,?,? WHERE NOT EXISTS (SELECT 1 FROM products WHERE name=?)",
            (n, d, p, s, n),
        )
    c.commit(); c.close()

# ---------- security helpers ----------
def csrf_token():
    if "csrf" not in session: session["csrf"] = secrets.token_hex(16)
    return session["csrf"]

@app.before_request
def csrf_protect():
    if request.method == "POST" and not NAIVE:
        if not secrets.compare_digest(request.form.get("csrf", ""), session.get("csrf", "x")):
            abort(400, "Invalid or missing CSRF token")

@app.after_request
def headers(r):
    r.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; form-action 'self'"
    r.headers["X-Content-Type-Options"] = "nosniff"
    r.headers["X-Frame-Options"] = "DENY"
    r.headers["Referrer-Policy"] = "same-origin"
    r.headers["Cache-Control"] = "no-store"
    return r

def user():
    if "uid" not in session: return None
    if "u" not in g:
        g.u = db().execute("SELECT * FROM users WHERE id=?", (session["uid"],)).fetchone()
    return g.u

def login_required(f):
    @wraps(f)
    def w(*a, **k):
        if not user(): return redirect(url_for("login", next=request.path))
        return f(*a, **k)
    return w

def admin_required(f):
    @wraps(f)
    @login_required
    def w(*a, **k):
        if user()["role"] != "admin": abort(403)   # checked server-side on EVERY admin route
        return f(*a, **k)
    return w

def safe_next(url):  # open-redirect defence: local paths only
    if NAIVE: return url or "/"   # VULNERABLE: open redirect, any destination accepted
    p = urlparse(url or "")
    return url if url and not p.netloc and not p.scheme and url.startswith("/") and not url.startswith("//") else "/"

EMAIL = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,255}\.[^@\s]{2,}$")

class MailDeliveryError(Exception):
    pass

def public_url(path):
    base = os.environ.get("APP_BASE_URL", "http://127.0.0.1:5000").strip().rstrip("/")
    parsed = urlparse(base)
    if (parsed.scheme not in ("http", "https") or not parsed.netloc
            or parsed.username or parsed.password or parsed.query or parsed.fragment
            or parsed.path not in ("", "/")):
        raise MailDeliveryError("APP_BASE_URL must be an absolute HTTP(S) origin.")
    return base + path

def send_email(recipient, subject, body, dev_message):
    username = os.environ.get("SMTP_USERNAME", "").strip()
    password = os.environ.get("SMTP_APP_PASSWORD", "").strip().replace(" ", "")
    if not username and not password:
        print(f"[DEV MAIL] {dev_message}")
        return False
    if not username or not password:
        raise MailDeliveryError("SMTP_USERNAME and SMTP_APP_PASSWORD must both be configured.")
    try:
        port = int(os.environ.get("SMTP_PORT", "587"))
        if not 1 <= port <= 65535:
            raise ValueError
    except ValueError as ex:
        raise MailDeliveryError("SMTP_PORT must be a valid TCP port.") from ex

    message = EmailMessage()
    message["From"] = os.environ.get("MAIL_FROM", username).strip()
    message["To"] = recipient
    message["Subject"] = subject
    message.set_content(body)
    try:
        with smtplib.SMTP(os.environ.get("SMTP_HOST", "smtp.gmail.com").strip(),
                          port, timeout=10) as smtp:
            smtp.ehlo()
            smtp.starttls(context=ssl.create_default_context())
            smtp.ehlo()
            smtp.login(username, password)
            smtp.send_message(message)
    except (OSError, smtplib.SMTPException) as ex:
        raise MailDeliveryError("SMTP email delivery failed.") from ex
    return True

def confirmation_message(token):
    link = public_url(url_for("confirm", tok=token))
    return (
        "Confirm your SecureShop account\n\n"
        f"Open this link to confirm your email address: {link}\n\n"
        "If you did not create this account, you can ignore this message."
    )

def strong(pw): return len(pw) >= 10 and re.search(r"[A-Za-z]", pw) and re.search(r"\d", pw)
def pos_int(v, lo=1, hi=99):
    try: n = int(v)
    except (TypeError, ValueError): return None
    return n if lo <= n <= hi else None
def money(c): return f"EGP {c/100:.2f}"
PRODUCT_IMAGES = {
    "Laptop Stand": "laptop-stand.jpg",
    "USB-C Cable": "usb-c-cable.jpg",
    "Mechanical Keyboard": "mechanical-keyboard.jpg",
    "Webcam": "webcam.jpg",
    "Wireless Mouse": "wireless-mouse.jpg",
    "USB-C Hub": "usb-c-hub.jpg",
    "Noise-Cancelling Headphones": "headphones.jpg",
    "Desk Mat": "desk-mat.jpg",
    "Portable SSD": "portable-ssd.jpg",
    "Monitor Light Bar": "monitor-light-bar.jpg",
    "Phone Stand": "phone-stand.jpg",
    "Wireless Keyboard": "keyboard.jpg",
}

def product_image(name):
    return PRODUCT_IMAGES.get(name, "product-default.jpg")

app.jinja_env.filters["money"] = money
app.jinja_env.filters["product_image"] = product_image

# ---------- auth ----------
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        e, n, p = request.form.get("email", "").strip().lower(), request.form.get("name", "").strip()[:60], request.form.get("password", "")
        if not EMAIL.match(e) or not n or not strong(p):
            flash("Enter a valid email, name, and a password of 10+ characters with letters and digits."); return render_template("register.html")
        tok = secrets.token_urlsafe(32)
        try:
            db().execute("INSERT INTO users(email,pw,name,token) VALUES(?,?,?,?)", (e, hash_pw(p), n, tok))
        except sqlite3.IntegrityError:
            pass
        else:
            try:
                body = confirmation_message(tok)
                send_email(e, "Confirm your SecureShop account", body,
                           f"confirm link: {public_url(url_for('confirm', tok=tok))}")
            except MailDeliveryError as ex:
                db().execute("DELETE FROM users WHERE email=? AND confirmed=0 AND token=?", (e, tok))
                app.logger.error("Account confirmation email failed (%s).", type(ex).__name__)
        flash("If this address can be registered, confirmation instructions will be sent. "
              "If you do not receive them, check the address or try again later.")
        return redirect(url_for("login"))
    return render_template("register.html")

@app.route("/confirm/<tok>")
def confirm(tok):
    c = db().execute("UPDATE users SET confirmed=1, token=NULL WHERE token=? AND token IS NOT NULL", (tok,)).rowcount
    flash("Account confirmed. You can log in." if c else "Invalid or used confirmation link.")
    return redirect(url_for("login"))

@app.route("/logout", methods=["POST"])
def logout():
    session.clear(); return redirect("/")

# ---------- catalogue ----------
@app.route("/")
def index():
    q = request.args.get("q", "").strip()[:50]
    if NAIVE:   # VULNERABLE: SQL injection  e.g. q=' UNION SELECT id,email,pw,0,0 FROM users--
        rows = db().execute(f"SELECT * FROM products WHERE name LIKE '%{q}%'").fetchall()
    else:
        term = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        rows = db().execute(
            "SELECT * FROM products WHERE name LIKE ? ESCAPE '\\' OR descr LIKE ? ESCAPE '\\'",
            (term, term),
        ).fetchall()
    return render_template("index.html", products=rows, q=q)

@app.route("/product/<int:pid>")
def product(pid):
    p = db().execute("SELECT * FROM products WHERE id=?", (pid,)).fetchone() or abort(404)
    return render_template("product.html", p=p)

# ---------- cart ----------
@app.route("/cart")
def cart():
    items, total = cart_items()
    return render_template("cart.html", items=items, total=total)

def cart_items():
    items, total = [], 0
    for pid, q in session.get("cart", {}).items():
        p = db().execute("SELECT * FROM products WHERE id=?", (int(pid),)).fetchone()
        if p: items.append((p, q)); total += p["price"] * q    # price ALWAYS from DB, never from client
    return items, total

@app.route("/cart/set", methods=["POST"])
def cart_set():
    pid = pos_int(request.form.get("pid"), 1, 10**9)
    q = naive_qty() if NAIVE else pos_int(request.form.get("qty"), 0, MAX_QTY)   # business rule: 0..10 per product
    p = pid and db().execute("SELECT stock FROM products WHERE id=?", (pid,)).fetchone()
    if not p or q is None: flash(f"Invalid product or quantity (0-{MAX_QTY})."); return redirect(url_for("cart"))
    c = dict(session.get("cart", {}))
    if q == 0: c.pop(str(pid), None)
    else: c[str(pid)] = min(q, p["stock"])
    if not NAIVE and sum(c.values()) > MAX_ITEMS:                      # business rule: max items per cart
        flash(f"A cart can hold at most {MAX_ITEMS} items."); return redirect(url_for("cart"))
    session["cart"] = c
    return redirect(url_for("cart"))

# ---------- coupons / newsletter ----------
@app.route("/newsletter", methods=["POST"])
def newsletter():
    e = request.form.get("email", "").strip().lower()
    if EMAIL.match(e):
        code = "NL" + secrets.token_hex(4).upper()
        c = db().execute("INSERT OR IGNORE INTO newsletter VALUES(?,?)", (e, code)).rowcount
        if c: db().execute("INSERT INTO coupons(code,pct,uses_left,owner,min_total) VALUES(?,?,1,?,1000)", (code, 10, e))   # bound to the subscriber's email   # one coupon per email
        if c:
            print(f"[DEV MAIL] newsletter coupon for {e}: {code}")
    flash("Thanks! If this address is new, a coupon was emailed. (Dev: see console.)")
    return redirect("/")

# ---------- checkout ----------
@app.route("/checkout", methods=["POST"])
@login_required
def checkout():
    code, u = request.form.get("coupon", "").strip().upper()[:32], user()
    if recent("order", 60, uid=u["id"]) >= 3:                           # anomaly: order velocity
        log_event("anomaly_velocity", u["id"]); flash("Too many orders in a short time. Please wait a minute."); return redirect(url_for("cart"))
    if code and recent("bad_coupon", 600, uid=u["id"]) >= 5:           # anomaly: coupon guessing
        log_event("anomaly_coupon_guessing", u["id"]); flash("Too many invalid coupon attempts. Try again later."); return redirect(url_for("cart"))
    d = db(); d.execute("BEGIN IMMEDIATE")          # serialises concurrent checkouts: no race conditions / double spend
    try:
        items, total = cart_items()
        if not items: raise ValueError("Your cart is empty.")
        if not NAIVE and sum(q for _, q in items) > MAX_ITEMS: raise ValueError("Too many items in one order.")
        for p, q in items:
            if d.execute("UPDATE products SET stock=stock-? WHERE id=? AND stock>=?", (q, p["id"], q)).rowcount != 1:
                raise ValueError(f"Not enough stock for {p['name']}.")
        if code:
            cp = d.execute("SELECT * FROM coupons WHERE code=?", (code,)).fetchone()
            # business rules: exists, not exhausted, bound to its owner, minimum order value (one generic message: no oracle)
            if not cp or cp["uses_left"] < 1 or (not NAIVE and ((cp["owner"] and cp["owner"] != u["email"]) or total < cp["min_total"])):
                raise ValueError(COUPON_ERR)
            try: d.execute("INSERT INTO used_coupons VALUES(?,?)", (u["id"], code))
            except sqlite3.IntegrityError: raise ValueError("You already used this coupon.")
            d.execute("UPDATE coupons SET uses_left=uses_left-1 WHERE code=?", (code,))
            total = total * (100 - cp["pct"]) // 100
        if not NAIVE and total <= 0: raise ValueError("Invalid order total.")   # negative/zero totals never reach payment
        if d.execute("UPDATE users SET credit=credit-? WHERE id=? AND credit>=?", (total, u["id"], total)).rowcount != 1:
            raise ValueError("Insufficient store credit.")
        oid = d.execute("INSERT INTO orders(user_id,total,created,status) VALUES(?,?,?,'paid')", (u["id"], total, time.time())).lastrowid
        for p, q in items: d.execute("INSERT INTO order_items VALUES(?,?,?,?)", (oid, p["id"], q, p["price"]))
        d.execute("COMMIT"); session["cart"] = {}; log_event("order", u["id"], str(total))
        return redirect(url_for("order", oid=oid))
    except ValueError as ex:
        d.execute("ROLLBACK")
        if str(ex) == COUPON_ERR: log_event("bad_coupon", u["id"])
        flash(str(ex)); return redirect(url_for("cart"))

@app.route("/order/<int:oid>")
@login_required
def order(oid):
    if NAIVE: o = db().execute("SELECT * FROM orders WHERE id=?", (oid,)).fetchone()   # VULNERABLE: IDOR
    else: o = db().execute("SELECT * FROM orders WHERE id=? AND user_id=?", (oid, user()["id"])).fetchone()
    if not o: abort(404)                              # 404 (not 403) so IDs can't be probed
    it = db().execute("SELECT p.name,i.qty,i.price FROM order_items i JOIN products p ON p.id=i.product_id WHERE order_id=?", (oid,)).fetchall()
    return render_template("order.html", o=o, items=it)

@app.route("/account", methods=["GET", "POST"])
@login_required
def account():
    if request.method == "POST":
        n = request.form.get("name", "").strip()[:60]
        if not n: flash("Name required.")
        else:   # mass-assignment defence: ONLY the name field is updatable; role/credit never read from the form
            db().execute("UPDATE users SET name=? WHERE id=?", (n, user()["id"])); flash("Profile updated."); g.pop("u", None)
            if NAIVE:   # VULNERABLE: mass assignment, submitted role/credit fields bound to the user row
                for f in ("role", "credit"):
                    if f in request.form: db().execute(f"UPDATE users SET {f}=? WHERE id=?", (request.form[f], user()["id"]))
        return redirect(url_for("account"))
    orders = db().execute("SELECT * FROM orders WHERE user_id=? ORDER BY id DESC", (user()["id"],)).fetchall()
    return render_template("account.html", orders=orders, naive=NAIVE, safe_name=Markup(user()["name"]))

# ---------- admin ----------
@app.route("/admin")
@admin_required
def admin():
    d = db()
    return render_template("admin.html", users=d.execute("SELECT id,email,role,confirmed FROM users").fetchall(),
                           products=d.execute("SELECT * FROM products").fetchall(), coupons=d.execute("SELECT * FROM coupons").fetchall(),
                           orders=d.execute("SELECT id,user_id,total,status FROM orders ORDER BY id DESC LIMIT 50").fetchall(),
                           events=d.execute("SELECT * FROM events WHERE kind LIKE 'anomaly%' ORDER BY id DESC LIMIT 20").fetchall())

@app.route("/admin/product", methods=["POST"])
@admin_required
def admin_product():
    n, pr, st = request.form.get("name", "").strip()[:80], pos_int(request.form.get("price"), 1, 10**8), pos_int(request.form.get("stock"), 0, 10**6)
    if not n or pr is None or st is None: flash("Invalid product data.")
    else: db().execute("INSERT INTO products(name,descr,price,stock) VALUES(?,?,?,?)", (n, request.form.get("descr", "")[:500], pr, st))
    return redirect(url_for("admin"))

@app.route("/admin/coupon", methods=["POST"])
@admin_required
def admin_coupon():
    c, pct, u = request.form.get("code", "").strip().upper()[:32], pos_int(request.form.get("pct"), 1, 90), pos_int(request.form.get("uses"), 1, 10**6)
    if not re.fullmatch(r"[A-Z0-9]{3,32}", c) or pct is None or u is None: flash("Invalid coupon.")
    else: db().execute("INSERT OR REPLACE INTO coupons(code,pct,uses_left) VALUES(?,?,?)", (c, pct, u))
    return redirect(url_for("admin"))

@app.route("/admin/user/<int:uid>/delete", methods=["POST"])
@admin_required
def admin_del_user(uid):
    if uid == user()["id"]: flash("You cannot delete yourself.")
    else: db().execute("DELETE FROM users WHERE id=?", (uid,))
    return redirect(url_for("admin"))

@app.errorhandler(400)
@app.errorhandler(403)
@app.errorhandler(404)
@app.errorhandler(413)
def err(e): return render_template("error.html", e=e), e.code

@app.errorhandler(Exception)
def crash(e):   # no stack traces / internals to the client
    if hasattr(e, "code"): return err(e)
    app.logger.exception(e); return render_template("error.html", e=type("E", (), {"code": 500, "description": "Something went wrong."})), 500

from templates_data import T
# ================= Phase 1: Argon2id, TOTP/HOTP, MFA, location-based auth =================
import base64, hashlib, hmac, ipaddress, struct
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, InvalidHashError

ph = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4)   # Argon2id (argon2-cffi default type)
DUMMY = ph.hash("dummy-password")                                    # equalises timing for unknown emails

def hash_pw(p):   # NAIVE: unsalted MD5 (crackable with rainbow tables) vs SECURE: salted Argon2id
    return hashlib.md5(p.encode()).hexdigest() if NAIVE else ph.hash(p)

def check_pw(h, p):
    if NAIVE: return hmac.compare_digest(h, hashlib.md5(p.encode()).hexdigest())
    try: return ph.verify(h, p)
    except (VerifyMismatchError, InvalidHashError): return False

def hotp(key: bytes, counter: int, digits=6):          # RFC 4226
    h = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    return str((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 10 ** digits).zfill(digits)

def totp_step(t=None): return int((time.time() if t is None else t) // 30)   # RFC 6238, 30 s step

def totp_verify(secret_b32, code, last):
    """+/-1 step clock-drift window; returns matched step, rejects replay of any step <= last used."""
    if not re.fullmatch(r"\d{6}", code or ""): return None
    key, now = base64.b32decode(secret_b32), totp_step()
    for s in (now - 1, now, now + 1):
        if s > last and hmac.compare_digest(hotp(key, s), code): return s
    return None

def location():
    """Coarse login location: GeoIP country if GEOIP_DB (GeoLite2) is set, else the /24 (IPv4) or /48 (IPv6) network.
    Uses the TCP peer address only: X-Forwarded-For is client-controlled and would let an attacker spoof a trusted location."""
    ip = request.remote_addr or ""
    if os.environ.get("GEOIP_DB"):
        try:
            import geoip2.database
            with geoip2.database.Reader(os.environ["GEOIP_DB"]) as r: return "geo:" + (r.country(ip).country.iso_code or "??")
        except Exception: pass
    try: return "net:" + str(ipaddress.ip_network(f"{ip}/{24 if '.' in ip else 48}", strict=False))
    except ValueError: return "unknown"

def finish_login(uid, nxt, loc=None):
    loc = loc or location()      # location captured at the password step (not at the OTP request)
    session.clear()                                   # session fixation defence
    session.permanent = True; session["uid"] = uid
    db().execute("INSERT OR IGNORE INTO user_locations VALUES(?,?,?)", (uid, loc, time.time()))
    log_event("login_ok", uid, loc)
    return redirect(safe_next(nxt))

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        e, p = request.form.get("email", "").strip().lower(), request.form.get("password", "")
        d = db(); u = d.execute("SELECT * FROM users WHERE email=?", (e,)).fetchone()
        if recent("login_fail", 600, ip=request.remote_addr) >= 10:      # anomaly: credential stuffing from one source
            log_event("anomaly_ip_blocked"); flash("Too many failed logins from your network. Try again later."); return render_template("login.html"), 429
        if u and u["locked_until"] > time.time():
            flash("Too many attempts. Try again in a few minutes.")
        elif check_pw(u["pw"] if u else DUMMY, p) and u and u["confirmed"]:
            if not NAIVE and u["pw"].startswith("$argon2") and ph.check_needs_rehash(u["pw"]):
                d.execute("UPDATE users SET pw=? WHERE id=?", (ph.hash(p), u["id"]))
            d.execute("UPDATE users SET fails=0 WHERE id=?", (u["id"],))
            steps = ["totp"] if u["mfa_enabled"] else []                       # MFA step
            seen = d.execute("SELECT loc FROM user_locations WHERE user_id=?", (u["id"],)).fetchall()
            if seen and location() not in [r[0] for r in seen]: steps.append("hotp")   # new location -> step-up
            last = d.execute("SELECT ts, detail FROM events WHERE kind='login_ok' AND uid=? ORDER BY id DESC LIMIT 1", (u["id"],)).fetchone()
            if last and last["detail"] != location() and time.time() - last["ts"] < 600 and "hotp" not in steps:   # anomaly: impossible travel
                steps.append("hotp"); log_event("anomaly_impossible_travel", u["id"], f"{last['detail']} -> {location()}")
            if not steps: return finish_login(u["id"], request.args.get("next"))
            session.clear()
            session["pre"] = {"uid": u["id"], "steps": steps, "exp": time.time() + 300, "tries": 0, "loc": location(), "next": request.args.get("next", "/")}
            return redirect(url_for("verify"))
        else:
            if u:
                f = u["fails"] + 1
                d.execute("UPDATE users SET fails=?, locked_until=? WHERE id=?", (0 if f >= 5 else f, time.time() + 300 if f >= 5 else 0, u["id"]))
            log_event("login_fail", u["id"] if u else None)
            flash("Invalid email or password, or account not confirmed.")
    return render_template("login.html")

@app.route("/verify", methods=["GET", "POST"])
def verify():
    pre = session.get("pre")
    if not pre or pre["exp"] < time.time():
        session.pop("pre", None); flash("Login expired. Please start again."); return redirect(url_for("login"))
    d = db(); u = d.execute("SELECT * FROM users WHERE id=?", (pre["uid"],)).fetchone()
    step = pre["steps"][0]
    if not NAIVE and u["otp_locked"] > time.time():     # server-side lock: survives new sessions/cookies
        session.pop("pre", None); flash("Verification is locked for 10 minutes after too many wrong codes."); return redirect(url_for("login"))
    if step == "hotp" and not u["hotp_key"]:
        d.execute("UPDATE users SET hotp_key=? WHERE id=?", (secrets.token_hex(20), u["id"]))
        u = d.execute("SELECT * FROM users WHERE id=?", (u["id"],)).fetchone()
    if request.method == "POST":
        code, ok = request.form.get("code", "").strip(), False
        pre["tries"] += 1
        if step == "totp":
            s = totp_verify(u["totp_secret"], code, u["totp_last"])
            if s: d.execute("UPDATE users SET totp_last=? WHERE id=?", (s, u["id"])); ok = True
        elif hmac.compare_digest(hotp(bytes.fromhex(u["hotp_key"]), u["hotp_counter"]), code):
            d.execute("UPDATE users SET hotp_counter=hotp_counter+1 WHERE id=?", (u["id"],)); ok = True   # counter advance = single use
        if ok:
            pre["steps"].pop(0); d.execute("UPDATE users SET otp_fails=0 WHERE id=?", (u["id"],))
            if not pre["steps"]: return finish_login(pre["uid"], pre["next"], pre.get("loc"))
        else:
            log_event("otp_fail", u["id"]); nf = u["otp_fails"] + 1
            if not NAIVE and nf >= 5:    # counter lives in the DB: cannot be reset by dropping the cookie or logging in again
                d.execute("UPDATE users SET otp_fails=0, otp_locked=? WHERE id=?", (time.time() + 600, u["id"]))
                log_event("anomaly_otp_bruteforce", u["id"]); session.pop("pre", None)
                flash("Too many wrong codes. Verification locked for 10 minutes."); return redirect(url_for("login"))
            if not NAIVE: d.execute("UPDATE users SET otp_fails=? WHERE id=?", (nf, u["id"]))
            flash("Invalid code.")
        session["pre"] = pre
        step = pre["steps"][0]
    if step == "hotp" and not pre.get("hotp_sent"):
        u = d.execute("SELECT * FROM users WHERE id=?", (pre["uid"],)).fetchone()
        code = hotp(bytes.fromhex(u["hotp_key"]), u["hotp_counter"])
        try:
            send_email(
                u["email"],
                "SecureShop sign-in verification code",
                f"Your SecureShop verification code is {code}.\n\n"
                "Enter it on the sign-in verification page. If you did not try to sign in, "
                "change your password and contact the store administrator.",
                f"new-location code for {u['email']}: {code}",
            )
        except MailDeliveryError as ex:
            app.logger.error("New-location verification email failed (%s).", type(ex).__name__)
            flash("We could not send your verification email. Refresh this page to retry.")
        else:
            pre["hotp_sent"] = True
            session["pre"] = pre
    return render_template("verify.html", step=step)

@app.route("/mfa/setup", methods=["GET", "POST"])
@login_required
def mfa_setup():
    sec = session.setdefault("mfa_pending", base64.b32encode(secrets.token_bytes(20)).decode())
    if request.method == "POST":
        s = totp_verify(sec, request.form.get("code", "").strip(), 0)
        if s:
            db().execute("UPDATE users SET totp_secret=?, mfa_enabled=1, totp_last=? WHERE id=?", (sec, s, user()["id"]))
            session.pop("mfa_pending"); flash("MFA enabled."); return redirect(url_for("account"))
        flash("Invalid code. Check your authenticator app's clock.")
    return render_template("mfa_setup.html", sec=sec, uri=f"otpauth://totp/SecureShop:{user()['email']}?secret={sec}&issuer=SecureShop")

@app.route("/mfa/disable", methods=["POST"])
@login_required
def mfa_disable():
    u = user()
    # re-authentication: password AND a valid TOTP are both required to weaken the account
    if u["mfa_enabled"] and (NAIVE or (check_pw(u["pw"], request.form.get("password", "")) and totp_verify(u["totp_secret"], request.form.get("code", "").strip(), u["totp_last"]))):
        db().execute("UPDATE users SET mfa_enabled=0, totp_secret=NULL WHERE id=?", (u["id"],)); flash("MFA disabled.")
    else: flash("Invalid code.")
    return redirect(url_for("account"))

H = '<input type=hidden name=csrf value="{{csrf()}}">'
T.update({
 "verify.html": "{% extends 'base.html' %}{% block b %}<h2>Verification</h2><p>{% if step=='totp' %}Enter the 6-digit code from your authenticator app.{% else %}Unrecognised location. Enter the code we emailed you.{% endif %}</p><form method=post>" + H + "<input name=code inputmode=numeric maxlength=6 required autocomplete=one-time-code><button>Verify</button></form>{% endblock %}",
 "mfa_setup.html": "{% extends 'base.html' %}{% block b %}<h2>Enable MFA</h2><p>Add this key in Google Authenticator / Authy (time-based):</p><p><code>{{sec}}</code></p><p>URI: <code>{{uri}}</code></p><form method=post>" + H + "<input name=code inputmode=numeric maxlength=6 required placeholder='6-digit code'><button>Confirm</button></form>{% endblock %}"})
T["account.html"] = T["account.html"].replace("<h3>Orders</h3>", "<p>MFA: {% if me()['mfa_enabled'] %}enabled <form method=post action=/mfa/disable style='display:inline'>" + H + "<input name=password type=password placeholder=Password><input name=code placeholder='TOTP code'><button>Disable</button></form>{% else %}<a href=/mfa/setup>Enable (TOTP)</a>{% endif %}</p><h3>Orders</h3>", 1)

# ============ Phase 1b: business rules, workflow validation, anomaly detection ============
MAX_QTY, MAX_ITEMS, COUPON_ERR = 10, 30, "Invalid or exhausted coupon."

def naive_qty():
    try: return int(request.form.get("qty", ""))
    except ValueError: return None

def log_event(kind, uid=None, detail=""):
    if NAIVE: return      # naive build has no monitoring
    db().execute("INSERT INTO events(ts,kind,uid,ip,detail) VALUES(?,?,?,?,?)", (time.time(), kind, uid, request.remote_addr, detail[:200]))

def recent(kind, window, uid=None, ip=None):
    if NAIVE: return 0
    sql, a = "SELECT COUNT(*) FROM events WHERE kind=? AND ts>?", [kind, time.time() - window]
    if uid is not None: sql += " AND uid=?"; a.append(uid)
    if ip is not None: sql += " AND ip=?"; a.append(ip)
    return db().execute(sql, a).fetchone()[0]

FLOW = {"paid": {"shipped"}, "shipped": {"delivered"}}      # admin-driven order state machine; users may cancel only from 'paid'

@app.route("/order/<int:oid>/cancel", methods=["POST"])
@login_required
def order_cancel(oid):
    d = db(); d.execute("BEGIN IMMEDIATE")
    o = d.execute("SELECT * FROM orders WHERE id=? AND user_id=?" + ("" if NAIVE else " AND status='paid'"), (oid, user()["id"])).fetchone()
    if not o:
        d.execute("ROLLBACK"); flash("This order can no longer be cancelled."); return redirect(url_for("account"))
    d.execute("UPDATE orders SET status='cancelled' WHERE id=?", (oid,))          # state change and refund happen once, atomically
    d.execute("UPDATE users SET credit=credit+? WHERE id=?", (o["total"], o["user_id"]))
    for i in d.execute("SELECT product_id,qty FROM order_items WHERE order_id=?", (oid,)).fetchall():
        d.execute("UPDATE products SET stock=stock+? WHERE id=?", (i["qty"], i["product_id"]))
    d.execute("COMMIT"); flash("Order cancelled and refunded."); return redirect(url_for("account"))

@app.route("/admin/order/<int:oid>/status", methods=["POST"])
@admin_required
def admin_order_status(oid):
    new = request.form.get("status", "")
    o = db().execute("SELECT status FROM orders WHERE id=?", (oid,)).fetchone()
    if not o or new not in FLOW.get(o["status"], set()) or db().execute(
            "UPDATE orders SET status=? WHERE id=? AND status=?", (new, oid, o["status"])).rowcount != 1:
        log_event("invalid_transition", user()["id"], f"order {oid} -> {new}"); flash("Invalid status transition.")
    return redirect(url_for("admin"))

T["order.html"] = T["order.html"].replace('<p><b>Paid {{o["total"]|money}}</b></p>', '<p><b>Paid {{o["total"]|money}}</b> - status: {{o["status"]}}</p><form method=post action="/order/{{o["id"]}}/cancel">' + H + '<button>Cancel order</button></form>', 1)
T["admin.html"] = T["admin.html"].replace('<h3>Coupons</h3>', '<h3>Orders</h3>{% for o in orders %}<p>#{{o["id"]}} {{o["total"]|money}} {{o["status"]}} {% if o["status"]=="paid" %}<form method=post action="/admin/order/{{o["id"]}}/status" style=display:inline>' + H + '<input type=hidden name=status value=shipped><button>Ship</button></form>{% endif %}</p>{% endfor %}<h3>Anomaly alerts</h3>{% for ev in events %}<p>{{ev["kind"]}} user={{ev["uid"]}} ip={{ev["ip"]}} {{ev["detail"]}}</p>{% else %}<p>None</p>{% endfor %}<h3>Coupons</h3>', 1)

app.jinja_env.globals.update(csrf=csrf_token, me=user)
app.jinja_loader = ChoiceLoader([DictLoader(T)])

if __name__ == "__main__":
    init_db(); app.run(debug=False)
