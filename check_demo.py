"""Exercise normal demo flows in a separate process with disposable data."""
import contextlib
import io
import os
import re
import tempfile
from pathlib import Path


def main():
    if not __debug__:
        raise RuntimeError("Run without -O so assertions are enabled")
    with tempfile.TemporaryDirectory() as folder:
        os.environ["DB"] = str(Path(folder) / "demo.db")
        os.environ.pop("NAIVE", None)
        import app
        app.init_db()
        client = app.app.test_client()
        assert not app.NAIVE
        response = client.get("/")
        assert response.status_code == 200
        for key, value in {
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Cache-Control": "no-store",
            "Referrer-Policy": "same-origin",
        }.items():
            assert response.headers[key] == value, key
        assert "frame-ancestors 'none'" in response.headers["Content-Security-Policy"]
        cookie = response.headers["Set-Cookie"]
        assert "HttpOnly" in cookie and "SameSite=Lax" in cookie
        print("PASS D01 homepage headers and session cookie attributes")

        def page(path):
            response = client.get(path)
            assert response.status_code == 200, (path, response.status_code)
            return response.get_data(as_text=True)

        def submit(path, **data):
            data["csrf"] = re.search(r'name=csrf value="([^"]+)"', page("/"))[1]
            response = client.post(path, data=data)
            assert response.status_code == 302, (path, response.status_code)
            return response.location

        email = "demo@secureshop.test"
        password = "DemoPass2026!"
        mail = io.StringIO()
        with contextlib.redirect_stdout(mail):
            submit("/register", email=email, name="Demo", password=password)
        link = re.search(r"/confirm/\S+", mail.getvalue())[0]
        assert client.get(link).status_code == 302
        submit("/login", email=email, password=password)
        page("/account")
        with app.app.app_context():
            row = app.db().execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
            assert row["confirmed"] and row["token"] is None
            assert row["pw"].startswith("$argon2id$") and row["role"] == "user"
            assert app.db().execute("SELECT 1 FROM events WHERE uid=? AND kind='login_ok'",
                                    (row["id"],)).fetchone()
        print("PASS D02 registration, confirmation token cleared, Argon2id and login event")
        submit("/account", name="Demo & Customer")
        assert "Demo &amp; Customer" in page("/account")
        with app.app.app_context():
            updated = app.db().execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
            assert updated["role"] == row["role"] and updated["credit"] == row["credit"]
        print("PASS D03 profile ampersand escaped, role and credit unchanged")
        assert "Laptop Stand" in page("/?q=Laptop") and "Laptop Stand" in page("/product/1")
        for qty in (1, 2, 0, 1):
            submit("/cart/set", pid=1, qty=qty)
            with client.session_transaction() as session:
                assert session.get("cart", {}).get("1", 0) == qty
        page("/cart")
        print("PASS D04 catalogue, product and cart changes")
        newsletter = io.StringIO()
        with contextlib.redirect_stdout(newsletter):
            submit("/newsletter", email=email)
        match = re.search(r"NL[A-F0-9]{8}", newsletter.getvalue())
        assert match, "Missing newsletter coupon in development mail"
        code = match[0]
        print("PASS D05 newsletter coupon printed by dev mailer")
        order = submit("/checkout", coupon=code)
        assert order.startswith("/order/") and order in page("/account")
        page(order)
        with app.app.app_context():
            db = app.db()
            paid = db.execute("SELECT * FROM orders").fetchone()
            assert paid["total"] == 2250 and paid["status"] == "paid"
            assert paid["user_id"] == row["id"]
            assert db.execute("SELECT credit FROM users WHERE email=?", (email,)).fetchone()[0] == row["credit"] - 2250
            assert db.execute("SELECT uses_left FROM coupons WHERE code=?", (code,)).fetchone()[0] == 0
        print("PASS D06 paid order, ownership, history, credit debit and coupon consumption")
        submit("/logout")
        with client.session_transaction() as session:
            assert "uid" not in session
        print("PASS D07 logout cleared user identity")
        submit("/login", email="admin@secureshop.test", password="Adm1n!Passw0rd")
        submit("/admin/product", name="Demo Product", price=1000, stock=5)
        submit("/admin/coupon", code="DEMO10", pct=10, uses=2)
        dashboard = page("/admin")
        assert "Demo Product" in dashboard and "DEMO10" in dashboard
        print("PASS D08 admin product and coupon creation")
        with app.app.app_context():
            db = app.db()
            uid = db.execute("INSERT INTO users(email,name,confirmed) VALUES(?,?,1)",
                             ("fixture@secureshop.test", "Disposable",)).lastrowid
        assert "fixture@secureshop.test" in page("/admin")
        submit(f"/admin/user/{uid}/delete")
        assert "fixture@secureshop.test" not in page("/admin")
        with app.app.app_context():
            assert app.db().execute("SELECT 1 FROM users WHERE id=?", (uid,)).fetchone() is None
        print("PASS D09 admin removed disposable fixture from dashboard and database")
        key = b"12345678901234567890"
        assert app.hotp(key, 0) == "755224" and app.hotp(key, 1) == "287082"
        assert app.hotp(key, app.totp_step(59), 8) == "94287082"
        print("PASS D10 Phase 1 HOTP and TOTP reference vectors")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
