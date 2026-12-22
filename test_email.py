"""SMTP delivery tests; all SMTP connections are mocked."""
import os
import re
import sqlite3
import tempfile
import unittest
from contextlib import closing
from unittest.mock import patch

os.environ.pop("NAIVE", None)
import app as a


class EmailDeliveryTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        a.DB = os.path.join(self.temp_dir.name, "email-test.db")
        a.NAIVE = False
        a.init_db()
        self.client = a.app.test_client()
        self.smtp_env = patch.dict(os.environ, {
            "SMTP_HOST": "smtp.gmail.com",
            "SMTP_PORT": "587",
            "SMTP_USERNAME": "sender@gmail.com",
            "SMTP_APP_PASSWORD": "test-app-password",
            "MAIL_FROM": "sender@gmail.com",
            "APP_BASE_URL": "https://shop.example",
        })
        self.smtp_env.start()
        self.addCleanup(self.smtp_env.stop)

    def tearDown(self):
        self.temp_dir.cleanup()

    def csrf(self, response):
        match = re.search(r'name=csrf value="([^"]+)"', response.get_data(as_text=True))
        self.assertIsNotNone(match)
        return match.group(1)

    def smtp_server(self, mock_smtp):
        return mock_smtp.return_value.__enter__.return_value

    def test_registration_sends_confirmation_and_token_is_single_use(self):
        csrf = self.csrf(self.client.get("/register"))
        with patch("app.smtplib.SMTP") as mock_smtp:
            response = self.client.post("/register", data={
                "email": "newuser@example.com",
                "name": "New User",
                "password": "StrongPass123",
                "csrf": csrf,
            })

        self.assertEqual(response.status_code, 302)
        server = self.smtp_server(mock_smtp)
        server.starttls.assert_called_once()
        server.login.assert_called_once_with("sender@gmail.com", "test-app-password")
        message = server.send_message.call_args.args[0]
        self.assertEqual(message["To"], "newuser@example.com")
        self.assertEqual(message["From"], "sender@gmail.com")
        match = re.search(r"https://shop\.example(/confirm/[A-Za-z0-9_-]+)", message.get_content())
        self.assertIsNotNone(match)
        confirmation_path = match.group(1)

        self.assertEqual(self.client.get(confirmation_path).status_code, 302)
        self.assertEqual(self.client.get(confirmation_path).status_code, 302)
        with closing(sqlite3.connect(a.DB)) as db:
            confirmed, token = db.execute(
                "SELECT confirmed, token FROM users WHERE email=?",
                ("newuser@example.com",),
            ).fetchone()
        self.assertEqual(confirmed, 1)
        self.assertIsNone(token)

    def test_new_location_code_is_sent_once_per_challenge(self):
        with closing(sqlite3.connect(a.DB)) as db:
            uid = db.execute(
                "SELECT id FROM users WHERE email='user@secureshop.test'"
            ).fetchone()[0]
            db.execute(
                "INSERT INTO user_locations(user_id,loc,first_seen) VALUES(?,?,0)",
                (uid, "net:127.0.0.0/24"),
            )
            db.commit()

        csrf = self.csrf(self.client.get("/login"))
        login = self.client.post(
            "/login",
            data={
                "email": "user@secureshop.test",
                "password": "Passw0rd!Test",
                "csrf": csrf,
            },
            environ_overrides={"REMOTE_ADDR": "203.0.113.9"},
        )
        self.assertIn("/verify", login.headers["Location"])

        with patch("app.smtplib.SMTP") as mock_smtp:
            verify_page = self.client.get("/verify")
            self.client.get("/verify")

        server = self.smtp_server(mock_smtp)
        server.send_message.assert_called_once()
        message = server.send_message.call_args.args[0]
        self.assertEqual(message["To"], "user@secureshop.test")
        with closing(sqlite3.connect(a.DB)) as db:
            key, counter = db.execute(
                "SELECT hotp_key,hotp_counter FROM users WHERE id=?", (uid,)
            ).fetchone()
        code = a.hotp(bytes.fromhex(key), counter)
        self.assertIn(code, message.get_content())

        response = self.client.post("/verify", data={
            "code": code,
            "csrf": self.csrf(verify_page),
        })
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.client.get("/account").status_code, 200)

    def test_confirmation_send_failure_does_not_leave_unconfirmed_account(self):
        csrf = self.csrf(self.client.get("/register"))
        with patch("app.smtplib.SMTP") as mock_smtp:
            self.smtp_server(mock_smtp).starttls.side_effect = OSError("connection failed")
            response = self.client.post("/register", data={
                "email": "retry@example.com",
                "name": "Retry User",
                "password": "StrongPass123",
                "csrf": csrf,
            })

        self.assertEqual(response.status_code, 302)
        with closing(sqlite3.connect(a.DB)) as db:
            count = db.execute(
                "SELECT COUNT(*) FROM users WHERE email=?", ("retry@example.com",)
            ).fetchone()[0]
        self.assertEqual(count, 0)

    def test_failed_hotp_email_can_be_retried_without_advancing_counter(self):
        with closing(sqlite3.connect(a.DB)) as db:
            uid = db.execute(
                "SELECT id FROM users WHERE email='user@secureshop.test'"
            ).fetchone()[0]
            db.execute(
                "INSERT INTO user_locations(user_id,loc,first_seen) VALUES(?,?,0)",
                (uid, "net:127.0.0.0/24"),
            )
            db.commit()
        csrf = self.csrf(self.client.get("/login"))
        self.client.post(
            "/login",
            data={
                "email": "user@secureshop.test",
                "password": "Passw0rd!Test",
                "csrf": csrf,
            },
            environ_overrides={"REMOTE_ADDR": "203.0.113.9"},
        )

        with patch("app.smtplib.SMTP") as failed_smtp:
            self.smtp_server(failed_smtp).starttls.side_effect = OSError("connection failed")
            response = self.client.get("/verify")
        self.assertIn(b"Refresh this page to retry", response.data)

        with patch("app.smtplib.SMTP") as retry_smtp:
            self.client.get("/verify")
        self.smtp_server(retry_smtp).send_message.assert_called_once()

    def test_development_fallback_prints_message_without_smtp_credentials(self):
        with patch.dict(os.environ, {
            "SMTP_USERNAME": "",
            "SMTP_APP_PASSWORD": "",
        }), patch("builtins.print") as dev_print:
            sent = a.send_email(
                "user@example.com",
                "Test",
                "Body",
                "test verification code: 123456",
            )
        self.assertFalse(sent)
        dev_print.assert_called_once_with("[DEV MAIL] test verification code: 123456")


if __name__ == "__main__":
    unittest.main()
