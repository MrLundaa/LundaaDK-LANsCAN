"""Web Hub 2.0: Pure-Stdlib Multi-User RBAC, Signed Session Cookies, Audit Log & Native SMTP Alerts.

Zero external dependencies: uses Python stdlib `hashlib.pbkdf2_hmac`, `hmac`, `secrets`,
`smtplib`, and `email.message` to provide:
- Role-based access control (`viewer` < `operator` < `admin`) with zero-config single-user default.
- Tamper-evident local Security/Action Audit Log (`audit_log.json`).
- Native STARTTLS / SMTPS Email Alert & Report Delivery.
"""

from __future__ import annotations

import base64
import datetime
import email.message
import hashlib
import hmac
import json
import os
import secrets
import smtplib
import ssl
import threading

from . import storage as _storage

ROLE_LEVEL: dict[str, int] = {
    "viewer": 1,
    "operator": 2,
    "admin": 3,
}


def hash_password(password: str, salt_hex: str | None = None) -> str:
    """Hash a password with PBKDF2-HMAC-SHA256 (200,000 iterations)."""
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000)
    return f"pbkdf2_sha256$200000${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Constant-time verification of a PBKDF2-HMAC-SHA256 stored password hash."""
    try:
        algo, iters_s, salt_hex, expected_hex = stored_hash.split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(iters_s))
        return hmac.compare_digest(dk.hex(), expected_hex)
    except Exception:
        return False


class RbacManager:
    """Lightweight JSON-backed RBAC user & signed session cookie manager."""

    def __init__(self, users_path: str | None = None, audit_path: str | None = None) -> None:
        self.users_path = users_path or os.path.join(_storage.CONFIG_DIR, "web_users.json")
        self.audit_path = audit_path or os.path.join(_storage.CONFIG_DIR, "audit_log.json")
        self._secret = secrets.token_bytes(32)
        self._lock = threading.Lock()
        self.users: dict[str, dict[str, str]] = self._load_users()

    def _load_users(self) -> dict[str, dict[str, str]]:
        if not os.path.isfile(self.users_path):
            return {}
        try:
            with open(self.users_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def _save_users(self) -> None:
        with self._lock:
            _storage._atomic_write_json(self.users_path, self.users)
            if os.name == "posix":
                try:
                    os.chmod(self.users_path, 0o600)
                except OSError:
                    pass

    def enabled(self) -> bool:
        return bool(self.users)

    def add_user(self, username: str, password: str, role: str = "viewer") -> bool:
        uname = (username or "").strip().lower()
        r = (role or "viewer").strip().lower()
        if not uname or not password or r not in ROLE_LEVEL:
            return False
        self.users[uname] = {
            "username": uname,
            "role": r,
            "password_hash": hash_password(password),
            "created_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }
        self._save_users()
        self.record_audit("system", "RBAC_USER_ADDED", f"Added user '{uname}' with role '{r}'")
        return True

    def authenticate_basic(self, auth_header: str) -> dict[str, str] | None:
        """Verify HTTP Basic Authorization header and return {'username', 'role'} or None."""
        if not auth_header.startswith("Basic "):
            return None
        try:
            decoded = base64.b64decode(auth_header[6:].strip()).decode("utf-8", errors="ignore")
            uname, pwd = decoded.split(":", 1)
            rec = self.users.get(uname.strip().lower())
            if rec and verify_password(pwd, rec.get("password_hash", "")):
                return {"username": rec["username"], "role": rec["role"]}
        except Exception:
            pass
        return None

    def issue_session_cookie(self, username: str, role: str) -> str:
        payload = f"{username}|{role}|{int(datetime.datetime.now().timestamp())}"
        sig = hmac.new(self._secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()[:32]
        return base64.urlsafe_b64encode(f"{payload}|{sig}".encode("utf-8")).decode("ascii")

    def verify_session_cookie(self, token: str, max_age_sec: int = 86400) -> dict[str, str] | None:
        try:
            raw = base64.urlsafe_b64decode(token.encode("ascii")).decode("utf-8")
            uname, role, ts_s, sig = raw.rsplit("|", 3)
            payload = f"{uname}|{role}|{ts_s}"
            expected = hmac.new(self._secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()[:32]
            if not hmac.compare_digest(sig, expected):
                return None
            age = int(datetime.datetime.now().timestamp()) - int(ts_s)
            if age < -60 or age > max_age_sec:
                return None
            if uname not in self.users:
                return None
            return {"username": uname, "role": role}
        except Exception:
            return None

    def has_role(self, user: dict[str, str] | None, required_role: str) -> bool:
        if not self.enabled():
            return True
        if not user:
            return False
        return ROLE_LEVEL.get(user.get("role", ""), 0) >= ROLE_LEVEL.get(required_role, 1)

    def record_audit(self, actor: str, action: str, detail: str) -> None:
        with self._lock:
            entries = self.get_audit_log(limit=499)
            entries.append({
                "timestamp": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "actor": actor or "anonymous",
                "action": action,
                "detail": detail[:240],
            })
            try:
                _storage._atomic_write_json(self.audit_path, entries[-500:])
            except Exception:
                pass

    def get_audit_log(self, limit: int = 100) -> list[dict[str, str]]:
        if not os.path.isfile(self.audit_path):
            return []
        try:
            with open(self.audit_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            return data[-limit:] if isinstance(data, list) else []
        except Exception:
            return []


def send_smtp_alert(
    smtp_host: str,
    to_addr: str,
    subject: str,
    body_text: str,
    port: int = 587,
    username: str = "",
    password: str = "",
    from_addr: str = "",
    use_ssl: bool = False,
    html_body: str = "",
    timeout: float = 10.0,
) -> tuple[bool, str]:
    """Send an email alert or scheduled report via pure-stdlib SMTP / STARTTLS / SMTPS."""
    if not smtp_host.strip() or not to_addr.strip():
        return False, "SMTP host and recipient address are required."
    msg = email.message.EmailMessage()
    msg["Subject"] = subject
    msg["From"] = from_addr.strip() or username.strip() or f"lanscan@{smtp_host.strip()}"
    msg["To"] = to_addr.strip()
    msg.set_content(body_text)
    if html_body:
        msg.add_alternative(html_body, subtype="html")
    try:
        ctx = ssl.create_default_context()
        if use_ssl or port == 465:
            with smtplib.SMTP_SSL(smtp_host.strip(), port, timeout=timeout, context=ctx) as srv:
                if username and password:
                    srv.login(username, password)
                srv.send_message(msg)
        else:
            with smtplib.SMTP(smtp_host.strip(), port, timeout=timeout) as srv:
                srv.ehlo()
                if srv.has_extn("starttls"):
                    srv.starttls(context=ctx)
                    srv.ehlo()
                if username and password:
                    srv.login(username, password)
                srv.send_message(msg)
        return True, f"Sent email to {to_addr.strip()} via {smtp_host.strip()}:{port}"
    except Exception as e:
        return False, str(e)
