"""Accounts, server-side sessions and rate limits.

The browser holds a random token in an HttpOnly cookie; the database holds only its SHA-256,
so a database leak does not reveal usable sessions.
"""
import hashlib
import hmac
import re
import secrets
from datetime import timedelta

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError

from codelens_ml import config

from .db import Attempt, Project, Scan, User, UserSession, now

SESSION_DAYS = 14
WINDOW = timedelta(minutes=15)
LOGIN_LIMITS = {"pair": 6, "email": 30, "ip": 60}  # failures per 15 minutes
SIGNUPS_PER_IP = 10                                # per hour
SCANS_PER_DAY = 100
hasher = PasswordHasher(time_cost=2, memory_cost=19456, parallelism=1)
DUMMY = hasher.hash(secrets.token_hex(16))  # keeps timing equal for unknown accounts
EMAIL = re.compile(r"[^@\s\x00-\x1f]{1,64}@[a-z0-9](?:[a-z0-9.-]{0,180}[a-z0-9])?\.[a-z]{2,24}")


def client_ip(request):
    """Behind a proxy, use the header that proxy overwrites (CODELENS_IP_HEADER); never trust one by default."""
    secret = config.setting("CODELENS_PROXY_SECRET")
    sent = request.headers.get("x-codelens-proxy", "")
    if len(secret) >= 32 and hmac.compare_digest(sent.encode(), secret.encode()):
        return (request.headers.get("x-codelens-ip") or "?")[:64]  # set by frontend/middleware.ts
    header = config.setting("CODELENS_IP_HEADER")
    ip = request.headers.get(header) if header else None
    return (ip or (request.client.host if request.client else "?"))[:64]


def digest(*parts):
    return hashlib.sha256("\0".join(parts).encode("utf-8", "replace")).hexdigest()


def check_password(hashed, password):
    try:
        return hasher.verify(hashed, password)
    except (VerificationError, InvalidHashError):
        return False


class Email(BaseModel):
    email: str = Field(max_length=254)

    @field_validator("email")
    @classmethod
    def valid(cls, v):
        v = v.strip().lower()
        if not EMAIL.fullmatch(v):
            raise ValueError("Enter a valid email address.")
        return v


def strong(v, email=""):
    if any(0xD800 <= ord(c) <= 0xDFFF for c in v):
        raise ValueError("The password contains invalid characters.")
    if len(set(v)) < 5 or v.lower() in (email, "password1234", "1234567890", "qwertyuiop", "codelensx123"):
        raise ValueError("This password is too easy to guess.")
    return v


class Login(Email):
    password: str = Field(max_length=128)


class Signup(Email):
    name: str = Field(min_length=1, max_length=80)
    password: str = Field(min_length=10, max_length=128)

    @field_validator("name")
    @classmethod
    def clean(cls, v):
        v = re.sub(r"[\x00-\x1f\x7f\ud800-\udfff]", "", v).strip()
        if not v:
            raise ValueError("Enter your name.")
        return v

    @field_validator("password")
    @classmethod
    def good(cls, v, info):
        return strong(v, info.data.get("email", ""))


class ChangePassword(BaseModel):
    current: str = Field(max_length=128)
    new: str = Field(min_length=10, max_length=128)

    @field_validator("new")
    @classmethod
    def good(cls, v):
        return strong(v)


class Confirm(BaseModel):
    password: str = Field(max_length=128)


class Auth:
    def __init__(self, session, secure):
        self.session, self.secure = session, secure
        self.cookie = "__Host-codelens" if secure else "codelens"
        self.router = APIRouter(prefix="/api/auth")
        self._routes()

    # --- dependencies
    def user(self, request: Request):
        token = request.cookies.get(self.cookie)
        if token:
            with self.session() as s:
                u = s.scalar(select(User).join(UserSession, UserSession.user_id == User.id)
                             .where(UserSession.token_hash == digest(token), UserSession.expires_at > now()))
                if u:
                    return u
        raise HTTPException(401, "Please log in.")

    def admin(self, request: Request):
        u = self.user(request)
        if not u.is_admin:
            raise HTTPException(403, "Only an administrator can do this.")
        return u

    # --- rate limits, stored in the database so restarts and replicas share them
    def count(self, key, window):
        with self.session() as s:
            return s.scalar(select(func.count()).select_from(Attempt).where(Attempt.key == key, Attempt.at > now() - window))

    def record(self, *keys):
        with self.session.begin() as s:
            s.execute(delete(Attempt).where(Attempt.at < now() - timedelta(days=2)))
            s.add_all(Attempt(key=k) for k in keys)

    def limit(self, key, maximum, window):
        if self.count(key, window) >= maximum:
            raise HTTPException(429, "Too many attempts. Please try again later.")

    def use_scan(self, user):
        key = digest("scan", user.id)
        if self.count(key, timedelta(days=1)) >= SCANS_PER_DAY:
            raise HTTPException(429, f"You have reached the limit of {SCANS_PER_DAY} scans per day.")
        self.record(key)

    def guarded_check(self, request, email, password, hashed):
        """Verify a password under the failure limits. Raises 429 or returns a bool."""
        ip = client_ip(request)
        keys = {"pair": digest("login", email, ip), "email": digest("login", email), "ip": digest("login-ip", ip)}
        for k, key in keys.items():
            self.limit(key, LOGIN_LIMITS[k], WINDOW)
        # Recorded before the slow check so parallel guesses cannot slip past the limit.
        self.record(*keys.values())
        ok = check_password(hashed or DUMMY, password) and hashed is not None
        if ok:
            with self.session.begin() as s:
                s.execute(delete(Attempt).where(Attempt.key == keys["pair"]))
        return ok

    # --- sessions
    def start(self, response, user):
        token = secrets.token_urlsafe(32)
        with self.session.begin() as s:
            s.execute(delete(UserSession).where(UserSession.expires_at < now()))
            s.add(UserSession(token_hash=digest(token), user_id=user.id, expires_at=now() + timedelta(days=SESSION_DAYS)))
        response.set_cookie(self.cookie, token, max_age=SESSION_DAYS * 86400, httponly=True, secure=self.secure, samesite="lax", path="/")

    def clear(self, response):
        response.delete_cookie(self.cookie, path="/", secure=self.secure, httponly=True, samesite="lax")

    @staticmethod
    def public(u):
        return {"id": u.id, "email": u.email, "name": u.name, "is_admin": u.is_admin, "created_at": u.created_at}

    def _routes(self):
        r = self.router

        @r.post("/signup", status_code=201)
        def signup(body: Signup, request: Request, response: Response):
            key = digest("signup", client_ip(request))
            self.limit(key, SIGNUPS_PER_IP, timedelta(hours=1))
            self.record(key)
            u = User(email=body.email, name=body.name, password_hash=hasher.hash(body.password))
            try:
                with self.session.begin() as s:
                    s.add(u)
            except IntegrityError:
                raise HTTPException(409, "An account with this email already exists.")
            self.start(response, u)
            return self.public(u)

        @r.post("/login")
        def login(body: Login, request: Request, response: Response):
            with self.session() as s:
                u = s.scalar(select(User).where(User.email == body.email))
            if not self.guarded_check(request, body.email, body.password, u.password_hash if u else None):
                raise HTTPException(401, "Wrong email or password.")
            old = request.cookies.get(self.cookie)
            if old:
                with self.session.begin() as s:
                    s.execute(delete(UserSession).where(UserSession.token_hash == digest(old)))
            self.start(response, u)
            return self.public(u)

        @r.post("/logout")
        def logout(request: Request, response: Response):
            token = request.cookies.get(self.cookie)
            if token:
                with self.session.begin() as s:
                    s.execute(delete(UserSession).where(UserSession.token_hash == digest(token)))
            self.clear(response)
            return {"ok": True}

        @r.get("/me")
        def me(request: Request):
            return self.public(self.user(request))

        @r.post("/password")
        def password(body: ChangePassword, request: Request, response: Response):
            u = self.user(request)
            if not self.guarded_check(request, u.email, body.current, u.password_hash):
                raise HTTPException(400, "The current password is wrong.")
            with self.session.begin() as s:
                s.get(User, u.id).password_hash = hasher.hash(body.new)
                s.execute(delete(UserSession).where(UserSession.user_id == u.id))  # log out every device
            self.start(response, u)
            return {"ok": True}

        @r.post("/delete")
        def delete_account(body: Confirm, request: Request, response: Response):
            u = self.user(request)
            if not self.guarded_check(request, u.email, body.password, u.password_hash):
                raise HTTPException(400, "The password is wrong.")
            with self.session.begin() as s:
                for scan in s.scalars(select(Scan).where(Scan.user_id == u.id)):
                    s.delete(scan)
                s.flush()
                s.execute(delete(Project).where(Project.user_id == u.id))
                s.execute(delete(UserSession).where(UserSession.user_id == u.id))
                s.execute(delete(User).where(User.id == u.id))
            self.clear(response)
            return {"ok": True}
