from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from app import auth as auth_mod
from app import main
from app.db import Finding, Project, Report, Scan, User, UserSession, connect, now
from codelens_ml.inference import Predictor
from codelens_security.engine import Engine
from conftest import db_url

BAD = "void f(char *s) {\n  gets(s);\n}\n"
PW = "correct horse 9"
H = {"X-CodeLens": "1"}


@pytest.fixture
def env(tmp_path):
    (tmp_path / "m").mkdir()
    url = db_url(tmp_path)
    app = main.create_app(url, Engine(predictor=Predictor(tmp_path / "m")), production=False, frontend=tmp_path / "none")
    return app, connect(url, housekeeping=False)


def client(env, email=None):
    c = TestClient(env[0], headers=H)
    if email:
        r = c.post("/api/auth/signup", json={"email": email, "name": "N", "password": PW})
        assert r.status_code == 201, r.text
    return c


PROTECTED = [("get", "/api/findings"), ("get", "/api/findings/x"), ("get", "/api/reports"), ("get", "/api/reports/x"), ("get", "/api/models/status"),
             ("get", "/api/datasets/status"), ("get", "/api/analytics/summary"), ("get", "/api/auth/me"), ("post", "/api/analyze"), ("post", "/api/analyze/file"),
             ("post", "/api/analyze/project"), ("post", "/api/models/train"), ("post", "/api/models/evaluate")]


@pytest.mark.parametrize("method,path", PROTECTED)
def test_login_required(env, method, path):
    kw = {"json": {"code": BAD, "target": "cwe"}} if method == "post" else {}
    if "file" in path or "project" in path:
        kw = {"files": [("files" if "project" in path else "file", ("a.c", BAD))]}
    assert getattr(client(env), method)(path, **kw).status_code == 401


def test_every_api_route_is_protected_or_known_public(env):
    """A route added later without login must fail here."""
    public = {"/api/health", "/api/auth/signup", "/api/auth/login", "/api/auth/logout", "/api/auth/password", "/api/auth/delete", "/api/auth/me"}
    known = public | {p for _, p in PROTECTED} | {"/api/findings/{finding_id}", "/api/reports/{report_id}"}
    paths = set(env[0].openapi()["paths"])
    assert paths and paths <= known
    c = client(env)
    assert c.post("/api/auth/password", json={"current": "x", "new": "another good pw"}).status_code == 401
    assert c.post("/api/auth/delete", json={"password": "x"}).status_code == 401


def test_users_cannot_see_each_others_data(env):
    a, b = client(env, "a@example.com"), client(env, "b@example.com")
    r = a.post("/api/analyze", json={"code": BAD}).json()
    fid, rid, sid = r["findings"][0]["finding_id"], r["report_id"], r["scan"]["id"]
    assert a.get(f"/api/findings/{fid}").status_code == 200
    assert b.get(f"/api/findings/{fid}").status_code == 404
    for f in ("json", "csv", "pdf"):
        assert a.get(f"/api/reports/{rid}?format={f}").status_code == 200
        assert b.get(f"/api/reports/{rid}?format={f}").status_code == 404
    assert a.get("/api/findings").json()["total"] == 1
    for q in ("", f"?scan_id={sid}", "?cwe=CWE-242"):
        got = b.get("/api/findings" + q).json()
        assert got == {"total": 0, "items": [], "cwes": []}
    assert b.get("/api/reports").json() == []
    s = b.get("/api/analytics/summary").json()
    assert (s["total_scans"], s["total_findings"], s["severity"], s["cwe"], s["source"], s["score"], s["recent"]) == (0, 0, {}, {}, {}, None, [])


def test_login_logout_and_server_side_revocation(env):
    c = client(env, "a@example.com")
    token = c.cookies["codelens"]
    c.post("/api/auth/logout")
    assert c.get("/api/auth/me").status_code == 401
    replay = TestClient(env[0], headers={**H, "Cookie": f"codelens={token}"})
    assert replay.get("/api/auth/me").status_code == 401
    assert c.post("/api/auth/login", json={"email": " A@Example.com ", "password": PW}).json()["email"] == "a@example.com"
    assert c.get("/api/auth/me").status_code == 200


def test_expired_session_refused(env):
    c = client(env, "a@example.com")
    with env[1].begin() as s:
        s.query(UserSession).update({"expires_at": now() - timedelta(seconds=1)})
    assert c.get("/api/auth/me").status_code == 401


def test_secrets_are_not_stored_or_returned(env):
    c = client(env, "a@example.com")
    with env[1]() as s:
        u, sess = s.scalar(select(User)), s.scalar(select(UserSession))
    assert u.password_hash.startswith("$argon2id$") and PW not in u.password_hash
    assert sess.token_hash != c.cookies["codelens"]
    assert "password" not in c.get("/api/auth/me").text


def test_same_error_for_unknown_email_and_wrong_password(env):
    client(env, "a@example.com")
    c = client(env)
    x = c.post("/api/auth/login", json={"email": "a@example.com", "password": "wrong"})
    y = c.post("/api/auth/login", json={"email": "nobody@example.com", "password": "wrong"})
    assert (x.status_code, x.json()) == (y.status_code, y.json()) == (401, {"detail": "Wrong email or password."})


def test_login_rate_limit_blocks_even_correct_password(env):
    client(env, "a@example.com")
    c = client(env)
    for _ in range(auth_mod.LOGIN_LIMITS["pair"]):
        assert c.post("/api/auth/login", json={"email": "a@example.com", "password": "wrong"}).status_code == 401
    assert c.post("/api/auth/login", json={"email": "a@example.com", "password": PW}).status_code == 429


def test_signup_and_scan_limits(env, monkeypatch):
    c = client(env, "a@example.com")
    monkeypatch.setattr(auth_mod, "SCANS_PER_DAY", 1)
    assert c.post("/api/analyze", json={"code": BAD}).status_code == 200
    assert c.post("/api/analyze", json={"code": BAD}).status_code == 429
    monkeypatch.setattr(auth_mod, "SIGNUPS_PER_IP", 1)
    assert client(env).post("/api/auth/signup", json={"email": "z@example.com", "name": "Z", "password": PW}).status_code == 429


@pytest.mark.parametrize("patch", [{"email": "nope"}, {"email": "a@b"}, {"email": "a\x00@example.com"}, {"password": "short"}, {"password": "aaaaaaaaaaaa"},
                                   {"password": "x@example.com"}, {"password": "a" * 129}, {"name": "  "}, {"name": "x" * 81}])
def test_signup_validation(env, patch):
    body = {"email": "x@example.com", "name": "X", "password": PW, **patch}
    r = client(env).post("/api/auth/signup", json=body)
    assert r.status_code == 422 and body["password"] not in r.text


def test_signup_cannot_set_admin_and_email_is_unique(env):
    c = client(env)
    assert c.post("/api/auth/signup", json={"email": "x@example.com", "name": "X", "password": PW, "is_admin": True}).json()["is_admin"] is False
    assert client(env).post("/api/auth/signup", json={"email": "X@EXAMPLE.com", "name": "X", "password": PW}).status_code == 409


def test_training_is_admin_only(env, monkeypatch):
    from app.jobs import Jobs
    monkeypatch.setattr(Jobs, "start", lambda *a: "id")
    c = client(env, "a@example.com")
    for k in ("train", "evaluate"):
        assert c.post(f"/api/models/{k}", json={"target": "cwe"}).status_code == 403
    with env[1].begin() as s:
        s.query(User).update({"is_admin": True})
    assert c.post("/api/models/train", json={"target": "cwe"}).status_code == 202
    assert c.post("/api/models/train", json={"target": "rm -rf"}).status_code == 422


def test_csrf_header_and_origin_required(env):
    c = client(env, "a@example.com")
    token = c.cookies["codelens"]
    bare = TestClient(env[0], headers={"Cookie": f"codelens={token}"})
    assert bare.post("/api/analyze", json={"code": BAD}).status_code == 403
    assert bare.post("/api/auth/logout").status_code == 403
    assert c.post("/api/analyze", json={"code": BAD}, headers={"Origin": "https://evil.example"}).status_code == 403


def test_password_change_logs_out_other_devices(env):
    a = client(env, "a@example.com")
    b = client(env)
    b.post("/api/auth/login", json={"email": "a@example.com", "password": PW})
    assert a.post("/api/auth/password", json={"current": "wrong", "new": "another good pw"}).status_code == 400
    assert a.post("/api/auth/password", json={"current": PW, "new": "another good pw"}).status_code == 200
    assert a.get("/api/auth/me").status_code == 200
    assert b.get("/api/auth/me").status_code == 401
    assert b.post("/api/auth/login", json={"email": "a@example.com", "password": PW}).status_code == 401


def test_delete_account_removes_only_own_data(env):
    a, b = client(env, "a@example.com"), client(env, "b@example.com")
    for c in (a, b):
        c.post("/api/analyze/project", data={"name": "p"}, files=[("files", ("a.c", BAD))])
    assert a.post("/api/auth/delete", json={"password": "wrong"}).status_code == 400
    assert a.post("/api/auth/delete", json={"password": PW}).status_code == 200
    with env[1]() as s:
        assert [s.scalar(select(func.count()).select_from(t)) for t in (User, Scan, Finding, Report, Project, UserSession)] == [1] * 6
    assert a.get("/api/auth/me").status_code == 401 and b.get("/api/findings").json()["total"] == 1


def test_text_postgres_cannot_store_is_rejected_cleanly(env):
    c = client(env, "a@example.com")
    assert c.post("/api/analyze", content=b'{"code": "int x; \\ud800"}', headers={"Content-Type": "application/json"}).status_code == 422
    assert c.get("/api/findings?cwe=%00").status_code == 400
    name = "v" * 600
    r = c.post("/api/analyze", json={"code": f"void f(char *{name}) {{ free({name}); free({name}); }}"})
    assert r.status_code == 200 and len(r.json()["findings"][0]["title"]) == 400


def test_production_mode(tmp_path, monkeypatch):
    e = Engine(predictor=None)
    monkeypatch.delenv("CODELENS_HOSTS", raising=False)
    monkeypatch.delenv("RENDER_EXTERNAL_HOSTNAME", raising=False)
    with pytest.raises(RuntimeError):
        main.create_app(db_url(tmp_path), e, production=True)
    monkeypatch.setenv("CODELENS_HOSTS", "site.example")
    dist = tmp_path / "dist"
    (dist / "assets").mkdir(parents=True)
    (dist / "index.html").write_text("SITE")
    (tmp_path / "secret.txt").write_text("SECRET")
    e_url = db_url(tmp_path)
    c = TestClient(main.create_app(e_url, e, production=True, frontend=dist), base_url="https://site.example", headers=H)
    r = c.post("/api/auth/signup", json={"email": "x@example.com", "name": "X", "password": PW}, headers={"Origin": "https://site.example"})
    cookie = r.headers["set-cookie"]
    assert cookie.startswith("__Host-codelens=") and all(x in cookie for x in ("HttpOnly", "Secure", "SameSite=lax", "Path=/"))
    assert "max-age" in r.headers["strict-transport-security"] and r.headers["cache-control"] == "no-store"
    assert c.get("/dashboard").text == "SITE" and c.get("/api/nope").status_code == 404 and c.get("/assets/x.js").status_code == 404
    with connect(str(e_url), housekeeping=False).begin() as s:
        s.query(User).update({"is_admin": True})
    live = {"Cookie": cookie.split(";")[0]}
    assert c.post("/api/models/train", json={"target": "cwe"}, headers=live).status_code == 409
    assert c.get("/api/models/status", headers=live).json()["training"] is False
    assert "SECRET" not in c.get("/..%2fsecret.txt").text and c.get("/openapi.json").text == "SITE"
    assert c.post("/api/auth/logout", headers={"Origin": "http://localhost:5173"}).status_code == 403


@pytest.mark.parametrize("configured,blocked", [(True, 201), (False, 429)])
def test_ip_header_is_trusted_only_when_configured(env, monkeypatch, configured, blocked):
    monkeypatch.setenv("CODELENS_IP_HEADER", "cf-connecting-ip" if configured else "")
    monkeypatch.setattr(auth_mod, "SIGNUPS_PER_IP", 1)
    for i, want in ((1, 201), (2, blocked)):
        r = client(env).post("/api/auth/signup", json={"email": f"u{i}@example.com", "name": "N", "password": PW}, headers={"CF-Connecting-IP": f"9.9.9.{i}"})
        assert r.status_code == want


def test_render_hostname_is_used(tmp_path, monkeypatch):
    monkeypatch.delenv("CODELENS_HOSTS", raising=False)
    monkeypatch.setenv("RENDER_EXTERNAL_HOSTNAME", "x.onrender.com")
    app = main.create_app(db_url(tmp_path), Engine(predictor=None), production=True, frontend=tmp_path / "none")
    assert TestClient(app, base_url="https://x.onrender.com").get("/api/health").status_code == 200
    assert TestClient(app, base_url="https://evil.example").get("/api/health").status_code == 400


@pytest.mark.parametrize("sent,second", [("k" * 40, 201), ("wrong" * 8, 429), ("", 429), ("é" * 40, 429)])
def test_forwarded_visitor_address_needs_the_proxy_secret(env, monkeypatch, sent, second):
    monkeypatch.setenv("CODELENS_PROXY_SECRET", "k" * 40)
    monkeypatch.setattr(auth_mod, "SIGNUPS_PER_IP", 1)
    for i, want in ((1, 201), (2, second)):
        r = client(env).post("/api/auth/signup", json={"email": f"u{i}@example.com", "name": "N", "password": PW},
                             headers={"X-CodeLens-IP": f"9.9.9.{i}", "X-CodeLens-Proxy": sent.encode("latin-1")})
        assert r.status_code == want


def test_empty_proxy_secret_is_never_accepted(env, monkeypatch):
    monkeypatch.setenv("CODELENS_PROXY_SECRET", "")
    monkeypatch.setattr(auth_mod, "SIGNUPS_PER_IP", 1)
    codes = [client(env).post("/api/auth/signup", json={"email": f"u{i}@example.com", "name": "N", "password": PW},
                              headers={"X-CodeLens-IP": f"9.9.9.{i}", "X-CodeLens-Proxy": ""}).status_code for i in (1, 2)]
    assert codes == [201, 429]


def test_extra_origins(tmp_path, monkeypatch):
    monkeypatch.setenv("CODELENS_HOSTS", "back.example")
    monkeypatch.setenv("CODELENS_ORIGINS", "https://site.vercel.app/")
    c = TestClient(main.create_app(db_url(tmp_path), Engine(predictor=None), production=True, frontend=tmp_path / "none"), base_url="https://back.example", headers=H)
    post = lambda o: c.post("/api/auth/logout", headers={"Origin": o}).status_code
    assert post("https://site.vercel.app") == 200
    assert {post(o) for o in ("https://evil.vercel.app", "http://site.vercel.app", "https://site.vercel.app.evil.example", "null")} == {403}
    make = lambda: TestClient(main.create_app(db_url(tmp_path), Engine(predictor=None), production=True, frontend=tmp_path / "none"), base_url="https://back.example", headers=H)
    for value, want in (("*", 403), ("https://*.vercel.app", 403), ("http://site.vercel.app", 403), ("null", 403),
                        ("site.vercel.app", 200), ("https://Site.vercel.app/login?x", 200), ("junk junk, https://site.vercel.app", 200)):
        monkeypatch.setenv("CODELENS_ORIGINS", value)
        assert make().post("/api/auth/logout", headers={"Origin": "https://site.vercel.app"}).status_code == want, value


@pytest.mark.parametrize("raw", ["postgresql://u:p@h/d?sslmode=require", "'postgresql://u:p@h/d?sslmode=require'",
                                 "psql 'postgresql://u:p@h/d?sslmode=require'", "  postgresql://u:p@h/d?sslmode=require  "])
def test_database_address_as_copied_from_a_dashboard(monkeypatch, raw):
    from app.db import database_url
    monkeypatch.setenv("CODELENS_DATABASE_URL", raw)
    assert database_url() == "postgresql://u:p@h/d?sslmode=require"


@pytest.mark.parametrize("url", ["not a url SECRETPW", "postgresql://bob:SECRETPW@127.0.0.1:1/x"])
def test_startup_failure_is_explained_without_secrets(monkeypatch, capsys, url):
    from app import db, serve
    monkeypatch.setenv("CODELENS_DATABASE_URL", url)
    monkeypatch.setenv("CODELENS_HOSTS", "x.example")
    monkeypatch.setenv("CODELENS_ENV", "production")
    monkeypatch.setattr(db.time, "sleep", lambda s: None)
    with pytest.raises(SystemExit):
        serve.main()
    err = capsys.readouterr().err
    assert "STARTUP FAILED" in err and "CODELENS_DATABASE_URL" in err and "SECRETPW" not in err and "bob" not in err
