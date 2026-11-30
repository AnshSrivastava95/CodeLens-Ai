import builtins
import os
import subprocess
import tempfile

import pytest
from fastapi.testclient import TestClient

from app import exports, main
from conftest import db_url
from codelens_ml.inference import Predictor
from codelens_security.engine import Engine

BAD = "#include <stdio.h>\nvoid f(char *s) {\n  gets(s);\n}\n"


@pytest.fixture
def client(tmp_path):
    (tmp_path / "models").mkdir()
    app = main.create_app(db_url(tmp_path), Engine(predictor=Predictor(tmp_path / "models")))
    with TestClient(app, headers={"X-CodeLens": "1"}) as c:
        assert c.post("/api/auth/signup", json={"email": "t@example.com", "name": "T", "password": "correct horse 9"}).status_code == 201
        yield c


def test_health(client):
    r = client.get("/api/health").json()
    assert r["status"] == "ok" and r["analyzers"]["tree_sitter_rules"] is True


def test_analyze_persists_and_serializes_findings(client):
    r = client.post("/api/analyze", json={"code": BAD}).json()
    f = r["findings"][0]
    assert (f["cwe_id"], f["start_line"], f["severity"], f["detection_source"]) == ("CWE-242", 3, "critical", "static")
    assert {"finding_id", "rule_id", "confidence", "title", "description", "file_path", "end_line", "code_snippet", "remediation"} <= f.keys()
    assert "review" in f["remediation"]["notice"]
    got = client.get(f"/api/findings/{f['finding_id']}").json()
    assert got["evidence"] == f["evidence"]


def test_model_unavailable_fallback_is_explicit(client):
    r = client.post("/api/analyze", json={"code": BAD}).json()
    assert any("unavailable" in w for w in r["scan"]["warnings"])
    assert all(x["ml"] is None for x in r["scan"]["functions"])


@pytest.mark.parametrize("payload,status", [
    ({"code": ""}, 422), ({"code": "  \n"}, 422), ({"code": "a\x00b"}, 422), ({}, 422), ({"code": "x", "language": "cobol"}, 422),
    ({"code": "x" * (main.MAX_SOURCE + 1)}, 422), ({"code": "é" * (main.MAX_SOURCE - 10)}, 413),
])
def test_input_validation(client, payload, status):
    assert client.post("/api/analyze", json=payload).status_code == status


def test_body_limit_by_header_and_by_stream(client):
    big = b"x" * (main.MAX_BODY + 1)
    assert client.post("/api/analyze", content=big).status_code == 413

    def chunks():  # no Content-Length
        for _ in range(7):
            yield b"x" * 1_000_000
    assert client.post("/api/analyze", content=chunks()).status_code == 413


def test_file_upload(client):
    assert len(client.post("/api/analyze/file", files={"file": ("a.c", BAD)}).json()["findings"]) == 1
    assert client.post("/api/analyze/file", files={"file": ("a.exe", BAD)}).status_code == 415
    assert client.post("/api/analyze/file", files={"file": ("a.c", "x" * (main.MAX_SOURCE + 1))}).status_code == 413


def test_project_upload(client):
    r = client.post("/api/analyze/project", data={"name": "demo"}, files=[("files", ("a.c", BAD)), ("files", ("b.cpp", BAD))]).json()
    assert r["scan"]["files"] == 2 and {f["file_path"] for f in r["findings"]} == {"a.c", "b.cpp"}
    many = [("files", (f"{i}.c", BAD)) for i in range(main.MAX_FILES + 1)]
    assert client.post("/api/analyze/project", files=many).status_code == 413


@pytest.mark.parametrize("name", ["../../evil.c", "..\\..\\evil.c", "C:\\Windows\\evil.c", "/etc/evil.c", "a/../../evil.c"])
def test_path_traversal_names_become_labels(client, name):
    r = client.post("/api/analyze", json={"code": BAD, "filename": name}).json()
    p = r["findings"][0]["file_path"]
    assert ".." not in p and ":" not in p and not p.startswith(("/", "\\")) and p.endswith("evil.c")


def test_path_traversal_in_ids(client):
    for url in ("/api/reports/..%2F..%2F.env", "/api/findings/..%5C..%5C.env"):
        assert client.get(url).status_code == 404


def test_submitted_code_is_never_executed_or_written(client, monkeypatch, tmp_path):
    def forbidden(*a, **k):
        raise AssertionError("must not run")
    for mod, names in ((subprocess, ("run", "Popen", "call", "check_output")), (os, ("system", "popen", "startfile"))):
        for n in names:
            monkeypatch.setattr(mod, n, forbidden, raising=False)
    monkeypatch.setattr(builtins, "exec", forbidden)
    monkeypatch.setattr(builtins, "eval", forbidden)
    marker = tmp_path / "pwned"
    code = f'#include <stdlib.h>\nint main() {{ system("echo x > {marker.as_posix()}"); return 0; }}'
    assert client.post("/api/analyze", json={"code": code}).status_code == 200
    assert not marker.exists()


def test_temp_files_are_removed(monkeypatch, tmp_path):
    from codelens_security import external
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))

    def fail(cmd, **k):
        assert list(tmp_path.iterdir())
        raise subprocess.TimeoutExpired(cmd, 1)
    monkeypatch.setattr(external.subprocess, "run", fail)
    with pytest.raises(subprocess.TimeoutExpired):
        external.semgrep("semgrep", BAD, "c")
    assert not list(tmp_path.iterdir())


def test_cross_origin_post_and_bad_host_refused(client):
    assert client.post("/api/models/train", json={"target": "baseline"}, headers={"Origin": "https://evil.example"}).status_code == 403
    assert client.get("/api/health", headers={"Host": "evil.example"}).status_code == 400


def test_filters(client):
    client.post("/api/analyze", json={"code": BAD})
    assert client.get("/api/findings?severity=critical").json()["total"] == 1
    assert client.get("/api/findings?severity=low").json()["total"] == 0
    assert client.get("/api/findings?cwe=CWE-242&source=static&language=c").json()["total"] == 1
    assert client.get("/api/findings/none").status_code == 404


def test_reports(client):
    rid = client.post("/api/analyze", json={"code": BAD}).json()["report_id"]
    assert client.get(f"/api/reports/{rid}").json()["findings"]
    assert "CWE-242" in client.get(f"/api/reports/{rid}?format=csv").text
    assert client.get(f"/api/reports/{rid}?format=pdf").content.startswith(b"%PDF")
    assert client.get(f"/api/reports/{rid}?format=exe").status_code == 422


def test_csv_formula_injection():
    f = dict.fromkeys(exports.FIELDS, "")
    f["title"] = "=cmd()"
    assert "'=cmd()" in exports.to_csv({"findings": [f]})


def test_summary_score_is_transparent(client):
    assert client.get("/api/analytics/summary").json()["score"] is None
    f = client.post("/api/analyze", json={"code": BAD}).json()["findings"][0]
    s = client.get("/api/analytics/summary").json()
    assert s["score"] == round(100 - 25 * f["confidence"], 1) and "critical 25" in s["score_formula"]


def test_status_endpoints(client):
    assert client.get("/api/models/status").json()["available"]["baseline"] is False
    assert "datasets" in client.get("/api/datasets/status").json()


def test_train_rejects_unknown_target(client):
    assert client.post("/api/models/train", json={"target": "rm -rf"}).status_code == 403  # not an admin
