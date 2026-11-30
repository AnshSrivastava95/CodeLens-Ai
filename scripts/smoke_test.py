"""End-to-end check against running servers, through the frontend proxy."""
import secrets
import sys

import requests

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:5173"
CODE = "#include <string.h>\nvoid f(char *s) {\n  char b[8];\n  strcpy(b, s);\n  chmod(s, 0777);\n}\n"


def main():
    s = requests.Session()
    s.headers["X-CodeLens"] = "1"
    assert "root" in s.get(BASE, timeout=30).text
    print("health", s.get(f"{BASE}/api/health", timeout=30).json())
    pw = secrets.token_urlsafe(16)
    r = s.post(f"{BASE}/api/auth/signup", json={"email": f"smoke-{secrets.token_hex(6)}@example.com", "name": "Smoke", "password": pw}, timeout=60)
    r.raise_for_status()
    s.headers["Cookie"] = r.headers["Set-Cookie"].split(";")[0]  # Secure cookies are not sent over plain HTTP otherwise
    try:
        check(s)
    finally:
        s.post(f"{BASE}/api/auth/delete", json={"password": pw}, timeout=60).raise_for_status()
    print("SMOKE TEST PASSED (temporary account deleted)")


def check(s):
    r = s.post(f"{BASE}/api/analyze", json={"code": CODE, "use_transformer": "--transformer" in sys.argv},
               timeout=200)
    r.raise_for_status()
    d = r.json()
    for f in d["findings"]:
        print(f["severity"], f["cwe_id"], f["detection_source"], f["title"], f["start_line"])
    print("functions", d["scan"]["functions"], "ms", d["scan"]["duration_ms"])
    print("warnings", d["scan"]["warnings"])
    assert any(f["cwe_id"] == "CWE-120" and f["start_line"] == 4 for f in d["findings"])
    for x in ("json", "csv", "pdf"):
        e = s.get(f"{BASE}/api/reports/{d['report_id']}?format={x}&download=true", timeout=30)
        assert e.status_code == 200 and e.content, x
    for p in ("models/status", "datasets/status", "analytics/summary", "findings", "reports"):
        assert s.get(f"{BASE}/api/{p}", timeout=30).status_code == 200, p


if __name__ == "__main__":
    main()
