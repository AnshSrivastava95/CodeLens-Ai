import subprocess

import pytest

from codelens_security import external, rules
from codelens_security.engine import Engine, detect_language


def ids(body, lang="c"):
    return {f["rule_id"] for f in rules.analyze("void f(char *s, int n) {\n" + body + "\n}", lang)[0]}


@pytest.mark.parametrize("body,rule", [
    ("gets(s);", "CLX-GETS"), ("char b[4]; strcpy(b, s);", "CLX-UNBOUNDED-COPY"),
    ("printf(s);", "CLX-FORMAT"), ("system(s);", "CLX-COMMAND"), ('scanf("%s", s);', "CLX-SCANF"),
    ("free(s); puts(s);", "CLX-UAF"), ("free(s); free(s);", "CLX-DOUBLE-FREE"),
    ("int *p = malloc(4); *p = 1;", "CLX-NULL"), ("char *p = malloc(n * 8);", "CLX-ALLOC-MUL"),
    ("int a[8]; for (int i = 0; i <= 8; i++) a[i] = 0;", "CLX-OFF-BY-ONE"),
    ("char b[8]; memcpy(b, s, n);", "CLX-COPY-LEN"),
])
def test_detects(body, rule):
    assert rule in ids(body)


@pytest.mark.parametrize("body,rule", [
    ('char b[9]; strcpy(b, "constant");', "CLX-UNBOUNDED-COPY"), ('printf("%s", s);', "CLX-FORMAT"),
    ('system("ls");', "CLX-COMMAND"), ('scanf("%7s", s);', "CLX-SCANF"), ("puts(s); free(s);", "CLX-UAF"),
    ("free(s); s = NULL; free(s);", "CLX-DOUBLE-FREE"), ("int *p = malloc(4); if (!p) return; *p = 1;", "CLX-NULL"),
    ("int a[8]; for (int i = 0; i < 8; i++) a[i] = 0;", "CLX-OFF-BY-ONE"),
    ("char b[8]; if (n > 8) return; memcpy(b, s, n);", "CLX-COPY-LEN"),
    ('/* gets(s); */ puts("gets(s)");', "CLX-GETS"),
])
def test_does_not_flag_safe(body, rule):
    assert rule not in ids(body)


def test_line_numbers():
    f = rules.analyze("void f(char *s)\n{\n\n  gets(s);\n}", "c")[0][0]
    assert f["start_line"] == 4


@pytest.mark.parametrize("code", ["", "{{{{", "}" * 50, "int (*", "void f( { strcpy(", "é‮𝕏 void f(){}", "(" * 3000])
def test_malformed_input_does_not_crash(code):
    Engine().analyze(code, "c")


def test_language_detection():
    assert detect_language("int main(){}", "a.c") == "c"
    assert detect_language("int main(){}", "a.cpp") == "cpp"
    assert detect_language("std::string s;") == "cpp"


class Fake:
    def __init__(self, flagged):
        self.flagged = flagged

    def predict(self, codes, use_transformer=False):
        return [{"model": "m", "probability": 0.7, "threshold": 0.5, "flagged": self.flagged, "explanation": [], "cwe": None} for _ in codes], []


@pytest.mark.parametrize("body,flagged,source", [("gets(s);", True, "combined"), ("gets(s);", False, "static"), ("g();", True, "ml")])
def test_detection_source(body, flagged, source):
    r = Engine(predictor=Fake(flagged)).analyze("void f(char *s) {\n%s\n}" % body, "c")
    assert [f["detection_source"] for f in r["findings"]] == [source]


def test_ml_only_finding_spans_function_and_has_no_invented_cwe():
    f = Engine(predictor=Fake(True)).analyze("\nint f() {\n return g();\n}", "c")["findings"][0]
    assert (f["start_line"], f["end_line"], f["cwe_id"]) == (2, 4, None)


def test_failures_of_optional_parts_are_contained(monkeypatch):
    class Broken:
        def predict(self, *_):
            raise RuntimeError

    def boom(*_):
        raise subprocess.TimeoutExpired("x", 1)
    monkeypatch.setattr(external, "semgrep", boom)
    r = Engine(semgrep="x", predictor=Broken()).analyze("void f(char *s) { gets(s); }", "c")
    assert r["findings"] and any("semgrep failed" in w for w in r["warnings"]) and any("ML inference failed" in w for w in r["warnings"])


def test_external_tool_never_receives_user_strings(monkeypatch):
    seen = []

    def fake(cmd, **kw):
        seen.append((cmd, kw))
        return subprocess.CompletedProcess(cmd, 0, b'{"results": []}', b"")
    monkeypatch.setattr(external.subprocess, "run", fake)
    external.semgrep("semgrep", "int x; // $(calc) & whoami", "c")
    cmd, kw = seen[0]
    assert kw["shell"] is False and not any("whoami" in c for c in cmd)


def test_semgrep_integration():
    from app.main import default_engine
    exe = default_engine().semgrep
    if not exe:
        pytest.skip("Semgrep is not installed")
    got = {f["rule_id"] for f in external.semgrep(exe, "void f(char *s) {\n chmod(s, 0777);\n MD5(s, 1, s);\n}\n", "c", 90)}
    assert got == {"clx-chmod-world", "clx-weak-hash"}
