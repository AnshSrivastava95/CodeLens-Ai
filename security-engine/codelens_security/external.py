"""Optional external analyzers. Fixed argument lists, no shell, private temp dir, timeouts.

The temp file name is ours, so nothing from the user reaches a command line.
"""
import json
import os
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

RULES = Path(__file__).with_name("semgrep_rules.yml")
SUFFIX = {"c": ".c", "cpp": ".cpp"}
CPPCHECK_SEVERITY = {"error": ("high", 0.7), "warning": ("medium", 0.5), "portability": ("low", 0.4)}


def find(configured, *candidates):
    for c in (configured, *map(str, candidates)):
        if c and (p := shutil.which(c)):
            return p
    return None


def _run(cmd, timeout):
    env = {**os.environ, "PYTHONUTF8": "1", "SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0",
           "PATH": str(Path(cmd[0]).parent) + os.pathsep + os.environ.get("PATH", "")}
    return subprocess.run(cmd, capture_output=True, timeout=timeout, env=env, stdin=subprocess.DEVNULL, shell=False)


def semgrep(exe, code, language, timeout=45):
    with tempfile.TemporaryDirectory(prefix="clx_", ignore_cleanup_errors=True) as d:
        src = Path(d) / f"input{SUFFIX[language]}"
        src.write_text(code, encoding="utf-8", newline="\n")
        r = _run([exe, "scan", "--config", str(RULES), "--json", "--quiet", "--metrics=off", "--disable-version-check",
                  "--no-git-ignore", "--timeout", "10", "--jobs", "1", str(src)], timeout)
    try:
        payload = json.loads(r.stdout.decode("utf-8", "replace"))
    except ValueError as e:
        raise RuntimeError(f"semgrep exited {r.returncode}") from e
    out = []
    for m in payload["results"]:
        x = m["extra"]["metadata"]
        out.append({"rule_id": m["check_id"].split(".")[-1], "severity": x["severity"], "confidence": float(x["confidence"]),
                    "cwe_id": x["cwe"], "title": x["title"], "description": m["extra"]["message"],
                    "start_line": m["start"]["line"], "end_line": m["end"]["line"]})
    return out


def cppcheck(exe, code, language, timeout=30):
    with tempfile.TemporaryDirectory(prefix="clx_", ignore_cleanup_errors=True) as d:
        src = Path(d) / f"input{SUFFIX[language]}"
        src.write_text(code, encoding="utf-8", newline="\n")
        r = _run([exe, "--xml", "--enable=warning,portability", "--quiet", str(src)], timeout)
    out = []
    for e in ET.fromstring(r.stderr).iter("error"):
        loc, sev = e.find("location"), CPPCHECK_SEVERITY.get(e.get("severity"))
        if loc is None or sev is None:
            continue
        line = max(1, int(loc.get("line", 1)))
        out.append({"rule_id": f"cppcheck-{e.get('id')}", "severity": sev[0], "confidence": sev[1],
                    "cwe_id": f"CWE-{e.get('cwe')}" if e.get("cwe") else None, "title": e.get("id"),
                    "description": e.get("msg"), "start_line": line, "end_line": line})
    return out
