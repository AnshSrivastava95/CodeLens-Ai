"""Runs the analyzers, adds ML evidence and emits the unified finding schema.

detection_source is 'static', 'ml' or 'combined'. A combined finding is a static finding
inside a function the ML model also flagged. ML operates on whole functions, so an ML-only
finding spans the function and claims no exact line.
"""
import uuid

from . import external, knowledge, rules

LANGUAGES = {"c": (".c", ".h"), "cpp": (".cpp", ".cc", ".cxx", ".hpp", ".hh")}
CONTEXT = 2


def detect_language(code, filename=None):
    if filename:
        ext = "." + filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
        for lang, exts in LANGUAGES.items():
            if ext in exts and ext != ".h":
                return lang
    cpp = ("std::", "template<", "template <", "namespace ", "#include <iostream>", "nullptr", "public:", "private:")
    return "cpp" if any(t in code for t in cpp) else "c"


class Engine:
    def __init__(self, semgrep=None, cppcheck=None, predictor=None):
        self.semgrep, self.cppcheck, self.predictor = semgrep, cppcheck, predictor

    def status(self):
        return {"tree_sitter_rules": True, "semgrep": bool(self.semgrep), "cppcheck": bool(self.cppcheck)}

    def analyze(self, code, language, file_path="input", use_ml=True, use_transformer=False):
        warnings, lines = [], code.splitlines()
        raw, root = rules.analyze(code, language)
        for f in raw:
            f["tool"] = "tree-sitter rules"
        for name, exe, fn in (("semgrep", self.semgrep, external.semgrep), ("cppcheck", self.cppcheck, external.cppcheck)):
            if not exe:
                warnings.append(f"{name} is not installed; its checks were skipped.")
                continue
            try:
                for f in fn(exe, code, language):
                    if not any(g["cwe_id"] == f["cwe_id"] and g["start_line"] == f["start_line"] for g in raw):
                        raw.append({**f, "tool": name})
            except Exception as e:  # an optional tool must never fail the scan
                warnings.append(f"{name} failed ({type(e).__name__}); its checks were skipped.")
        if root.has_error:
            warnings.append("The source has syntax the parser could not fully understand; results may be incomplete.")

        fns = rules.functions(root)
        predictions = None
        if use_ml and self.predictor:
            if not fns:
                warnings.append("No complete function was found, so the function-level ML model did not run.")
            else:
                try:
                    predictions, w = self.predictor.predict([f[3][:20000] for f in fns], use_transformer)
                    warnings += w
                except Exception as e:
                    warnings.append(f"ML inference failed ({type(e).__name__}); only static analysis ran.")
        elif use_ml:
            warnings.append("ML model unavailable. Only static analysis ran.")

        findings, reports = [], []
        covered = set()
        for f in raw:
            hit = next((k for k, fn in enumerate(fns) if fn[1] <= f["start_line"] <= fn[2]), None)
            p = predictions[hit] if predictions and hit is not None else None
            evidence = [{"type": "static", "tool": f["tool"], "detail": f["description"]}]
            source = "static"
            if p and p["flagged"]:
                source, evidence = "combined", evidence + [self._ml_evidence(p, fns[hit])]
                covered.add(hit)
            findings.append(self._finding(f, source, evidence, file_path, language, lines))
        for k, fn in enumerate(fns):
            p = predictions[k] if predictions else None
            reports.append({"name": fn[0], "start_line": fn[1], "end_line": fn[2],
                            "ml": {x: p[x] for x in ("model", "probability", "threshold", "flagged")} if p else None})
            if p and p["flagged"] and k not in covered:
                cwe = p["cwe"]["id"] if p["cwe"] else None
                findings.append(self._finding({
                    "rule_id": f"ML-{p['model']}", "severity": "medium" if p["probability"] >= 0.5 else "low",
                    "confidence": p["probability"], "cwe_id": cwe, "title": f"Function '{fn[0]}' resembles vulnerable code",
                    "description": "Statistical prediction for the whole function. It is not a confirmed vulnerability and no static rule supports it.",
                    "start_line": fn[1], "end_line": fn[2]}, "ml", [self._ml_evidence(p, fn)], file_path, language, lines))
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        findings.sort(key=lambda f: (order[f["severity"]], -f["confidence"], f["start_line"]))
        return {"findings": findings, "functions": reports, "warnings": warnings, "language": language, "lines": len(lines)}

    @staticmethod
    def _ml_evidence(p, fn):
        toks = [{**t, "lines": [ln + fn[1] - 1 for ln in t["lines"]]} for t in p["explanation"]]
        return {"type": "ml", "tool": p["model"], "granularity": "function", "function": fn[0], "probability": p["probability"],
                "threshold": p["threshold"], "cwe": p["cwe"], "tokens": toks, "explanation_model": p.get("explanation_model"),
                "detail": "Features raising the linear model's score. They are correlations, not causes or exact locations."}

    @staticmethod
    def _finding(f, source, evidence, path, language, lines):
        a, b = f["start_line"], min(f["end_line"], f["start_line"] + 60)
        s = max(1, a - CONTEXT)
        limits = {"static": "Heuristic within one function; it does not track data across functions, so false positives and misses are expected.",
                  "ml": "Function-level statistical prediction with a high error rate (see Model Analytics). It does not locate a line.",
                  "combined": "A static rule and the ML model agree. This is stronger evidence but still not confirmation."}[source]
        return {"finding_id": uuid.uuid4().hex, "rule_id": f["rule_id"], "severity": f["severity"], "confidence": round(f["confidence"], 4),
                "confidence_kind": "calibrated model probability" if source == "ml" else "rule-author estimate, not a measured probability",
                "cwe_id": f["cwe_id"], "cwe_name": knowledge.name(f["cwe_id"]), "title": f["title"], "description": f["description"],
                "file_path": path, "language": language, "start_line": a, "end_line": f["end_line"], "snippet_start": s,
                "code_snippet": "\n".join(lines[s - 1:b + CONTEXT]), "remediation": knowledge.remediation(f["cwe_id"]),
                "detection_source": source, "evidence": evidence, "limitations": limits}
