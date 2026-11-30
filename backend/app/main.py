"""FastAPI application. Every scan, finding and report belongs to one user."""
import asyncio
import json
import logging
import re
import threading
import time
from contextlib import asynccontextmanager
from pathlib import PurePosixPath
from typing import Literal

from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, Request, Response, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import and_, func, select
from starlette.middleware.trustedhost import TrustedHostMiddleware

from codelens_ml import config
from codelens_ml.inference import Predictor
from codelens_security import external
from codelens_security.engine import LANGUAGES, Engine, detect_language

from . import ROOT, exports
from .auth import Auth
from .db import database_url as default_database_url
from .db import DatasetVersion, EvaluationRun, Finding, ModelVersion, Project, Report, Scan, TrainingRun, connect
from .jobs import Jobs, Unavailable

MAX_SOURCE = 300_000     # bytes per file
MAX_BODY = 6_000_000     # bytes per request
MAX_FILES = 50
TIMEOUT = 180            # seconds per request
DEV_ORIGINS = ["http://localhost:5173", "http://127.0.0.1:5173"]
CSRF_HEADER = "x-codelens"  # a custom header forces a CORS preflight, which other sites fail
EXTENSIONS = {e for v in LANGUAGES.values() for e in v}
PENALTY = {"critical": 25, "high": 10, "medium": 3, "low": 1}
FORMULA = "100 minus the sum of penalty x confidence over findings (critical 25, high 10, medium 3, low 1), floored at 0. The dashboard shows the mean of the latest 20 scans. It is a triage aid, not proof of security."
DISCLAIMER = "Findings are potential issues that need review. The absence of findings does not mean the code is secure."


class JsonFormatter(logging.Formatter):
    def format(self, r):
        return json.dumps({"time": self.formatTime(r), "level": r.levelname, "event": r.getMessage(), **getattr(r, "extra_fields", {})})


log = logging.getLogger("codelens")
if not log.handlers:
    h = logging.StreamHandler()
    h.setFormatter(JsonFormatter())
    log.addHandler(h)
    log.setLevel(logging.INFO)
    log.propagate = False


class AnalyzeRequest(BaseModel):
    code: str = Field(max_length=MAX_SOURCE)
    language: Literal["auto", "c", "cpp"] = "auto"
    filename: str | None = Field(default=None, max_length=255)
    use_ml: bool = True
    use_transformer: bool = False


class JobRequest(BaseModel):
    target: Literal["baseline", "cwe", "transformer"]


class BodyLimit:
    """Counts bytes as they arrive, so a missing or false Content-Length cannot bypass the limit."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        size, started = 0, False

        class TooLarge(Exception):
            pass

        async def limited():
            nonlocal size
            m = await receive()
            size += len(m.get("body", b""))
            if size > MAX_BODY:
                raise TooLarge
            return m

        async def tracked(m):
            nonlocal started
            if size > MAX_BODY and not started:
                raise TooLarge  # the framework may have turned our exception into a 400
            started = True
            await send(m)

        declared = dict(scope["headers"]).get(b"content-length", b"0")
        try:
            if declared.isdigit() and int(declared) > MAX_BODY:
                raise TooLarge
            await self.app(scope, limited, tracked)
        except TooLarge:
            if not started:
                await JSONResponse({"detail": "Request is too large."}, 413)(scope, receive, send)


def safe_name(name):
    """Display label only: uploaded names are never used as filesystem paths."""
    parts = [p for p in PurePosixPath((name or "input").replace("\\", "/")).parts if p not in ("..", ".", "/") and ":" not in p]
    return re.sub(r"[^\w.\-/ +]", "_", "/".join(parts))[-250:] or "input"


def as_dict(o):
    return {c.name: getattr(o, c.name) for c in o.__table__.columns}


def scan_dict(s):
    return {**as_dict(s), "report_id": s.report.id if s.report else None, "finding_count": len(s.findings)}


def score(findings):
    return round(max(0.0, 100 - sum(PENALTY[f["severity"]] * f["confidence"] for f in findings)), 1)


def default_engine():
    sem = external.find(config.setting("CODELENS_SEMGREP"), config.HOME / "venv-semgrep" / "Scripts" / "semgrep.exe", "semgrep")
    cpp = external.find(config.setting("CODELENS_CPPCHECK"), "cppcheck", r"C:\Program Files\Cppcheck\cppcheck.exe")
    return Engine(sem, cpp, Predictor())


def read_json(path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def create_app(database_url=None, engine=None, production=None, frontend=None):
    production = config.setting("CODELENS_ENV") == "production" if production is None else production
    hosts = [h.strip() for h in (config.setting("CODELENS_HOSTS") or config.setting("RENDER_EXTERNAL_HOSTNAME")).split(",") if h.strip()]
    if production and (not hosts or "*" in hosts):
        raise RuntimeError("CODELENS_HOSTS must list the site's host names in production.")
    origins = [f"https://{h}" for h in hosts] if production else DEV_ORIGINS + ["http://127.0.0.1:8100"]
    for o in filter(None, (x.strip().rstrip("/") for x in config.setting("CODELENS_ORIGINS").split(","))):
        o = o.lower() if "://" in o else f"https://{o.lower()}"
        m = re.fullmatch(r"(https://[a-z0-9.-]+(?::\d+)?)(?:/.*)?", o)
        if m:
            origins.append(m[1])
        else:  # skipping is safe: an address that is not listed is refused
            log.error("ignored an invalid address in CODELENS_ORIGINS")
    session = connect(database_url or default_database_url())
    auth = Auth(session, secure=production)
    User_ = Depends(auth.user)
    engine = engine or default_engine()
    jobs = Jobs(session)
    slots = asyncio.Semaphore(1 if production else 2)
    training = not production

    @asynccontextmanager
    async def lifespan(_):
        if production and engine.predictor:  # load models now, so the first visitor does not wait
            def warm():
                try:
                    engine.predictor.predict(["int f(void) { return 0; }"])
                    log.info("models ready")
                except Exception as e:
                    log.error(f"model warm-up failed: {type(e).__name__}")
            threading.Thread(target=warm, daemon=True).start()
        yield
        worker = getattr(engine.predictor, "worker", None)
        if worker:
            worker.close()

    app = FastAPI(title="CodeLens X", version="0.2.0", lifespan=lifespan,
                  **({"docs_url": None, "redoc_url": None, "openapi_url": None} if production else {}))

    @app.exception_handler(RequestValidationError)
    async def invalid(_, e):
        # The default handler echoes the input, which can be a password or source code.
        return JSONResponse({"detail": [{"loc": [x for x in d["loc"] if x in ("body", "query", "path") or isinstance(x, int) or str(x).isidentifier()],
                                         "msg": d["msg"].removeprefix("Value error, ")} for d in e.errors()]}, 422)

    @app.middleware("http")
    async def guard(request: Request, call_next):
        t = time.perf_counter()
        origin = request.headers.get("origin")
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            if (origin and origin not in origins) or request.headers.get(CSRF_HEADER) != "1":
                return JSONResponse({"detail": "Cross-origin request refused."}, 403)
        if "\x00" in request.url.path or "%00" in request.url.query:
            return JSONResponse({"detail": "Invalid request."}, 400)
        try:
            response = await call_next(request)
        except Exception as e:
            log.error("unhandled", extra={"extra_fields": {"path": request.url.path, "error": type(e).__name__}}, exc_info=False)
            raise
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "same-origin"
        if request.url.path.startswith("/api"):
            response.headers["Cache-Control"] = "no-store"
        if not request.url.path.startswith(("/docs", "/redoc")):
            response.headers["Content-Security-Policy"] = ("default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; "
                                                           "worker-src 'self' blob:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
        if production:
            response.headers["Strict-Transport-Security"] = "max-age=31536000"
        log.info("request", extra={"extra_fields": {"method": request.method, "path": request.url.path, "status": response.status_code,
                                                    "ms": round((time.perf_counter() - t) * 1000)}})
        return response

    app.add_middleware(BodyLimit)
    app.add_middleware(CORSMiddleware, allow_origins=origins, allow_credentials=True, allow_methods=["GET", "POST"], allow_headers=["Content-Type", CSRF_HEADER])
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=hosts if production else ["localhost", "127.0.0.1", "testserver"])
    app.include_router(auth.router)

    def check(code, name):
        if not code.strip():
            raise HTTPException(422, f"{name}: the source is empty.")
        if len(code.encode("utf-8", "replace")) > MAX_SOURCE:
            raise HTTPException(413, f"{name}: larger than {MAX_SOURCE} bytes.")
        if any(0xD800 <= ord(c) <= 0xDFFF for c in code):
            raise HTTPException(422, f"{name}: the text is not valid Unicode.")
        if "\x00" in code:
            raise HTTPException(422, f"{name}: this looks like a binary file.")

    async def scan(user, items, label, use_ml, use_transformer, project=None):
        await asyncio.to_thread(auth.use_scan, user)
        t = time.perf_counter()

        def work():
            return [engine.analyze(code, lang, name, use_ml, use_transformer) for name, code, lang in items]

        async with slots:
            try:
                results = await asyncio.wait_for(asyncio.to_thread(work), TIMEOUT)
            except asyncio.TimeoutError:
                raise HTTPException(504, "Analysis timed out.")
        findings = [{**f, "title": f["title"][:400], "rule_id": f["rule_id"][:100]} for r in results for f in r["findings"]]
        langs = {r["language"] for r in results}
        with session.begin() as s:
            row = Scan(user_id=user.id, name=label, language=langs.pop() if len(langs) == 1 else "mixed", files=len(items), lines=sum(r["lines"] for r in results),
                       duration_ms=round((time.perf_counter() - t) * 1000), score=score(findings),
                       warnings=list(dict.fromkeys(w for r in results for w in r["warnings"])),
                       functions=[{**f, "file_path": i[0]} for r, i in zip(results, items) for f in r["functions"]])
            if project:
                p = Project(user_id=user.id, name=project)
                s.add(p)
                s.flush()
                row.project_id = p.id
            row.findings = [Finding(**f) for f in findings]
            row.report = Report()
            s.add(row)
            s.flush()
            return {"scan": scan_dict(row), "report_id": row.report.id, "findings": [as_dict(f) for f in row.findings], "disclaimer": DISCLAIMER}

    async def read_upload(f):
        name = safe_name(f.filename)
        if PurePosixPath(name).suffix.lower() not in EXTENSIONS:
            raise HTTPException(415, f"{name}: unsupported file type. Use {', '.join(sorted(EXTENSIONS))}.")
        raw = await f.read(MAX_SOURCE + 1)
        if len(raw) > MAX_SOURCE:
            raise HTTPException(413, f"{name}: larger than {MAX_SOURCE} bytes.")
        code = raw.decode("utf-8-sig", "replace")
        check(code, name)
        return name, code, detect_language(code, name)

    @app.get("/api/health")
    def health():
        return {"status": "ok", "version": app.version, "analyzers": engine.status()}

    @app.post("/api/analyze")
    async def analyze(req: AnalyzeRequest, user=User_):
        name = safe_name(req.filename)
        check(req.code, name)
        lang = detect_language(req.code, req.filename) if req.language == "auto" else req.language
        return await scan(user, [(name, req.code, lang)], name, req.use_ml, req.use_transformer)

    @app.post("/api/analyze/file")
    async def analyze_file(user=User_, file: UploadFile = File(...), use_ml: bool = Form(True), use_transformer: bool = Form(False)):
        item = await read_upload(file)
        return await scan(user, [item], item[0], use_ml, use_transformer)

    @app.post("/api/analyze/project")
    async def analyze_project(user=User_, files: list[UploadFile] = File(...), name: str = Form("project", max_length=200),
                              use_ml: bool = Form(True), use_transformer: bool = Form(False)):
        if len(files) > MAX_FILES:
            raise HTTPException(413, f"At most {MAX_FILES} files per project scan.")
        items = [await read_upload(f) for f in files]
        name = safe_name(name)[:200]
        return await scan(user, items, name, use_ml, use_transformer, project=name)

    @app.get("/api/findings")
    def findings(user=User_, severity: str | None = None, cwe: str | None = None, language: str | None = None, source: str | None = None,
                 scan_id: str | None = None, limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0)):
        mine = Finding.scan_id.in_(select(Scan.id).where(Scan.user_id == user.id))
        q = select(Finding).where(mine)
        for col, v in ((Finding.severity, severity), (Finding.cwe_id, cwe), (Finding.language, language),
                       (Finding.detection_source, source), (Finding.scan_id, scan_id)):
            if v:
                q = q.where(col == v)
        with session() as s:
            total = s.scalar(select(func.count()).select_from(q.subquery()))
            rows = s.scalars(q.order_by(Finding.created_at.desc(), Finding.start_line).limit(limit).offset(offset)).all()
            return {"total": total, "items": [as_dict(r) for r in rows],
                    "cwes": sorted(c for c in s.scalars(select(Finding.cwe_id).where(mine).distinct()) if c)}

    @app.get("/api/findings/{finding_id}")
    def finding(finding_id: str, user=User_):
        with session() as s:
            r = s.scalar(select(Finding).join(Scan).where(Finding.finding_id == finding_id, Scan.user_id == user.id))
            if not r:
                raise HTTPException(404, "Finding not found.")
            return as_dict(r)

    @app.get("/api/reports")
    def reports(user=User_, limit: int = Query(100, ge=1, le=500)):
        with session() as s:
            return [scan_dict(x) for x in s.scalars(select(Scan).where(Scan.user_id == user.id).order_by(Scan.created_at.desc()).limit(limit))]

    @app.get("/api/reports/{report_id}")
    def report(report_id: str, user=User_, format: Literal["json", "csv", "pdf"] = "json", download: bool = False):
        with session() as s:
            r = s.scalar(select(Report).join(Scan).where(Report.id == report_id, Scan.user_id == user.id))
            if not r:
                raise HTTPException(404, "Report not found.")
            data = {"report_id": r.id, "scan": scan_dict(r.scan), "findings": [as_dict(f) for f in r.scan.findings],
                    "score_formula": FORMULA, "disclaimer": DISCLAIMER}
        head = {"Content-Disposition": f'attachment; filename="codelens-{report_id[:8]}.{format}"'}
        if format == "csv":
            return Response(exports.to_csv(data), media_type="text/csv; charset=utf-8", headers=head)
        if format == "pdf":
            return Response(exports.to_pdf(data), media_type="application/pdf", headers=head)
        if download:
            return Response(json.dumps(data, indent=2, default=str), media_type="application/json", headers=head)
        return data

    @app.get("/api/models/status")
    def models(user=User_):
        metrics = {}
        for p in sorted(config.REPORTS.glob("*_metrics.json")):
            m = read_json(p)
            if m:
                metrics[p.name.removesuffix("_metrics.json")] = m
        with session.begin() as s:
            for name, m in metrics.items():
                if not m.get("trained_at"):
                    continue
                s.merge(ModelVersion(id=f"{name}@{m['trained_at']}", name=name, trained_at=m["trained_at"], dataset=m["dataset"]))
                key = f"{name}@{m['evaluated_at']}"
                if not s.get(EvaluationRun, key):
                    s.add(EvaluationRun(id=key, target=name, status="completed", metrics=m))
            runs = [{**as_dict(r), "kind": "train"} for r in s.scalars(select(TrainingRun).order_by(TrainingRun.started_at.desc()).limit(10))]
            runs += [{"id": r.id, "target": r.target, "status": r.status, "started_at": r.started_at, "kind": "evaluate"}
                     for r in s.scalars(select(EvaluationRun).order_by(EvaluationRun.started_at.desc()).limit(10))]
            versions = [as_dict(v) for v in s.scalars(select(ModelVersion).order_by(ModelVersion.trained_at.desc()))]
        return {"available": engine.predictor.status() if engine.predictor else {}, "analyzers": engine.status(), "training": training,
                "metrics": metrics, "versions": versions, "runs": runs}

    @app.get("/api/datasets/status")
    def datasets(user=User_):
        d = config.SUMMARIES
        summary, synth = read_json(d / "dataset_summary.json"), read_json(d / "synthetic_summary.json")
        out = []
        if summary:
            src = summary["source"]
            out.append({**src, "synthetic": False, "splits": summary["splits"], "preprocessing": read_json(d / "preprocessing_report.json"),
                        "leakage": read_json(d / "leakage_check.json"),
                        "status": "processed" if (config.PROCESSED / "train.jsonl").exists() else "summary only (data files missing)"})
            with session.begin() as s:
                s.merge(DatasetVersion(id=f"{src['name']}@{src['revision']}", name=src["name"], version=src["version"], info=summary))
        if synth:
            out.append({"name": "CodeLens X synthetic", "version": "1", "synthetic": True, "license": "Generated by this project",
                        "origin": "codelens_ml.synthetic", "splits": synth["splits"], "leakage": None, "preprocessing": None,
                        "status": "generated" if (config.SYNTHETIC / "synthetic_train.jsonl").exists() else "summary only (data files missing)",
                        "note": "Not used for training or for the real-world benchmark."})
        return {"datasets": out}

    def start(target, kind):
        if not training:
            raise HTTPException(409, "Training is turned off on the live site.")
        try:
            return {"run_id": jobs.start(target, kind), "status": "running"}
        except Unavailable as e:
            raise HTTPException(409, str(e))

    @app.post("/api/models/train", status_code=202)
    def train(req: JobRequest, admin=Depends(auth.admin)):
        return start(req.target, "train")

    @app.post("/api/models/evaluate", status_code=202)
    def evaluate(req: JobRequest, admin=Depends(auth.admin)):
        return start(req.target, "evaluate")

    @app.get("/api/analytics/summary")
    def summary(user=User_):
        with session() as s:
            group = lambda col: {k or "unassigned": n for k, n in s.execute(select(col, func.count()).join(Scan, and_(Scan.id == Finding.scan_id, Scan.user_id == user.id)).group_by(col))}
            recent = s.scalars(select(Scan).where(Scan.user_id == user.id).order_by(Scan.created_at.desc()).limit(20)).all()
            sev = group(Finding.severity)
            return {"total_scans": s.scalar(select(func.count()).select_from(Scan).where(Scan.user_id == user.id)), "total_findings": sum(sev.values()),
                    "severity": sev, "cwe": group(Finding.cwe_id), "source": group(Finding.detection_source),
                    "score": round(sum(x.score for x in recent) / len(recent), 1) if recent else None, "score_formula": FORMULA,
                    "recent": [scan_dict(x) for x in recent[:8]]}

    dist = frontend or ROOT / "frontend" / "dist"
    if (dist / "index.html").exists():  # single-origin deployment: the API also serves the built site
        allowed = {p.relative_to(dist).as_posix(): p for p in dist.rglob("*") if p.is_file()}

        @app.get("/{path:path}", include_in_schema=False)
        def site(path: str):
            if path == "api" or path.startswith("api/") or (path.startswith("assets/") and path not in allowed):
                raise HTTPException(404, "Not found.")
            return FileResponse(allowed.get(path, dist / "index.html"))

    return app
