"""SQLAlchemy models. Portable types only, so PostgreSQL works via CODELENS_DATABASE_URL."""
import re
import time
import uuid
from urllib.parse import urlsplit
from datetime import datetime, timezone

from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Integer, String, Text, create_engine, event
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship, sessionmaker

SCHEMA_VERSION = 2


def uid():
    return uuid.uuid4().hex


def now():
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class SchemaInfo(Base):
    __tablename__ = "schema_info"
    version: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)


class User(Base):
    __tablename__ = "users"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=uid)
    email: Mapped[str] = mapped_column(String(254), unique=True)
    name: Mapped[str] = mapped_column(String(80))
    password_hash: Mapped[str] = mapped_column(String(255))
    is_admin: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class UserSession(Base):
    __tablename__ = "user_sessions"
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)


class Attempt(Base):
    __tablename__ = "attempts"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=uid)
    key: Mapped[str] = mapped_column(String(64), index=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now, index=True)


class Project(Base):
    __tablename__ = "projects"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=uid)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), index=True)
    name: Mapped[str] = mapped_column(String(200))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class Scan(Base):
    __tablename__ = "scans"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=uid)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), index=True)
    project_id: Mapped[str | None] = mapped_column(ForeignKey("projects.id"))
    name: Mapped[str] = mapped_column(String(300))
    language: Mapped[str] = mapped_column(String(20))
    files: Mapped[int] = mapped_column(Integer, default=1)
    lines: Mapped[int] = mapped_column(Integer, default=0)
    duration_ms: Mapped[int] = mapped_column(Integer, default=0)
    score: Mapped[float] = mapped_column(Float, default=100)
    warnings: Mapped[list] = mapped_column(JSON, default=list)
    functions: Mapped[list] = mapped_column(JSON, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now, index=True)
    findings: Mapped[list["Finding"]] = relationship(back_populates="scan", cascade="all, delete-orphan")
    report: Mapped["Report"] = relationship(back_populates="scan", cascade="all, delete-orphan", uselist=False)


class Finding(Base):
    __tablename__ = "findings"
    finding_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id"), index=True)
    rule_id: Mapped[str] = mapped_column(String(100))
    severity: Mapped[str] = mapped_column(String(10), index=True)
    confidence: Mapped[float] = mapped_column(Float)
    confidence_kind: Mapped[str] = mapped_column(String(100))
    cwe_id: Mapped[str | None] = mapped_column(String(20), index=True)
    cwe_name: Mapped[str] = mapped_column(String(200))
    title: Mapped[str] = mapped_column(String(400))
    description: Mapped[str] = mapped_column(Text)
    file_path: Mapped[str] = mapped_column(String(300))
    language: Mapped[str] = mapped_column(String(20), index=True)
    start_line: Mapped[int] = mapped_column(Integer)
    end_line: Mapped[int] = mapped_column(Integer)
    snippet_start: Mapped[int] = mapped_column(Integer)
    code_snippet: Mapped[str] = mapped_column(Text)
    remediation: Mapped[dict] = mapped_column(JSON)
    detection_source: Mapped[str] = mapped_column(String(10), index=True)
    evidence: Mapped[list] = mapped_column(JSON)
    limitations: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    scan: Mapped[Scan] = relationship(back_populates="findings")


class Report(Base):
    __tablename__ = "reports"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=uid)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    scan: Mapped[Scan] = relationship(back_populates="report")


class DatasetVersion(Base):
    __tablename__ = "dataset_versions"
    id: Mapped[str] = mapped_column(String(100), primary_key=True)
    name: Mapped[str] = mapped_column(String(100))
    version: Mapped[str] = mapped_column(String(50))
    info: Mapped[dict] = mapped_column(JSON)


class ModelVersion(Base):
    __tablename__ = "model_versions"
    id: Mapped[str] = mapped_column(String(100), primary_key=True)  # name@trained_at
    name: Mapped[str] = mapped_column(String(60))
    trained_at: Mapped[str] = mapped_column(String(40))
    dataset: Mapped[str] = mapped_column(String(100))


class TrainingRun(Base):
    __tablename__ = "training_runs"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=uid)
    target: Mapped[str] = mapped_column(String(30))
    status: Mapped[str] = mapped_column(String(20), default="running")
    exit_code: Mapped[int | None] = mapped_column(Integer)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class EvaluationRun(Base):
    __tablename__ = "evaluation_runs"
    id: Mapped[str] = mapped_column(String(120), primary_key=True)  # model@evaluated_at or job id
    target: Mapped[str] = mapped_column(String(60))
    status: Mapped[str] = mapped_column(String(20), default="completed")
    exit_code: Mapped[int | None] = mapped_column(Integer)
    metrics: Mapped[dict | None] = mapped_column(JSON)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


def database_url():
    from codelens_ml import config
    url = config.setting("CODELENS_DATABASE_URL")
    if url:
        # Accept what dashboards offer to copy: quoted strings and "psql '...'" commands.
        found = re.search(r"(?:postgres(?:ql)?(?:\+psycopg)?|sqlite)://[^\s'\"]+", url)
        if not found:
            raise RuntimeError("CODELENS_DATABASE_URL is not a database address. It must start with postgresql://")
        return found.group()
    if config.setting("CODELENS_ENV") == "production":
        raise RuntimeError("CODELENS_DATABASE_URL must be set in production.")
    config.ensure_dirs()
    # A new file: the old single-user codelens.db is left untouched.
    return f"sqlite:///{(config.HOME / 'codelens_v2.db').as_posix()}"


def connect(url, housekeeping=True):
    for prefix in ("postgres://", "postgresql://"):
        if url.startswith(prefix):
            url = "postgresql+psycopg://" + url[len(prefix):]
    sqlite = url.startswith("sqlite")
    if sqlite:
        args, pool = {"check_same_thread": False}, {}
    else:
        host = urlsplit(url).hostname or ""
        # prepare_threshold=None keeps connection poolers (Neon, Supabase) working
        args, pool = {"prepare_threshold": None, "connect_timeout": 20}, {"pool_pre_ping": True, "pool_recycle": 240, "pool_size": 4, "max_overflow": 4}
        if host not in ("localhost", "127.0.0.1", "::1"):
            if host.endswith(".neon.tech"):
                import certifi
                args.update(sslmode="verify-full", sslrootcert=certifi.where())
            else:
                args["sslmode"] = "require"
    # hide_parameters keeps users' code and emails out of error messages
    engine = create_engine(url, connect_args=args, hide_parameters=True, **pool)
    if sqlite:
        @event.listens_for(engine, "connect")
        def _fk(conn, _):
            conn.execute("PRAGMA foreign_keys=ON")
    for attempt in range(1, 5):  # a sleeping hosted database can refuse the first connection
        try:
            Base.metadata.create_all(engine)
            break
        except OperationalError:
            if sqlite or not housekeeping or attempt == 4:
                raise
            time.sleep(3 * attempt)
    session = sessionmaker(engine, expire_on_commit=False)
    with session.begin() as s:
        row = s.query(SchemaInfo).first()
        if row is None:
            s.add(SchemaInfo(version=SCHEMA_VERSION))
        elif row.version != SCHEMA_VERSION:
            raise RuntimeError(f"Database schema v{row.version}, application needs v{SCHEMA_VERSION}. Back up and migrate it.")
        for cls in () if not housekeeping else (TrainingRun, EvaluationRun):  # jobs do not survive a restart
            s.query(cls).filter(cls.status == "running").update({"status": "interrupted"})
    return session
