"""Tests use SQLite, or a throwaway PostgreSQL when CODELENS_TEST_PG is set (local servers only)."""
import os
from urllib.parse import urlsplit

PG = os.environ.get("CODELENS_TEST_PG")


def db_url(tmp_path):
    if not PG:
        return f"sqlite:///{(tmp_path / 't.db').as_posix()}"
    # Tables are dropped below, so refuse anything that could be a real database.
    assert urlsplit(PG).hostname in ("127.0.0.1", "localhost") and urlsplit(PG).path == "/codelens_test"
    import psycopg
    with psycopg.connect(PG, autocommit=True) as c:
        c.execute("DROP SCHEMA public CASCADE")
        c.execute("CREATE SCHEMA public")
    return PG
