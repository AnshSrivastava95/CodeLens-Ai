"""Production entry point: explains startup problems in the log without printing secrets."""
import os
import sys

import uvicorn

from .main import create_app


def main():
    try:
        app = create_app()
    except Exception as e:
        # Only our own RuntimeErrors are shown; driver errors can contain addresses and user names.
        reason = str(e) if type(e) is RuntimeError else f"{type(e).__name__} while connecting to the database. Check CODELENS_DATABASE_URL."
        print(f"STARTUP FAILED: {reason}", file=sys.stderr, flush=True)
        raise SystemExit(1) from None
    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT") or 10000), access_log=False, server_header=False)


if __name__ == "__main__":
    main()
