"""Administration from the server's command line.

  python -m app.manage check | make-admin EMAIL | reset-password EMAIL
"""
import argparse
import getpass

from sqlalchemy import delete, func, select
from sqlalchemy.engine import make_url

from .auth import hasher, strong
from .db import User, UserSession, connect, database_url


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("command", choices=["check", "make-admin", "reset-password"])
    ap.add_argument("email", nargs="?")
    a = ap.parse_args()
    url = database_url()
    u = make_url(url)
    print("database:", u.get_backend_name(), u.host or "local file")  # never prints credentials
    try:
        session = connect(url, housekeeping=False)
    except Exception as e:
        raise SystemExit(f"Connection failed: {type(e).__name__}. Check the address, password and network.")
    with session.begin() as s:
        if a.command == "check":
            print("connected. users:", s.scalar(select(func.count()).select_from(User)))
            return
        user = s.scalar(select(User).where(User.email == (a.email or "").strip().lower()))
        if not user:
            raise SystemExit("No such user. Sign up in the app first.")
        if a.command == "make-admin":
            user.is_admin = True
        else:
            pw = getpass.getpass("New password: ")
            if len(pw) < 10 or pw != getpass.getpass("Repeat: "):
                raise SystemExit("Passwords must match and have at least 10 characters.")
            user.password_hash = hasher.hash(strong(pw, user.email))
            s.execute(delete(UserSession).where(UserSession.user_id == user.id))
    print("done")


if __name__ == "__main__":
    main()
