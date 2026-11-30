# Database and deployment

## Connect a free PostgreSQL (Neon)

1. Create a project at https://neon.tech (free plan), and copy its connection string (Connect button).
2. Save it outside the project, because the project is in OneDrive:

```powershell
notepad "$env:LOCALAPPDATA\CodeLensX\secrets.env"
```
```
CODELENS_DATABASE_URL=postgresql://USER:PASSWORD@HOST/DATABASE?sslmode=require
```

3. Check it. Tables are created automatically.

```powershell
# from the project folder
cd backend
..\ml-engine\venv\Scripts\python.exe -m app.manage check
```

4. Restart the backend, sign up in the app, then make yourself administrator:

```powershell
..\ml-engine\venv\Scripts\python.exe -m app.manage make-admin you@example.com
```

`reset-password EMAIL` sets a new password, since there are no reset emails yet.
Use a separate database (or Neon branch) for the live site, so experiments cannot damage real users' data.
Without `CODELENS_DATABASE_URL`, development uses a local SQLite file.

## Live site

Run `npm run build` in `frontend`. The backend then serves the site and the API from one address. Set these on the host:

| Variable | Value |
|---|---|
| `CODELENS_ENV` | `production` |
| `CODELENS_DATABASE_URL` | the connection string, as a secret |
| `CODELENS_HOSTS` | the site's host name, e.g. `codelens.example.com` |

```
python -m uvicorn app.main:create_app --factory --app-dir backend --host 0.0.0.0 --port $PORT
```

The host must provide HTTPS. Set uvicorn's `--forwarded-allow-ips` to the proxy's address as the host documents; otherwise all visitors share
one address and the sign-up and login limits. Run one worker process, because training jobs are tracked per process.

Models are not in Git. Copy `baseline.joblib` and `cwe.joblib` to `CODELENS_HOME/models`; without them, static analysis still works.

## Before opening it to the public

- Email verification and reset emails are not implemented: anyone can register an address they do not own.
- Analysis runs in the server process. Put the app in a container with memory and CPU limits.
- Set up database backups and review the privacy notice.
- CodeBERT and Semgrep are unlikely to fit a 512 MB host; both are optional.

## Test on PostgreSQL

```powershell
$env:CODELENS_TEST_PG = 'postgresql://tester@127.0.0.1:55432/codelens_test'   # this database is erased
ml-engine\venv\Scripts\python.exe -m pytest -q
```

## Frontend on Vercel, backend on Render

The browser talks only to Vercel. `frontend/middleware.ts` forwards `/api` to Render, so cookies stay first-party. A shared secret lets
the backend trust the visitor address that Vercel reports; without it, all visitors would share one login limit.

| Where | Variable | Value |
|---|---|---|
| Vercel | `BACKEND_URL` | Render address, `https://...onrender.com` |
| Vercel | `PROXY_SECRET` | random, at least 32 characters |
| Render | `CODELENS_PROXY_SECRET` | the same random value |
| Render | `CODELENS_ORIGINS` | Vercel address, `https://...vercel.app` |

In Vercel, set the Root Directory to `frontend`. Preview deployments cannot log in, because only the listed address is allowed.
