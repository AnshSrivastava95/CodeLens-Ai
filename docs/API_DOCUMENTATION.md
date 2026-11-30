# API

All endpoints except `/api/health` and sign-up/login need a session cookie. POST requests need the header `X-CodeLens: 1`.
Accounts: `POST /api/auth/signup, login, logout, password, delete` and `GET /api/auth/me`. `train` and `evaluate` are admin-only.

Interactive schema while running: http://127.0.0.1:8000/docs

| Endpoint | Purpose |
|---|---|
| `GET /api/health` | Status and available analyzers |
| `POST /api/analyze` | JSON `{code, language: auto/c/cpp, filename?, use_ml, use_transformer}` |
| `POST /api/analyze/file` | Multipart `file`, `use_ml`, `use_transformer` |
| `POST /api/analyze/project` | Multipart `files` (max 50), `name`, `use_ml`, `use_transformer` |
| `GET /api/findings` | Filters: `severity, cwe, language, source, scan_id, limit, offset` |
| `GET /api/findings/{finding_id}` | One finding |
| `GET /api/reports` | Scans with report ids |
| `GET /api/reports/{report_id}` | `format=json/csv/pdf`, `download=true` |
| `GET /api/models/status` | Components, metrics, runs |
| `GET /api/datasets/status` | Datasets |
| `POST /api/models/train`, `/evaluate` | JSON `{target: baseline/cwe/transformer}`; 202, or 409 when unavailable or busy |
| `GET /api/analytics/summary` | Dashboard totals and score formula |

Limits: 300,000 bytes per source, 6 MB per request, 180 s, 2 concurrent scans. Errors: `{"detail": ...}` with 403, 404, 409, 413, 415, 422 or 504.

```powershell
$body = @{ code = 'void f(char *s) { gets(s); }' } | ConvertTo-Json
$h = @{ "X-CodeLens" = "1" }
$login = @{ email = "you@example.com"; password = "your password" } | ConvertTo-Json
Invoke-RestMethod http://127.0.0.1:8000/api/auth/login -Method Post -ContentType "application/json" -Headers $h -Body $login -SessionVariable web
Invoke-RestMethod http://127.0.0.1:8000/api/analyze -Headers $h -WebSession $web -Method Post -ContentType 'application/json' -Body $body
```
