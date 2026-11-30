# Development guide

Run from the project folder.

```powershell
# All tests and build
powershell -ExecutionPolicy Bypass -File scripts\test.ps1

# Backend and frontend, in separate windows
ml-engine\venv\Scripts\python.exe -m uvicorn app.main:create_app --factory --app-dir backend --host 127.0.0.1 --port 8000
cd frontend; npm.cmd run dev

# End-to-end check while both run
ml-engine\venv\Scripts\python.exe scripts\smoke_test.py
```

Settings are documented in `.env.example`. PostgreSQL: set `CODELENS_DATABASE_URL` and install a driver. The models use portable types,
and the tests pass on SQLite and PostgreSQL 16. See DEPLOYMENT.md.

## Troubleshooting

| Problem | Solution |
|---|---|
| Scripts are disabled | Use `powershell -ExecutionPolicy Bypass -File ...` as shown |
| Port already in use | Close the earlier server window; ports are 8000 and 5173 |
| "Cannot reach the backend" | Start it, then open http://127.0.0.1:8000/api/health |
| ML model unavailable | Run the baseline training command |
| CUDA out of memory | `--batch-size 4 --accumulate 4`, close other GPU programs |
| Memory errors in training | Close browsers; 8 GB RAM is tight. Lower `--benign-ratio` |
| Scans take several seconds | Semgrep starts a process per file; this is expected |
| Cppcheck skipped | Optional: `winget install Cppcheck.Cppcheck` |
