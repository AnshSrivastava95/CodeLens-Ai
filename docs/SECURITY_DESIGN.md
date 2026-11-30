# Security design

**Scope:** a multi-user app with accounts. Read [DEPLOYMENT.md](DEPLOYMENT.md) before making it public.

- Argon2id passwords; random session tokens in HttpOnly cookies, stored hashed and revocable.
- Every data query is filtered by the owner. Training is admin-only.
- State changes need a custom header and an allowed origin. Login, sign-up and scans are rate limited.
- Validation errors never echo input. Not implemented: email verification, reset emails, two-factor login.

| Risk | Control |
|---|---|
| Executing submitted code | Code is only parsed. Nothing is compiled or run. Tested. |
| Command injection | Fixed argument lists, `shell=False`, our own temp file name. Tested. |
| Path traversal | Upload names become sanitized labels and are never used as paths. Archives are not accepted. Tested. |
| Large input | Per-file, per-request (counted while streaming), file-count and time limits. Tested. |
| Temp files | Private temp directory, removed even on error. Tested. |
| Other websites calling the API | Origin allowlist on state changes, Host allowlist, restricted CORS. Tested. |
| Spreadsheet formulas in CSV | Cells are prefixed. Tested. |
| Training commands | Requests choose from a fixed list. Tested. |
| Data leaving the computer | Semgrep uses a local rules file with metrics off. Monaco is bundled. Logs exclude source code. |

## Residual risks

- In-process parsing cannot be killed: after a timeout the thread finishes in the background. Size and concurrency limits bound this.
- Tree-sitter and Semgrep are native code parsing untrusted input, without a sandbox.
- Scanned snippets are stored unencrypted in the database.
- `.joblib` models can run code when loaded. Load only models you trained.
- Downloading data and packages needs internet access; scanning does not.
