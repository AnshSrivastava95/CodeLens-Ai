$root = Split-Path $PSScriptRoot -Parent
foreach ($port in 8000, 5173) {
  if (Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue) { throw "Port $port is already in use." }
}
$py = Join-Path $root 'ml-engine\venv\Scripts\python.exe'
Start-Process $py -WorkingDirectory $root -ArgumentList '-m', 'uvicorn', 'app.main:create_app', '--factory', '--app-dir', 'backend', '--host', '127.0.0.1', '--port', '8000', '--no-access-log'
Start-Process npm.cmd -WorkingDirectory (Join-Path $root 'frontend') -ArgumentList 'run', 'dev'
Write-Host 'Backend:  http://127.0.0.1:8000/docs'
Write-Host 'Frontend: http://127.0.0.1:5173'
Write-Host 'Close the two windows that opened to stop.'
