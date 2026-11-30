$root = Split-Path $PSScriptRoot -Parent
Push-Location $root
try {
  & ml-engine\venv\Scripts\python.exe -m pytest -q
  $a = $LASTEXITCODE
  Set-Location frontend
  & npm.cmd test
  $b = $LASTEXITCODE
  & npm.cmd run build
  $c = $LASTEXITCODE
} finally { Pop-Location }
Write-Host "Python tests: $a  Frontend tests: $b  Build: $c  (0 = passed)"
if ($a -or $b -or $c) { exit 1 }
