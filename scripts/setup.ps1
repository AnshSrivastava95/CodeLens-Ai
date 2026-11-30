param([switch]$Semgrep, [switch]$Transformer)
$root = Split-Path $PSScriptRoot -Parent
Set-Location $root
function Invoke-Step { param([string]$exe, [string[]]$list) & $exe @list; if ($LASTEXITCODE -ne 0) { throw "Failed: $exe $list" } }
if (-not (Test-Path .env)) { "CODELENS_HOME=$env:LOCALAPPDATA\CodeLensX" | Out-File .env -Encoding utf8 }
$line = Get-Content .env | Where-Object { $_ -match '^CODELENS_HOME=.' } | Select-Object -First 1
if ($line) { $store = $line.Substring(14).Trim() } else { $store = "$root\ml-engine" }
New-Item -ItemType Directory -Force $store | Out-Null
if (-not (Test-Path ml-engine\venv\Scripts\python.exe)) { Invoke-Step py @('-3.11', '-m', 'venv', 'ml-engine\venv') }
Invoke-Step ml-engine\venv\Scripts\python.exe @('-m', 'pip', 'install', '-r', 'requirements.txt')
Push-Location frontend
try { Invoke-Step npm.cmd @('ci') } finally { Pop-Location }
if ($Semgrep) {
  if (-not (Test-Path "$store\venv-semgrep\Scripts\python.exe")) { Invoke-Step py @('-3.11', '-m', 'venv', "$store\venv-semgrep") }
  Invoke-Step "$store\venv-semgrep\Scripts\python.exe" @('-m', 'pip', 'install', 'semgrep==1.187.0')
}
if ($Transformer) {
  if (-not (Test-Path "$store\venv-torch\Scripts\python.exe")) { Invoke-Step py @('-3.11', '-m', 'venv', "$store\venv-torch") }
  $py = "$store\venv-torch\Scripts\python.exe"
  Invoke-Step $py @('-m', 'pip', 'install', 'torch==2.14.1', '--index-url', 'https://download.pytorch.org/whl/cu126')
  Invoke-Step $py @('-m', 'pip', 'install', 'transformers', 'scikit-learn', 'matplotlib', 'joblib', 'requests')
}
Write-Host "Setup complete. Data and models: $store"
