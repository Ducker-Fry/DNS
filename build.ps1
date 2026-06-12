$ErrorActionPreference = "Stop"

$sources = Get-ChildItem -LiteralPath ".\src" -Filter "*.c" | ForEach-Object { $_.FullName }
if (-not $sources) {
    throw "No C sources found under .\src"
}

gcc -std=c11 -Wall -Wextra -O2 -o dnsrelay_clean.exe $sources -lws2_32
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}

Write-Host "Built dnsrelay_clean.exe"
