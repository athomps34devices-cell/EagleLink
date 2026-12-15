$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$ConfigPath = if ($args.Count -gt 0) { $args[0] } else { Join-Path $RepoRoot "relay.json" }

if (-not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) {
    throw "Relay config not found: $ConfigPath. Copy examples\relay.json.example to relay.json and edit it first."
}

Push-Location $RepoRoot
try {
    & python (Join-Path $RepoRoot "eaglelink.py") relay --config $ConfigPath
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
finally {
    Pop-Location
}
