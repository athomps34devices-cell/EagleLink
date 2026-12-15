$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$ConfigPath = if ($args.Count -gt 0) { $args[0] } else { Join-Path $RepoRoot "agent.json" }

if (-not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) {
    throw "Agent config not found: $ConfigPath. Copy examples\agent.json.example to agent.json and edit it first."
}

Push-Location $RepoRoot
try {
    & python (Join-Path $RepoRoot "eaglelink.py") agent --config $ConfigPath
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
finally {
    Pop-Location
}
