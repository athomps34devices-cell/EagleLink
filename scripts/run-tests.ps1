[CmdletBinding()]
param(
    [string]$Python = "python"
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot

$PythonCommand = Get-Command -Name $Python -CommandType Application -ErrorAction SilentlyContinue
$PythonArguments = @()

if (-not $PythonCommand -and $Python -eq "python") {
    $PythonCommand = Get-Command -Name "py" -CommandType Application -ErrorAction SilentlyContinue
    if ($PythonCommand) {
        $PythonArguments = @("-3")
    }
}

if (-not $PythonCommand) {
    throw "Python was not found. Install Python or run this script with -Python <executable>."
}

$ExitCode = 0
Push-Location $RepoRoot
try {
    $TestsPath = Join-Path $RepoRoot "tests"
    & $PythonCommand.Source @PythonArguments -m unittest discover -s $TestsPath -v
    $ExitCode = $LASTEXITCODE
    if ($null -eq $ExitCode) {
        $ExitCode = 0
    }
}
finally {
    Pop-Location
}

if ($ExitCode -ne 0) {
    exit $ExitCode
}
