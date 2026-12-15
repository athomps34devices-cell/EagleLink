[CmdletBinding()]
param(
    # Override the Python executable when it is not available as "python".
    # Example: .\scripts\run-tests.ps1 -Python "C:\Python313\python.exe"
    [string]$Python = "python"
)

# Stop on PowerShell errors so setup problems are not silently ignored.
$ErrorActionPreference = "Stop"

# Resolve the repository root from this script's location. This lets the
# script work even when it is launched from a different current directory.
$RepoRoot = Split-Path -Parent $PSScriptRoot

# Look for the requested Python executable. Restrict the lookup to
# applications so aliases or PowerShell functions are not selected.
$PythonCommand = Get-Command -Name $Python -CommandType Application -ErrorAction SilentlyContinue
$PythonArguments = @()

# On Windows, the Python launcher ("py") may be installed even when the
# "python" command is not. Use it as a fallback and explicitly select Python 3.
if (-not $PythonCommand -and $Python -eq "python") {
    $PythonCommand = Get-Command -Name "py" -CommandType Application -ErrorAction SilentlyContinue
    if ($PythonCommand) {
        $PythonArguments = @("-3")
    }
}

# Fail with an actionable message instead of attempting to run an empty command.
if (-not $PythonCommand) {
    throw "Python was not found. Install Python or run this script with -Python <executable>."
}

$ExitCode = 0

# unittest discovers tests relative to the repository's tests directory.
# Temporarily switch to the repository root so project imports resolve
# consistently, regardless of the directory from which this script was started.
Push-Location $RepoRoot
try {
    $TestsPath = Join-Path $RepoRoot "tests"

    # Run every test discovered under tests/, with verbose test names.
    & $PythonCommand.Source @PythonArguments -m unittest discover -s $TestsPath -v

    # Save Python's exit code before running any other commands. CI and callers
    # rely on this value to distinguish a passing test run from a failure.
    $ExitCode = $LASTEXITCODE
    if ($null -eq $ExitCode) {
        $ExitCode = 0
    }
}
finally {
    # Always restore the caller's original working directory, including when
    # test discovery or execution raises a PowerShell error.
    Pop-Location
}

# Return a non-zero status to the shell/CI when any test fails.
if ($ExitCode -ne 0) {
    exit $ExitCode
}
