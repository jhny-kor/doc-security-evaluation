param(
    [switch]$SkipInstaller,
    [switch]$InstallPython312,
    [string]$PythonPath
)

$ErrorActionPreference = "Stop"
$repo = (Resolve-Path (Join-Path $PSScriptRoot ".." )).Path
Set-Location $repo

if ($env:OS -ne "Windows_NT") {
    throw "Run this script on an internet-connected Windows x86_64 computer."
}

function Get-Python312Info {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Command,
        [string[]]$Prefix = @()
    )
    $probe = ""
    $exitCode = -1
    try {
        $probe = (& $Command @Prefix --version 2>$null | Out-String).Trim()
        $exitCode = $LASTEXITCODE
    } catch {
        return $null
    }
    if ($exitCode -eq 0 -and $probe -match "^Python 3\.12\.") {
        return [pscustomobject]@{
            Command = $Command
            Prefix = $Prefix
            Version = $probe
        }
    }
    return $null
}

function Find-Python312 {
    param(
        [string]$RequestedPath,
        [switch]$AllowInstall
    )
    if ($RequestedPath) {
        if (-not (Test-Path -LiteralPath $RequestedPath -PathType Leaf)) {
            throw "PythonPath does not exist: $RequestedPath"
        }
        $resolvedPath = (Resolve-Path -LiteralPath $RequestedPath).Path
        $info = Get-Python312Info -Command $resolvedPath
        if ($info) {
            return $info
        }
        throw "PythonPath is not a working Python 3.12 executable: $resolvedPath"
    }

    $pyLauncher = Get-Command py -ErrorAction SilentlyContinue
    if ($pyLauncher) {
        $info = Get-Python312Info -Command "py" -Prefix @("-3.12")
        if ($info) {
            return $info
        }
    }

    $pythonCommand = Get-Command python -ErrorAction SilentlyContinue
    if ($pythonCommand) {
        $info = Get-Python312Info -Command "python"
        if ($info) {
            return $info
        }
    }

    $knownPaths = @()
    if ($env:LOCALAPPDATA) {
        $knownPaths += Join-Path $env:LOCALAPPDATA "Programs\Python\Python312\python.exe"
    }
    if ($env:ProgramFiles) {
        $knownPaths += Join-Path $env:ProgramFiles "Python312\python.exe"
    }
    if (${env:ProgramFiles(x86)}) {
        $knownPaths += Join-Path ${env:ProgramFiles(x86)} "Python312\python.exe"
    }
    foreach ($knownPath in $knownPaths) {
        if (Test-Path -LiteralPath $knownPath -PathType Leaf) {
            $info = Get-Python312Info -Command $knownPath
            if ($info) {
                return $info
            }
        }
    }

    if ($AllowInstall) {
        $winget = Get-Command winget -ErrorAction SilentlyContinue
        if (-not $winget) {
            throw "winget is not available. Install Python 3.12 manually or use -PythonPath."
        }
        & $winget.Source install --source winget --id Python.Python.3.12 --exact --scope user --accept-source-agreements --accept-package-agreements
        if ($LASTEXITCODE -ne 0) {
            throw "winget could not install Python 3.12. Run winget install manually and inspect its output."
        }
        return Find-Python312 -RequestedPath $RequestedPath
    }

    $installed = "Python launcher is not installed."
    if ($pyLauncher) {
        try {
            $installed = (& py -0p 2>$null | Out-String).Trim()
        } catch {
            $installed = "Python launcher could not enumerate runtimes."
        }
    }
    throw @"
Python 3.12 was not found.
Install it on this internet-connected Windows machine, then open a new PowerShell:
  winget install --id Python.Python.3.12 -e
or install Python 3.12 from https://www.python.org/downloads/windows/.

Detected runtimes:
$installed
"@
}

$pythonInfo = Find-Python312 -RequestedPath $PythonPath -AllowInstall:$InstallPython312
$python = $pythonInfo.Command
$pythonPrefix = @($pythonInfo.Prefix)
Write-Host "Using $($pythonInfo.Version)"

$venv = Join-Path $repo ".build-windows"
if (-not (Test-Path (Join-Path $venv "Scripts\python.exe"))) {
    & $python @pythonPrefix -m venv $venv
}
$venvPython = Join-Path $venv "Scripts\python.exe"

& $venvPython -m pip install --upgrade pip
& $venvPython -m pip install --upgrade . pyinstaller

$dist = Join-Path $repo "dist\windows"
$build = Join-Path $repo "build\windows"
New-Item -ItemType Directory -Force -Path $dist | Out-Null
New-Item -ItemType Directory -Force -Path $build | Out-Null
& $venvPython -m PyInstaller packaging\windows\ksecproof.spec --noconfirm --clean --distpath $dist --workpath $build
Copy-Item packaging\windows\config.example.env (Join-Path $dist "config.example.env") -Force

& $venvPython scripts\windows_bundle_manifest.py --root (Join-Path $dist "K-SecProof") --output $dist
& $venvPython scripts\generate_supply_chain.py --output (Join-Path $dist "supply-chain")

if (-not $SkipInstaller) {
    $iscc = Get-Command iscc.exe -ErrorAction SilentlyContinue
    if (-not $iscc) {
        throw "Inno Setup is required for the installer. Install Inno Setup, then rerun or use -SkipInstaller."
    }
    & $iscc.Source packaging\windows\K-SecProof.iss
    $installer = Get-ChildItem (Join-Path $dist "installer") -Filter "*.exe" | Select-Object -First 1
    if (-not $installer) {
        throw "Inno Setup did not produce an installer executable."
    }
    $installerHash = (Get-FileHash $installer.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    "$installerHash  installer\$($installer.Name)" | Set-Content (Join-Path $dist "INSTALLER-SHA256SUMS")
}

Write-Host "Windows bundle created under $dist"
