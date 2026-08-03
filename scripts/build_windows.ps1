param(
    [switch]$SkipInstaller
)

$ErrorActionPreference = "Stop"
$repo = (Resolve-Path (Join-Path $PSScriptRoot ".." )).Path
Set-Location $repo

if ($env:OS -ne "Windows_NT") {
    throw "Run this script on an internet-connected Windows x86_64 computer."
}

$python = $null
$pythonPrefix = @()
if (Get-Command py -ErrorAction SilentlyContinue) {
    $python = "py"
    $pythonPrefix = @("-3.12")
} elseif (Get-Command python -ErrorAction SilentlyContinue) {
    $python = "python"
} else {
    throw "Python 3.12 is required. Install it from python.org or the Microsoft Store."
}

$version = (& $python @pythonPrefix --version 2>&1 | Out-String).Trim()
if ($version -notmatch "Python 3\.12\.") {
    throw "Python 3.12 is required; found: $version"
}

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
