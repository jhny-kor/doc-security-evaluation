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
$architecture = $env:PROCESSOR_ARCHITEW6432
if (-not $architecture) {
    $architecture = $env:PROCESSOR_ARCHITECTURE
}
if ($architecture -notin @("AMD64", "x86_64")) {
    throw "The Windows installer must be built on an x86_64 Windows machine."
}

function Get-SupportedPythonInfo {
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
    if ($exitCode -eq 0 -and $probe -match "^Python 3\.(12|13|14)\.") {
        return [pscustomobject]@{
            Command = $Command
            Prefix = $Prefix
            Version = $probe
        }
    }
    return $null
}

function Find-SupportedPython {
    param(
        [string]$RequestedPath,
        [switch]$AllowInstall
    )
    if ($RequestedPath) {
        if (-not (Test-Path -LiteralPath $RequestedPath -PathType Leaf)) {
            throw "PythonPath does not exist: $RequestedPath"
        }
        $resolvedPath = (Resolve-Path -LiteralPath $RequestedPath).Path
        $info = Get-SupportedPythonInfo -Command $resolvedPath
        if ($info) {
            return $info
        }
        throw "PythonPath is not a supported Python 3.12, 3.13, or 3.14 executable: $resolvedPath"
    }

    $pyLauncher = Get-Command py -ErrorAction SilentlyContinue
    if ($pyLauncher) {
        foreach ($version in @("3.14", "3.13", "3.12")) {
            $info = Get-SupportedPythonInfo -Command "py" -Prefix @("-$version")
            if ($info) {
                return $info
            }
        }
        try {
            $launcherPaths = & py -0p 2>$null | ForEach-Object {
                if ($_ -match "(?<path>[A-Za-z]:\\.*python\.exe)\s*$") {
                    $matches.path
                }
            }
            foreach ($launcherPath in $launcherPaths) {
                $info = Get-SupportedPythonInfo -Command $launcherPath
                if ($info) {
                    return $info
                }
            }
        } catch {
            # Continue with PATH and conventional installation locations.
        }
    }

    $pythonCommand = Get-Command python -ErrorAction SilentlyContinue
    if ($pythonCommand) {
        $info = Get-SupportedPythonInfo -Command "python"
        if ($info) {
            return $info
        }
    }

    $knownPaths = @()
    foreach ($version in @("312", "313", "314")) {
        if ($env:LOCALAPPDATA) {
            $knownPaths += Join-Path $env:LOCALAPPDATA "Programs\Python\Python$version\python.exe"
        }
        if ($env:ProgramFiles) {
            $knownPaths += Join-Path $env:ProgramFiles "Python$version\python.exe"
        }
        if (${env:ProgramFiles(x86)}) {
            $knownPaths += Join-Path ${env:ProgramFiles(x86)} "Python$version\python.exe"
        }
    }
    if ($env:LOCALAPPDATA) {
        $knownPaths += Join-Path $env:LOCALAPPDATA "Programs\Python\python.exe"
    }
    if ($env:ProgramFiles) {
        $knownPaths += Join-Path $env:ProgramFiles "Python\python.exe"
    }
    foreach ($knownPath in $knownPaths) {
        if (Test-Path -LiteralPath $knownPath -PathType Leaf) {
            $info = Get-SupportedPythonInfo -Command $knownPath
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
        return Find-SupportedPython -RequestedPath $RequestedPath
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
Supported Python 3.12, 3.13, or 3.14 was not found.
Install Python 3.14 on this internet-connected Windows machine, then open a new PowerShell:
  winget install --id Python.Python.3.14 -e
or use the Python 3.12 fallback:
  winget install --id Python.Python.3.12 -e
or install a supported version from https://www.python.org/downloads/windows/.

Detected runtimes:
$installed
"@
}

$pythonInfo = Find-SupportedPython -RequestedPath $PythonPath -AllowInstall:$InstallPython312
$python = $pythonInfo.Command
$pythonPrefix = @($pythonInfo.Prefix)
Write-Host "Using $($pythonInfo.Version)"

$venv = Join-Path $repo ".build-windows"
$venvPython = Join-Path $venv "Scripts\python.exe"
$selectedMinor = [regex]::Match($pythonInfo.Version, "3\.(12|13|14)").Value
$recreateVenv = $false
if (Test-Path -LiteralPath $venvPython -PathType Leaf) {
    $venvVersion = (& $venvPython --version 2>$null | Out-String).Trim()
    $recreateVenv = $venvVersion -notmatch "^Python $([regex]::Escape($selectedMinor))\."
}
if ($recreateVenv) {
    Remove-Item -LiteralPath $venv -Recurse -Force
}
if (-not (Test-Path -LiteralPath $venvPython -PathType Leaf)) {
    & $python @pythonPrefix -m venv $venv
}

& $venvPython -m pip install --upgrade pip
& $venvPython -m pip install --upgrade . pyinstaller

$dist = Join-Path $repo "dist\windows"
$build = Join-Path $repo "build\windows"
New-Item -ItemType Directory -Force -Path $dist | Out-Null
New-Item -ItemType Directory -Force -Path $build | Out-Null
& $venvPython -m PyInstaller packaging\windows\ksecproof.spec --noconfirm --clean --distpath $dist --workpath $build
Copy-Item packaging\windows\config.example.env (Join-Path $dist "config.example.env") -Force
$bundleRoot = Join-Path $dist "K-SecProof"
$criteriaCandidates = @(
    (Join-Path $bundleRoot "_internal\criteria-packs\org.ksecproof.dev-document-control\manifest.json"),
    (Join-Path $bundleRoot "criteria-packs\org.ksecproof.dev-document-control\manifest.json"),
    (Join-Path $bundleRoot "_internal\criteria-packs\org.ksecproof.nis-cybersecurity-2026\manifest.json"),
    (Join-Path $bundleRoot "criteria-packs\org.ksecproof.nis-cybersecurity-2026\manifest.json"),
    (Join-Path $bundleRoot "_internal\criteria-packs\org.ksecproof.isms-p-latest\manifest.json"),
    (Join-Path $bundleRoot "criteria-packs\org.ksecproof.isms-p-latest\manifest.json")
)
$presentCriteriaCandidates = @($criteriaCandidates | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf })
if ($presentCriteriaCandidates.Count -lt 3) {
    throw "PyInstaller bundle is missing one or more registered criteria pack manifests."
}

& $venvPython scripts\windows_bundle_manifest.py --root $bundleRoot --output $dist
# The manifest is generated outside the PyInstaller tree so it cannot hash
# itself; copy the completed metadata into the shipped tree before verifying
# and packaging it.
Copy-Item (Join-Path $dist "bundle-manifest.json") (Join-Path $bundleRoot "bundle-manifest.json") -Force
Copy-Item (Join-Path $dist "SHA256SUMS") (Join-Path $bundleRoot "SHA256SUMS") -Force
& $venvPython scripts\verify_windows_bundle.py --root $bundleRoot
if ($LASTEXITCODE -ne 0) {
    throw "The built Windows bundle failed its manifest verification."
}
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
