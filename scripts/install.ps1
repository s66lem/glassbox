<#
.SYNOPSIS
    Install Glassbox (glassbox.exe + glassbox-gui.exe) on Windows without admin privileges.
.DESCRIPTION
    Supports two modes:
      - Local repo install:  .\scripts\install.ps1 -Local
      - GitHub Release:      .\scripts\install.ps1 -Repo owner/glassbox [-Version v0.2.1]
    Installs binaries to %LOCALAPPDATA%\Glassbox\bin, seeds starter profiles into
    %LOCALAPPDATA%\Glassbox\profiles (without overwriting existing files), adds the bin
    directory to the User PATH, and creates a Start Menu shortcut for Glassbox.
#>
[CmdletBinding()]
param(
    [switch]$Local,
    [switch]$Rebuild,
    [string]$Repo = $(if ($env:GLASSBOX_REPO) { $env:GLASSBOX_REPO } else { "s66lem/glassbox" }),
    [string]$Version = "latest",
    [string]$InstallDir = $(if ($env:GLASSBOX_INSTALL_DIR) { $env:GLASSBOX_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "Glassbox\bin" }),
    [string]$DataDir = $(if ($env:GLASSBOX_HOME) { $env:GLASSBOX_HOME } else { Join-Path $env:LOCALAPPDATA "Glassbox" }),
    [switch]$NoPath,
    [switch]$NoShortcut
)

$ErrorActionPreference = "Stop"

function Ensure-Dir([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) {
        [void][System.IO.Directory]::CreateDirectory($Path)
    }
}

function Resolve-LatestReleaseTag([string]$RepoSlug) {
    $url = "https://github.com/$RepoSlug/releases/latest"
    $req = [System.Net.HttpWebRequest]::Create($url)
    $req.Method = "HEAD"
    $req.AllowAutoRedirect = $false
    $req.UserAgent = "glassbox-installer"
    $resp = $null
    try {
        $resp = $req.GetResponse()
        $location = $resp.Headers["Location"]
    } catch [System.Net.WebException] {
        $resp = $_.Exception.Response
        $location = if ($resp) { $resp.Headers["Location"] } else { $null }
    } finally {
        if ($resp) { $resp.Close() }
    }
    if ($location -and $location -match "/releases/tag/([^/?#]+)$") {
        return $Matches[1]
    }
    $api = Invoke-RestMethod -Uri "https://api.github.com/repos/$RepoSlug/releases/latest" -Headers @{ "User-Agent" = "glassbox-installer" } -UseBasicParsing
    if ($api -and $api.tag_name) {
        return [string]$api.tag_name
    }
    throw "Failed to resolve latest release tag for $RepoSlug"
}

function Seed-Profiles([string]$SourceDir, [string]$TargetDataDir) {
    if (-not (Test-Path -LiteralPath $SourceDir)) { return }
    $destProfiles = Join-Path $TargetDataDir "profiles"
    Ensure-Dir $destProfiles
    Get-ChildItem -LiteralPath $SourceDir -Filter "*.json" -File | ForEach-Object {
        $dest = Join-Path $destProfiles $_.Name
        if (-not (Test-Path -LiteralPath $dest)) {
            Copy-Item -LiteralPath $_.FullName -Destination $dest
        }
    }
}

function Add-UserPath([string]$Dir) {
    $current = [Environment]::GetEnvironmentVariable("Path", "User")
    $parts = @()
    if ($current) {
        $parts = $current.Split(";") | Where-Object { $_ -and $_.Trim() -ne "" }
    }
    $norm = $Dir.TrimEnd("\")
    $exists = $parts | Where-Object { $_.TrimEnd("\").Equals($norm, [StringComparison]::OrdinalIgnoreCase) }
    if (-not $exists) {
        $updated = ($parts + $norm) -join ";"
        [Environment]::SetEnvironmentVariable("Path", $updated, "User")
        if (-not ($env:Path -split ";" | Where-Object { $_.TrimEnd("\").Equals($norm, [StringComparison]::OrdinalIgnoreCase) })) {
            $env:Path = "$norm;$env:Path"
        }
        Write-Host "[glassbox] Added $norm to User PATH"
    }
}

function Create-StartMenuShortcut([string]$ExePath, [string]$IconPath) {
    $startMenu = [Environment]::GetFolderPath("Programs")
    if (-not $startMenu) { return }
    $shortcutPath = Join-Path $startMenu "Glassbox.lnk"
    $wsh = New-Object -ComObject WScript.Shell
    $sc = $wsh.CreateShortcut($shortcutPath)
    $sc.TargetPath = $ExePath
    $sc.WorkingDirectory = Split-Path -Parent $ExePath
    $sc.Description = "Glassbox telemetry X-Ray and privacy diff index"
    if ($IconPath -and (Test-Path -LiteralPath $IconPath)) {
        $sc.IconLocation = "$IconPath,0"
    }
    $sc.Save()
    Write-Host "[glassbox] Created Start Menu shortcut: $shortcutPath"
}

Ensure-Dir $InstallDir
Ensure-Dir $DataDir

if ($Local) {
    $repoRoot = Split-Path -Parent $PSScriptRoot
    $cliSrc = Join-Path $repoRoot "target\release\glassbox.exe"
    $guiSrc = Join-Path $repoRoot "target\release\glassbox-gui.exe"

    if ($Rebuild -or -not (Test-Path -LiteralPath $cliSrc) -or -not (Test-Path -LiteralPath $guiSrc)) {
        Write-Host "[glassbox] Building release binaries..."
        Push-Location $repoRoot
        try {
            & cargo build --release --bins
            if ($LASTEXITCODE -ne 0) { throw "cargo build failed with exit code $LASTEXITCODE" }
        } finally {
            Pop-Location
        }
    }

    Copy-Item -LiteralPath $cliSrc -Destination (Join-Path $InstallDir "glassbox.exe") -Force
    Copy-Item -LiteralPath $guiSrc -Destination (Join-Path $InstallDir "glassbox-gui.exe") -Force
    $icoSrc = Join-Path $repoRoot "assets\icon.ico"
    if (Test-Path -LiteralPath $icoSrc) {
        Copy-Item -LiteralPath $icoSrc -Destination (Join-Path $InstallDir "icon.ico") -Force
    }
    Seed-Profiles (Join-Path $repoRoot "profiles") $DataDir
} else {
    if (-not $Repo) {
        throw "Provide -Repo owner/glassbox (or set GLASSBOX_REPO), or pass -Local from a cloned repo."
    }
    if ($Repo -notmatch "^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$") {
        throw "Invalid -Repo '$Repo' (expected owner/repo)."
    }
    if ($Version -notmatch "^(latest|[A-Za-z0-9._+-]+)$") {
        throw "Invalid -Version '$Version'."
    }

    $resolvedVersion = if ($Version -eq "latest") {
        Resolve-LatestReleaseTag $Repo
    } else {
        $Version
    }

    $asset = "glassbox-x86_64-pc-windows-msvc.zip"
    $baseUrl = "https://github.com/$Repo/releases/download/$resolvedVersion"

    $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("glassbox-install-" + [Guid]::NewGuid().ToString("N"))
    Ensure-Dir $tmp
    try {
        $zipPath = Join-Path $tmp $asset
        $sumsPath = Join-Path $tmp "SHA256SUMS.txt"

        Write-Host "[glassbox] Downloading $asset ($resolvedVersion) from $Repo..."
        Invoke-WebRequest -Uri "$baseUrl/$asset" -OutFile $zipPath -UseBasicParsing
        Invoke-WebRequest -Uri "$baseUrl/SHA256SUMS.txt" -OutFile $sumsPath -UseBasicParsing

        $expectedLine = Get-Content -LiteralPath $sumsPath | Where-Object { $_ -match ("(?i)(?:^|\s)\*?" + [Regex]::Escape($asset) + "\s*$") } | Select-Object -First 1
        if (-not $expectedLine) {
            throw "SHA256SUMS.txt does not contain an entry for $asset"
        }
        $expectedHash = ($expectedLine.Trim() -split "\s+")[0].ToLowerInvariant()
        $actualHash = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualHash -ne $expectedHash) {
            throw "SHA-256 mismatch for $asset (expected $expectedHash, got $actualHash)"
        }
        Write-Host "[glassbox] Verified SHA-256 checksum"

        $extractDir = Join-Path $tmp "extract"
        Expand-Archive -LiteralPath $zipPath -DestinationPath $extractDir -Force
        $inner = Join-Path $extractDir "glassbox-x86_64-pc-windows-msvc"
        if (-not (Test-Path -LiteralPath $inner)) { $inner = $extractDir }

        Copy-Item -LiteralPath (Join-Path $inner "glassbox.exe") -Destination (Join-Path $InstallDir "glassbox.exe") -Force
        Copy-Item -LiteralPath (Join-Path $inner "glassbox-gui.exe") -Destination (Join-Path $InstallDir "glassbox-gui.exe") -Force
        $icoSrc = Join-Path $inner "icon.ico"
        if (Test-Path -LiteralPath $icoSrc) {
            Copy-Item -LiteralPath $icoSrc -Destination (Join-Path $InstallDir "icon.ico") -Force
        }
        Seed-Profiles (Join-Path $inner "profiles") $DataDir
    } finally {
        Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }
}

if (-not $NoPath) {
    Add-UserPath $InstallDir
}
if (-not $NoShortcut) {
    Create-StartMenuShortcut (Join-Path $InstallDir "glassbox-gui.exe") (Join-Path $InstallDir "icon.ico")
}

Write-Host ""
Write-Host "[glassbox] Installed successfully:"
Write-Host "  CLI:       $(Join-Path $InstallDir 'glassbox.exe')"
Write-Host "  GUI:       $(Join-Path $InstallDir 'glassbox-gui.exe')"
Write-Host "  Data dir:  $DataDir"
Write-Host "  Run:       glassbox-gui   (or: glassbox audit -- node -v)"
