# Installs the NetBird client and desktop app on Windows from the
# @@GITHUB_OWNER@@/netbird release v@@IMAGE_TAG@@. From an Administrator PowerShell:
#
#   irm https://github.com/@@GITHUB_OWNER@@/netbird/releases/latest/download/install-client.ps1 | iex
#
# It installs into C:\Program Files\NetBird as NetBird's installer does
# (replacing an existing install there), adds WinTun (the network driver
# NetBird's installer bundles), puts netbird on PATH, adds a Start menu
# shortcut, and installs and starts the NetBird service. Every download is
# checked against the release's SHA-256 checksums.
#
# Set NETBIRD_SKIP_UI=true to install the client and service only.

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

$Owner = "@@GITHUB_OWNER@@"
$Version = "@@IMAGE_TAG@@"
$InstallDir = Join-Path $env:ProgramFiles "NetBird"
$WintunUrl = "https://www.wintun.net/builds/wintun-0.14.1.zip"
$WintunSha256 = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"
$WebView2Url = "https://go.microsoft.com/fwlink/p/?LinkId=2124703"

function Fail($msg) {
    Write-Host "ERROR: $msg" -ForegroundColor Red
    throw $msg
}

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-File($url, $path) {
    Write-Host "Downloading $url"
    Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $path
}

function Assert-Sha256($path, $expected) {
    $actual = (Get-FileHash -Algorithm SHA256 $path).Hash.ToLowerInvariant()
    if ($actual -ne $expected.ToLowerInvariant()) {
        Fail "checksum mismatch for $(Split-Path -Leaf $path): expected $expected, got $actual"
    }
}

# Get-ReleaseFile downloads NAME from the release and checks it against SUMS,
# the lines of a GoReleaser checksums file.
function Get-ReleaseFile($name, $sums, $dir) {
    $hash = $null
    foreach ($l in $sums) {
        if ($l -match "^([0-9a-f]{64})\s+\*?$([regex]::Escape($name))$") { $hash = $Matches[1]; break }
    }
    if (-not $hash) { Fail "$name is not in the release checksums" }
    $path = Join-Path $dir $name
    Get-File "https://github.com/$Owner/netbird/releases/download/v$Version/$name" $path
    Assert-Sha256 $path $hash
    $path
}

function Get-Checksums($name) {
    $text = (Invoke-WebRequest -UseBasicParsing -Uri "https://github.com/$Owner/netbird/releases/download/v$Version/$name").Content
    if ($text -is [byte[]]) { $text = [Text.Encoding]::UTF8.GetString($text) }
    $text -split "`r?`n"
}

# Invoke-Quiet runs a native command, ignoring its output and exit code. Under
# $ErrorActionPreference = "Stop", Windows PowerShell 5.1 would otherwise turn
# its redirected stderr into a terminating error.
function Invoke-Quiet {
    $ErrorActionPreference = "Continue"
    & $args[0] $args[1..($args.Count - 1)] 2>&1 | Out-Null
}

function Stop-NetBird {
    Get-Process -Name "netbird-ui" -ErrorAction SilentlyContinue | Stop-Process -Force
    $exe = Join-Path $InstallDir "netbird.exe"
    if (Get-Service -Name "netbird" -ErrorAction SilentlyContinue) {
        Write-Host "Stopping the existing NetBird service"
        if (Test-Path $exe) {
            Invoke-Quiet $exe service stop
            Invoke-Quiet $exe service uninstall
        } else {
            Stop-Service -Name "netbird" -Force -ErrorAction SilentlyContinue
            Invoke-Quiet sc.exe delete netbird
        }
        # The service holds netbird.exe open for a moment after it stops.
        for ($i = 0; $i -lt 20 -and (Get-Process -Name "netbird" -ErrorAction SilentlyContinue); $i++) {
            Start-Sleep -Milliseconds 500
        }
    }
}

function Add-ToMachinePath($dir) {
    $path = [Environment]::GetEnvironmentVariable("Path", "Machine")
    if (($path -split ";") -contains $dir) { return }
    [Environment]::SetEnvironmentVariable("Path", ($path.TrimEnd(";") + ";" + $dir), "Machine")
    $env:Path = $env:Path.TrimEnd(";") + ";" + $dir
}

function Test-WebView2 {
    $keys = @(
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
        "HKLM:\SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
        "HKCU:\Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
    )
    foreach ($k in $keys) {
        $v = (Get-ItemProperty -Path $k -Name pv -ErrorAction SilentlyContinue).pv
        if ($v -and $v -ne "0.0.0.0") { return $true }
    }
    $false
}

function Install-NetBird {
    if (-not (Test-Admin)) { Fail "run this from an Administrator PowerShell" }
    $arch = switch ($env:PROCESSOR_ARCHITECTURE) {
        "AMD64" { "amd64" }
        "ARM64" { "arm64" }
        default { Fail "unsupported architecture $($env:PROCESSOR_ARCHITECTURE)" }
    }
    if (-not (Get-Command tar.exe -ErrorAction SilentlyContinue)) { Fail "tar.exe is required (Windows 10 1803 or later)" }
    $skipUi = $env:NETBIRD_SKIP_UI -match '^(1|true|yes)$'

    $tmp = Join-Path ([IO.Path]::GetTempPath()) ("netbird-" + [Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $tmp | Out-Null
    try {
        Write-Host "Installing NetBird $Version ($arch)"
        $cli = Get-ReleaseFile "netbird_${Version}_windows_${arch}.tar.gz" (Get-Checksums "netbird_${Version}_checksums.txt") $tmp
        if (-not $skipUi) {
            $ui = Get-ReleaseFile "netbird-ui-windows_${Version}_windows_${arch}.tar.gz" (Get-Checksums "netbird-ui_${Version}_checksums.txt") $tmp
        }
        $wintunZip = Join-Path $tmp "wintun.zip"
        Get-File $WintunUrl $wintunZip
        Assert-Sha256 $wintunZip $WintunSha256

        $out = Join-Path $tmp "out"
        New-Item -ItemType Directory -Path $out | Out-Null
        tar.exe -xzf $cli -C $out netbird.exe
        if ($LASTEXITCODE -ne 0) { Fail "could not extract $cli" }
        if (-not $skipUi) {
            tar.exe -xzf $ui -C $out netbird-ui.exe
            if ($LASTEXITCODE -ne 0) { Fail "could not extract $ui" }
        }
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $zip = [IO.Compression.ZipFile]::OpenRead($wintunZip)
        try {
            $entry = $zip.GetEntry("wintun/bin/$arch/wintun.dll")
            if (-not $entry) { Fail "wintun.dll for $arch is missing from $WintunUrl" }
            [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, (Join-Path $out "wintun.dll"), $true)
        } finally {
            $zip.Dispose()
        }

        Stop-NetBird
        New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
        Copy-Item -Force (Join-Path $out "*") $InstallDir
        Add-ToMachinePath $InstallDir

        $exe = Join-Path $InstallDir "netbird.exe"
        New-Item -Force -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\netbird.exe" -Value $exe | Out-Null
        if (-not $skipUi) {
            $uiExe = Join-Path $InstallDir "netbird-ui.exe"
            New-Item -Force -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\netbird-ui.exe" -Value $uiExe | Out-Null
            $shell = New-Object -ComObject WScript.Shell
            $lnk = $shell.CreateShortcut((Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\NetBird.lnk"))
            $lnk.TargetPath = $uiExe
            $lnk.WorkingDirectory = $InstallDir
            $lnk.Save()
            if (-not (Test-WebView2)) {
                Write-Host "Installing the Microsoft Edge WebView2 runtime the desktop app needs"
                $wv = Join-Path $tmp "MicrosoftEdgeWebview2Setup.exe"
                Get-File $WebView2Url $wv
                if ((Get-AuthenticodeSignature $wv).Status -ne "Valid") { Fail "the WebView2 installer is not validly signed" }
                # Not -Wait: it also waits for the Edge updater the setup leaves running.
                $setup = Start-Process -FilePath $wv -ArgumentList "/silent", "/install" -PassThru
                if (-not $setup.WaitForExit(600000)) { Write-Host "WebView2 setup is still running; continuing" }
                if (-not (Test-WebView2)) { Write-Host "WARNING: WebView2 did not install; the desktop app needs it" -ForegroundColor Yellow }
            }
        }

        & $exe service install
        if ($LASTEXITCODE -ne 0) { Fail "netbird service install failed" }
        & $exe service start
        if ($LASTEXITCODE -ne 0) { Fail "netbird service start failed" }

        if (-not $skipUi) {
            # Through Explorer, so the app runs as the signed-in user and not elevated.
            Start-Process explorer.exe -ArgumentList "`"$uiExe`""
        }
    } finally {
        Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
    }

    Write-Host ""
    Write-Host "NetBird $Version is installed in $InstallDir and the service is running." -ForegroundColor Green
    Write-Host "Connect with the desktop app (Start menu: NetBird), or in a new terminal: netbird up"
}

Install-NetBird
