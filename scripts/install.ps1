[CmdletBinding()]
param(
    [string]$BaseUrl,
    [string]$InstallDir,
    [string]$Version,
    [switch]$Uninstall
)

$ErrorActionPreference = "Stop"

if (-not $BaseUrl) {
    if ($env:ZC_BASE_URL) { $BaseUrl = $env:ZC_BASE_URL }
    else { $BaseUrl = "https://github.com/ZLUKA-it/ZLUKAnet_checker/releases/latest/download" }
}

if (-not $InstallDir) {
    if ($env:ZC_PREFIX) { $InstallDir = $env:ZC_PREFIX }
    else { $InstallDir = Join-Path $env:LOCALAPPDATA "netcheck" }
}

$exePath = Join-Path $InstallDir "netcheck.exe"

function Write-Log([string]$Message) {
    Write-Host $Message
}

function Get-UserPath {
    $value = [Environment]::GetEnvironmentVariable("Path", "User")
    if (-not $value) { return @() }
    return @($value -split ";" | Where-Object { $_ })
}

function Set-UserPath([string[]]$Parts) {
    [Environment]::SetEnvironmentVariable("Path", ($Parts -join ";"), "User")
}

function Add-ToUserPath([string]$Directory) {
    $parts = Get-UserPath
    if ($parts -contains $Directory) { return $false }
    Set-UserPath ($parts + $Directory)
    return $true
}

function Remove-FromUserPath([string]$Directory) {
    $parts = Get-UserPath
    $filtered = @($parts | Where-Object { $_ -ne $Directory })
    if ($filtered.Count -eq $parts.Count) { return $false }
    Set-UserPath $filtered
    return $true
}

function Get-RemoteFile([string]$Url, [string]$Path) {
    Invoke-WebRequest -Uri $Url -OutFile $Path -UseBasicParsing
}

if ($Uninstall) {
    if (Test-Path $InstallDir) {
        Remove-Item -Path $InstallDir -Recurse -Force
        Write-Log "Удалён каталог: $InstallDir"
    }
    if (Remove-FromUserPath $InstallDir) {
        Write-Log "Каталог удалён из PATH"
    }
    exit 0
}

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("netcheck-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tempDir -Force | Out-Null

try {
    if (-not $Version) {
        $versionFile = Join-Path $tempDir "version.txt"
        Get-RemoteFile -Url "$BaseUrl/version.txt" -Path $versionFile
        $Version = (Get-Content -Path $versionFile -Raw).Trim()
    }

    if (-not $Version) {
        throw "Не удалось определить версию"
    }

    Write-Log "ZLUKA NetChecker $Version"

    $rawArch = $env:PROCESSOR_ARCHITECTURE
    if ($env:PROCESSOR_ARCHITEW6432) { $rawArch = $env:PROCESSOR_ARCHITEW6432 }
    if ($rawArch -eq "x86") { $arch = "x86" } else { $arch = "x64" }

    $asset = "netcheck-$Version-windows-$arch.zip"
    $assetPath = Join-Path $tempDir $asset

    Write-Log "скачиваю $asset"
    Get-RemoteFile -Url "$BaseUrl/$asset" -Path $assetPath

    $sumsPath = Join-Path $tempDir "SHA256SUMS"
    Get-RemoteFile -Url "$BaseUrl/SHA256SUMS" -Path $sumsPath

    $expected = $null
    foreach ($line in Get-Content -Path $sumsPath) {
        $parts = $line -split "\s+", 2
        if ($parts.Count -eq 2) {
            $name = $parts[1].TrimStart("*")
            if ($name -eq $asset -or $name -eq "./$asset") {
                $expected = $parts[0].ToLower()
                break
            }
        }
    }

    if (-not $expected) {
        throw "В SHA256SUMS нет записи для $asset"
    }

    $actual = (Get-FileHash -Path $assetPath -Algorithm SHA256).Hash.ToLower()
    if ($actual -ne $expected) {
        throw "Несовпадение контрольной суммы для $asset"
    }

    $extractDir = Join-Path $tempDir "extract"
    Expand-Archive -Path $assetPath -DestinationPath $extractDir -Force

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    Copy-Item -Path (Join-Path $extractDir "netcheck.exe") -Destination $exePath -Force

    $added = Add-ToUserPath $InstallDir
    if ($added) {
        $env:Path = "$env:Path;$InstallDir"
        Write-Log "Каталог добавлен в PATH: $InstallDir"
    }

    $previousDir = Join-Path $env:LOCALAPPDATA "ZLUKAnet"
    if ($previousDir -ne $InstallDir) {
        if (Remove-FromUserPath $previousDir) {
            Write-Log "Каталог убран из PATH: $previousDir"
        }
        if (Test-Path $previousDir) {
            $foreign = @(Get-ChildItem -Path $previousDir -Force -ErrorAction SilentlyContinue |
                Where-Object { $_.Name -ne "netcheck.exe" -and $_.Name -notlike "netcheck.exe.old-*" })
            if ($foreign.Count -eq 0) {
                Remove-Item -Path $previousDir -Recurse -Force
                Write-Log "Старый каталог удалён: $previousDir"
            }
        }
    }

    Write-Log "установлено: $exePath"
    Write-Log "перезапустите терминал, затем выполните: netcheck --version"
}
finally {
    Remove-Item -Path $tempDir -Recurse -Force -ErrorAction SilentlyContinue
}
