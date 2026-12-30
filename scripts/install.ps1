# agentsafe-audit — Windows PowerShell 5.1 / 7+ / Server / ARM64 Verified Ephemeral Runner
#
# Zero-trust preference (100% what-you-audit-is-what-you-run):
#   If you have Rust/Cargo installed, build and run directly from audited source:
#     git clone --depth 1 https://gitee.com/agent-safe/agentsafe-audit.git; cd agentsafe-audit; cargo run --release -- scan
#
# Prebuilt binary verification guarantees:
#   - Official release hosts ONLY (hardcoded GitHub & Gitee repositories; no custom URL overrides)
#   - Strict Fail-Closed SHA-256 verification (missing manifest, missing entry, verifier error, or mismatch => abort)
#   - Optional cross-host SHA256SUMS.txt consistency check (GitHub <-> Gitee when peer host is reachable)
#   - Legacy PowerShell 5.1 TLS 1.2 + UTF-8 console output support
#
# License: Apache-2.0 OR MIT | https://github.com/AgentSafe-Global/agentsafe-audit

param(
    [switch]$Keep,
    [switch]$Agent,
    [switch]$Open,
    [switch]$AllUsers,
    [string]$Workspace = "",
    [ValidateSet("gitee", "github")]
    [string]$Source = "gitee",
    [string]$Version = "v0.1.2"
)

$ErrorActionPreference = "Stop"

if ($Version -notmatch '^v[0-9]+\.[0-9]+\.[0-9]+$') {
    Write-Error "[ABORT] Invalid Version format: '$Version' (expected vX.Y.Z, e.g. v0.1.2)"
    exit 2
}

# Hardcoded official repositories (no third-party URL override permitted)
$GhRepo = "AgentSafe-Global/agentsafe-audit"
$GiteeRepo = "agent-safe/agentsafe-audit"

# 1. Enforce TLS 1.2+ for legacy Windows PowerShell 5.1 (Win10 / Windows Server 2016/2019)
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {}

# 2. Enforce UTF-8 output encoding so Chinese report summaries never render as mojibake
try {
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
    $OutputEncoding = [System.Text.Encoding]::UTF8
} catch {}

$ArchRaw = $env:PROCESSOR_ARCHITECTURE
$ArchTag = if ($ArchRaw -match "ARM64") { "aarch64" } else { "x86_64" }
$AssetPrimary = "agentsafe-audit-$ArchTag-pc-windows-msvc.exe"
$AssetFallback = "agentsafe-audit-x86_64-pc-windows-msvc.exe"

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("agentsafe_audit_" + [System.Guid]::NewGuid().ToString("N").Substring(0, 8))
New-Item -ItemType Directory -Path $TmpDir -Force | Out-Null
$TmpBin = Join-Path $TmpDir "agentsafe-audit.exe"

function Get-AssetShaFromManifest {
    param([string]$SumFile, [string]$Asset)
    if (-not (Test-Path $SumFile)) { return "" }
    foreach ($line in (Get-Content $SumFile)) {
        if ($line -match '^([0-9a-fA-F]{64})\s+\*?(.+)$') {
            $hash = $Matches[1].ToLower()
            $name = $Matches[2].Trim()
            if ($name -eq $Asset) { return $hash }
        }
    }
    return ""
}

function Download-WithFailClosedChecksum {
    param(
        [string]$Base,
        [string]$PeerBase,
        [string]$Asset,
        [string]$DestBin,
        [string]$WorkDir
    )
    $BinUrl = ($Base.TrimEnd('/')) + "/" + $Asset
    $SumUrl = ($Base.TrimEnd('/')) + "/SHA256SUMS.txt"
    $SumFile = Join-Path $WorkDir "SHA256SUMS.txt"
    Remove-Item $DestBin, $SumFile -Force -ErrorAction SilentlyContinue

    try {
        Invoke-WebRequest -Uri $BinUrl -OutFile $DestBin -UseBasicParsing -TimeoutSec 25
        # Verify genuine PE executable (MZ header & > 200KB), rejecting any HTML redirect page
        $Info = Get-Item $DestBin
        if ($Info.Length -lt 200000) { Remove-Item $DestBin -Force -ErrorAction SilentlyContinue; return $false }
        $Hdr = [System.IO.File]::ReadAllBytes($DestBin)[0..1]
        if ($Hdr[0] -ne 0x4D -or $Hdr[1] -ne 0x5A) { Remove-Item $DestBin -Force -ErrorAction SilentlyContinue; return $false }
    } catch {
        Remove-Item $DestBin -Force -ErrorAction SilentlyContinue
        return $false
    }

    # Fail-closed SHA-256 verification: manifest MUST download and match 100%
    try {
        Invoke-WebRequest -Uri $SumUrl -OutFile $SumFile -UseBasicParsing -TimeoutSec 15
    } catch {
        Remove-Item $DestBin -Force -ErrorAction SilentlyContinue
        Write-Warning "[WARN] Could not download SHA256SUMS.txt from $Base; refusing unverified binary."
        return $false
    }

    $Expected = Get-AssetShaFromManifest -SumFile $SumFile -Asset $Asset
    if (-not $Expected) {
        Remove-Item $DestBin -Force -ErrorAction SilentlyContinue
        throw "[ABORT] No valid 64-hex SHA-256 entry for '$Asset' in SHA256SUMS.txt; refusing to execute."
    }

    $HashObj = Get-FileHash -Path $DestBin -Algorithm SHA256
    if (-not $HashObj -or -not $HashObj.Hash) {
        Remove-Item $DestBin -Force -ErrorAction SilentlyContinue
        throw "[ABORT] Get-FileHash failed; refusing to execute unverified binary."
    }
    $Actual = $HashObj.Hash.ToLower()
    if ($Expected -ne $Actual) {
        Remove-Item $DestBin -Force -ErrorAction SilentlyContinue
        throw "[ABORT] SHA-256 checksum mismatch! Expected $Expected, got $Actual"
    }

    # Cross-check against peer official host (GitHub <-> Gitee) when reachable
    if ($PeerBase) {
        $PeerSumFile = Join-Path $WorkDir "PEER_SHA256SUMS.txt"
        Remove-Item $PeerSumFile -Force -ErrorAction SilentlyContinue
        $PeerReachable = $false
        try {
            Invoke-WebRequest -Uri (($PeerBase.TrimEnd('/')) + "/SHA256SUMS.txt") -OutFile $PeerSumFile -UseBasicParsing -TimeoutSec 5
            $PeerReachable = $true
        } catch {}
        if ($PeerReachable) {
            $PeerExpected = Get-AssetShaFromManifest -SumFile $PeerSumFile -Asset $Asset
            if ($PeerExpected -and $PeerExpected -ne $Actual) {
                Remove-Item $DestBin -Force -ErrorAction SilentlyContinue
                throw "[ABORT] Cross-host SHA-256 mismatch between GitHub and Gitee manifests! Refusing to execute."
            }
            if ($PeerExpected) {
                Write-Host "      SHA-256 verified (cross-checked GitHub + Gitee): $Actual"
                return $true
            }
        }
    }

    Write-Host "      SHA-256 verified: $Actual"
    return $true
}

try {
    $ScriptRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { "" }
    $LocalRelease = if ($ScriptRoot) { Join-Path $ScriptRoot "target\release\agentsafe-audit.exe" } else { "" }

    if ($LocalRelease -and (Test-Path $LocalRelease)) {
        Copy-Item $LocalRelease $TmpBin -Force
    } else {
        $GhBase = "https://github.com/$GhRepo/releases/download/$Version"
        $GiteeBase = "https://gitee.com/$GiteeRepo/releases/download/$Version"
        $Pairs = if ($Source -eq "github") {
            @(@($GhBase, $GiteeBase), @($GiteeBase, $GhBase))
        } else {
            @(@($GiteeBase, $GhBase), @($GhBase, $GiteeBase))
        }

        Write-Host "[1/3] Downloading $AssetPrimary ($Version, arch: $ArchTag) from official release with mandatory SHA-256 verification..."
        $Ok = $false
        foreach ($pair in $Pairs) {
            $b = $pair[0]
            $peer = $pair[1]
            if (Download-WithFailClosedChecksum -Base $b -PeerBase $peer -Asset $AssetPrimary -DestBin $TmpBin -WorkDir $TmpDir) {
                $Ok = $true; break
            }
            if ($AssetPrimary -ne $AssetFallback -and (Download-WithFailClosedChecksum -Base $b -PeerBase $peer -Asset $AssetFallback -DestBin $TmpBin -WorkDir $TmpDir)) {
                $Ok = $true; break
            }
        }
        if (-not $Ok) {
            Write-Error "[ABORT] Failed to download and SHA-256-verify binary from official GitHub/Gitee Releases. Build from source: git clone --depth 1 https://gitee.com/$GiteeRepo.git && cd agentsafe-audit && cargo run --release -- scan"
            exit 2
        }
    }

    Write-Host "[2/3] Running built-in runtime Self-Check (Cargo.lock + binary symbols + read-only snapshot + redaction canary)..."
    & $TmpBin self-check
    if ($LASTEXITCODE -ne 0) { throw "Built-in self-check failed!" }

    Write-Host "[3/3] Running read-only audit & generating standalone HTML report..."
    $ScanArgs = @("scan")
    if ($Agent) { $ScanArgs += "--agent" }
    if ($Open) { $ScanArgs += "--open" }
    if ($AllUsers) { $ScanArgs += "--all-users" }
    if ($Workspace -ne "") { $ScanArgs += @("--workspace", $Workspace) }

    & $TmpBin @ScanArgs
    if ($LASTEXITCODE -ne 0) { throw "Audit exited with code $LASTEXITCODE" }

    if ($Keep) {
        $DestDir = Join-Path $HOME ".local\bin"
        New-Item -ItemType Directory -Path $DestDir -Force | Out-Null
        $DestBin = Join-Path $DestDir "agentsafe-audit.exe"
        Copy-Item $TmpBin $DestBin -Force
        Write-Host "[INSTALLED] Kept binary at $DestBin"
    } else {
        Write-Host "[EPHEMERAL] Temporary binary removed; zero background process or executable residue left behind."
    }
} finally {
    if (Test-Path $TmpDir) {
        Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
