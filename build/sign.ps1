# Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
# SPDX-License-Identifier: BSD-3-Clause

#Requires -Version 5.0

param(
    [string]$InputFrom,

    # Which signing backend to use.
    #
    #   evss      - the EV Signing Server on the lab machine. Default, and the
    #               only backend proven in production today. Requires the EV
    #               hardware token to be physically attached to that machine
    #               and the Qualcomm network to be reachable.
    #
    #   keylocker - DigiCert KeyLocker cloud signing. Works from any machine,
    #               including a GitHub-hosted runner: signtool hashes the file
    #               locally, sends only the hash to KeyLocker, and embeds the
    #               signature that comes back. Neither the key nor the binary
    #               moves. POC - see Test-KeyLockerReady for the credentials
    #               that must be provisioned before this can work.
    #
    #   dryrun    - enumerate and record the files that WOULD be signed, then
    #               carry on without signing. Lets CI exercise the whole
    #               release path (file selection, CAB layout, packaging)
    #               before any credential exists.
    [ValidateSet('evss', 'keylocker', 'dryrun')]
    [string]$Backend = 'evss'
)

# ==============================================================================
# Configuration
# ==============================================================================

# Default input directory (relative to script root), used when -InputFrom is not specified
$Script:DefaultInputRoot = "target"
$Script:InputSubDir = "drivers"

# Whether to recurse into subdirectories when scanning for signable files
$Script:Recurse = $true

# Supported file extensions for signing
$Script:SignableExtensions = @(".cat", ".exe", ".sys", ".cab")

# --- EV signing (EVSS) ---
$Script:EvSignServerHost    = "localhost"
$Script:EvSignServerPort    = 3197
$Script:EvSignServerCommand = "SIGN_FILES"   # "SIGN_FILES" (SHA256) or "SIGN_FILES_SHA1"
$Script:EvSignTimeoutMs     = 60000          # TCP read timeout in milliseconds (1 minute)
$Script:EvSignBufferSize    = 1024           # TCP receive buffer size in bytes
$Script:EvSignEncoding      = [System.Text.Encoding]::ASCII

# --- DigiCert KeyLocker (cloud signing) ---
#
# The pieces below are fixed and need no provisioning.
$Script:KlKspName      = "DigiCert Signing Manager KSP"
$Script:KlTimestampUrl = "http://timestamp.digicert.com"
$Script:KlDigest       = "sha256"
$Script:KlVerifyAfterSign = $true

# <<< CREDENTIALS - NOT YET PROVISIONED >>>
#
# These are read from the environment, never from this file and never from the
# repository. Four are consumed by the KSP itself, two by signtool via this
# script. All six must exist before -Backend keylocker can do anything.
#
#   SM_HOST                  KeyLocker endpoint, e.g.
#                            https://clientauth.one.digicert.com
#   SM_API_KEY               KeyLocker API key.                    [secret]
#   SM_CLIENT_CERT_FILE      Path to the client-auth .p12 on disk. [secret-derived]
#   SM_CLIENT_CERT_PASSWORD  Password for that .p12.               [secret]
#   SM_KEYPAIR_ALIAS         Alias of the EV keypair in KeyLocker.
#   SM_CERT_FILE             Path to the public EV certificate (.pem/.crt)
#                            exported from KeyLocker. Public data, not a secret.
#
# Nothing here is the private key. These credentials authenticate a signing
# *request*; the key itself never leaves DigiCert's HSM and cannot be exported.
# That is precisely why these are safe to hold in GitHub secrets while the
# current hardware token is not.
$Script:KlRequiredEnv = @(
    "SM_HOST"
    "SM_API_KEY"
    "SM_CLIENT_CERT_FILE"
    "SM_CLIENT_CERT_PASSWORD"
    "SM_KEYPAIR_ALIAS"
    "SM_CERT_FILE"
)

# Resolved during preflight.
$Script:SignToolPath = $null

# --- Dry-run backend ---
$Script:UnsignedManifestName = "UNSIGNED-MANIFEST.txt"
$Script:UnsignedManifestPath = $null   # resolved in Main once the input is known
$Script:UnsignedManifestRoot = $null   # paths are recorded relative to this

# --- CAB packaging ---
$Script:DdfFileName = "makecab.ddf"
$Script:CabFileName = "drivers.cab"

# ==============================================================================
# Sign Functions
# ==============================================================================

# Signs a single file remotely using the EVSS (EV Signing Server).
function Sign-EvServer {
    param(
        [Parameter(Mandatory)][string]$File
    )

    # Validate parameters
    if (-not $Script:EvSignServerHost -or -not $Script:EvSignServerPort) {
        Write-Host "[ERROR] EVSS server host and port must be specified." -ForegroundColor Red
        return $false
    }

    if (-not (Test-Path $File)) {
        Write-Host "[ERROR] File not found: $File" -ForegroundColor Red
        return $false
    }

    $fileName = Split-Path $File -Leaf
    Write-Host "[EVSS] Signing: $fileName"
    Write-Host "[EVSS] Server: $($Script:EvSignServerHost):$($Script:EvSignServerPort)"

    try {
        # Step 1: Connect to EVSS
        Write-Host "[EVSS] Connecting to server..."
        $tcpClient = New-Object System.Net.Sockets.TcpClient
        $tcpClient.Connect($Script:EvSignServerHost, $Script:EvSignServerPort)
        $stream = $tcpClient.GetStream()
        $stream.ReadTimeout = $Script:EvSignTimeoutMs
        $buffer = New-Object byte[] $Script:EvSignBufferSize

        # Step 2: Request signing path
        Write-Host "[EVSS] Requesting sign path..."
        $sendBytes = $Script:EvSignEncoding.GetBytes("GET_SIGN_PATH")
        $stream.Write($sendBytes, 0, $sendBytes.Length)

        # Read response - UNC path
        $bytesRead = $stream.Read($buffer, 0, $buffer.Length)
        $signPath = $Script:EvSignEncoding.GetString($buffer, 0, $bytesRead).Trim()

        if (-not $signPath) {
            throw "Empty sign path received from server."
        }
        Write-Host "[EVSS] Sign path: $signPath"

        # Step 3: Copy file to the share path
        if (-not (Test-Path $signPath)) {
            throw "Sign path not accessible: $signPath"
        }

        Write-Host "[EVSS] Copying file to server..."
        $destFile = Join-Path $signPath $fileName
        Copy-Item $File $destFile -Force

        # Step 4: Send sign command
        Write-Host "[EVSS] Sending sign command: $($Script:EvSignServerCommand)"
        $sendBytes = $Script:EvSignEncoding.GetBytes($Script:EvSignServerCommand)
        $stream.Write($sendBytes, 0, $sendBytes.Length)

        # Step 5: Wait for "SIGNING_DONE"
        Write-Host "[EVSS] Waiting for signing to complete..."
        $bytesRead = $stream.Read($buffer, 0, $buffer.Length)
        $response = $Script:EvSignEncoding.GetString($buffer, 0, $bytesRead).Trim()

        if ($response -ne "SIGNING_DONE") {
            throw "Unexpected response from server: $response"
        }

        Write-Host "[EVSS] Server reports signing done."

        # Step 6: Copy signed file back to original location
        Write-Host "[EVSS] Copying signed file back..."
        if (Test-Path $destFile) {
            Copy-Item $destFile $File -Force
            Write-Host "[OK] Signed: $fileName" -ForegroundColor Green
        } else {
            throw "Signed file not found on server: $fileName"
        }

        return $true
    }
    catch {
        Write-Host "[ERROR] EV signing failed: $($_.Exception.Message)" -ForegroundColor Red
        return $false
    }
    finally {
        if ($tcpClient) { $tcpClient.Dispose() }
    }
}

# ------------------------------------------------------------------------------
# DigiCert KeyLocker backend
# ------------------------------------------------------------------------------

# Locates signtool.exe. Prefers the x64 build: the KeyLocker KSP is 64-bit and
# signtool must match it, so the x86 copy that Find-WDKTool in build_drivers.ps1
# settles for would fail to load the provider.
function Find-SignTool {
    $cmd = Get-Command "signtool.exe" -ErrorAction SilentlyContinue
    if ($cmd) {
        Write-Host "[INFO] Found signtool on PATH: $($cmd.Source)"
        return $cmd.Source
    }

    $kitsRoot = $null
    $regPath = "HKLM:\SOFTWARE\Microsoft\Windows Kits\Installed Roots"
    $val = (Get-ItemProperty -Path $regPath -Name "KitsRoot10" -ErrorAction SilentlyContinue).KitsRoot10
    if ($val -and (Test-Path $val)) {
        $kitsRoot = $val
    } elseif (Test-Path "C:\Program Files (x86)\Windows Kits\10") {
        $kitsRoot = "C:\Program Files (x86)\Windows Kits\10"
    }

    if (-not $kitsRoot) {
        Write-Host "[ERROR] signtool not on PATH and no Windows Kit found." -ForegroundColor Red
        return $null
    }

    $binDir = Join-Path $kitsRoot "bin"
    if (-not (Test-Path $binDir)) {
        Write-Host "[ERROR] Windows Kit bin directory not found: $binDir" -ForegroundColor Red
        return $null
    }

    $versions = Get-ChildItem -Path $binDir -Directory |
        Where-Object { $_.Name -match '^\d+\.\d+\.\d+\.\d+$' } |
        Sort-Object { [Version]$_.Name } -Descending

    foreach ($v in $versions) {
        foreach ($arch in @("x64", "x86")) {
            $candidate = Join-Path $binDir "$($v.Name)\$arch\signtool.exe"
            if (Test-Path $candidate) {
                Write-Host "[INFO] Found signtool: $candidate"
                return $candidate
            }
        }
    }

    Write-Host "[ERROR] signtool.exe not found under: $binDir" -ForegroundColor Red
    return $null
}

# One-time preflight for the KeyLocker backend. Reports *every* missing piece in
# one pass rather than failing on the first, so a half-provisioned environment
# takes one run to diagnose instead of six.
function Test-KeyLockerReady {
    Write-Host "[KEYLOCKER] Preflight..." -ForegroundColor Cyan

    $missing = @()
    foreach ($name in $Script:KlRequiredEnv) {
        $value = [Environment]::GetEnvironmentVariable($name)
        if ([string]::IsNullOrWhiteSpace($value)) {
            $missing += $name
        } else {
            # Never echo values. SM_API_KEY and SM_CLIENT_CERT_PASSWORD are
            # secrets; the rest are not, but a uniform rule is easier to keep.
            Write-Host "[KEYLOCKER]   $name = <set>"
        }
    }

    if ($missing.Count -gt 0) {
        Write-Host "[ERROR] KeyLocker is not provisioned. Missing environment:" -ForegroundColor Red
        foreach ($name in $missing) {
            Write-Host "[ERROR]   $name" -ForegroundColor Red
        }
        Write-Host "[ERROR] See the credentials block at the top of this script." -ForegroundColor Red
        return $false
    }

    # The public certificate is passed to signtool with /f and must exist on disk.
    $certFile = [Environment]::GetEnvironmentVariable("SM_CERT_FILE")
    if (-not (Test-Path $certFile)) {
        Write-Host "[ERROR] SM_CERT_FILE does not exist: $certFile" -ForegroundColor Red
        return $false
    }

    $clientCert = [Environment]::GetEnvironmentVariable("SM_CLIENT_CERT_FILE")
    if (-not (Test-Path $clientCert)) {
        Write-Host "[ERROR] SM_CLIENT_CERT_FILE does not exist: $clientCert" -ForegroundColor Red
        return $false
    }

    $Script:SignToolPath = Find-SignTool
    if (-not $Script:SignToolPath) { return $false }

    # smctl is DigiCert's client tool. It is not required for signing - signtool
    # talks to the KSP directly - but when it is present its healthcheck turns a
    # later cryptic signtool error into a clear one here. Informational only.
    $smctl = Get-Command "smctl.exe" -ErrorAction SilentlyContinue
    if ($smctl) {
        Write-Host "[KEYLOCKER] Running smctl healthcheck..."
        & $smctl.Source healthcheck 2>&1 | Out-Host
        if ($LASTEXITCODE -ne 0) {
            Write-Host "[WARN] smctl healthcheck reported a problem (exit $LASTEXITCODE)." -ForegroundColor Yellow
            Write-Host "[WARN] Continuing anyway - signtool may still succeed." -ForegroundColor Yellow
        }
    } else {
        Write-Host "[KEYLOCKER] smctl not on PATH - skipping healthcheck."
    }

    Write-Host "[KEYLOCKER] Preflight OK." -ForegroundColor Green
    return $true
}

# Signs a single file through DigiCert KeyLocker.
#
# signtool computes the file digest locally, hands only that digest to the KSP,
# which forwards it to KeyLocker for signing, and embeds the returned signature
# locally. The file never leaves this machine and the key never leaves the HSM.
function Sign-KeyLocker {
    param(
        [Parameter(Mandatory)][string]$File
    )

    if (-not (Test-Path $File)) {
        Write-Host "[ERROR] File not found: $File" -ForegroundColor Red
        return $false
    }
    if (-not $Script:SignToolPath) {
        Write-Host "[ERROR] signtool path not resolved - preflight did not run." -ForegroundColor Red
        return $false
    }

    $fileName = Split-Path $File -Leaf
    Write-Host "[KEYLOCKER] Signing: $fileName"

    $signArgs = @(
        "sign"
        "/csp", $Script:KlKspName
        "/kc",  [Environment]::GetEnvironmentVariable("SM_KEYPAIR_ALIAS")
        "/f",   [Environment]::GetEnvironmentVariable("SM_CERT_FILE")
        "/fd",  $Script:KlDigest
        # /tr is not optional. Without a countersigned timestamp the signature
        # stops validating the day the certificate expires, which would brick
        # every driver we have ever shipped rather than just the newest.
        "/tr",  $Script:KlTimestampUrl
        "/td",  $Script:KlDigest
        "/v"
        $File
    )

    & $Script:SignToolPath @signArgs 2>&1 | Out-Host
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[ERROR] signtool sign failed for $fileName (exit code: $LASTEXITCODE)" -ForegroundColor Red
        return $false
    }

    if ($Script:KlVerifyAfterSign) {
        Write-Host "[KEYLOCKER] Verifying: $fileName"
        # /pa selects the Authenticode policy, which is what checks our EV
        # signature. Deliberately not /kp: the kernel-mode policy demands a
        # Microsoft WHCP signature, which this file does not have yet and will
        # not until attestation returns it.
        & $Script:SignToolPath verify "/pa" "/v" $File 2>&1 | Out-Host
        if ($LASTEXITCODE -ne 0) {
            Write-Host "[ERROR] Signature verification failed for $fileName." -ForegroundColor Red
            return $false
        }
    }

    Write-Host "[OK] Signed: $fileName" -ForegroundColor Green
    return $true
}

# ------------------------------------------------------------------------------
# Dry-run backend
# ------------------------------------------------------------------------------

# Records what would have been signed, and signs nothing.
#
# Returns $true so that callers proceed through the rest of the release path.
# That is the point: it proves file selection, CAB layout and packaging are
# correct on a machine that has no access to any signing key at all.
function Sign-DryRun {
    param(
        [Parameter(Mandatory)][string]$File
    )

    if (-not (Test-Path $File)) {
        Write-Host "[ERROR] File not found: $File" -ForegroundColor Red
        return $false
    }

    $item = Get-Item -LiteralPath $File
    $hash = (Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash

    Write-Host "[DRYRUN] NOT SIGNED: $($item.Name)" -ForegroundColor Yellow

    if ($Script:UnsignedManifestPath) {
        # Relative paths keep the manifest diffable against the
        # $RequiredSignedFiles list in build-installer.ps1. Substring rather
        # than [IO.Path]::GetRelativePath: the latter does not exist in Windows
        # PowerShell 5.1, which is what #Requires -Version 5.0 allows.
        $recorded = $item.FullName
        if ($Script:UnsignedManifestRoot -and
            $recorded.StartsWith($Script:UnsignedManifestRoot, [StringComparison]::OrdinalIgnoreCase)) {
            $recorded = $recorded.Substring($Script:UnsignedManifestRoot.Length).TrimStart('\', '/')
        }
        Add-Content -LiteralPath $Script:UnsignedManifestPath `
            -Value ("{0}  {1}" -f $hash, $recorded) -Encoding ASCII
    }

    return $true
}

# ------------------------------------------------------------------------------
# Backend dispatch
# ------------------------------------------------------------------------------

# Every signing call site goes through here. Adding a backend means adding one
# function and one case; no caller changes.
function Invoke-SignFile {
    param(
        [Parameter(Mandatory)][string]$File
    )

    switch ($Backend) {
        'evss'      { return (Sign-EvServer  -File $File) }
        'keylocker' { return (Sign-KeyLocker -File $File) }
        'dryrun'    { return (Sign-DryRun    -File $File) }
        default {
            Write-Host "[ERROR] Unknown signing backend: $Backend" -ForegroundColor Red
            return $false
        }
    }
}

# Per-backend setup. Runs once, before any file is touched.
function Initialize-Backend {
    param(
        [Parameter(Mandatory)][string]$InputRoot   # directory the manifest lands in
    )

    switch ($Backend) {
        'keylocker' {
            return (Test-KeyLockerReady)
        }
        'dryrun' {
            $Script:UnsignedManifestPath = Join-Path $InputRoot $Script:UnsignedManifestName
            $Script:UnsignedManifestRoot = (Resolve-Path $InputRoot).Path
            Set-Content -LiteralPath $Script:UnsignedManifestPath -Encoding ASCII -Value @(
                "# Files that WOULD have been signed, but were not."
                "# Generated $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') by sign.ps1 -Backend dryrun."
                "# Format: <sha256>  <path>"
            )
            Write-Host "[DRYRUN] Manifest: $($Script:UnsignedManifestPath)"
            return $true
        }
        default {
            return $true
        }
    }
}

# ==============================================================================
# CAB Packaging
# ==============================================================================

# Generates a DDF from SourceDir, runs makecab, and outputs DDF + CAB into OutputDir.
# Returns the CAB file path on success, or $false on failure.
function Make-Cabinet {
    param(
        [Parameter(Mandatory)][string]$SourceDir,   # e.g. target\drivers
        [Parameter(Mandatory)][string]$OutputDir    # e.g. target
    )

    $ddfPath = Join-Path $OutputDir $Script:DdfFileName
    $cabPath = Join-Path $OutputDir $Script:CabFileName

    # --- Generate DDF ---
    if (-not (Test-Path $SourceDir)) {
        Write-Host "[ERROR] Source directory not found: $SourceDir" -ForegroundColor Red
        return $false
    }

    $lines = @(
        ";*** Auto-generated DDF - $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') ***"
        ""
        ".OPTION EXPLICIT"
        ".Set CabinetNameTemplate=$($Script:CabFileName)"
        ".Set DiskDirectory1=$OutputDir"
        ".Set SourceDir=$SourceDir"
        ".Set CompressionType=MSZIP"
        ".Set Compress=on"
        ".Set Cabinet=on"
        ".Set RptFileName=nul"
        ".Set InfFileName=nul"
        ".Set MaxDiskSize=0"
        ""
    )

    $allFiles = @(Get-ChildItem $SourceDir -Recurse -File)
    if ($allFiles.Count -eq 0) {
        Write-Host "[WARN] No files found in: $SourceDir" -ForegroundColor Yellow
        return $false
    }

    $groups = $allFiles | Group-Object DirectoryName | Sort-Object Name

    $sourceParent = Split-Path $SourceDir -Parent
    if (-not $sourceParent) { $sourceParent = "." }
    $resolvedSourceParent = (Resolve-Path $sourceParent).Path
    $resolvedSourceDir    = (Resolve-Path $SourceDir).Path

    foreach ($group in $groups) {
        $destDir = $group.Name.Substring($resolvedSourceParent.Length + 1)

        $lines += ".Set DestinationDir=$destDir"
        foreach ($file in $group.Group) {
            $relFile = $file.FullName.Substring($resolvedSourceDir.Length + 1)
            $lines += $relFile
        }
        $lines += ""
    }

    Set-Content -Path $ddfPath -Value $lines -Encoding ASCII
    Write-Host "[OK] Generated DDF: $ddfPath ($($allFiles.Count) files)" -ForegroundColor Green

    # --- Run makecab ---
    & makecab /F $ddfPath 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[ERROR] makecab failed (exit code: $LASTEXITCODE)" -ForegroundColor Red
        return $false
    }
    if (-not (Test-Path $cabPath)) {
        Write-Host "[ERROR] CAB file not found after makecab: $cabPath" -ForegroundColor Red
        return $false
    }
    Write-Host "[OK] Generated CAB: $cabPath ($((Get-Item $cabPath).Length) bytes)" -ForegroundColor Green

    return $cabPath
}

# ==============================================================================
# Main
# ==============================================================================

function Main {
    Write-Host "========================================"
    Write-Host " QCOM USB Drivers - Code Signing"
    Write-Host "========================================"
    Write-Host " Backend: $Backend"
    if ($Backend -eq 'dryrun') {
        Write-Host " *** DRY RUN - NOTHING WILL BE SIGNED ***" -ForegroundColor Yellow
    }
    Write-Host ""

    # --- Resolve input path ---
    if ($InputFrom) {
        $inputPath = $InputFrom
    } else {
        $inputPath = Join-Path $PSScriptRoot $Script:DefaultInputRoot
    }

    if (-not (Test-Path $inputPath)) {
        Write-Host "[ERROR] Input not found: $inputPath" -ForegroundColor Red
        exit 1
    }
    $inputPath = (Resolve-Path $inputPath).Path

    # --- Backend setup ---
    # Deliberately before any file is touched, so an unprovisioned backend fails
    # with one clear diagnostic instead of the same error once per file.
    $backendRoot = if (Test-Path $inputPath -PathType Leaf) {
        Split-Path $inputPath -Parent
    } else {
        $inputPath
    }
    if (-not (Initialize-Backend -InputRoot $backendRoot)) {
        Write-Host "[ERROR] Backend '$Backend' is not ready - aborting." -ForegroundColor Red
        exit 1
    }
    Write-Host ""

    # --- Single file mode ---
    if (Test-Path $inputPath -PathType Leaf) {
        $ext = [IO.Path]::GetExtension($inputPath).ToLower()
        Write-Host "[INFO] Sign file: $inputPath"
        Write-Host "[INFO] Sign method: $Backend`n"

        if ($ext -notin $Script:SignableExtensions) {
            Write-Host "[ERROR] Unsupported file type: $ext" -ForegroundColor Red
            exit 1
        }
        $signOk = Invoke-SignFile -File $inputPath

        Write-Host ""
        if (-not $signOk) {
            Write-Host "[ERROR] Signing failed." -ForegroundColor Red
            exit 1
        }
        if ($Backend -eq 'dryrun') {
            Write-Host "[OK] Dry run complete. File was NOT signed." -ForegroundColor Yellow
        } else {
            Write-Host "[OK] File signed successfully." -ForegroundColor Green
        }
        exit 0
    }

    # --- Batch mode (directory) ---
    if (-not $InputFrom) {
        # sign target\drivers, then package into CAB
        $outputDir = $inputPath                                # target
        $inputPath = Join-Path $inputPath $Script:InputSubDir  # target\drivers
    }

    if (-not (Test-Path $inputPath)) {
        Write-Host "[ERROR] Driver directory not found: $inputPath" -ForegroundColor Red
        exit 1
    }

    $files = @(Get-ChildItem $inputPath -Recurse:$Script:Recurse -File |
        Where-Object { $_.Extension.ToLower() -in $Script:SignableExtensions })

    if ($files.Count -eq 0) {
        Write-Host "[WARN] No signable files found." -ForegroundColor Yellow
        exit 0
    }
    Write-Host "[INFO] $($files.Count) file(s) found in $inputPath"
    Write-Host ""

    Write-Host "[INFO] Starting signing (backend: $Backend)...`n" -ForegroundColor Cyan
    foreach ($file in $files) {
        if (-not (Invoke-SignFile -File $file.FullName)) {
            Write-Host "[ERROR] Signing failed. Aborted" -ForegroundColor Red
            exit 1
        }
        Write-Host ""
    }

    # Generates DDF/CAB for the default mode
    if (-not $InputFrom) {
        Write-Host "[INFO] Creating CAB from $inputPath`n" -ForegroundColor Cyan
        $cabPath = Make-Cabinet -SourceDir $inputPath -OutputDir $outputDir
        if (-not $cabPath) {
            Write-Host "[ERROR] CAB creation failed." -ForegroundColor Red
            exit 1
        }
        Write-Host ""

        if (-not (Invoke-SignFile -File $cabPath)) {
            Write-Host "[ERROR] Signing failed." -ForegroundColor Red
            exit 1
        }
        Write-Host ""
    }

    if ($Backend -eq 'dryrun') {
        Write-Host "[OK] Dry run complete. NOTHING was signed." -ForegroundColor Yellow
        Write-Host "[OK] Manifest: $($Script:UnsignedManifestPath)" -ForegroundColor Yellow
    } else {
        Write-Host "[OK] All files signed successfully." -ForegroundColor Green
    }
    exit 0
}

Main
