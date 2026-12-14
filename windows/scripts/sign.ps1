# WRS code-signing script (self-signed test certificate + signtool).
#
# One-time setup (run as Administrator):
#   powershell -ExecutionPolicy Bypass -File scripts\sign.ps1 -Setup
#   -> generates a "WRS Code Signing" self-signed code-signing certificate and
#      adds it to LocalMachine Root + TrustedPublisher, so Win11 accepts binaries
#      (especially the credential provider) signed with it.
#
# Signing (invoked automatically by CMake after each build, no admin needed):
#   powershell -ExecutionPolicy Bypass -File scripts\sign.ps1 -Files a.exe b.dll
#   -> warns and skips (without failing the build) if the cert is not set up yet.
param(
    [string[]]$Files = @(),
    [switch]$Setup
)

$ErrorActionPreference = "Stop"
$CertName = "WRS Code Signing"

# ---- locate signtool.exe ----
$signtool = $null
$cmd = Get-Command signtool.exe -ErrorAction SilentlyContinue
if ($cmd) { $signtool = $cmd.Source }
if (-not $signtool) {
    $signtool = Get-ChildItem "C:\Program Files (x86)\Windows Kits\10\bin" -Recurse -Filter signtool.exe -ErrorAction SilentlyContinue |
                Where-Object { $_.FullName -match '\\x64\\' } |
                Sort-Object FullName -Descending |
                Select-Object -First 1 -ExpandProperty FullName
}
if (-not $signtool) { Write-Error "signtool.exe not found (install Windows SDK)" }

# ---- get or create the code-signing certificate ----
# MSBuild may start Windows PowerShell without the Cert: drive.
Import-Module "$PSHOME\Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1" -ErrorAction Stop
$cert = Get-ChildItem Cert:\CurrentUser\My -ErrorAction Stop |
        Where-Object { $_.Subject -eq "CN=$CertName" } |
        Select-Object -First 1

if ($Setup) {
    if (-not $cert) {
        $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=$CertName" `
                -CertStoreLocation Cert:\CurrentUser\My -NotAfter (Get-Date).AddYears(10)
        Write-Host "Generated code-signing cert CN=$CertName thumbprint=$($cert.Thumbprint)"
    } else {
        Write-Host "Reusing existing cert thumbprint=$($cert.Thumbprint)"
    }
    # Trust it so the credential provider is accepted (needs admin; non-fatal).
    try {
        $bytes = $cert.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert)
        $trust = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($bytes)
        foreach ($storeName in @("Root", "TrustedPublisher")) {
            $store = New-Object System.Security.Cryptography.X509Certificates.X509Store($storeName, "LocalMachine")
            $store.Open("ReadWrite")
            $store.Add($trust)
            $store.Close()
            Write-Host "Added to trusted store $storeName"
        }
    } catch {
        Write-Host "WARNING: could not add to trusted stores (run as admin to trust): $($_.Exception.Message)"
    }
    # Export the public cert (.cer) so it can be bundled with the release and
    # imported automatically by the GUI installer on every target machine.
    $cerDir = Join-Path $PSScriptRoot "..\certs"
    New-Item -ItemType Directory -Force $cerDir | Out-Null
    $cerPath = Join-Path $cerDir "wrs-codesign.cer"
    Export-Certificate -Cert $cert -FilePath $cerPath -Force | Out-Null
    Write-Host "Exported public cert to $cerPath"
}

if (-not $cert) {
    Write-Host "WARNING: no code-signing cert found, skipping signing (run sign.ps1 -Setup as admin first)"
    exit 0
}

# ---- sign ----
foreach ($f in $Files) {
    if (-not $f -or -not (Test-Path $f)) { continue }
    Write-Host "Signing $f ..."
    if ([IO.Path]::GetExtension($f) -eq '.ps1') {
        $signature = Set-AuthenticodeSignature -LiteralPath $f -Certificate $cert -HashAlgorithm SHA256
        if ($signature.Status -ne 'Valid') { throw "Update worker signing failed: $($signature.Status)" }
        continue
    }
    & $signtool sign /fd SHA256 /sha1 $cert.Thumbprint /tr http://timestamp.digicert.com /td SHA256 $f 2>&1 | Out-Host
    if ($LASTEXITCODE -ne 0) {
        Write-Host "Timestamp failed, retrying without timestamp ..."
        & $signtool sign /fd SHA256 /sha1 $cert.Thumbprint $f 2>&1 | Out-Host
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "signtool failed on $f (code $LASTEXITCODE)"
        } else {
            Write-Host "Signed (no timestamp): $f"
        }
    } else {
        Write-Host "Signed: $f"
    }
}
