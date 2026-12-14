param(
    [switch]$AllowUnsigned,
    [string]$BuildDirectory
)

$ErrorActionPreference = 'Stop'
$windows = [IO.Directory]::GetParent($PSScriptRoot).FullName
$root = [IO.Directory]::GetParent($windows).FullName
$build = if ($BuildDirectory) { $BuildDirectory } else { Join-Path $windows 'build\out' }
$release = Join-Path $build 'Release'
$dist = Join-Path $root 'dist'

# Windows releases are independent of the NAS build.
$versionFile = Join-Path $windows '__version__'
if (-not (Test-Path -LiteralPath $versionFile)) { throw "Version file not found: $versionFile" }
$Version = ([string](Get-Content -LiteralPath $versionFile -Raw)).Trim()
if ($Version -cnotmatch '^V[0-9]+(?:\.[0-9]+)+$') {
    throw "Invalid version '$Version' in $versionFile (expected e.g. V1.4)."
}
Write-Host "Packaging WRS Windows $Version"
$programs = 'WRSHostService.exe', 'WRSHostManager.exe', 'WRSProvider.dll'
$files = $programs + @('libcrypto-3-x64.dll', 'libssl-3-x64.dll', 'wrs-codesign.cer')

cmake -S $windows -B $build -G 'Visual Studio 17 2022' -A x64
if ($LASTEXITCODE -ne 0) { throw 'CMake configuration failed.' }
cmake --build $build --config Release --clean-first --target WRSHostService WRSHostManager WRSProvider
if ($LASTEXITCODE -ne 0) { throw 'Windows Release build failed.' }

# Use the exact version compiled into the binaries, even if HEAD changes afterwards.
$header = Get-Content -LiteralPath (Join-Path $build 'generated\wrs_version_gen.h') -Raw
if ($header -cnotmatch '(?m)^#define WRS_VERSION\s+"(V[0-9.]+-[0-9a-f]{7})"' -or
    $Matches[1].Split('-')[0] -cne $Version) {
    throw 'A release build needs a Git commit and matching Windows version.'
}
$Version = $Matches[1]

$cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new(
    (Join-Path $release 'wrs-codesign.cer')
)
$unsignedBuild = $false
foreach ($name in $programs) {
    $signature = Get-AuthenticodeSignature -LiteralPath (Join-Path $release $name)
    if ($AllowUnsigned -and $signature.Status -eq 'NotSigned') {
        $unsignedBuild = $true
        Write-Warning "$name is unsigned."
        continue
    }
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Thumbprint -ne $cert.Thumbprint) {
        throw "Signature verification failed for $name ($($signature.Status)). Check the signing certificate."
    }
}

# The signed manifest covers the OpenSSL runtime DLLs as well as WRS code.
$worker = Join-Path $release 'Update-WRS.ps1'
Copy-Item -LiteralPath (Join-Path $build 'worker\Update-WRS.ps1') -Destination $worker -Force
$signer = Get-Item ("Cert:\CurrentUser\My\" + $cert.Thumbprint) -ErrorAction SilentlyContinue
function Sign-UpdateFile($path) {
    if ($unsignedBuild) { return }
    if ($signer) {
        $sig = Set-AuthenticodeSignature -LiteralPath $path -Certificate $signer -HashAlgorithm SHA256
        if ($sig.Status -ne 'Valid') { throw "Failed to sign $path ($($sig.Status))." }
    } elseif (!$AllowUnsigned) {
        throw 'Release signing key unavailable.'
    }
}
if (!$unsignedBuild) {
    $sig = Get-AuthenticodeSignature -LiteralPath $worker
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Thumbprint -ne $cert.Thumbprint) {
        throw 'Embedded update worker is not signed by the release publisher.'
    }
}
$payload = $programs + @('libcrypto-3-x64.dll', 'libssl-3-x64.dll', 'Update-WRS.ps1')
$lines = foreach ($name in $payload) {
    $hash = (Get-FileHash -LiteralPath (Join-Path $release $name) -Algorithm SHA256).Hash
    "    '$name' = '$hash'"
}
$manifest = Join-Path $release 'WRS-release.psd1'
@("@{", "Version = '$Version'", 'Hashes = @{') + $lines + @('}', '}') |
    Set-Content -LiteralPath $manifest -Encoding UTF8
Sign-UpdateFile $manifest
$files += @('Update-WRS.ps1', 'WRS-release.psd1')

Add-Type -AssemblyName System.IO.Compression.FileSystem
New-Item -ItemType Directory -Force -Path $dist | Out-Null
$zip = Join-Path $dist ("WRS-windows-v{0}.zip" -f ($Version -replace '^v', ''))
$temp = Join-Path $dist ([Guid]::NewGuid().ToString() + '.tmp')
try {
    $archive = [IO.Compression.ZipFile]::Open($temp, 'Create')
    try {
        foreach ($name in $files) {
            [IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
                $archive, (Join-Path $release $name), "WRS-windows/$name"
            ) | Out-Null
        }
    } finally {
        $archive.Dispose()
    }
    Move-Item -LiteralPath $temp -Destination $zip -Force
} finally {
    if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp }
}
Get-FileHash -LiteralPath $zip -Algorithm SHA256
