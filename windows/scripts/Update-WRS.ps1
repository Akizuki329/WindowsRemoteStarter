# Runs under WRSHostService, including before interactive logon.
$ErrorActionPreference = 'Stop'
$dir = $PSScriptRoot
$service = 'WRSHostService'
$files = @('WRSHostService.exe', 'WRSHostManager.exe', 'WRSProvider.dll',
           'libcrypto-3-x64.dll', 'libssl-3-x64.dll', 'Update-WRS.ps1')
$work = Join-Path $dir ('.update-' + [guid]::NewGuid())
$backup = Join-Path $dir '.update-backup'
$result = Join-Path $dir 'update-result.txt'
$lock = [IO.File]::Open((Join-Path $dir 'update.lock'), 'OpenOrCreate', 'ReadWrite', 'None')

function Restore-Previous {
    foreach ($file in ($files + 'WRS-release.psd1')) {
        $old = Join-Path $backup $file
        if ([IO.File]::Exists($old)) {
            [IO.File]::Replace($old, (Join-Path $dir $file), (Join-Path $work ($file + '.discard')))
        }
    }
    if ([IO.File]::Exists((Join-Path $backup 'manifest-absent'))) {
        [IO.File]::Delete((Join-Path $dir 'WRS-release.psd1'))
    }
    Start-Service $service
    Remove-Item -LiteralPath $backup -Recurse -Force
}

try {
    # Remove old staging directories once their mapped libraries are released.
    Get-ChildItem -LiteralPath $dir -Directory -Filter '.update-*' |
        Where-Object { $_.Name -match '^\.update-[0-9a-f-]{36}$' } |
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
    [IO.Directory]::CreateDirectory($work) | Out-Null
    if ([IO.Directory]::Exists($backup)) {
        Stop-Service $service
        Restore-Previous
    }
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $api = 'https://api.github.com/repos/Akizuki329/WindowsRemoteStarter/releases/latest'
    $release = Invoke-RestMethod -Uri $api -TimeoutSec 30 -UserAgent WRS-Updater
    if ($release.tag_name -notmatch '^v([0-9]+(?:\.[0-9]+)+(?:-[A-Za-z0-9.-]+)?)$') {
        throw 'Unexpected release tag.'
    }
    $name = 'WRS-windows-v' + $Matches[1] + '.zip'
    if (@($release.assets | Where-Object name -ceq $name).Count -ne 1) {
        throw "Missing release asset $name."
    }
    $url = 'https://github.com/Akizuki329/WindowsRemoteStarter/releases/download/' + $release.tag_name + '/' + $name
    $zip = Join-Path $work 'release.zip'
    Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $zip -TimeoutSec 300 -UserAgent WRS-Updater

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [IO.Compression.ZipFile]::OpenRead($zip)
    try {
        # Select only fixed package entries. Archive paths never become local paths.
        foreach ($file in ($files + 'WRS-release.psd1')) {
            $entry = $archive.GetEntry("WRS-windows/$file")
            if (!$entry -or $entry.Length -gt 128MB) { throw "Invalid package entry: $file" }
            [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, (Join-Path $work $file))
        }
    } finally {
        $archive.Dispose()
    }

    $pin = [Security.Cryptography.X509Certificates.X509Certificate2]::new((Join-Path $dir 'wrs-codesign.cer'))
    $manifest = Join-Path $work 'WRS-release.psd1'
    $signature = Get-AuthenticodeSignature -LiteralPath $manifest
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Thumbprint -ne $pin.Thumbprint) {
        throw 'Release manifest signature does not match the installed publisher.'
    }
    $metadata = Import-PowerShellDataFile -LiteralPath $manifest
    if ($metadata.Version -ne $release.tag_name) { throw 'Release tag and signed manifest differ.' }
    $changed = @()
    foreach ($file in $files) {
        $expected = $metadata.Hashes[$file]
        if ((Get-FileHash -LiteralPath (Join-Path $work $file)).Hash -ne $expected) {
            throw "Package checksum mismatch: $file"
        }
        if ((Get-FileHash -LiteralPath (Join-Path $dir $file)).Hash -ne $expected) {
            $changed += $file
        }
    }

    $installedManifest = Join-Path $dir 'WRS-release.psd1'
    $hasManifest = [IO.File]::Exists($installedManifest)
    if (!$hasManifest -or (Get-FileHash -LiteralPath $installedManifest).Hash -ne (Get-FileHash -LiteralPath $manifest).Hash) {
        $changed += 'WRS-release.psd1'
    }
    if ($changed.Count) {
        [IO.Directory]::CreateDirectory($backup) | Out-Null
        try {
            Stop-Service $service
            foreach ($file in $changed) {
                if ($file -eq 'WRS-release.psd1' -and !$hasManifest) {
                    [IO.File]::WriteAllText((Join-Path $backup 'manifest-absent'), '')
                    [IO.File]::Move($manifest, $installedManifest)
                    continue
                }
                [IO.File]::Replace((Join-Path $work $file), (Join-Path $dir $file), (Join-Path $backup $file))
            }
            Start-Service $service
        } catch {
            $reason = $_.Exception.Message
            Stop-Service $service
            Restore-Previous
            throw "Update rolled back: $reason"
        }
        # Commit before cleanup. LogonUI can still have the old provider mapped.
        [IO.Directory]::Move($backup, (Join-Path $work 'previous'))
        [IO.File]::WriteAllText($result, 'updated')
    } else {
        [IO.File]::WriteAllText($result, 'current')
    }
} catch {
    [IO.File]::WriteAllText($result, $_.Exception.Message)
    exit 1
} finally {
    if (Test-Path -LiteralPath $work) {
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }
    $lock.Dispose()
}
