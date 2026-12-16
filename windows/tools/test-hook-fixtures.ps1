# Windows PowerShell. No WRS installation or trust changes required.
$ErrorActionPreference = 'Stop'
$id = [guid]::NewGuid().ToString()
$dir = [IO.Directory]::CreateDirectory((Join-Path $env:TEMP "WRS-$id")).FullName
$names = 'start-maa','start-maa-end'
$ps = Join-Path $PSHOME 'powershell.exe'
$cert = $null
try {
    foreach ($name in $names) {
        $path = Join-Path $dir "$name.ps1"
        $body = @('# 中文测试',('$marker = Join-Path $PSScriptRoot "' + $name + '.ok"'),
            'if (!(Test-Path -LiteralPath $marker)) { [IO.File]::WriteAllText($marker,"one") }')
        [IO.File]::WriteAllLines($path,$body,[Text.UTF8Encoding]::new($true))
        $marker = Join-Path $dir "$name.ok"
        foreach ($i in 1,2) {
            & $ps -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File $path
            if ($LASTEXITCODE -ne 0 -or [IO.File]::ReadAllText($marker) -ne 'one') {throw "run $name"}
            if ([IO.Directory]::GetFiles($dir,'*.ok').Length -ne 1) {throw 'unexpected marker'}
            if ($i -eq 1) {$stamp = [IO.File]::GetLastWriteTimeUtc($marker)}
            elseif ($stamp -ne [IO.File]::GetLastWriteTimeUtc($marker)) {throw 'duplicate run'}
        }
        [IO.File]::Delete($marker)
        Write-Output "$name independent and repeat runs passed"
    }
    $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=WRS Fixture $id" -KeyAlgorithm RSA -KeyLength 3072 -HashAlgorithm SHA256 -KeyExportPolicy NonExportable -Provider 'Microsoft Software Key Storage Provider' -CertStoreLocation Cert:\CurrentUser\My -TextExtension '2.5.29.19={critical}{text}ca=0'
    foreach ($name in $names) {
        $path = Join-Path $dir "$name.ps1"
        $bytes = [IO.File]::ReadAllBytes($path)
        $hash = (Get-FileHash -LiteralPath $path).Hash
        $null = Set-AuthenticodeSignature -LiteralPath $path -Certificate $cert -HashAlgorithm SHA256
        $sig = Get-AuthenticodeSignature -LiteralPath $path
        if ($sig.SignerCertificate.Thumbprint -ne $cert.Thumbprint -or $sig.Status -eq 'Valid') {throw "wrong trust or signer $name"}
        if ((Get-FileHash -LiteralPath $path).Hash -eq $hash) {throw 'no signature'}
        $signed = [IO.File]::ReadAllBytes($path)
        for ($i=0; $i -lt $bytes.Length; $i++) {
            if ($bytes[$i] -ne $signed[$i]) {throw "body changed at $i"}
        }
        $proc = Start-Process -FilePath $ps -ArgumentList "-NoProfile -NonInteractive -ExecutionPolicy AllSigned -File ""$path""" -WindowStyle Hidden -Wait -PassThru
        if ($proc.ExitCode -eq 0 -or [IO.Directory]::GetFiles($dir,'*.ok').Length) {throw 'untrusted script executed'}
        Write-Output "$name signature, byte prefix and untrusted rejection passed"
    }
} finally {
    if ($cert) {
        $storePath = "Cert:\CurrentUser\My\$($cert.Thumbprint)"
        Remove-Item -LiteralPath $storePath -DeleteKey
        if (Test-Path -LiteralPath $storePath) {throw 'fixture certificate cleanup failed'}
    }
    foreach ($name in $names) {
        [IO.File]::Delete((Join-Path $dir "$name.ps1"))
        [IO.File]::Delete((Join-Path $dir "$name.ok"))
    }
    [IO.Directory]::Delete($dir)
}
