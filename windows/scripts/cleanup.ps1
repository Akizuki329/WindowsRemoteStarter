# WRS Windows 端 —— 完全清理脚本（管理员运行）
# 删除：服务、凭据提供程序、防火墙规则、证书、配置文件、程序目录。
# 用途：模拟全新环境，重新验证「注册服务 → 申请密钥 → 启动服务」一键流程。
# 注意：会删除代码签名证书；之后要重新构建需先重新运行 sign.ps1 -Setup。

$ErrorActionPreference = "SilentlyContinue"

Write-Host "=== 1. 停止并删除服务 ==="
sc.exe stop WRSHostService | Out-Null
sc.exe delete WRSHostService | Out-Null
Write-Host "   服务已删除"

Write-Host "=== 2. 注销凭据提供程序 + 删除注册表 ==="
regsvr32 /s /u "C:\Program Files\WRS\WRSProvider.dll" | Out-Null
reg delete "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{12ABEA8D-7586-44F1-8B9C-A3961FF1A340}" /f | Out-Null
reg delete "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Provider Filters\{052297DC-6B52-4FB6-A294-05A1C5962FA3}" /f | Out-Null
reg delete "HKLM\SOFTWARE\Classes\CLSID\{12ABEA8D-7586-44F1-8B9C-A3961FF1A340}" /f | Out-Null
reg delete "HKLM\SOFTWARE\Classes\CLSID\{052297DC-6B52-4FB6-A294-05A1C5962FA3}" /f | Out-Null
reg delete "HKLM\SOFTWARE\Classes\CLSID\{D4AA2C5C-FEE8-4845-86E3-4EA40E28549B}" /f | Out-Null
Write-Host "   凭据提供程序已注销"

Write-Host "=== 3. 删除防火墙规则（可能有多条重名，全部删除）==="
netsh advfirewall firewall delete rule name="WRS Host Listener" | Out-Null
Write-Host "   防火墙规则已删除"

Write-Host "=== 4. 删除证书 ==="
# 主机证书（Issuer 是 WRS-Private-CA）
Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Issuer -like "*WRS-Private-CA*" } | Remove-Item -Force
# 私有 CA
Get-ChildItem Cert:\LocalMachine\Root | Where-Object { $_.Subject -eq "CN=WRS-Private-CA" } | Remove-Item -Force
# 代码签名信任
Get-ChildItem Cert:\LocalMachine\Root | Where-Object { $_.Subject -eq "CN=WRS Code Signing" } | Remove-Item -Force
Get-ChildItem Cert:\LocalMachine\TrustedPublisher | Where-Object { $_.Subject -eq "CN=WRS Code Signing" } | Remove-Item -Force
# 代码签名证书（含私钥，开发机）
Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Subject -eq "CN=WRS Code Signing" } | Remove-Item -Force
Write-Host "   证书已删除"

Write-Host "=== 5. 删除目录 ==="
Remove-Item "C:\Program Files\WRS" -Recurse -Force
Remove-Item "C:\ProgramData\WRS" -Recurse -Force
Write-Host "   目录已删除"

Write-Host ""
Write-Host "=== 清理完成 ==="
Write-Host "当前机器已恢复为「无 WRS」状态。"
Write-Host "重新测试：把 build\out\Release 里的 6 个文件拷到任意目录 → 管理员运行 WRSHostManager.exe → 注册服务 → 申请密钥（NAS 审批）→ 启动服务。"
Write-Host "若要重新构建，先运行 scripts\sign.ps1 -Setup 重新生成代码签名证书。"
