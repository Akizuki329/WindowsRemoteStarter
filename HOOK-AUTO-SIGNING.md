# WRS Windows Hook 注册时自动签名

设计草案，供 Windows 端实现。范围限于管理工具、服务及共享配置。NAS 接口、定时任务和脚本启动逻辑保持不变。

## 1. 用户操作

管理员选中本机的 `.ps1`，点击「注册」。注册和修改均自动签名并锁定版本，界面注明「将签名写入原文件」。证书已配置时，一次点击完成签名、验签和注册。修改脚本后，在「查看已注册」中点击「保存修改」即可重新签名。即使路径没变也要重新读取文件。

首次使用时，管理工具引导管理员选择现有证书或创建本机专用证书。以后无需手动运行 PowerShell。保存成功后显示文件名、签名者、证书到期时间和「试运行」。注册本身不执行脚本。

示例用现有的 `allauto.ps1`、`start-maa.ps1` 和 `start-maa-end.ps1`。前者有效的原签名应保留，后两者分别签名并独立注册。仓库可以通过 NFS 共享，实际注册前将脚本复制到 Windows 本机受保护目录，避免修改共享源码。

## 2. 代码入口

| 位置 | 改动 |
| --- | --- |
| [windows/gui/main.cpp](windows/gui/main.cpp) | 在新增和修改共用的 `SaveHook` 中调用签名流程。同步更新 `SelectHook`、试运行前的未保存检查和删除逻辑 |
| [windows/gui/resources.rc](windows/gui/resources.rc) 与 [resource.h](windows/gui/resource.h) | 两个窗口仅显示自动签名提示 |
| [windows/common/wrs_config.cpp](windows/common/wrs_config.cpp) 与对应头文件 | 增加签名元数据和证书选择，读写时保留旧字段 |
| [windows/common/wrs_hook.cpp](windows/common/wrs_hook.cpp) | 复用 `LockedScript` 的路径检查、打开句柄和 SHA-256，增加从已锁定对象复制内容的能力 |
| [windows/service/listener.cpp](windows/service/listener.cpp) | 在 `LaunchRegisteredHook` 统一校验，在 `StartHook` 固定使用 AllSigned。试运行和 NAS 调用共用同一实现 |

建议将私钥操作放在仅管理工具链接的模块中。服务只共享验签代码。不要复用发布包签名私钥、设备 TLS 私钥或 NAS 凭据。

## 3. 配置与升级

保留 `hooks` 和 `hook_hashes`。新增 `hook_signers`，以同一绝对路径为键，值为签名证书 DER 的 SHA-256 指纹。另存 `hook_signing_cert` 记录管理工具默认签名证书的存储位置及指纹。单个脚本的签名者可以不同于默认签名者。配置不存私钥或密码。

注册和修改时必须同时保存完整文件哈希和签名者指纹。只有路径、只有文件哈希或元数据异常的旧记录会保留在列表中，试运行和 NAS 调用均拒绝执行。管理员核对脚本后，在「查看已注册」中点击「保存修改」完成签名锁定。升级不会批量改写脚本。

管理工具和服务一起升级。注册前检查服务能力和版本，不匹配时阻止保存。路径变更或删除时同步清理旧键，保留原脚本和证书。降级前备份配置，旧版可能丢失签名保护。

## 4. 一次性证书配置

1. 优先使用已绑定的证书。首次可从管理员指定的已签名样本（如 `allauto.ps1`）读取签名者，再在 `CurrentUser\My` 和 `LocalMachine\My` 中匹配同一证书。显示来源、指纹、有效期和私钥可用性。名称 `WRS Hook Scripts` 仅供识别，不凭同名自动授权。
2. 检查代码签名用途、有效期、信任链和当前管理员实际使用私钥的权限。仅持有样本或公钥不能重签。找不到私钥、存在多个候选或证书过期时，提供选择或创建入口，禁止静默更换已绑定的证书。
3. 新建时建议使用本机不可导出的 RSA 3072 位密钥、SHA-256、代码签名 EKU 和非 CA 证书。限制私钥访问权限，普通桌面用户及 NAS 无需签名权限。服务运行时不调用私钥。
4. 自签证书首次启用时明确展示本机信任范围，经管理员确认后将该专用证书的公钥加入本机受信任根和受信任发布者。企业证书沿用已有信任链。不要自动信任脚本附带的外部证书。记录本次新增的信任项，失败时只回滚本次新增项。
5. 到期前提示管理员轮换。新证书仅用于后续保存，旧项继续按原签名者验证。未使用可信时间戳的签名到期后可能需要重签。首版不依赖外网时间戳服务。

## 5. 注册和更新流程

保留现有管理员、绝对路径、扩展名和文件名唯一性检查。自动签名仅接受固定磁盘上的常规文件。拒绝重解析点、多硬链接文件和普通用户可写或可替换的脚本及父目录。报错给出具体路径，不自动修改目录权限。

| 原文件状态 | 保存动作 |
| --- | --- |
| 无签名 | 对本次选定内容签名 |
| 签名有效且发布者受目标环境信任 | 原样保留，记录实际签名者，无需其私钥 |
| 原 WRS 签名因内容修改失效 | 通过已登记指纹识别，显示内容变更提示，由管理员保存时重签 |
| 外部签名失效、签名损坏无法识别、签名者意外变更或信任检查失败 | 停止并说明原因，不覆盖原签名，不自动添加信任 |

实现顺序如下。

1. 在配置副本中准备变更。新增路径也使用副本，避免保存失败后污染 GUI 内存。对同一路径串行化操作，执行中的 Hook 提示稍后重试。
2. 锁定源文件和目录链，记录文件身份与原始 SHA-256。需要签名时，从已锁定文件复制到同目录随机命名、独占创建的受保护临时 `.ps1`。保留正文编码、BOM、换行及来源标记。不要通过文本读写重排脚本。
3. 对临时副本执行 Authenticode SHA-256 签名并独立验签，核对预期证书。可调用系统 Windows PowerShell 的 `Set-AuthenticodeSignature` 和 `Get-AuthenticodeSignature`。使用绝对程序路径、无配置文件、非交互模式和固定命令，文件路径通过数据参数传递，使用 `-LiteralPath`。禁止将脚本正文当命令执行。检查返回状态、超时和退出码。
4. 现有 `LockedScript` 仅共享读取，持锁期间无法原地写入或替换。保留目录保护，提交前复核源文件身份与哈希，释放必要的文件锁后用同卷 `ReplaceFileW` 替换并保留备份。若文件变化或被占用则中止。已有有效签名时跳过替换。
5. 重新锁定最终路径，核对最终字节与已验签副本一致，复验签名并计算**签名后的完整文件 SHA-256**。持锁调用 `Config::Save()`，成功后更新界面并清理备份。签名之前计算的哈希不得写入授权记录。
6. 文件替换和配置保存是两个独立操作。替换前写入受保护的恢复记录，包含路径、备份位置和新旧摘要。保存失败时仅在目标仍匹配本次产物时还原备份。若回滚失败或进程中断，下次启动比对配置与文件，提示恢复，禁止覆盖后续人工编辑。未完成的变更不得触发自动授权。

## 6. 运行与诊断

服务在启动前锁定脚本，依次校验完整文件 SHA-256、Authenticode 信任状态和签名者指纹，校验通过后沿用现有交互桌面启动流程，保留锁至进程结束。任何校验失败都拒绝执行。服务、定时任务和试运行均不得补签、刷新哈希或降低策略。

仅为 Hook 的 PowerShell 子进程指定 `-ExecutionPolicy AllSigned`，不修改全局策略。组策略仍然优先。入口脚本加载的其他脚本或模块也可能需要签名。使用实际登录用户进行非交互试运行，确认不会出现首次信任提示。

管理工具区分「私钥不可用」「发布者未受信任」「文件已变化」「保存失败」「策略阻止执行」和「脚本自身退出失败」。启动前错误通过现有 Hook 状态返回，启动后显示退出码及 `%ProgramData%\WRS\hooks\<脚本名>.log`。日志不记录脚本正文、密钥或密码。

## 7. Windows 验收清单

- [ ] 旧配置升级后不改写任何脚本，未完成签名锁定的旧项均拒绝执行，重新保存后可试运行。
- [ ] 首次复用原证书，或在干净测试机完成一次创建和信任配置。验证普通用户无法使用专用私钥。
- [ ] 注册有效的 `allauto.ps1`，前后文件 SHA-256 相同。两个拆分脚本注册后签名有效，配置哈希与磁盘文件一致。
- [ ] 分别试运行两个 Hook，再从 NAS 分别触发。测试前关闭对应程序，确认各自只启动目标程序，重复触发不产生多余实例。
- [ ] 修改脚本后直接执行被拒绝。保持路径不变点击「保存修改」，重新签名并更新哈希后试运行成功。
- [ ] 覆盖中文和含空格、单引号、方括号的路径，检查中文正文、BOM 和换行。测试下载文件及不同登录用户。
- [ ] 模拟私钥缺失、外部签名失效、链接路径、文件占用、并发修改、配置写入失败及替换后中断。确认无误授权、无原稿丢失、无静默降级。
- [ ] 验证删除、路径修改、证书轮换、旧服务搭配新管理工具，以及组策略限制下的错误提示。

验收时可在脚本目录运行以下只读检查，日常注册无需运行命令。

```powershell
foreach ($file in 'allauto.ps1', 'start-maa.ps1', 'start-maa-end.ps1') {
    $sig = Get-AuthenticodeSignature -LiteralPath $file
    [pscustomobject]@{
        File = $file
        Status = $sig.Status
        Signer = $sig.SignerCertificate.Subject
        FileSHA256 = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
    }
}
```

实现参考微软的 [PowerShell 脚本签名与发布者信任](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_signing?view=powershell-5.1)、[Set-AuthenticodeSignature](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/set-authenticodesignature?view=powershell-5.1) 和 [执行策略优先级](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_execution_policies?view=powershell-5.1)。
