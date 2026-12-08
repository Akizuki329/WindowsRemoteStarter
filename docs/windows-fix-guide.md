# Windows 侧事故修复指南（登录循环）

> 事故时间：2026-12。现象：安装 WRS 服务与凭据提供程序后，登录界面反复自动提交、
> 或按回车后来回跳锁屏，用户无法手动登录。

## 1. 事故根因（两个独立 bug）

### Bug A：凭据提供程序不消费密码 → 密码错误时无限重试

- 位置：`windows/credential-provider/credential.cpp`
- `GetSerialization` 从 `State().Get()` 取密码后**不清除**；`ReportResult` 为空实现。
- 认证失败后 Winlogon 重新枚举磁贴 → CP 仍有密码 → 再次返回 FINISHED → 无限循环，
  登录界面被死死占住。

### Bug B：LogonUI 崩溃循环（删服务后仍复现）

- 现象：按回车出现过渡特效后跳回锁屏，反复循环。
- 说明 CP 在"服务不存在/无密码"路径上存在崩溃或异常返回，LogonUI 反复加载失败。
- 待排查点见 §3.B。

### 放大器：Windows 快速启动

- 快速启动开启时"关机"是混合休眠，服务进程内存（含密码）会随休眠镜像恢复，
  导致"重启后仍循环"。必须关闭（见 §4）。

## 2. 紧急脱困（已在事故机执行）

安全模式 cmd 一条命令（删除 CP 全部注册并重启）：

```bat
reg delete "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{12ABEA8D-7586-44F1-8B9C-A3961FF1A340}" /f & reg delete "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Provider Filters\{052297DC-6B52-4FB6-A294-05A1C5962FA3}" /f & reg delete "HKLM\SOFTWARE\Classes\CLSID\{12ABEA8D-7586-44F1-8B9C-A3961FF1A340}" /f & reg delete "HKLM\SOFTWARE\Classes\CLSID\{052297DC-6B52-4FB6-A294-05A1C5962FA3}" /f & shutdown /r /t 5
```

服务卸载（如未执行）：`sc delete WRSHostService`

## 3. Windows 开发机必修清单（恢复使用前必须全部完成）

### A. CP 密码一次性消费（修 Bug A）

`windows/credential-provider/`：

1. `wrs_cp.h` 的 `CredentialState` 增加：

```cpp
void Clear() {
    EnterCriticalSection(&cs);
    username.clear(); password.clear();
    hasPassword = false;
    LeaveCriticalSection(&cs);
    if (readyEvent) ResetEvent(readyEvent);
}
```

2. `credential.cpp` 的 `GetSerialization`：打包成功、返回 `CPGSR_RETURN_CREDENTIAL_FINISHED` 之前调用 `State().Clear()`（提交一次即销毁）。

3. `credential.cpp` 的 `ReportResult`：函数体改为 `State().Clear(); return S_OK;`（无论成败兜底清除）。

### B. 排查 LogonUI 崩溃（修 Bug B）

按顺序逐项验证：

1. **无服务/管道不可达路径**：`PipeClientLoop`/`ReadPasswordOnce` 在管道不存在时是否稳定重试而不抛异常（当前代码看来是返回 false 重试，需实测）。
2. **无密码路径**：`GetCredentialCount` 返回 0、`*pbAutoLogonWithDefault = FALSE`、`*pdwDefault = CREDENTIAL_PROVIDER_NO_DEFAULT`（当前代码正确，需确认无未初始化输出）。
3. **Filter 行为**：检查 `UpdateRemoteCredential`。WRS 不替换 RDP 凭据时返回 `E_NOTIMPL`。实机回归时，在浏览器提交工作账号密码后，新建 RDP 会话应能直接进入桌面。
4. **空凭据防御**：`Get` 到空 user 时不得返回 FINISHED（`DecryptBlob` 已要求 user 非空，保留此校验）。
5. **崩溃级验证**：在**未注册服务、仅注册 CP** 的状态下进入登录界面——必须正常显示系统密码框，不得出现来回跳。

### C. 增加失败防护（防再次锁死）

- CP 记录连续失败次数（进程内），≥1 次（或达到阈值）即永久隐藏磁贴直到重启。
- 该防护保证最坏情况也只是"本次自动登录失败"，绝不阻断手动登录。

## 4. 系统设置（必须）

- **关闭快速启动**：控制面板 → 电源选项 → 选择电源按钮的功能 → 取消勾选「启用快速启动」（也是 WOL 亮机的必要前提）。

## 5. 重装与验收流程

1. 未注册任何组件时，确认登录界面完全正常（手动登录多次无异常）。
2. 仅注册 CP（`regsvr32 WRSProvider.dll` + Filter 注册表），不装服务：登录界面必须正常显示系统密码框。
3. 安装服务（GUI「注册服务」），不装 CP：登录界面正常。
4. 全部安装后按以下矩阵测试：

| 场景 | 预期 |
|---|---|
| NAS 下发正确密码 | 自动登录进入桌面，密码提交后 CP 内存清除 |
| NAS 下发错误密码 | 自动提交 1 次失败 → 磁贴消失 → 系统密码框可用 → 手动登录成功 |
| 无密码下发 | CP 零磁贴，系统密码框正常 |
| 服务停止 | 登录界面正常（不崩溃） |
| NAS 离线 | 登录界面正常 |
| 快速启动关闭后关机再开 | 服务无残留密码，登录界面正常 |

## 6. 回归验证工具

- NAS 侧模拟器：`nas/scripts/simhost`（完整主机行为模拟，含协商版本打印）。
- 申请流程最小 demo：`nas/scripts/enroll-demo`（Linux 参考实现）。
