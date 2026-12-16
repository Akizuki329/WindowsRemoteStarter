// WRS — Hook 脚本导入、签名锁定与删除（管理工具）。
#pragma once

#include <windows.h>
#include <string>

#include "wrs_config.h"

namespace wrs {

// 托管目录中脚本的状态。
enum class HookState { Ok, Missing, Tampered, Unreadable };
HookState CheckScript(const Config& cfg, const std::string& name, std::wstring& detail);

// 把任意位置的 .ps1 复制进托管目录、签名并登记（需要管理员权限）。
bool ImportScript(HWND hwnd, Config& cfg);
// 从登记中移除并删除托管文件。
bool RemoveScript(HWND hwnd, Config& cfg, size_t index);
// 选择或创建默认的 Hook 签名证书。
void ChangeSigningCertificate(HWND hwnd, Config& cfg);

} // namespace wrs
