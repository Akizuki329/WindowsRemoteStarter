// WRS — Hook 脚本托管：导入到本机托管目录、签名锁定与运行前校验。
#pragma once

#include <windows.h>
#include <filesystem>
#include <string>
#include <vector>

namespace wrs {
inline constexpr wchar_t kTrialPipe[] = LR"(\\.\pipe\WRS\HookTrial)";
// 管理工具与服务必须一致；注册模型变化时递增，旧版本互相拒绝。
inline constexpr wchar_t kHookCapability[] = L"hook-store-v1";

// 串行化配置修改与 Hook 进程创建（服务与管理工具共用）。
class HookEditLock {
public:
    HookEditLock();
    ~HookEditLock();
    HookEditLock(const HookEditLock&) = delete;
    HookEditLock& operator=(const HookEditLock&) = delete;
    bool Acquired() const { return handle_ != INVALID_HANDLE_VALUE; }
    bool Ready() const { return Acquired(); }
private:
    HANDLE handle_;
};

// 已注册脚本只保存文件名；绝对路径等旧格式一律拒绝。
bool ValidHookName(const std::wstring& name);

// 托管目录（默认 %ProgramData%\WRS\HookScripts）与其中脚本的路径。
std::filesystem::path HookStoreDirectory();
void SetHookStoreDirectory(const std::filesystem::path& directory);   // 仅测试使用
std::filesystem::path HookScriptPath(const std::wstring& name);
std::filesystem::path HookLogDirectory();

// 创建（可选）并校验托管目录及其父目录。
bool EnsureHookStore(std::wstring& why, bool create);

// 所有者为 SYSTEM/Administrators/TrustedInstaller，且没有其他主体可以修改该对象。
bool TrustedObject(HANDLE object, bool directory, std::wstring* why);
bool TrustedPath(const std::wstring& path, bool directory, std::wstring* why);
// 所有者是否为当前用户或上述受信任主体（用于判断对象来源是否可信）。
bool OwnerIsSelfOrTrusted(const std::wstring& path);
// 读取只有管理员与 SYSTEM 能修改的文件。
bool ReadProtectedFile(const std::wstring& path, std::string& text, std::wstring* why = nullptr);
// 把对象所有者改为 Administrators（需要管理员权限）；resetDacl 时同时把权限列表重置为
// 仅 SYSTEM 与 Administrators 可访问。目录只改所有者，不改权限列表。
bool RepairProtectedObject(const std::wstring& path, bool directory, bool resetDacl, std::wstring& why);

struct Signature { std::string status, pin, details; };
Signature InspectSignature(const std::filesystem::path& path);
std::string RunHookTool(const std::wstring& body, const std::wstring& input);

class LockedScript {
    std::vector<HANDLE> handles_;
public:
    LockedScript() = default;
    LockedScript(const LockedScript&) = delete;
    LockedScript& operator=(const LockedScript&) = delete;
    ~LockedScript();
    // 任意可读文件（导入源）的 SHA-256，不要求路径或权限。
    std::string HashSource(const std::filesystem::path& path);
    // 托管目录内已注册脚本的 SHA-256，同时完成托管目录与文件校验。
    std::string Hash(const std::wstring& name);
    std::wstring failedPath;
    std::wstring failure;
    bool CopyTo(const std::filesystem::path& dest);
    void ReleaseFile();
    bool SameFile(const LockedScript& other) const;
private:
    BY_HANDLE_FILE_INFORMATION identity_{};
};
}
