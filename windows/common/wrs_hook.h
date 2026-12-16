#pragma once
#include <windows.h>
#include <filesystem>
#include <vector>
#include <string>

namespace wrs {
inline constexpr wchar_t kTrialPipe[] = LR"(\\.\pipe\WRS\HookTrial)";
// Serialize configuration edits and process creation across the service and managers.
class HookEditLock {
public:
    HookEditLock();
    ~HookEditLock();
    HookEditLock(const HookEditLock&) = delete;
    HookEditLock& operator=(const HookEditLock&) = delete;
    bool Acquired() const { return handle_ != INVALID_HANDLE_VALUE; }
    bool Ready() const;
private:
    HANDLE handle_;
};
bool ReadHookJournal(std::string& text);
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
    std::string Hash(const std::filesystem::path& path, bool strict = false);
    std::wstring failedPath;
    bool CopyTo(const std::filesystem::path& dest);
    void ReleaseFile();
    bool SameFile(const LockedScript& other) const;
private:
    BY_HANDLE_FILE_INFORMATION identity_{};
};
}
