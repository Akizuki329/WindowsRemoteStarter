#pragma once
#include <windows.h>
#include <filesystem>
#include <vector>
#include <string>

namespace wrs {
inline constexpr wchar_t kTrialPipe[] = LR"(\\.\pipe\WRS\HookTrial)";
class LockedScript {
    std::vector<HANDLE> handles_;
public:
    LockedScript() = default;
    LockedScript(const LockedScript&) = delete;
    LockedScript& operator=(const LockedScript&) = delete;
    ~LockedScript();
    std::string Hash(const std::filesystem::path& path);
};
}
