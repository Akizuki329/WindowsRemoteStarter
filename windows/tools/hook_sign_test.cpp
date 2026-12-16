#include "wrs_hook.h"
#include "wrs_config.h"
#include "wrs_util.h"
#include <fstream>
#include <iostream>

#define CHECK(expr) do { if (!(expr)) { std::cerr << "failed: " #expr "\n"; return 1; } } while (false)

namespace {
bool Elevated() {
    HANDLE token{};
    TOKEN_ELEVATION elevation{};
    DWORD size = 0;
    bool ok = OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token) &&
              GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &size) &&
              elevation.TokenIsElevated != 0;
    if (token) CloseHandle(token);
    return ok;
}
} // namespace

int wmain(int argc, wchar_t** argv) {
    using namespace wrs;
    namespace fs = std::filesystem;

    // 配置只接受文件名；旧版绝对路径条目被丢弃且不再执行。
    const std::string key = "a.ps1";
    Config cfg;
    cfg.hooks.push_back(key);
    auto pinned = [&] { return Config::FromJson(cfg.ToJson()).HasHookPins(key); };
    CHECK(!pinned());
    cfg.hookHashes[key] = std::string(64, '1');
    CHECK(!pinned());
    cfg.hookSigners[key] = std::string(64, 'b');
    cfg.hookSigningCert = "CurrentUser\\My:" + std::string(64, 'a');
    CHECK(pinned());
    CHECK(Config::FromJson(cfg.ToJson()).hookSigningCert == cfg.hookSigningCert);
    cfg.hookHashes.clear();
    CHECK(!pinned());
    cfg.hookHashes[key] = "bad";
    CHECK(!pinned());
    auto legacy = Config::FromJson(
        R"({"hooks":["C:\\old\\a.ps1","b.ps1","B.PS1"],"hook_hashes":{"C:\\old\\a.ps1":"x","b.ps1":"h"},"hook_signers":{"b.ps1":"s"}})");
    CHECK(legacy.hooks.size() == 1 && legacy.hooks[0] == "b.ps1");
    CHECK(legacy.legacyHooks.size() == 1 && legacy.legacyHooks[0] == "C:\\old\\a.ps1");
    CHECK(!legacy.HasHookPins("C:\\old\\a.ps1"));
    CHECK(!Config::FromJson(R"({"hooks":["x"],"hook_signers":{"x":false}})").HasHookPins("x"));
    CHECK(!Config::FromJson(R"({"hooks":["x"],"hook_hashes":[]})").HasHookPins("x"));

    CHECK(ValidHookName(L"a.ps1") && ValidHookName(L"A.PS1") && ValidHookName(L"测试 [a]' .ps1"));
    CHECK(!ValidHookName(L"C:\\a.ps1") && !ValidHookName(L"dir\\a.ps1") && !ValidHookName(L"a.txt") &&
          !ValidHookName(L".ps1") && !ValidHookName(L".import-1.ps1") && !ValidHookName(L"CON.ps1") &&
          !ValidHookName(L"a\".ps1") && !ValidHookName(L"a?.ps1") && !ValidHookName(L"a\nb.ps1"));

    CHECK(RunHookTool(L"throw 'failure'", L"").empty());
    CHECK(RunHookTool(L"[Console]::Write($data[0])", L"中文'[] $()") == "中文'[] $()");

    // 任意位置的源文件都能读取并哈希（导入不要求路径或权限）。
    auto dir = fs::temp_directory_path() / (L"中文 ' [Hook] " + std::to_wstring(GetCurrentProcessId()));
    CHECK(fs::create_directory(dir));
    auto path = dir / L"测试 [a]' .ps1";
    {
        std::ofstream file(path, std::ios::binary);
        file << "\xef\xbb\xbf# 中文\r\nNew-Item -Path (Join-Path $PSScriptRoot executed)\r\n";
    }
    std::string hash;
    {
        LockedScript a, b;
        hash = a.HashSource(path);
        CHECK(hash.size() == 64);
        CHECK(b.HashSource(path) == hash && a.SameFile(b));
        CHECK(!DeleteFileW(path.c_str()));   // 句柄锁定期间不能删除
        auto sig = InspectSignature(path);
        std::cout << "unsigned status: " << sig.status << "\n";
        CHECK(sig.status == "NotSigned");
    }
    if (argc == 2) {
        LockedScript source, again;
        auto sample = source.HashSource(argv[1]);
        CHECK(!sample.empty());
        auto sig = InspectSignature(argv[1]);
        std::cout << "signed sample: " << sig.status << "\n";
        CHECK(sig.status == "Valid" && sig.pin.size() == 64);
        CHECK(again.HashSource(argv[1]) == sample);
        auto modified = dir / L"changed.ps1";
        CHECK(fs::copy_file(argv[1], modified));
        {
            std::fstream bytes(modified, std::ios::binary | std::ios::in | std::ios::out);
            bytes.seekp(10);
            bytes.put('!');
        }
        auto mismatch = InspectSignature(modified);
        std::cout << "edited sample: " << mismatch.status << " pin length " << mismatch.pin.size() << "\n";
        CHECK(mismatch.status == "HashMismatch" && mismatch.pin.size() == 64);
        CHECK(fs::remove(modified));
    }

    // 托管目录不受信任时，脚本永远不会被当作已注册脚本读取。
    {
        SetHookStoreDirectory(dir);
        LockedScript outside;
        CHECK(outside.Hash(path.filename().wstring()).empty());
        CHECK(!outside.failure.empty());
        SetHookStoreDirectory({});
    }

    // 需要管理员：受保护副本能被托管目录校验接受，内容变化后哈希随之变化。
    // 非管理员不创建目录，避免在真实机器上留下“所有者不受信任”的空目录。
    if (!Elevated()) {
        std::cout << "skipped store test (需要管理员权限)\n";
    } else {
        std::wstring why;
        CHECK(EnsureHookStore(why, true));
        auto name = L"wrs-hook-store-test.ps1";
        auto target = HookScriptPath(name);
        DeleteFileW(target.c_str());
        {
            LockedScript source;
            CHECK(source.HashSource(path) == hash);
            CHECK(source.CopyTo(target));
        }
        {
            LockedScript stored;
            CHECK(stored.Hash(name) == hash);
        }
        {
            std::ofstream append(target, std::ios::app);
            append << "# changed\n";
        }
        {
            LockedScript changed;
            CHECK(changed.Hash(name) != hash);
        }
        CHECK(DeleteFileW(target.c_str()));
    }

    CHECK(fs::remove(path));
    CHECK(fs::remove(dir));
    std::cout << "Hook tests passed\n";
}
