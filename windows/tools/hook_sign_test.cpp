#include "wrs_hook.h"
#include "wrs_config.h"
#include <fstream>
#include <iostream>
#include <stdexcept>

#define CHECK(expr) do { if (!(expr)) { std::cerr << "failed: " #expr "\n"; return 1; } } while (false)

int wmain(int argc, wchar_t** argv) {
    using namespace wrs;
    namespace fs = std::filesystem;
    const std::string key="C:\\a.ps1";
    Config cfg;
    cfg.hooks.push_back(key);
    auto pinned=[&] { return Config::FromJson(cfg.ToJson()).HasHookPins(key); };
    CHECK(!pinned());
    cfg.hookHashes[key]=std::string(64,'1');
    CHECK(!pinned());
    cfg.hookSigners[key]=std::string(64,'b');
    cfg.hookSigningCert="CurrentUser\\My:"+std::string(64,'a');
    CHECK(pinned());
    CHECK(Config::FromJson(cfg.ToJson()).hookSigningCert==cfg.hookSigningCert);
    cfg.hookHashes.clear();
    CHECK(!pinned());
    cfg.hookHashes[key]="bad";
    CHECK(!pinned());
    CHECK(!Config::FromJson(R"({"hooks":["x"],"hook_signers":{"x":false}})").HasHookPins("x"));
    CHECK(!Config::FromJson(R"({"hooks":["x"],"hook_hashes":[]})").HasHookPins("x"));
    CHECK(RunHookTool(L"throw 'failure'",L"").empty());
    CHECK(RunHookTool(L"[Console]::Write($data[0])",L"中文'[] $()")=="中文'[] $()");
    if (argc==2) {
        LockedScript source,again;
        auto hash=source.Hash(argv[1]);
        CHECK(!hash.empty());
        auto sig=InspectSignature(argv[1]);
        std::cout<<"signed sample: "<<sig.status<<"\n";
        CHECK(sig.status=="Valid" && sig.pin.size()==64);
        CHECK(again.Hash(argv[1])==hash);
    }
    auto dir=fs::temp_directory_path()/(L"中文 ' [Hook] "+std::to_wstring(GetCurrentProcessId()));
    CHECK(fs::create_directory(dir));
    auto path=dir/L"测试 [a]' .ps1";
    if (argc==2) {
        auto modified=dir/L"changed.ps1";
        CHECK(fs::copy_file(argv[1],modified));
        {
            std::fstream bytes(modified,std::ios::binary|std::ios::in|std::ios::out);
            bytes.seekp(10);
            bytes.put('!');
        }
        auto mismatch=InspectSignature(modified);
        std::cout<<"edited sample: "<<mismatch.status<<" pin length "<<mismatch.pin.size()<<"\n";
        CHECK(mismatch.status=="HashMismatch" && mismatch.pin.size()==64);
        CHECK(fs::remove(modified));
    }
    auto marker=dir/L"executed";
    {
        std::ofstream file(path,std::ios::binary);
        file << "\xef\xbb\xbf# 中文\r\nNew-Item -Path (Join-Path $PSScriptRoot executed)\r\n";
    }
    std::string hash;
    {
        LockedScript a,b;
        hash=a.Hash(path);
        CHECK(hash.size()==64);
        CHECK(b.Hash(path)==hash && a.SameFile(b));
        LockedScript strict;
        CHECK(strict.Hash(path,true).empty());
        CHECK(!DeleteFileW(path.c_str()));
        auto sig=InspectSignature(path);
        std::cout<<"unsigned status: "<<sig.status<<"\n";
        CHECK(sig.status=="NotSigned");
        CHECK(!fs::exists(marker));
    }
    std::ofstream(path,std::ios::app)<<"# SIG # Begin signature block\n";
    {
        LockedScript changed;
        CHECK(changed.Hash(path)!=hash);
        auto sig=InspectSignature(path);
        CHECK(!sig.status.empty() && sig.status!="NotSigned" && sig.status!="Valid");
    }
    CHECK(fs::remove(path));
    CHECK(fs::remove(dir));
    std::cout<<"Hook tests passed\n";
}
