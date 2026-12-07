#include "wrs_hook.h"
#include <wincrypt.h>

namespace wrs {
LockedScript::~LockedScript() {
    for (HANDLE handle : handles_) CloseHandle(handle);
}

std::string LockedScript::Hash(const std::filesystem::path& path) {
    // Pin the file and directory chain while PowerShell opens it by name.
    auto current = path.root_path();
    if (!path.is_absolute() || path.root_name().wstring().size() != 2 ||
        GetDriveTypeW(current.c_str()) != DRIVE_FIXED) return {};
    HANDLE file = INVALID_HANDLE_VALUE;
    for (const auto& part : path.relative_path()) {
        if (part == L"." || part == L".." || part.native().find(L':') != std::wstring::npos) return {};
        current /= part;
        bool leaf = current == path;
        file = CreateFileW(current.c_str(), leaf ? GENERIC_READ : FILE_READ_ATTRIBUTES,
                           FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                           FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
        if (file == INVALID_HANDLE_VALUE) return {};
        handles_.push_back(file);
        BY_HANDLE_FILE_INFORMATION info{};
        if (!GetFileInformationByHandle(file, &info) || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
            (leaf && (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY))) return {};
    }
    HCRYPTPROV provider = 0;
    HCRYPTHASH hash = 0;
    if (!CryptAcquireContextW(&provider, nullptr, nullptr, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) return {};
    bool ok = CryptCreateHash(provider, CALG_SHA_256, 0, 0, &hash) != FALSE;
    BYTE buffer[8192];
    DWORD count = 0;
    while (ok) {
        ok = ReadFile(file, buffer, sizeof(buffer), &count, nullptr) != FALSE;
        if (!ok || !count) break;
        ok = CryptHashData(hash, buffer, count, 0) != FALSE;
    }
    BYTE digest[32];
    DWORD length = sizeof(digest);
    std::string result;
    if (ok && CryptGetHashParam(hash, HP_HASHVAL, digest, &length, 0) && length == sizeof(digest)) {
        constexpr char digits[] = "0123456789abcdef";
        for (BYTE byte : digest) {
            result += digits[byte >> 4];
            result += digits[byte & 15];
        }
    }
    if (hash) CryptDestroyHash(hash);
    CryptReleaseContext(provider, 0);
    return result;
}
}
