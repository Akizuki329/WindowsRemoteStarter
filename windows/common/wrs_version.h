// WRS — build version of the Windows binaries.
// Release (V1.x) comes from <repo>/__version__, commit from git; both are baked in by
// windows/cmake/version.cmake at build time (generated header wrs_version_gen.h).
#pragma once

#include <string>

namespace wrs::version {

std::string Release();   // "V1.3"
std::string Commit();    // "20f3c58" (empty when git was unavailable at build time)
std::string Full();      // "V1.3-20f3c58" (or "V1.3" without commit)

// Release part of a full version string: "V1.3-20f3c58" -> "V1.3".
std::string ReleaseOf(const std::string& full);

// Upgrade decisions compare releases only: the same release built from different
// commits (NAS rebuilt after a docs change, say) must not trigger an update.
bool SameRelease(const std::string& a, const std::string& b);

} // namespace wrs::version
