#include "wrs_version.h"

#include "wrs_version_gen.h"

namespace wrs::version {

std::string Release() { return WRS_RELEASE; }
std::string Commit()  { return WRS_COMMIT; }
std::string Full()    { return WRS_VERSION; }

std::string ReleaseOf(const std::string& full) {
    size_t dash = full.find('-');
    return dash == std::string::npos ? full : full.substr(0, dash);
}

bool SameRelease(const std::string& a, const std::string& b) {
    return ReleaseOf(a) == ReleaseOf(b);
}

} // namespace wrs::version
