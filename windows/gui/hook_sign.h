#pragma once
#include "wrs_config.h"
#include <windows.h>

namespace wrs {
bool RegisterScript(HWND, Config&, size_t, const std::string&, int);
void ChangeSigningCertificate(HWND, Config&);
void RecoverScript(HWND);
}
