// WRS — Windows service core state machine (enroll -> register -> heartbeat).
#pragma once

#include <windows.h>

namespace wrs {

// Runs the host state machine until stopEvent is signaled. Callable both from
// ServiceMain (SCM) and from a console foreground run for debugging.
void RunServiceWorker(HANDLE stopEvent);

} // namespace wrs
