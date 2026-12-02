#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "Limelight.h"

// Quick Suspend (control message 0x554B): the client asks the host to freeze the running game's
// processes and to resume them, and the host reports the state. Everything here is inert unless
// QuickSuspendNegotiated is set, that is, unless the host listed 0x554B in an a=x-rl-control line
// of its RTSP DESCRIBE response. The wire format is the one of quick_suspend.rs (Nightjar).
//
// All integers are little endian. Unknown trailing bytes are ignored, and a message that breaks
// a rule is dropped.

#define QUICK_SUSPEND_ID 0x554B

#define QUICK_SUSPEND_VERSION      1
#define QUICK_SUSPEND_HEADER_SIZE  8
#define QUICK_SUSPEND_REQUEST_SIZE (QUICK_SUSPEND_HEADER_SIZE + 1)
#define QUICK_SUSPEND_STATE_SIZE   (QUICK_SUSPEND_HEADER_SIZE + 12)
#define QUICK_SUSPEND_MAX_PAYLOAD  256

#define QUICK_SUSPEND_KIND_REQUEST 1
#define QUICK_SUSPEND_KIND_STATE   2

// Request operations, host states and reasons are the LI_QUICK_SUSPEND_* values of Limelight.h

// Whether any a=x-rl-control line of an SDP payload lists 0x554B
bool QuickSuspendIsListed(const char* sdpPayload);

// Fills a 9 byte client request
void QuickSuspendEncodeRequest(uint8_t out[QUICK_SUSPEND_REQUEST_SIZE], uint8_t op, uint32_t requestId);

// Decodes a host state frame. Returns false (nothing is written) for a short frame, another
// version, a frame of the wrong kind or an unknown state. An unknown reason reads as
// LI_QUICK_SUSPEND_REASON_IO_OR_OS_ERROR.
bool QuickSuspendDecodeState(const uint8_t* data, int length, LI_QUICK_SUSPEND_STATE* out);
