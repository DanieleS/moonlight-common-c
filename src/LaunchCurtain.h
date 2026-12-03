#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "Limelight.h"

// Launch curtain (control message 0x5548): the host tells the client how far the game it just
// started is, so the client can keep its connecting screen over the stream. Everything here is
// inert unless LaunchCurtainNegotiated is set, that is, unless the launch asked for it and the
// host listed 0x5548 in an a=x-rl-control line of its RTSP DESCRIBE response. The wire format
// is the one of launch_curtain.rs (Nightjar).
//
// All integers are little endian: a 17 byte header followed by three UTF-8 texts (no NUL).
//   0      version u8 (1; 0 is refused, a larger one is read as far as this layout goes)
//   1      phase u8 (0..8, any other value reads as READY)
//   2      flags u8
//   3      prompt kind u8 (0..4, any other value reads as OTHER)
//   4..7   sequence u32
//   8..11  elapsed ms u32
//   12     launcher length u8 (at most 32)
//   13..14 title length u16 (at most 256)
//   15..16 reason length u16 (at most 256)
//   17..   launcher, title, reason

#define LAUNCH_CURTAIN_ID 0x5548

#define LAUNCH_CURTAIN_HEADER_SIZE      17
#define LAUNCH_CURTAIN_MAX_LAUNCHER_LEN 32
#define LAUNCH_CURTAIN_MAX_TEXT_LEN     256
#define LAUNCH_CURTAIN_MAX_PAYLOAD      (LAUNCH_CURTAIN_HEADER_SIZE + LAUNCH_CURTAIN_MAX_LAUNCHER_LEN + 2 * LAUNCH_CURTAIN_MAX_TEXT_LEN)

// Whether any a=x-rl-control line of an SDP payload lists 0x5548
bool LaunchCurtainIsListed(const char* sdpPayload);

// Decodes a host frame. Returns false (nothing is written) for version 0, a frame shorter than
// the header, a text over its bound, a payload shorter than the header plus the three lengths,
// or invalid UTF-8 in a text. Trailing bytes are ignored.
bool LaunchCurtainDecode(const uint8_t* data, int length, LI_LAUNCH_CURTAIN_STATE* out);
