#include "Limelight-internal.h"
#include "QuickSuspend.h"

static int hexValue(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

bool QuickSuspendIsListed(const char* sdpPayload) {
    static const char key[] = "a=x-rl-control:";
    const char* line;

    if (sdpPayload == NULL) {
        return false;
    }

    line = sdpPayload;
    while ((line = strstr(line, key)) != NULL) {
        bool atLineStart = line == sdpPayload || line[-1] == '\n' || line[-1] == '\r';

        line += sizeof(key) - 1;
        if (!atLineStart) {
            continue;
        }

        // Tokens run to the end of the line. Anything that isn't a 0x-prefixed id is skipped.
        while (*line != '\0' && *line != '\r' && *line != '\n') {
            if (line[0] == '0' && (line[1] == 'x' || line[1] == 'X') && hexValue(line[2]) >= 0) {
                uint32_t value = 0;
                bool overflow = false;

                line += 2;
                while (hexValue(*line) >= 0) {
                    if (value > 0xFFFFFFF) {
                        overflow = true;
                    }
                    value = (value << 4) | (uint32_t)hexValue(*line);
                    line++;
                }

                if (!overflow && value == QUICK_SUSPEND_ID) {
                    return true;
                }
            }
            else {
                line++;
            }
        }
    }

    return false;
}

void QuickSuspendEncodeRequest(uint8_t out[QUICK_SUSPEND_REQUEST_SIZE], uint8_t op, uint32_t requestId) {
    out[0] = QUICK_SUSPEND_VERSION;
    out[1] = QUICK_SUSPEND_KIND_REQUEST;
    out[2] = 0; // flags
    out[3] = 0;
    out[4] = (uint8_t)(requestId & 0xFF);
    out[5] = (uint8_t)((requestId >> 8) & 0xFF);
    out[6] = (uint8_t)((requestId >> 16) & 0xFF);
    out[7] = (uint8_t)((requestId >> 24) & 0xFF);
    out[8] = op;
}

bool QuickSuspendDecodeState(const uint8_t* data, int length, LI_QUICK_SUSPEND_STATE* out) {
    uint8_t state, reason;
    uint64_t since;
    int i;

    if (data == NULL || length < QUICK_SUSPEND_STATE_SIZE || data[0] != QUICK_SUSPEND_VERSION ||
            data[1] != QUICK_SUSPEND_KIND_STATE) {
        return false;
    }

    state = data[8];
    if (state > LI_QUICK_SUSPEND_STATE_REFUSED) {
        return false;
    }

    reason = data[9];
    if (reason > LI_QUICK_SUSPEND_REASON_IO_OR_OS_ERROR) {
        reason = LI_QUICK_SUSPEND_REASON_IO_OR_OS_ERROR;
    }

    since = 0;
    for (i = 7; i >= 0; i--) {
        since = (since << 8) | data[12 + i];
    }

    out->requestId = (uint32_t)data[4] | ((uint32_t)data[5] << 8) | ((uint32_t)data[6] << 16) |
                     ((uint32_t)data[7] << 24);
    out->state = state;
    out->reason = reason;
    out->suspendedCount = (uint16_t)(data[10] | (data[11] << 8));
    out->suspendedSinceUnixMs = since;
    return true;
}
