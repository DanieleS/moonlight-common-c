#include "Limelight-internal.h"
#include "LaunchCurtain.h"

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

bool LaunchCurtainIsListed(const char* sdpPayload) {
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

                if (!overflow && value == LAUNCH_CURTAIN_ID) {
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

// Strict UTF-8: no overlong forms, no surrogates, nothing above U+10FFFF
static bool isValidUtf8(const uint8_t* s, int length) {
    int i = 0;

    while (i < length) {
        uint8_t c = s[i];
        int extra;
        uint32_t cp;

        if (c < 0x80) {
            i++;
            continue;
        }
        else if (c >= 0xC2 && c <= 0xDF) {
            extra = 1;
            cp = c & 0x1F;
        }
        else if (c >= 0xE0 && c <= 0xEF) {
            extra = 2;
            cp = c & 0x0F;
        }
        else if (c >= 0xF0 && c <= 0xF4) {
            extra = 3;
            cp = c & 0x07;
        }
        else {
            return false;
        }

        if (i + extra >= length) {
            return false;
        }
        for (int j = 1; j <= extra; j++) {
            if ((s[i + j] & 0xC0) != 0x80) {
                return false;
            }
            cp = (cp << 6) | (s[i + j] & 0x3F);
        }

        if ((extra == 2 && cp < 0x800) || (extra == 3 && cp < 0x10000) ||
                (cp >= 0xD800 && cp <= 0xDFFF) || cp > 0x10FFFF) {
            return false;
        }

        i += extra + 1;
    }

    return true;
}

bool LaunchCurtainDecode(const uint8_t* data, int length, LI_LAUNCH_CURTAIN_STATE* out) {
    uint8_t version;
    uint8_t phase;
    uint8_t promptKind;
    int launcherLen;
    int titleLen;
    int reasonLen;
    const uint8_t* texts;

    if (data == NULL || length < LAUNCH_CURTAIN_HEADER_SIZE) {
        return false;
    }

    version = data[0];
    if (version == 0) {
        return false;
    }

    launcherLen = data[12];
    titleLen = data[13] | (data[14] << 8);
    reasonLen = data[15] | (data[16] << 8);
    if (launcherLen > LAUNCH_CURTAIN_MAX_LAUNCHER_LEN ||
            titleLen > LAUNCH_CURTAIN_MAX_TEXT_LEN ||
            reasonLen > LAUNCH_CURTAIN_MAX_TEXT_LEN ||
            length < LAUNCH_CURTAIN_HEADER_SIZE + launcherLen + titleLen + reasonLen) {
        return false;
    }

    texts = data + LAUNCH_CURTAIN_HEADER_SIZE;
    if (!isValidUtf8(texts, launcherLen) ||
            !isValidUtf8(texts + launcherLen, titleLen) ||
            !isValidUtf8(texts + launcherLen + titleLen, reasonLen)) {
        return false;
    }

    // An unknown phase never keeps a player behind the curtain, an unknown prompt is a prompt
    phase = data[1];
    if (phase > LI_LAUNCH_CURTAIN_PHASE_FAILED) {
        phase = LI_LAUNCH_CURTAIN_PHASE_READY;
    }
    promptKind = data[3];
    if (promptKind > LI_LAUNCH_CURTAIN_PROMPT_ADMIN) {
        promptKind = LI_LAUNCH_CURTAIN_PROMPT_OTHER;
    }

    memset(out, 0, sizeof(*out));
    out->version = version;
    out->phase = phase;
    out->flags = data[2];
    out->promptKind = promptKind;
    out->sequence = (uint32_t)data[4] | ((uint32_t)data[5] << 8) | ((uint32_t)data[6] << 16) | ((uint32_t)data[7] << 24);
    out->elapsedMs = (uint32_t)data[8] | ((uint32_t)data[9] << 8) | ((uint32_t)data[10] << 16) | ((uint32_t)data[11] << 24);
    memcpy(out->launcher, texts, launcherLen);
    memcpy(out->title, texts + launcherLen, titleLen);
    memcpy(out->reason, texts + launcherLen + titleLen, reasonLen);
    return true;
}
