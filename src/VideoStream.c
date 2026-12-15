#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE // recvmmsg()
#endif

#include "Limelight-internal.h"
#include "ClientRoaming.h"

#define FIRST_FRAME_MAX 1500
#define FIRST_FRAME_TIMEOUT_SEC 10

#define FIRST_FRAME_PORT 47996

static RTP_VIDEO_QUEUE rtpQueue;

static SOCKET rtpSocket = INVALID_SOCKET;
static SOCKET firstFrameSocket = INVALID_SOCKET;

// Client roaming: the socket replaced by VideoStreamRebind(). The receive thread closes it once
// it has switched to the new one, because it may still be blocked in a receive on the old one.
static SOCKET retiredRtpSocket = INVALID_SOCKET;
static volatile uint32_t videoPingCount;

static PPLT_CRYPTO_CONTEXT decryptionCtx;

static PLT_THREAD udpPingThread;
static PLT_THREAD receiveThread;
static PLT_THREAD decoderThread;

static atomic_bool receivedDataFromPeer; // Read by stopVideoStream()
static uint64_t firstDataTimeMs;
static bool receivedFullFrame;

// We can't request an IDR frame until the depacketizer knows
// that a packet was lost. This timeout bounds the time that
// the RTP queue will wait for missing/reordered packets.
#define RTP_QUEUE_DELAY 10

// This is the desired number of video packets that can be
// stored in the socket's receive buffer. 2048 is chosen
// because it should be large enough for all reasonable
// frame sizes (probably 2 or 3 frames) without using too
// much kernel memory with larger packet sizes. It also
// can smooth over transient pauses in network traffic
// and subsequent packet/frame bursts that follow.
#define RTP_RECV_PACKETS_BUFFERED 2048

// PyroWave frames are intra-coded at hundreds of Mbps; a 1080p120 or 4K60 frame
// alone can approach 2048 packets. Keep several frames of headroom.
#define RTP_RECV_PACKETS_BUFFERED_PYROWAVE 8192

// Initialize the video stream
void initializeVideoStream(void) {
    initializeVideoDepacketizer(StreamConfig.packetSize);
    RtpvInitializeQueue(&rtpQueue);
    decryptionCtx = PltCreateCryptoContext();
    atomic_store_explicit(&receivedDataFromPeer, false, memory_order_relaxed);
    firstDataTimeMs = 0;
    receivedFullFrame = false;
    retiredRtpSocket = INVALID_SOCKET;
    videoPingCount = 0;
}

// Clean up the video stream
void destroyVideoStream(void) {
    PltDestroyCryptoContext(decryptionCtx);
    destroyVideoDepacketizer();
    RtpvCleanupQueue(&rtpQueue);
}

// UDP Ping proc
static void VideoPingThreadProc(void* context) {
    char legacyPingData[] = { 0x50, 0x49, 0x4E, 0x47 };
    LC_SOCKADDR saddr;

    LC_ASSERT(VideoPortNumber != 0);

    memcpy(&saddr, &RemoteAddr, sizeof(saddr));
    SET_PORT(&saddr, VideoPortNumber);

    // We do not check for errors here. Socket errors will be handled
    // on the read-side in ReceiveThreadProc(). This avoids potential
    // issues related to receiving ICMP port unreachable messages due
    // to sending a packet prior to the host PC binding to that port.
    while (!PltIsThreadInterrupted(&udpPingThread)) {
        if (VideoPingPayload.payload[0] != 0) {
            // Ping on a copy: the roaming code can send a ping from another thread
            SS_PING ping = VideoPingPayload;

            ping.sequenceNumber = BE32(++videoPingCount);

            sendto(rtpSocket, (char*)&ping, sizeof(ping), 0, (struct sockaddr*)&saddr, AddrLen);
        }
        else {
            sendto(rtpSocket, legacyPingData, sizeof(legacyPingData), 0, (struct sockaddr*)&saddr, AddrLen);
        }

        PltSleepMsInterruptible(&udpPingThread, 500);
    }
}

static int videoRequestedBufferSize(void) {
    return ((NegotiatedVideoFormat & VIDEO_FORMAT_MASK_PYROWAVE) ?
                RTP_RECV_PACKETS_BUFFERED_PYROWAVE : RTP_RECV_PACKETS_BUFFERED) *
           (StreamConfig.packetSize + MAX_RTP_HEADER_SIZE);
}

// Client roaming: creates a video socket bound to the given local address with the
// same options as the original one. The caller publishes it with VideoStreamRebind().
SOCKET VideoStreamCreateSocket(struct sockaddr_storage* localAddr) {
    return bindUdpSocket(RemoteAddr.ss_family, localAddr, AddrLen,
                         videoRequestedBufferSize(), SOCK_QOS_TYPE_VIDEO);
}

// Client roaming: makes newSock the video socket. The receive and ping threads read
// rtpSocket on every use. The old socket is closed by the receive thread once it has
// switched over, because it may still be blocked in a receive on it.
void VideoStreamRebind(SOCKET newSock) {
    SOCKET stale = retiredRtpSocket;

    // A previous move that the receive thread never picked up (it wasn't running)
    retiredRtpSocket = INVALID_SOCKET;
    if (stale != INVALID_SOCKET) {
        closeSocket(stale);
    }

    retiredRtpSocket = rtpSocket;
    rtpSocket = newSock;
}

// Client roaming: sends one ping now, on the current socket, so the host learns the new path.
void VideoStreamPingNow(void) {
    LC_SOCKADDR saddr;

    if (rtpSocket == INVALID_SOCKET || VideoPortNumber == 0) {
        return;
    }

    memcpy(&saddr, &RemoteAddr, sizeof(saddr));
    SET_PORT(&saddr, VideoPortNumber);

    if (VideoPingPayload.payload[0] != 0) {
        SS_PING ping = VideoPingPayload;

        ping.sequenceNumber = BE32(++videoPingCount);
        sendto(rtpSocket, (char*)&ping, sizeof(ping), 0, (struct sockaddr*)&saddr, AddrLen);
    }
    else {
        char legacyPingData[] = { 0x50, 0x49, 0x4E, 0x47 };
        sendto(rtpSocket, legacyPingData, sizeof(legacyPingData), 0, (struct sockaddr*)&saddr, AddrLen);
    }
}

// Picks the receive mode for a video socket (also used after a client roaming rebind)
static void configureVideoReceiveSocket(SOCKET sock, bool* usePartialFrameTimeout, bool* useSelect) {
    *usePartialFrameTimeout = (NegotiatedVideoFormat & VIDEO_FORMAT_MASK_PYROWAVE) != 0 &&
                              setSocketNonBlocking(sock, true) == 0;
    if (*usePartialFrameTimeout) {
        *useSelect = false; // The nonblocking helper polls only after draining a burst.
    }
    else if (setNonFatalRecvTimeoutMs(sock, UDP_RECV_POLL_TIMEOUT_MS) < 0) {
        // SO_RCVTIMEO failed, so use select() to wait
        *useSelect = true;
    }
    else {
        // SO_RCVTIMEO timeout set for recv()
        *useSelect = false;
    }
}

// A receive failure right around a roaming move is expected: the old socket belonged
// to the network that went away. Give the move up to a second to publish a new socket
// before the failure ends the stream.
static bool waitForVideoSocketRebind(SOCKET failedSocket) {
    int waitedMs;

    for (waitedMs = 0; waitedMs < 1000 && !PltIsThreadInterrupted(&receiveThread); waitedMs += 10) {
        if (rtpSocket != failedSocket) {
            return true;
        }
        PltSleepMs(10);
    }

    return rtpSocket != failedSocket;
}

#if defined(__linux__)
// Linux and Android: take every datagram already queued on the video socket with one
// recvmmsg() call (MSG_WAITFORONE waits for the first datagram only, so nothing waits to
// fill a batch). Where the kernel refuses recvmmsg(), receives fall back to one per call.
#define VIDEO_RECV_BATCH 32

typedef struct _VIDEO_RECV_BATCH_STATE {
    struct mmsghdr msgs[VIDEO_RECV_BATCH];
    struct iovec iov[VIDEO_RECV_BATCH];
    char* slots;
    int slotSize;
    int count;
    int next;
    bool disabled;
} VIDEO_RECV_BATCH_STATE;

static VIDEO_RECV_BATCH_STATE* createVideoRecvBatch(int slotSize) {
    VIDEO_RECV_BATCH_STATE* state = (VIDEO_RECV_BATCH_STATE*)calloc(1, sizeof(*state));
    int i;

    if (state == NULL) {
        return NULL;
    }
    state->slots = (char*)malloc((size_t)slotSize * VIDEO_RECV_BATCH);
    if (state->slots == NULL) {
        free(state);
        return NULL;
    }
    state->slotSize = slotSize;
    for (i = 0; i < VIDEO_RECV_BATCH; i++) {
        state->iov[i].iov_base = state->slots + (size_t)i * slotSize;
        state->iov[i].iov_len = slotSize;
        state->msgs[i].msg_hdr.msg_iov = &state->iov[i];
        state->msgs[i].msg_hdr.msg_iovlen = 1;
    }
    return state;
}

static void destroyVideoRecvBatch(VIDEO_RECV_BATCH_STATE* state) {
    if (state != NULL) {
        free(state->slots);
        free(state);
    }
}

// Same contract as recvUdpSocket(): the length, 0 on timeout, negative on error
static int recvVideoDatagram(VIDEO_RECV_BATCH_STATE* state, SOCKET s, char* dst, int size, bool useSelect) {
    if (state == NULL || state->disabled) {
        return recvUdpSocket(s, dst, size, useSelect, NULL, NULL);
    }

    for (;;) {
        int n, error;

        if (state->next < state->count) {
            int length = (int)state->msgs[state->next].msg_len;
            memcpy(dst, state->slots + (size_t)state->next * state->slotSize, length);
            state->next++;
            return length;
        }

        if (useSelect) {
            struct pollfd pfd;

            pfd.fd = s;
            pfd.events = POLLIN;
            n = pollSockets(&pfd, 1, UDP_RECV_POLL_TIMEOUT_MS);
            if (n <= 0) {
                return n;
            }
        }

        // Without select the socket has SO_RCVTIMEO, which bounds the wait for the first datagram
        n = recvmmsg(s, state->msgs, VIDEO_RECV_BATCH,
                     MSG_WAITFORONE | (useSelect ? MSG_DONTWAIT : 0), NULL);
        if (n > 0) {
            state->count = n;
            state->next = 0;
            continue;
        }
        if (n == 0) {
            return 0;
        }

        error = LastSocketError();
        if (error == EWOULDBLOCK || error == EAGAIN || error == EINTR || error == ETIMEDOUT) {
            return 0;
        }
        if (error == ECONNREFUSED) {
            // An earlier ICMP Port Unreachable: ignore it as recvUdpSocket() does
            continue;
        }
        if (error == ENOSYS || error == EPERM || error == EOPNOTSUPP || error == EINVAL) {
            Limelog("Video Receive: recvmmsg() unavailable (%d), receiving one datagram per call\n", error);
            state->disabled = true;
            return recvUdpSocket(s, dst, size, useSelect, NULL, NULL);
        }
        return -1;
    }
}
#endif

// Receive thread proc
static void VideoReceiveThreadProc(void* context) {
    int err;
    int bufferSize, receiveSize, decryptedSize, minSize;
    char* buffer;
    char* encryptedBuffer;
    int queueStatus;
    bool useSelect;
    int waitingForVideoMs;
    bool encrypted;
    bool usePartialFrameTimeout;
    SOCKET curSocket;
#if defined(__linux__)
    VIDEO_RECV_BATCH_STATE* recvBatch = NULL;
#endif

    encrypted =!!(EncryptionFeaturesEnabled & SS_ENC_VIDEO);
    decryptedSize = StreamConfig.packetSize + MAX_RTP_HEADER_SIZE;
    minSize = sizeof(RTP_PACKET) + ((EncryptionFeaturesEnabled & SS_ENC_VIDEO) ? sizeof(ENC_VIDEO_HEADER) : 0);
    receiveSize = decryptedSize + ((EncryptionFeaturesEnabled & SS_ENC_VIDEO) ? sizeof(ENC_VIDEO_HEADER) : 0);
    bufferSize = decryptedSize + sizeof(RTPV_QUEUE_ENTRY);
    buffer = NULL;

    curSocket = rtpSocket;
    configureVideoReceiveSocket(curSocket, &usePartialFrameTimeout, &useSelect);

    // Allocate a staging buffer to use for each received packet
    if (encrypted) {
        encryptedBuffer = (char*)malloc(receiveSize);
        if (encryptedBuffer == NULL) {
            Limelog("Video Receive: malloc() failed\n");
            ListenerCallbacks.connectionTerminated(-1);
            return;
        }
    }
    else {
        encryptedBuffer = NULL;
    }

#if defined(__linux__)
    // The PyroWave path drains a nonblocking socket on its own
    if (!usePartialFrameTimeout) {
        recvBatch = createVideoRecvBatch(receiveSize);
    }
#endif

    waitingForVideoMs = 0;
    while (!PltIsThreadInterrupted(&receiveThread)) {
        PRTP_PACKET packet;

        // Client roaming may have replaced the socket
        if (rtpSocket != curSocket) {
            curSocket = rtpSocket;
            configureVideoReceiveSocket(curSocket, &usePartialFrameTimeout, &useSelect);

            // We are out of the receive on the old socket, so it can go now
            if (retiredRtpSocket != INVALID_SOCKET) {
                SOCKET retired = retiredRtpSocket;
                retiredRtpSocket = INVALID_SOCKET;
                closeSocket(retired);
            }
        }

        if (buffer == NULL) {
            buffer = (char*)malloc(bufferSize);
            if (buffer == NULL) {
                Limelog("Video Receive: malloc() failed\n");
                ListenerCallbacks.connectionTerminated(-1);
                break;
            }
        }

        if (usePartialFrameTimeout) {
            int timeoutMs = UDP_RECV_POLL_TIMEOUT_MS;
            uint64_t deadlineUs = RtpvGetPendingFrameDeadlineUs(&rtpQueue);
            if (deadlineUs != 0) {
                uint64_t nowUs = PltGetMicroseconds();
                uint64_t remainingUs = nowUs >= deadlineUs ? 0 : deadlineUs - nowUs;
                if (RtpvPendingFrameDeadlineIsPrecise(&rtpQueue)) {
                    // A poll can overshoot its millisecond timeout. Wake at
                    // least a millisecond early and poll without blocking for
                    // the remainder, so the frame still makes its slot.
                    timeoutMs = remainingUs >= 2000 ? (int)((remainingUs - 1000) / 1000) : 0;
                }
                else {
                    timeoutMs = (int)((remainingUs + 999) / 1000);
                }
                if (timeoutMs > UDP_RECV_POLL_TIMEOUT_MS) {
                    timeoutMs = UDP_RECV_POLL_TIMEOUT_MS;
                }
            }
            err = recvUdpSocketWithTimeout(curSocket,
                                          encrypted ? encryptedBuffer : buffer,
                                          receiveSize, timeoutMs);
        }
        else {
#if defined(__linux__)
            err = recvVideoDatagram(recvBatch, curSocket,
                                    encrypted ? encryptedBuffer : buffer,
                                    receiveSize, useSelect);
#else
            err = recvUdpSocket(curSocket,
                                encrypted ? encryptedBuffer : buffer,
                                receiveSize,
                                useSelect,
                                NULL,
                                NULL);
#endif
        }
        if (err < 0 && ClientRoamingNegotiated && waitForVideoSocketRebind(curSocket)) {
            // The socket was replaced while we were receiving on the old one
            continue;
        }
        if (err < 0) {
            Limelog("Video Receive: recvUdpSocket() failed: %d\n", (int)LastSocketError());
            ListenerCallbacks.connectionTerminated(LastSocketFail());
            break;
        }
        else if  (err == 0) {
            if (usePartialFrameTimeout) {
                RtpvExpirePendingFrame(&rtpQueue, PltGetMicroseconds());
            }
            if (!atomic_load_explicit(&receivedDataFromPeer, memory_order_relaxed)) {
                // If we wait many seconds without ever receiving a video packet,
                // assume something is broken and terminate the connection.
                waitingForVideoMs += UDP_RECV_POLL_TIMEOUT_MS;
                if (waitingForVideoMs >= FIRST_FRAME_TIMEOUT_SEC * 1000) {
                    Limelog("Terminating connection due to lack of video traffic\n");
                    ListenerCallbacks.connectionTerminated(ML_ERROR_NO_VIDEO_TRAFFIC);
                    break;
                }
            }
            else {
                // A lost recovery frame can be the last video a still screen sends
                retryIdrOnReceiveTimeout();
            }

            // Receive timed out; try again
            continue;
        }

        if (!atomic_exchange_explicit(&receivedDataFromPeer, true, memory_order_relaxed)) {
            Limelog("Received first video packet after %d ms\n", waitingForVideoMs);

            firstDataTimeMs = PltGetMillis();
        }

#ifndef LC_FUZZING
        if (!receivedFullFrame) {
            if (PltGetMillis() - firstDataTimeMs >= FIRST_FRAME_TIMEOUT_SEC * 1000) {
                Limelog("Terminating connection due to lack of a successful video frame\n");
                ListenerCallbacks.connectionTerminated(ML_ERROR_NO_VIDEO_FRAME);
                break;
            }
        }
#endif

        if (err < minSize) {
            // Runt packet
            continue;
        }

        // Decrypt the packet into the buffer if encryption is enabled
        if (encrypted) {
            PENC_VIDEO_HEADER encHeader = (PENC_VIDEO_HEADER)encryptedBuffer;

            // If this frame is below our current frame number, discard it before decryption
            // to save CPU cycles decrypting FEC shards for a frame we already reassembled.
            //
            // Since this is happening _before_ decryption, this packet is not trusted yet.
            // It's imperative that we do not mutate any state based on this packet until
            // after it has been decrypted successfully!
            //
            // It's possible for an attacker to inject a fake packet that has any value of
            // header fields they want, however this provides them no benefit because we will
            // simply drop said packet here (if it's below the current frame number) or it
            // will pass this check and be dropped during decryption (if contents is tampered)
            // or after decryption in the RTP queue (if it's a replay of a previous authentic
            // packet from the host).
            //
            // In short, an attacker spoofing this value via MITM or sending malicious values
            // impersonating the host from off-link doesn't gain them anything. If they have
            // a true MITM, they can DoS our connection by just dropping all our traffic, so
            // tampering with packets to fail this check doesn't accomplish anything they
            // couldn't already do. If they're not on-link, we just throw their malicious
            // traffic away (as mentioned in the paragraph above) and continue accepting
            // legitmate video traffic.
            if (encHeader->frameNumber && LE32(encHeader->frameNumber) < RtpvGetCurrentFrameNumber(&rtpQueue)) {
                continue;
            }

            if (!PltDecryptMessage(decryptionCtx, ALGORITHM_AES_GCM, 0,
                                   (unsigned char*)StreamConfig.remoteInputAesKey, sizeof(StreamConfig.remoteInputAesKey),
                                   encHeader->iv, sizeof(encHeader->iv),
                                   encHeader->tag, sizeof(encHeader->tag),
                                   ((unsigned char*)(encHeader + 1)), err - sizeof(ENC_VIDEO_HEADER), // The ciphertext is after the header
                                   (unsigned char*)buffer, &err)) {
                Limelog("Failed to decrypt video packet!\n");
                continue;
            }
        }

        // Convert fields to host byte-order
        packet = (PRTP_PACKET)&buffer[0];
        packet->sequenceNumber = BE16(packet->sequenceNumber);
        packet->timestamp = BE32(packet->timestamp);
        packet->ssrc = BE32(packet->ssrc);

        queueStatus = RtpvAddPacket(&rtpQueue, packet, err, (PRTPV_QUEUE_ENTRY)&buffer[decryptedSize]);

        if (queueStatus == RTPF_RET_QUEUED) {
            // The queue owns the buffer
            buffer = NULL;
        }
    }

    if (buffer != NULL) {
        free(buffer);
    }

    if (encryptedBuffer != NULL) {
        free(encryptedBuffer);
    }

#if defined(__linux__)
    destroyVideoRecvBatch(recvBatch);
#endif
}

void notifyKeyFrameReceived(void) {
    // Remember that we got a full frame successfully
    receivedFullFrame = true;
}

// Decoder thread proc
static void VideoDecoderThreadProc(void* context) {
    while (!PltIsThreadInterrupted(&decoderThread)) {
        VIDEO_FRAME_HANDLE frameHandle;
        PDECODE_UNIT decodeUnit;

        if (!LiWaitForNextVideoFrame(&frameHandle, &decodeUnit)) {
            return;
        }

        LiCompleteVideoFrame(frameHandle, VideoCallbacks.submitDecodeUnit(decodeUnit));
    }
}

// Read the first frame of the video stream
int readFirstFrame(void) {
    // All that matters is that we close this socket.
    // This starts the flow of video on Gen 3 servers.

    closeSocket(firstFrameSocket);
    firstFrameSocket = INVALID_SOCKET;

    return 0;
}

// Terminate the video stream
void stopVideoStream(void) {
    if (!atomic_load_explicit(&receivedDataFromPeer, memory_order_relaxed)) {
        Limelog("No video traffic was ever received from the host!\n");
    }

    VideoCallbacks.stop();

    // Wake up client code that may be waiting on the decode unit queue
    stopVideoDepacketizer();

    PltInterruptThread(&udpPingThread);
    PltInterruptThread(&receiveThread);
    if ((VideoCallbacks.capabilities & (CAPABILITY_DIRECT_SUBMIT | CAPABILITY_PULL_RENDERER)) == 0) {
        PltInterruptThread(&decoderThread);
    }

    if (firstFrameSocket != INVALID_SOCKET) {
        shutdownTcpSocket(firstFrameSocket);
    }

    PltJoinThread(&udpPingThread);
    PltJoinThread(&receiveThread);
    if ((VideoCallbacks.capabilities & (CAPABILITY_DIRECT_SUBMIT | CAPABILITY_PULL_RENDERER)) == 0) {
        PltJoinThread(&decoderThread);
    }

    if (firstFrameSocket != INVALID_SOCKET) {
        closeSocket(firstFrameSocket);
        firstFrameSocket = INVALID_SOCKET;
    }
    if (rtpSocket != INVALID_SOCKET) {
        closeSocket(rtpSocket);
        rtpSocket = INVALID_SOCKET;
    }
    if (retiredRtpSocket != INVALID_SOCKET) {
        closeSocket(retiredRtpSocket);
        retiredRtpSocket = INVALID_SOCKET;
    }

    VideoCallbacks.cleanup();
}

// Start the video stream
int startVideoStream(void* rendererContext, int drFlags) {
    int err;

    firstFrameSocket = INVALID_SOCKET;

    // This must be called before the decoder thread starts submitting
    // decode units
    LC_ASSERT(NegotiatedVideoFormat != 0);
    int setupWidth = StreamConfig.width;
    int setupHeight = StreamConfig.height;
    if (NegotiatedChromaPacking) {
        // A packed stream is coded at the padded, doubled size. StreamConfig keeps the logical
        // size, which input mapping and the UI use.
        if (!LiGetPackedCodedSize(StreamConfig.width, StreamConfig.height, &setupWidth, &setupHeight)) {
            Limelog("Packed 4:4:4 size %dx%d is out of range\n", StreamConfig.width, StreamConfig.height);
            return -1;
        }
    }
    err = VideoCallbacks.setup(NegotiatedVideoFormat, setupWidth,
        setupHeight, StreamConfig.fps, rendererContext, drFlags);
    if (err != 0) {
        return err;
    }

    int requestedBufferSize = videoRequestedBufferSize();
    rtpSocket = bindUdpSocket(RemoteAddr.ss_family, &LocalAddr, AddrLen,
                              requestedBufferSize, SOCK_QOS_TYPE_VIDEO);
    if (rtpSocket == INVALID_SOCKET) {
        VideoCallbacks.cleanup();
        return LastSocketError();
    }

    if (NegotiatedVideoFormat & VIDEO_FORMAT_MASK_PYROWAVE) {
        // A PyroWave frame can be hundreds of packets arriving at line rate.
        // Linux silently clamps SO_RCVBUF to net.core.rmem_max, and packets
        // beyond the clamped buffer are dropped by the kernel.
        int actualBufferSize = 0;
        SOCKADDR_LEN len = sizeof(actualBufferSize);
        if (getsockopt(rtpSocket, SOL_SOCKET, SO_RCVBUF, (char*)&actualBufferSize, &len) == 0) {
#ifdef __linux__
            // Linux reports double the usable size to account for its overhead
            actualBufferSize /= 2;
#endif
            if (actualBufferSize < requestedBufferSize) {
                Limelog("WARNING: video receive buffer is %d KB of %d KB requested; "
                        "PyroWave frames may lose packets (on Linux, raise net.core.rmem_max)\n",
                        actualBufferSize / 1024, requestedBufferSize / 1024);
            }
        }
    }

    VideoCallbacks.start();

    err = PltCreateThread("VideoRecv", VideoReceiveThreadProc, NULL, &receiveThread);
    if (err != 0) {
        VideoCallbacks.stop();
        closeSocket(rtpSocket);
        VideoCallbacks.cleanup();
        return err;
    }

    if ((VideoCallbacks.capabilities & (CAPABILITY_DIRECT_SUBMIT | CAPABILITY_PULL_RENDERER)) == 0) {
        err = PltCreateThread("VideoDec", VideoDecoderThreadProc, NULL, &decoderThread);
        if (err != 0) {
            VideoCallbacks.stop();
            PltInterruptThread(&receiveThread);
            PltJoinThread(&receiveThread);
            closeSocket(rtpSocket);
            VideoCallbacks.cleanup();
            return err;
        }
    }

    if (AppVersionQuad[0] == 3) {
        // Connect this socket to open port 47998 for our ping thread
        firstFrameSocket = connectTcpSocket(&RemoteAddr, AddrLen,
                                            FIRST_FRAME_PORT, FIRST_FRAME_TIMEOUT_SEC);
        if (firstFrameSocket == INVALID_SOCKET) {
            VideoCallbacks.stop();
            stopVideoDepacketizer();
            PltInterruptThread(&receiveThread);
            if ((VideoCallbacks.capabilities & (CAPABILITY_DIRECT_SUBMIT | CAPABILITY_PULL_RENDERER)) == 0) {
                PltInterruptThread(&decoderThread);
            }
            PltJoinThread(&receiveThread);
            if ((VideoCallbacks.capabilities & (CAPABILITY_DIRECT_SUBMIT | CAPABILITY_PULL_RENDERER)) == 0) {
                PltJoinThread(&decoderThread);
            }
            closeSocket(rtpSocket);
            VideoCallbacks.cleanup();
            return LastSocketError();
        }
    }

    // Start pinging before reading the first frame so GFE knows where
    // to send UDP data
    err = PltCreateThread("VideoPing", VideoPingThreadProc, NULL, &udpPingThread);
    if (err != 0) {
        VideoCallbacks.stop();
        stopVideoDepacketizer();
        PltInterruptThread(&receiveThread);
        if ((VideoCallbacks.capabilities & (CAPABILITY_DIRECT_SUBMIT | CAPABILITY_PULL_RENDERER)) == 0) {
            PltInterruptThread(&decoderThread);
        }
        PltJoinThread(&receiveThread);
        if ((VideoCallbacks.capabilities & (CAPABILITY_DIRECT_SUBMIT | CAPABILITY_PULL_RENDERER)) == 0) {
            PltJoinThread(&decoderThread);
        }
        closeSocket(rtpSocket);
        if (firstFrameSocket != INVALID_SOCKET) {
            closeSocket(firstFrameSocket);
            firstFrameSocket = INVALID_SOCKET;
        }
        VideoCallbacks.cleanup();
        return err;
    }

    if (AppVersionQuad[0] == 3) {
        // Read the first frame to start the flow of video
        err = readFirstFrame();
        if (err != 0) {
            stopVideoStream();
            return err;
        }
    }

    return 0;
}

void LiGetRTPVideoStats(PRTP_VIDEO_STATS stats) {
    RtpvGetStats(&rtpQueue, stats);
}
