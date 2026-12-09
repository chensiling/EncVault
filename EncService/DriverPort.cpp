/*++

Module Name:

    DriverPort.cpp

Abstract:

    The client side of the driver port: connect/reconnect, handshake, DEK
    wrap/unwrap, the key receive loop, the port watchdog and the v9 send-only
    control connection.

Environment:

    User mode.

--*/

#include "ServicePrivate.h"

//
// Port health check. A second connection attempt tells the three states apart
// without touching the live connection:
//
//   - a new connection succeeds: the driver exists but our old connection is
//     gone (the driver's port allows exactly one connection)
//   - ERROR_FILE_NOT_FOUND / ERROR_PATH_NOT_FOUND / ERROR_SERVICE_NOT_ACTIVE:
//     no filter and no port - the driver unloaded
//   - anything else (the single-connection slot is still ours): alive
//
typedef enum _ENC_PORT_PROBE
{
    EncPortAlive = 0,
    EncPortGone,
    EncPortFree
} ENC_PORT_PROBE;

//
// Set while the per-connection port watchdog runs; the thread exits when
// either this or g_EncStop is set.
//
static volatile LONG g_EncWatchdogStop = 0;

//
// The connection handle, exchanged (never simply assigned) so that the Ctrl+C
// handler and the main loop cannot both close it.
//
static HANDLE g_EncPort = NULL;

//
// Protocol v9: send-only control connection. Policy pushes, event/file-op
// polls and control commands use this handle; the key connection above stays
// dedicated to FilterGetMessage + key requests. Without this split, Windows 10
// can invalidate the pending key receive when a worker thread sends on the
// same client port (observed 2026-11-10 21:04/21:17).
//
static HANDLE g_EncControlPort = NULL;

//
// Protocol v9 control connection. It carries service->driver messages only;
// the connection is created after the key connection's handshake, so the
// driver's global handshake flag is already set. There is no receive loop on
// this handle, which is exactly why a send can never collide with a pending
// FilterGetMessage here.
//
VOID
EncCtlPortReset(
    VOID
    )
{
    HANDLE port = (HANDLE)InterlockedExchangePointer(
                      (PVOID volatile *)&g_EncControlPort, NULL);

    if (port != NULL) {
        CloseHandle(port);
        if (g_EncPortDebug) {
            EncLog(L"diag: control connection closed");
        }
    }
}

static
BOOL
EncCtlPortConnect(
    VOID
    )
{
    ENC_CONNECT_CONTEXT context = { ENC_CONNECT_ROLE_CONTROL, 0 };
    HANDLE port = NULL;
    HRESULT hr = E_FAIL;

    //
    // A driver reload can leave the old control connection's disconnect
    // callback in flight; MaxConnections=2 can therefore be temporarily full.
    // A few short retries are enough and avoid falling back to the racing key
    // port for the whole connection.
    //
    for (int attempt = 0; attempt < 5; attempt++) {

        hr = FilterConnectCommunicationPort(ENC_PORT_NAME,
                                            0,
                                            &context,
                                            sizeof(context),
                                            NULL,
                                            &port);

        if (SUCCEEDED(hr)) {
            break;
        }

        Sleep(50);
    }

    if (FAILED(hr)) {
        if (g_EncPortDebug) {
            EncLog(L"diag: control connect failed hr=0x%08X", (unsigned)hr);
        }
        return FALSE;
    }

    if (InterlockedExchangePointer((PVOID volatile *)&g_EncControlPort, port) != NULL) {
        CloseHandle(port);
        return TRUE;
    }

    EncLog(L"control connection established (protocol v%u)",
           ENC_PROTOCOL_VERSION);
    return TRUE;
}

HANDLE
EncCtlPortSelect(
    VOID
    )
{
    HANDLE port = (HANDLE)InterlockedCompareExchangePointer(
                      (PVOID volatile *)&g_EncControlPort, NULL, NULL);

    if (port != NULL) {
        return port;
    }

    //
    // Fallback only: an old driver or a failed control connect. This is the
    // pre-v9 behavior and can hit the Windows 10 send/receive race; the
    // control connection is the normal path.
    //
    return (HANDLE)InterlockedCompareExchangePointer(
                      (PVOID volatile *)&g_EncPort, NULL, NULL);
}

BOOL
WINAPI
EncConsoleHandler(
    _In_ DWORD CtrlType
    )
/*++

Routine Description:

    Ctrl+C / close: stop the loops and close the port, which is what makes the
    blocking FilterGetMessage return.

--*/
{
    UNREFERENCED_PARAMETER(CtrlType);

    InterlockedExchange(&g_EncStop, 1);

    HANDLE port = (HANDLE)InterlockedExchangePointer((PVOID volatile *)&g_EncPort,
                                                     NULL);
    if (port != NULL) {
        CloseHandle(port);
    }

    return TRUE;
}

static
bool
EncSendReply(
    _In_ HANDLE Port,
    _In_ ULONGLONG MessageId,
    _In_reads_bytes_opt_(BodySize) const void *Body,
    _In_ DWORD BodySize
    )
{
    DWORD total = (DWORD)sizeof(FILTER_REPLY_HEADER) + BodySize;
    std::vector<unsigned char> buffer(total);
    FILTER_REPLY_HEADER *header = (FILTER_REPLY_HEADER *)buffer.data();
    HRESULT hr;

    //
    // Transport-level status stays success and the verdict travels in the
    // payload: the driver distinguishes "the service answered" from "the
    // service said no", and only the second should look like a key error.
    //
    header->Status = STATUS_SUCCESS;
    header->MessageId = MessageId;

    if (BodySize != 0) {
        CopyMemory(buffer.data() + sizeof(FILTER_REPLY_HEADER), Body, BodySize);
    }

    hr = FilterReplyMessage(Port, header, total);

    if (FAILED(hr)) {
        EncLog(L"reply failed (0x%08X)", (unsigned)hr);
    }

    //
    // An unwrap reply carries the plaintext DEK.
    //
    SecureZeroMemory(buffer.data(), buffer.size());

    return SUCCEEDED(hr);
}

static
void
EncHandleUnwrap(
    _In_ HANDLE Port,
    _In_ const FILTER_MESSAGE_HEADER *Message,
    _In_reads_bytes_(sizeof(ENC_UNWRAP_REQUEST)) const unsigned char *Payload
    )
{
    ENC_UNWRAP_REQUEST request;
    ENC_UNWRAP_REPLY reply;

    CopyMemory(&request, Payload, sizeof(request));
    ZeroMemory(&reply, sizeof(reply));

    reply.Header.Size = sizeof(ENC_UNWRAP_REPLY);
    reply.Header.Status = (ULONG)EncUnwrapDek(g_EncKeys,
                                              request.KeyId,
                                              request.WrappedDek,
                                              reply.Dek);

    if (reply.Header.Status != STATUS_SUCCESS) {
        EncLog(L"unwrap refused (keyid %s, status 0x%08X)",
               EncHexKeyId(request.KeyId).c_str(),
               reply.Header.Status);
    }

    EncSendReply(Port, Message->MessageId, &reply, sizeof(reply));

    //
    // Both buffers hold plaintext key material on this stack.
    //
    SecureZeroMemory(&request, sizeof(request));
    SecureZeroMemory(&reply, sizeof(reply));
}

static
void
EncHandleWrap(
    _In_ HANDLE Port,
    _In_ const FILTER_MESSAGE_HEADER *Message,
    _In_reads_bytes_(sizeof(ENC_WRAP_REQUEST)) const unsigned char *Payload
    )
{
    ENC_WRAP_REQUEST request;
    ENC_WRAP_REPLY reply;

    CopyMemory(&request, Payload, sizeof(request));
    ZeroMemory(&reply, sizeof(reply));

    reply.Header.Size = sizeof(ENC_WRAP_REPLY);

    if (EncWrapDek(g_EncKeys, request.Dek, reply.WrappedDek)) {
        CopyMemory(reply.KeyId, g_EncKeys.KeyId, sizeof(reply.KeyId));
        reply.Header.Status = STATUS_SUCCESS;
    } else {
        reply.Header.Status = (ULONG)STATUS_DEVICE_NOT_READY;
    }

    EncSendReply(Port, Message->MessageId, &reply, sizeof(reply));

    SecureZeroMemory(&request, sizeof(request));
}

static
bool
EncHandshake(
    _In_ HANDLE Port
    )
{
    ENC_HANDSHAKE_REQUEST request;
    ENC_HANDSHAKE_REPLY reply;
    DWORD returned = 0;
    HRESULT hr;

    ZeroMemory(&request, sizeof(request));
    ZeroMemory(&reply, sizeof(reply));

    request.Header.Type = ENC_MSG_HANDSHAKE;
    request.Header.Size = sizeof(request);
    request.ProtocolVersion = ENC_PROTOCOL_VERSION;

    hr = FilterSendMessage(Port,
                           &request,
                           sizeof(request),
                           &reply,
                           sizeof(reply),
                           &returned);

    if (FAILED(hr)) {
        EncLog(L"handshake failed (0x%08X)", (unsigned)hr);
        return false;
    }

    if (returned < sizeof(reply) ||
        reply.Header.Status != STATUS_SUCCESS ||
        reply.ProtocolVersion != ENC_PROTOCOL_VERSION ||
        reply.Reserved != 0 ||
        reply.DriverStreamId == 0) {

        EncLog(L"protocol mismatch: driver speaks %u, this service speaks %u "
               L"(stream id 0x%llX, reserved %u)",
               reply.ProtocolVersion,
               ENC_PROTOCOL_VERSION,
               (unsigned long long)reply.DriverStreamId,
               reply.Reserved);
        return false;
    }

    //
    // B14 v5: a persisted sequence is only valid for the same driver load.
    // A new StreamId means the driver restarted its ring at sequence 1; reset
    // instead of skipping the new load's early records. Same StreamId resumes
    // exactly where the previous service process stopped (no duplicate
    // events.jsonl records).
    //
    if (reply.DriverStreamId != g_EncEventStreamId) {
        EncLog(L"event stream: driver id 0x%llX (previous 0x%llX), "
               L"resetting sequence to 0",
               (unsigned long long)reply.DriverStreamId,
               (unsigned long long)g_EncEventStreamId);
        g_EncEventStreamId = reply.DriverStreamId;
        g_EncEventSequence = 0;
        g_EncEventUploadedSequence = 0;
        EncEventSaveSequence();
        EncEventSaveUploadedSequence();

        g_EncFileOpStreamId = reply.DriverStreamId;
        g_EncFileOpSequence = 0;
        EncFileOpSaveSequence();
    } else {
        EncLog(L"event stream: resumed driver id 0x%llX at sequence %llu",
               (unsigned long long)g_EncEventStreamId,
               (unsigned long long)g_EncEventSequence);
    }

    return true;
}

static
bool
EncServeConnection(
    _In_ HANDLE Port
    )
/*++

Routine Description:

    One connection's lifetime: handshake, policy, then the request loop until
    the port breaks or Ctrl+C arrives.

--*/
{
    std::vector<unsigned char> buffer(sizeof(FILTER_MESSAGE_HEADER) +
                                      sizeof(ENC_UNWRAP_REQUEST));
    ULONG lastType = 0;
    ULONGLONG lastMessageTick = GetTickCount64();

    if (!EncHandshake(Port)) {
        return false;
    }

    //
    // Protocol v9: create the send-only control connection after the key
    // handshake (the driver's handshake flag is global). If it cannot be
    // created, control sends fall back to the key port - the pre-v9 behavior,
    // which is usable but can hit the Windows 10 send/receive race.
    //
    EncCtlPortReset();
    if (!EncCtlPortConnect()) {
        EncLog(L"control connection unavailable; control sends fall back to "
               L"the key port");
    }

    //
    // Snapshot the policy-file stamp BEFORE the push. Taking it after the push
    // loses an edit that lands in between: the service would record the new
    // stamp although it pushed the old content, and the watcher would then
    // consider the new policy already pushed (observed on the 2026-10-22 VM
    // round: the driver kept the 0-root policy for 12 s after step 3 wrote
    // the box policy, FV11). With the stamp taken first, an edit during the
    // push only causes a harmless duplicate push on the next watcher tick.
    //
    {
        ULONGLONG stamp = 0;

        EncPolicyStamp(stamp);
        g_EncPushedStamp = stamp;
    }

    if (!g_EncServerPolicyEnabled) {
        EncPushPolicy(Port);
    }

    for (;;) {
        FILTER_MESSAGE_HEADER *message =
            (FILTER_MESSAGE_HEADER *)buffer.data();
        unsigned char *payload = buffer.data() + sizeof(FILTER_MESSAGE_HEADER);
        DWORD payloadCapacity = (DWORD)(buffer.size() - sizeof(FILTER_MESSAGE_HEADER));
        ENC_MSG_HEADER header;
        HRESULT hr;

        ZeroMemory(buffer.data(), buffer.size());

        hr = FilterGetMessage(Port, message, (DWORD)buffer.size(), NULL);

        if (FAILED(hr)) {
            //
            // The driver unloaded or the handle was closed by Ctrl+C.
            //
            if (g_EncPortDebug) {
                EncLog(L"diag: FilterGetMessage failed hr=0x%08X "
                       L"last-type=%u idle=%llu ms",
                       (unsigned)hr,
                       lastType,
                       (unsigned long long)(GetTickCount64() - lastMessageTick));
            }
            EncLog(L"message loop ended (0x%08X)", (unsigned)hr);
            return false;
        }

        CopyMemory(&header, payload, sizeof(header));

        //
        // A message with no MessageId and no type is not a request: fltmgr
        // delivers one of these to the pending FilterGetMessage whenever the
        // policy watcher thread pushes on the same port handle (observed
        // 2026-10-15, both lines at the same millisecond - it is not a
        // timeout). There is nobody to reply to, so the only sane thing is to
        // drop it quietly; replying just earns ERROR_FLT_NO_WAITER_FOR_REPLY.
        //
        if (message->MessageId == 0 && header.Type == 0 && header.Size == 0) {
            if (g_EncPortDebug) {
                EncLog(L"diag: zero message while waiting (concurrent send)");
            }
            continue;
        }

        lastType = header.Type;
        lastMessageTick = GetTickCount64();

        if (header.Size > payloadCapacity) {
            EncLog(L"malformed message (type %u, size %u)", header.Type, header.Size);
            EncSendReply(Port, message->MessageId, NULL, 0);
            continue;
        }

        switch (header.Type) {

        case ENC_MSG_UNWRAP_DEK:
            EncHandleUnwrap(Port, message, payload);
            break;

        case ENC_MSG_WRAP_DEK:
            EncHandleWrap(Port, message, payload);
            break;

        default:
            EncLog(L"unknown message type %u", header.Type);
            EncSendReply(Port, message->MessageId, NULL, 0);
            break;
        }
    }
}

static
ENC_PORT_PROBE
EncPortProbe(
    VOID
    )
{
    ENC_CONNECT_CONTEXT keyContext = { ENC_CONNECT_ROLE_KEY, 0 };
    HANDLE probe = NULL;
    ENC_PORT_PROBE result;
    HRESULT hr = FilterConnectCommunicationPort(ENC_PORT_NAME,
                                                0,
                                                &keyContext,
                                                sizeof(keyContext),
                                                NULL,
                                                &probe);

    if (SUCCEEDED(hr)) {
        CloseHandle(probe);
        result = EncPortFree;
    } else if (hr == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) ||
               hr == HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND) ||
               hr == HRESULT_FROM_WIN32(ERROR_SERVICE_NOT_ACTIVE)) {

        result = EncPortGone;
    } else {
        result = EncPortAlive;
    }

    //
    // Diagnostic only (ENCVault_PORT_DEBUG=1): the watchdog's decision depends
    // entirely on this classification, and a Win10/Win11 difference here is
    // exactly what a port-reconnect investigation needs to see.
    //
    if (g_EncPortDebug) {
        EncLog(L"diag: port probe hr=0x%08X result=%s",
               (unsigned)hr,
               result == EncPortFree ? L"free" :
               result == EncPortGone ? L"gone" : L"alive");
    }

    return result;
}

static
DWORD
WINAPI
EncPortWatchdog(
    _In_ LPVOID Parameter
    )
/*++

Routine Description:

    Watches one connection. The blocking FilterGetMessage does not return when
    the driver unloads (the port is not a file handle that reports a broken
    pipe), so the main thread can stay in that call forever: the observed
    2026-11-02 hang. Closing the port is what unblocks the call, exactly like
    the Ctrl+C handler does, so the watchdog claims the handle through
    g_EncPort and closes it, then EncRun reconnects.

--*/
{
    UNREFERENCED_PARAMETER(Parameter);

    if (g_EncDisableWatchdog) {
        EncLog(L"diag: port watchdog disabled by ENCVault_DISABLE_WATCHDOG");
        return 0;
    }

    while (InterlockedCompareExchange(&g_EncWatchdogStop, 0, 0) == 0 &&
           InterlockedCompareExchange(&g_EncStop, 0, 0) == 0) {

        Sleep(ENC_PORT_WATCHDOG_MS);

        if (InterlockedCompareExchange(&g_EncWatchdogStop, 0, 0) != 0 ||
            InterlockedCompareExchange(&g_EncStop, 0, 0) != 0) {
            break;
        }

        {
            ENC_PORT_PROBE probe = EncPortProbe();

            if (probe == EncPortAlive) {
                continue;
            }

            EncLog(probe == EncPortGone
                       ? L"watchdog: driver unloaded, closing the connection"
                       : L"watchdog: connection no longer registered, closing it");

            {
                HANDLE port = (HANDLE)InterlockedExchangePointer(
                                  (PVOID volatile *)&g_EncPort, NULL);

                if (port != NULL) {
                    CloseHandle(port);
                }
            }

            break;
        }
    }

    return 0;
}

void
EncRun(
    VOID
    )
/*++

Routine Description:

    Connect / serve / reconnect. The driver may not be loaded yet, may be
    reloaded, or may simply not be there - none of that is this service's
    problem, and all of it is expected during a test round.

--*/
{
    bool announced = false;

    while (InterlockedCompareExchange(&g_EncStop, 0, 0) == 0) {

        ENC_CONNECT_CONTEXT keyContext = { ENC_CONNECT_ROLE_KEY, 0 };
        HANDLE port = NULL;
        HRESULT hr = FilterConnectCommunicationPort(ENC_PORT_NAME,
                                                    0,
                                                    &keyContext,
                                                    sizeof(keyContext),
                                                    NULL,
                                                    &port);

        if (FAILED(hr)) {
            if (!announced) {
                EncLog(L"waiting for the driver (0x%08X)", (unsigned)hr);
                announced = true;
            }

            Sleep(ENC_RECONNECT_DELAY_MS);
            continue;
        }

        announced = false;
        EncLog(L"connected to \\EncCtlPort");

        if (InterlockedExchangePointer((PVOID volatile *)&g_EncPort, port) != NULL) {
            //
            // Ctrl+C landed between the connect and here; the handler has
            // already closed and NULLed the slot.
            //
            CloseHandle(port);
            break;
        }

        //
        // Watch the connection: if the driver unloads while this thread
        // waits in FilterGetMessage, the watchdog closes the port and the
        // call returns so the loop below can reconnect.
        //
        HANDLE watchdog = NULL;
        InterlockedExchange(&g_EncWatchdogStop, 0);
        watchdog = CreateThread(NULL,
                                0,
                                EncPortWatchdog,
                                NULL,
                                0,
                                NULL);
        if (watchdog == NULL) {
            EncLog(L"watchdog: cannot start (error %lu); a driver unload may "
                   L"leave this connection blocked",
                   GetLastError());
        }

        EncServeConnection(port);

        EncCtlPortReset();

        InterlockedExchange(&g_EncWatchdogStop, 1);
        if (watchdog != NULL) {
            WaitForSingleObject(watchdog, ENC_RECONNECT_DELAY_MS);
            CloseHandle(watchdog);
        }

        port = (HANDLE)InterlockedExchangePointer((PVOID volatile *)&g_EncPort, NULL);

        if (port != NULL) {
            CloseHandle(port);
        }

        if (InterlockedCompareExchange(&g_EncStop, 0, 0) == 0) {
            EncLog(L"disconnected, retrying in %u ms", ENC_RECONNECT_DELAY_MS);
            Sleep(ENC_RECONNECT_DELAY_MS);
        }
    }
}
