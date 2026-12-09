/*++

Module Name:

    ServerSync.cpp

Abstract:

    The server-driven control loops: lease, per-file permissions and deletions.

Environment:

    User mode.

--*/

#include "ServicePrivate.h"

HANDLE g_EncPermissionsThread = NULL;
volatile LONG g_EncPermissionsStop = 0;
static std::string g_EncLastPermissionsPayload;
HANDLE g_EncDeletionsThread = NULL;
volatile LONG g_EncDeletionsStop = 0;
static std::string g_EncLastDeletionsPayload;
HANDLE g_EncLeaseThread = NULL;
volatile LONG g_EncLeaseStop = 0;
int g_EncLeaseLastState = 0;

static
bool
EncDriverSetBoxState(
    _In_ ULONG State
    )
/*++

Routine Description:

    v11 lease path: tell the driver to lock/unlock the box through the control
    connection. The pre-v11 --set-box-state one-shot uses the same message.

--*/
{
    HANDLE port = EncCtlPortSelect();
    ENC_SET_BOX_STATE_REQUEST request = {};
    UCHAR replyBuffer[64] = {};
    PENC_SET_BOX_STATE_REPLY reply = (PENC_SET_BOX_STATE_REPLY)replyBuffer;
    DWORD returned = 0;

    if (port == NULL) {
        return false;
    }

    request.Header.Type = ENC_MSG_SET_BOX_STATE;
    request.Header.Size = sizeof(request);
    request.State = State;

    if (FAILED(FilterSendMessage(port,
                                 &request,
                                 sizeof(request),
                                 replyBuffer,
                                 sizeof(replyBuffer),
                                 &returned)) ||
        returned < sizeof(*reply)) {
        return false;
    }

    return reply->Header.Status == 0;
}

static
bool
EncDriverSetLease(
    _In_ ULONG ValidSeconds
    )
/*++

Routine Description:

    v11: hand a server lease to the driver. The driver switches to lease mode on
    the first message and then locks by itself when the deadline passes.

--*/
{
    HANDLE port = EncCtlPortSelect();
    ENC_SET_LEASE_REQUEST request = {};
    UCHAR replyBuffer[64] = {};
    PENC_SET_LEASE_REPLY reply = (PENC_SET_LEASE_REPLY)replyBuffer;
    DWORD returned = 0;

    if (port == NULL) {
        return false;
    }

    request.Header.Type = ENC_MSG_SET_LEASE;
    request.Header.Size = sizeof(request);
    request.ValidSeconds = ValidSeconds;

    if (FAILED(FilterSendMessage(port,
                                 &request,
                                 sizeof(request),
                                 replyBuffer,
                                 sizeof(replyBuffer),
                                 &returned)) ||
        returned < sizeof(*reply)) {
        return false;
    }

    return reply->Header.Status == 0;
}

DWORD
WINAPI
EncLeaseWorker(
    _In_ LPVOID Parameter
    )
/*++

Routine Description:

    v11 first slice: poll the server lease endpoint (Doc/02 §7) and push the
    result to
    the driver. Server unreachable is NOT an immediate lock - the last lease's
    TTL is the grace period, so a network blip does not kill the box; the driver
    locks itself when the deadline passes. An explicit LOCKED answer (revoke)
    locks immediately.

--*/
{
    UNREFERENCED_PARAMETER(Parameter);

    ULONGLONG firstUnreachable = 0;

    while (InterlockedCompareExchange(&g_EncLeaseStop, 0, 0) == 0) {

        std::wstring base;
        std::string body;
        std::wstring error;
        std::wstring json;
        long validSeconds = 0;

        if (!EncServerNetworkEnabled()) {
            Sleep(ENC_LEASE_POLL_MS);
            continue;
        }

        base = g_EncServerUrl;

        while (!base.empty() && base.back() == L'/') {
            base.pop_back();
        }

        if (!EncGatewayGet(base + L"/v1/lease/renew",
                           ENC_SERVER_TIMEOUT_MS,
                           body,
                           error)) {

            ULONGLONG now = GetTickCount64();

            if (firstUnreachable == 0) {
                firstUnreachable = now;
            }

            //
            // A long server outage must not keep the box unlocked for the
            // full 120 s lease. After a short 10 s grace, lock the driver
            // explicitly: new opens/reads fail closed immediately. The Agent
            // kills trusted processes that still hold open views.
            //
            if (now - firstUnreachable >= ENC_LEASE_DISCONNECT_GRACE_MS) {
                if (EncDriverSetBoxState(ENC_BOX_STATE_LOCKED)) {
                    if (g_EncLeaseLastState != 6) {
                        EncLog(L"lease: server unreachable for %llu ms; "
                               L"driver LOCKED (disconnect grace expired)",
                               (unsigned long long)(now - firstUnreachable));
                        g_EncLeaseLastState = 6;
                    }
                } else if (g_EncLeaseLastState != 5) {
                    EncLog(L"lease: disconnect grace expired but driver "
                           L"lock command failed");
                    g_EncLeaseLastState = 5;
                }
            } else if (g_EncLeaseLastState != 4) {
                EncLog(L"lease: server unreachable (%s); locking after %u ms grace",
                       error.c_str(),
                       (unsigned)ENC_LEASE_DISCONNECT_GRACE_MS);
                g_EncLeaseLastState = 4;
            }

            Sleep(ENC_LEASE_POLL_MS);
            continue;
        }

        firstUnreachable = 0;
        json.assign(body.begin(), body.end());

        if (EncGatewayHasFieldValue(json, L"state", L"UNLOCKED") &&
            EncGatewayParseIntField(json, L"validSeconds", validSeconds) &&
            validSeconds > 0) {

            if (EncDriverSetLease((ULONG)validSeconds)) {
                if (g_EncLeaseLastState != 1) {
                    EncLog(L"lease: granted %ld s, driver ACTIVE", validSeconds);
                    g_EncLeaseLastState = 1;
                }
            } else if (g_EncLeaseLastState != 2) {
                EncLog(L"lease: granted by the server but the driver refused "
                       L"the message");
                g_EncLeaseLastState = 2;
            }
        } else {

            if (EncDriverSetBoxState(ENC_BOX_STATE_LOCKED)) {
                if (g_EncLeaseLastState != 3) {
                    EncLog(L"lease: server says LOCKED; driver locked now");
                    g_EncLeaseLastState = 3;
                }
            } else if (g_EncLeaseLastState != 5) {
                EncLog(L"lease: server says LOCKED but the driver command failed");
                g_EncLeaseLastState = 5;
            }
        }

        Sleep(ENC_LEASE_POLL_MS);
    }

    return 0;
}

static
bool
EncSendPermissionMessage(
    _In_ HANDLE Port,
    _In_ const std::wstring &DevicePath,
    _In_ ULONG Mask,
    _Out_ std::wstring &Error
    )
{
    ENC_SET_FILE_PERMISSION_REQUEST request = {};
    UCHAR replyBuffer[64] = {};
    PENC_SET_FILE_PERMISSION_REPLY reply =
        (PENC_SET_FILE_PERMISSION_REPLY)replyBuffer;
    DWORD returned = 0;
    HRESULT hr;

    Error.clear();

    if (DevicePath.size() >= ENC_CONTROL_PATH_CHARS) {
        Error = L"path too long";
        return false;
    }

    request.Header.Type = ENC_MSG_SET_FILE_PERMISSION;
    request.Header.Size = sizeof(request);
    request.PathChars = (ULONG)DevicePath.size();
    request.Mask = Mask;
    wmemcpy(request.Path, DevicePath.c_str(), DevicePath.size());
    request.Path[DevicePath.size()] = L'\0';

    hr = FilterSendMessage(Port,
                           &request,
                           sizeof(request),
                           replyBuffer,
                           sizeof(replyBuffer),
                           &returned);

    if (FAILED(hr) || returned < sizeof(*reply)) {
        wchar_t buffer[128];
        swprintf_s(buffer, L"driver permission message failed (hr=0x%08X)", (unsigned)hr);
        Error = buffer;
        return false;
    }

    if (reply->Header.Status != 0) {
        wchar_t buffer[128];
        swprintf_s(buffer, L"driver permission status 0x%08X", reply->Header.Status);
        Error = buffer;
        return false;
    }

    return true;
}

DWORD
WINAPI
EncServerPermissionsWorker(
    _In_ LPVOID Parameter
    )
/*++

Routine Description:

    Polls the signed server permission table and updates the driver's per-file
    masks by target path. This is how the server changes read/write/delete/rename
    after a file was delivered; failures keep the previous mask (fail closed for
    the file's current state) and are retried.

--*/
{
    UNREFERENCED_PARAMETER(Parameter);

    while (InterlockedCompareExchange(&g_EncPermissionsStop, 0, 0) == 0) {

        std::wstring base = g_EncServerUrl;
        std::string body;
        std::string payload;
        std::wstring error;
        bool signedDocument = false;
        std::vector<std::string> objects;
        bool allApplied = true;
        ULONG applied = 0;

        if (g_EncServerUrl.empty()) {
            Sleep(ENC_LEASE_POLL_MS);
            continue;
        }

        while (!base.empty() && base.back() == L'/') {
            base.pop_back();
        }

        if (!EncGatewayGet(base + L"/v1/permissions",
                           ENC_SERVER_TIMEOUT_MS,
                           body,
                           error)) {
            Sleep(2000);
            continue;
        }

        if (!EncGatewayVerifySignedEnvelope(body,
                                            false,
                                            payload,
                                            signedDocument,
                                            error)) {
            EncLog(L"permissions: server table rejected (%s)", error.c_str());
            Sleep(3000);
            continue;
        }

        if (payload == g_EncLastPermissionsPayload) {
            Sleep(2000);
            continue;
        }

        EncGatewaySplitJsonObjects(payload, objects);

        for (size_t i = 0; i < objects.size(); i++) {

            std::string &object = objects[i];
            std::string target;
            std::wstring objectWide;
            std::wstring full;
            std::wstring device;
            long maskValue = 0;
            HANDLE port;
            std::wstring sendError;

            if (!EncGatewayJsonStringField(object, "targetPath", target)) {
                allApplied = false;
                continue;
            }

            objectWide.assign(object.begin(), object.end());

            if (!EncGatewayParseIntField(objectWide, L"mask", maskValue) ||
                maskValue < 0 ||
                (maskValue & ~((long)ENC_PERM_ALL)) != 0) {
                EncLog(L"permissions: invalid mask in the server table");
                allApplied = false;
                continue;
            }

            if (!EncExportFullPath(EncControlUtf8ToWide(target), full) ||
                !EncExportDosToDevicePath(full, device)) {
                EncLog(L"permissions: cannot resolve %hs", target.c_str());
                allApplied = false;
                continue;
            }

            //
            // Repair the target DACL too: a previously delivered file may
            // still carry the admin-only staging DACL. This also fixes files
            // delivered before this repair existed.
            //
            EncApplyTargetDirectoryAcl(EncControlUtf8ToWide(target));

            port = EncCtlPortSelect();

            if (port == NULL) {
                allApplied = false;
                break;
            }

            if (!EncSendPermissionMessage(port,
                                          device,
                                          (ULONG)maskValue,
                                          sendError)) {
                EncLog(L"permissions: %hs failed (%s)",
                       target.c_str(),
                       sendError.c_str());
                allApplied = false;
                continue;
            }

            applied++;
        }

        if (allApplied) {
            g_EncLastPermissionsPayload = payload;
            EncLog(L"permissions: applied %lu server mask(s)", applied);
        }

        Sleep(2000);
    }

    return 0;
}

static
bool
EncSendDeleteMessage(
    _In_ HANDLE Port,
    _In_ const std::wstring &DevicePath,
    _Out_ std::wstring &Error
    )
{
    ENC_DELETE_FILE_REQUEST request = {};
    UCHAR replyBuffer[64] = {};
    PENC_DELETE_FILE_REPLY reply = (PENC_DELETE_FILE_REPLY)replyBuffer;
    DWORD returned = 0;
    HRESULT hr;

    Error.clear();

    if (DevicePath.size() >= ENC_CONTROL_PATH_CHARS) {
        Error = L"path too long";
        return false;
    }

    request.Header.Type = ENC_MSG_DELETE_FILE;
    request.Header.Size = sizeof(request);
    request.PathChars = (ULONG)DevicePath.size();
    wmemcpy(request.Path, DevicePath.c_str(), DevicePath.size());
    request.Path[DevicePath.size()] = L'\0';

    hr = FilterSendMessage(Port,
                           &request,
                           sizeof(request),
                           replyBuffer,
                           sizeof(replyBuffer),
                           &returned);

    if (FAILED(hr) || returned < sizeof(*reply)) {
        wchar_t buffer[128];
        swprintf_s(buffer, L"driver delete message failed (hr=0x%08X)", (unsigned)hr);
        Error = buffer;
        return false;
    }

    if (reply->Header.Status != 0) {
        wchar_t buffer[128];
        swprintf_s(buffer, L"driver delete status 0x%08X", reply->Header.Status);
        Error = buffer;
        return false;
    }

    return true;
}

DWORD
WINAPI
EncServerDeletionsWorker(
    _In_ LPVOID Parameter
    )
/*++

Routine Description:

    Polls the signed server deletion list, deletes each in-box target through the
    driver (permission entry removed first), then ACKs the deletion back to the
    server. Failures are retried on the next poll; the server keeps the entry
    until the ACK arrives.

--*/
{
    UNREFERENCED_PARAMETER(Parameter);

    while (InterlockedCompareExchange(&g_EncDeletionsStop, 0, 0) == 0) {

        std::wstring base = g_EncServerUrl;
        std::string body;
        std::string payload;
        std::wstring error;
        bool signedDocument = false;
        std::vector<std::string> objects;
        bool allApplied = true;
        ULONG applied = 0;

        if (g_EncServerUrl.empty()) {
            Sleep(ENC_LEASE_POLL_MS);
            continue;
        }

        while (!base.empty() && base.back() == L'/') {
            base.pop_back();
        }

        if (!EncGatewayGet(base + L"/v1/deletions",
                           ENC_SERVER_TIMEOUT_MS,
                           body,
                           error)) {
            Sleep(2000);
            continue;
        }

        if (!EncGatewayVerifySignedEnvelope(body,
                                            false,
                                            payload,
                                            signedDocument,
                                            error)) {
            EncLog(L"deletions: server list rejected (%s)", error.c_str());
            Sleep(3000);
            continue;
        }

        if (payload == g_EncLastDeletionsPayload) {
            Sleep(2000);
            continue;
        }

        EncGatewaySplitJsonObjects(payload, objects);

        for (size_t i = 0; i < objects.size(); i++) {

            std::string &object = objects[i];
            std::string serverFileId;
            std::string target;
            std::wstring objectWide;
            std::wstring full;
            std::wstring device;
            std::wstring deleteError;
            std::string ackResponse;
            HANDLE port;

            if (!EncGatewayJsonStringField(object, "serverFileId", serverFileId) ||
                !EncGatewayJsonStringField(object, "targetPath", target)) {
                allApplied = false;
                continue;
            }

            if (!EncExportFullPath(EncControlUtf8ToWide(target), full) ||
                !EncExportDosToDevicePath(full, device)) {
                EncLog(L"deletions: cannot resolve %hs", target.c_str());
                allApplied = false;
                continue;
            }

            port = EncCtlPortSelect();

            if (port == NULL) {
                allApplied = false;
                break;
            }

            if (!EncSendDeleteMessage(port, device, deleteError)) {
                EncLog(L"deletions: %hs failed (%s)",
                       target.c_str(),
                       deleteError.c_str());
                allApplied = false;
                continue;
            }

            {
                std::wstring ackUrl = base + L"/v1/deletions/" +
                                      std::wstring(serverFileId.begin(),
                                                   serverFileId.end()) +
                                      L"/ack";
                std::wstring ackError;

                if (!EncGatewayPost(ackUrl,
                                    std::string("{}"),
                                    ENC_SERVER_TIMEOUT_MS,
                                    ackResponse,
                                    ackError)) {
                    EncLog(L"deletions: ack %hs failed (%s)",
                           serverFileId.c_str(),
                           ackError.c_str());
                    allApplied = false;
                    continue;
                }
            }

            applied++;
            EncLog(L"deletions: deleted %hs", serverFileId.c_str());
        }

        if (allApplied) {
            g_EncLastDeletionsPayload = payload;

            if (applied != 0) {
                EncLog(L"deletions: applied %lu server deletion(s)", applied);
            }
        }

        Sleep(2000);
    }

    return 0;
}
