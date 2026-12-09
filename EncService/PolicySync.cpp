/*++

Module Name:

    PolicySync.cpp

Abstract:

    Policy sources: the local policy.txt watcher and the signed server policy,
    both pushed to the driver.

Environment:

    User mode.

--*/

#include "ServicePrivate.h"

HANDLE g_EncServerPolicyThread = NULL;
volatile LONG g_EncServerPolicyStop = 0;
static std::string g_EncLastServerPolicy;

//
// Last policy file stamp that was pushed (or deliberately skipped). Written by
// the main thread on connect and by the watcher on change; a torn read would
// at worst cause one redundant push, which is idempotent - the driver just
// publishes another generation.
//
ULONGLONG g_EncPushedStamp = 0;

bool
EncPolicyStamp(
    _Out_ ULONGLONG &Stamp
    )
{
    WIN32_FILE_ATTRIBUTE_DATA data;

    if (!GetFileAttributesExW(g_EncPolicyFile.c_str(),
                              GetFileExInfoStandard,
                              &data)) {
        Stamp = 0;
        return false;
    }

    Stamp = ((ULONGLONG)data.ftLastWriteTime.dwHighDateTime << 32) |
            data.ftLastWriteTime.dwLowDateTime;
    Stamp ^= (ULONGLONG)data.nFileSizeLow << 33;

    return true;
}

//
// The key service trusts its own image path so the sweep can open plaintext
// files in the box (the driver refuses an untrusted data open of in-box
// plaintext) and rename them for conversion. The driver has a matching
// management-image rule: an encrypted in-box file is served to this process as
// the raw A image instead of being redirected to a B image, so a sweep does not
// create a shadow copy of every file it scans.
//
static
std::wstring
EncServiceImageDevicePath(
    VOID
    )
{
    wchar_t module[32768];
    DWORD length = GetModuleFileNameW(NULL, module, ARRAYSIZE(module));

    if (length == 0 || length >= ARRAYSIZE(module)) {
        return std::wstring();
    }

    std::wstring image(module, length);

    if (EncSweepPrefix(image, L"\\\\?\\")) {
        image = image.substr(4);
    }

    if (image.size() >= 2 && image[1] == L':') {
        wchar_t drive[3] = { image[0], L':', 0 };
        wchar_t target[1024];

        if (QueryDosDeviceW(drive, target, ARRAYSIZE(target)) != 0) {
            return std::wstring(target) + image.substr(2);
        }
    }

    return image;
}

static
void
EncAddServiceSelfTrust(
    _Inout_ EncPolicyText &Policy
    )
{
    //
    // Unconditional, including a policy with no roots yet. The driver's
    // management-image rule (which lets this process repair the sandbox
    // overlay root before a push) consults the trusted list ALREADY IN FORCE,
    // not the one being pushed: adding the self-trust only to rooted policies
    // left the service untrusted for the first rooted push, so the driver
    // refused CreateDirectoryW(overlay root) and the whole policy was dropped
    // ("sandbox overlay unavailable", VM 2026-12-04). With this always in the
    // first push, the second push can repair the root and apply.
    //
    std::wstring self = EncServiceImageDevicePath();

    if (self.empty()) {
        return;
    }

    for (size_t i = 0; i < Policy.Trusted.size(); i++) {
        if (_wcsicmp(Policy.Trusted[i].c_str(), self.c_str()) == 0) {
            return;
        }
    }

    Policy.Trusted.push_back(self);
}

//
// DOS path -> NT device path for the server policy payload. The local policy
// file already stores device paths; the server sends what an administrator
// typed (DOS paths), so the conversion happens here.
//
static
bool
EncPolicyConvertToDevicePaths(
    _Inout_ EncPolicyText &Policy,
    _Out_ std::wstring &Error
    )
{
    std::vector<std::wstring> converted;

    Error.clear();

    converted.clear();
    for (size_t i = 0; i < Policy.Roots.size(); i++) {
        std::wstring full;
        std::wstring device;

        if (!EncExportFullPath(Policy.Roots[i], full) ||
            !EncExportDosToDevicePath(full, device)) {
            Error = L"cannot convert the server policy root " + Policy.Roots[i];
            return false;
        }

        converted.push_back(device);
    }
    Policy.Roots.swap(converted);

    converted.clear();
    for (size_t i = 0; i < Policy.Trusted.size(); i++) {
        std::wstring full;
        std::wstring device;

        if (!EncExportFullPath(Policy.Trusted[i], full) ||
            !EncExportDosToDevicePath(full, device)) {
            Error = L"cannot convert the trusted image path " + Policy.Trusted[i];
            return false;
        }

        converted.push_back(device);
    }
    Policy.Trusted.swap(converted);

    //
    // v14: the sandbox profile images arrive as DOS paths too.
    //
    converted.clear();
    for (size_t i = 0; i < Policy.Apps.size(); i++) {
        std::wstring full;
        std::wstring device;

        if (!EncExportFullPath(Policy.Apps[i], full) ||
            !EncExportDosToDevicePath(full, device)) {
            Error = L"cannot convert the sandbox image path " + Policy.Apps[i];
            return false;
        }

        converted.push_back(device);
    }
    Policy.Apps.swap(converted);

    return true;
}

bool
EncGatewayVerifySignedEnvelope(
    _In_ const std::string &Body,
    _In_ bool AllowUnsigned,
    _Out_ std::string &Payload,
    _Out_ bool &Signed,
    _Out_ std::wstring &Error
    )
{
    std::string payload64;
    std::string sig64;

    Payload.clear();
    Signed = false;
    Error.clear();

    if (!EncGatewayJsonStringField(Body, "payload", payload64) ||
        !EncGatewayJsonStringField(Body, "sig", sig64)) {

        if (AllowUnsigned) {
            Payload = Body;
            return true;
        }

        Error = L"unsigned server document rejected (no signed envelope)";
        return false;
    }

    if (!g_EncServerTrust.Loaded) {
        Error = L"the pinned server public key is not loaded";
        return false;
    }

    {
        std::vector<unsigned char> payload = EncGatewayBase64Decode(payload64);
        std::vector<unsigned char> signature = EncGatewayBase64Decode(sig64);

        if (payload.empty()) {
            Error = L"the signed payload is not valid base64";
            return false;
        }

        if (!EncServerTrustVerify(g_EncServerTrust,
                                  payload.data(),
                                  payload.size(),
                                  signature,
                                  Error)) {
            return false;
        }

        Payload.assign((const char *)payload.data(), payload.size());
    }

    Signed = true;
    return true;
}

static
void
EncPushPolicyText(
    _In_ const EncPolicyText &policy,
    _In_ HANDLE Port
    )
/*++

Routine Description:

    Hands one policy to the driver. Shared by the local policy file path and the
    server policy path; failures are reported and swallowed (the driver keeps
    enforcing whatever it already has, and the next poll retries).

--*/
{
    std::vector<unsigned char> message;
    ENC_POLICY_REPLY reply;
    std::wstring error;
    DWORD returned = 0;
    HRESULT hr;

    //
    // The service trusts its own image path so the sweep can read plaintext
    // files (an untrusted in-box data open is refused) and rename them for
    // conversion. The driver serves encrypted in-box files to a management
    // image as the raw A image - no B redirect - so the sweep does not create
    // a shadow copy of every file in the box.
    //
    EncPolicyText pushedPolicy = policy;
    std::wstring overlayRoot;

    EncAddServiceSelfTrust(pushedPolicy);

    //
    // v14 sandbox (Doc/10): the overlay root belongs to the service - it
    // creates and ACLs the directory, and a policy with app= entries is not
    // pushed without one. A failure here is fail closed: the previous policy
    // stays in force and the box reports degraded.
    //
    if (!pushedPolicy.Apps.empty()) {

        std::wstring sandboxError;

        if (!EncSandboxPrepareOverlayRoot(overlayRoot, sandboxError)) {
            EncLog(L"policy: sandbox overlay unavailable (%s)",
                   sandboxError.c_str());
            EncBoxSetLocked(L"degraded",
                            L"the sandbox overlay root could not be prepared");
            return;
        }
    }

    if (!EncPolicyBuildMessage(pushedPolicy, overlayRoot, message, error)) {
        EncLog(L"policy: %s", error.c_str());
        EncBoxSetLocked(L"degraded", L"policy message could not be built");
        return;
    }

    ZeroMemory(&reply, sizeof(reply));

    hr = FilterSendMessage(Port,
                           message.data(),
                           (DWORD)message.size(),
                           &reply,
                           sizeof(reply),
                           &returned);

    if (FAILED(hr)) {
        EncLog(L"policy: push failed (0x%08X)", (unsigned)hr);
        EncBoxSetLocked(L"degraded", L"policy push failed");
        return;
    }

    if (reply.Header.Status != STATUS_SUCCESS) {
        EncLog(L"policy: refused by the driver (0x%08X)", (unsigned)reply.Header.Status);
        EncBoxSetLocked(L"degraded", L"policy was refused by the driver");
        return;
    }

    EncLog(L"policy: %s -> %u root(s) applied, %u trusted image(s) applied, %u sandbox profile(s) applied",
           EncPolicyDescribe(pushedPolicy).c_str(),
           reply.Roots,
           reply.Trusted,
           reply.Profiles);

    //
    // The first sweep must follow the policy push; every later push schedules
    // another pass so a root change or an external bulk copy is covered.
    //
    if (policy.Roots.empty()) {
        EncBoxClosed();
    } else {
        EncBoxPolicyPending((int)policy.Roots.size());
    }

    if (!g_EncNoSweep) {
        EncSweepSchedule(policy.Roots);
    }
}

void
EncPushPolicy(
    _In_ HANDLE Port
    )
/*++

Routine Description:

    Reads the local policy file and pushes it. Kept for the developer path; the
    server policy path uses EncPushPolicyText directly.

--*/
{
    EncPolicyText policy;
    std::wstring error;

    if (!EncPolicyLoad(g_EncPolicyFile, policy, error)) {
        EncLog(L"policy: %s", error.c_str());
        EncBoxSetLocked(L"degraded", L"policy file could not be loaded");
        return;
    }

    EncPushPolicyText(policy, Port);
}

DWORD
WINAPI
EncServerPolicyWorker(
    _In_ LPVOID Parameter
    )
/*++

Routine Description:

    Polls the signed server policy and pushes it to the driver. This is the
    production policy source: roots and trusted image paths come from
    GET /v1/policy, signed with the same pinned key as the delivery manifest.
    The local policy file is not pushed while this thread owns the policy.

--*/
{
    UNREFERENCED_PARAMETER(Parameter);

    while (InterlockedCompareExchange(&g_EncServerPolicyStop, 0, 0) == 0) {

        std::wstring base = g_EncServerUrl;
        std::string body;
        std::string payload;
        std::wstring error;
        bool signedDocument = false;

        if (!g_EncServerPolicyEnabled ||
            g_EncServerUrl.empty()) {

            Sleep(ENC_LEASE_POLL_MS);
            continue;
        }

        while (!base.empty() && base.back() == L'/') {
            base.pop_back();
        }

        if (!EncGatewayGet(base + L"/v1/policy",
                           ENC_SERVER_TIMEOUT_MS,
                           body,
                           error)) {

            EncLog(L"policy: server policy unreachable (%s)", error.c_str());
            Sleep(3000);
            continue;
        }

        if (!EncGatewayVerifySignedEnvelope(body,
                                            false,
                                            payload,
                                            signedDocument,
                                            error)) {
            EncLog(L"policy: server policy rejected (%s)", error.c_str());
            Sleep(3000);
            continue;
        }

        if (payload == g_EncLastServerPolicy) {
            Sleep(3000);
            continue;
        }

        {
            EncPolicyText policy;

            if (!EncPolicyParseJsonPayload(payload, policy, error) ||
                !EncPolicyConvertToDevicePaths(policy, error)) {
                EncLog(L"policy: server policy invalid (%s) payload=%hs",
                       error.c_str(),
                       payload.substr(0, 300).c_str());
                Sleep(3000);
                continue;
            }

            //
            // The service must stay a management image even when the signed
            // server policy carries an empty trusted list: the sweep needs the
            // driver's raw-A view to validate/count encrypted files. Without
            // this, GetFileSizeEx returns the translated plaintext size, sweep
            // misreads every valid file as a broken container, force-converts
            // it every 30 s and the file grows by two blocks per pass.
            //
            EncAddServiceSelfTrust(policy);

            {
                HANDLE port = EncCtlPortSelect();

                if (port == NULL) {
                    Sleep(ENC_LEASE_POLL_MS);
                    continue;
                }

                EncPushPolicyText(policy, port);
                g_EncLastServerPolicy = payload;

                EncLog(L"policy: server policy applied (%s, signed=%u)",
                       EncPolicyDescribe(policy).c_str(),
                       signedDocument ? 1u : 0u);
            }
        }

        Sleep(3000);
    }

    return 0;
}

DWORD
WINAPI
EncPolicyWatcher(
    _In_ LPVOID Parameter
    )
/*++

Routine Description:

    Pushes the policy again when the file changes, so an edit does not require
    restarting the service. A plain one-second poll: the file is a few lines and
    the alternative (a change-notification handle plus a second wait loop) buys
    nothing here.

    The send happens while the main thread sits in FilterGetMessage. That is a
    different request on the same port handle, which the filter manager serves
    concurrently - it is the push half of the same protocol, not a second
    reader.

--*/
{
    ULONGLONG stamp = 0;

    UNREFERENCED_PARAMETER(Parameter);

    while (InterlockedCompareExchange(&g_EncStop, 0, 0) == 0) {

        Sleep(ENC_POLICY_POLL_MS);

        if (EncPolicyStamp(stamp) && stamp != g_EncPushedStamp) {

            HANDLE port = EncCtlPortSelect();

            if (port != NULL) {
                g_EncPushedStamp = stamp;
                if (g_EncPortDebug) {
                    EncLog(L"diag: policy watcher push (stamp changed)");
                }
                EncPushPolicy(port);
            }
        }
    }

    return 0;
}
