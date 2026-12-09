/*++

Module Name:

    EncService.cpp

Abstract:

    EncService.exe is the user-mode half of the key hierarchy: it holds the KEK
    and therefore is the only component that can unwrap a file's DEK or wrap a
    fresh one. It is a console program on purpose; turning it into a service is
    packaging, not behaviour.

    It loads the KEK (dev: the fixed phase-3 test key; otherwise a
    DPAPI-protected file it creates on first run), connects to \EncCtlPort,
    handshakes (both ends must agree on the protocol version), pushes the policy
    and then serves DEK wrap/unwrap requests until the connection drops.

    It must never touch files inside a policy root while answering: the driver
    is blocked waiting for the reply, and its I/O would come back to the driver
    for decryption (a deadlock with a timeout at the end of it). Everything this
    process reads (KEK file, policy file) lives outside the box.

    This file is the entry point only: the command line, the process-wide state
    and the one-shot commands. The per-area work lives in the sibling
    translation units, declared together in ServicePrivate.h:

      Support.cpp        logging, diagnostics, path/UTF-8/JSON helpers
      DriverPort.cpp     \EncCtlPort: connect, handshake, wrap/unwrap, watchdog
      ControlBridge.cpp  control.req/resp bridge and driver control commands
      Events.cpp         driver denial-event ring and its upload
      FileOps.cpp        driver file-operation ring
      BoxStatus.cpp      box-status.json
      Sweep.cpp          box sweep (plaintext -> EDLP through the driver)
      PolicySync.cpp     policy.txt watcher and the signed server policy
      ServerSync.cpp     lease, per-file permissions and deletions
      Delivery.cpp       server manifest -> staging -> driver ingest
      Export.cpp         B13 approval token and decrypt/export
      Audit.cpp          signed decrypt audit chain
      DeviceEnroll.cpp   device fingerprint and enrollment

Environment:

    User mode.

--*/

#include "ServicePrivate.h"

volatile LONG g_EncStop = 0;
EncKeyStore g_EncKeys;
EncDeviceKeyState g_EncDeviceKey;
EncServerTrustState g_EncServerTrust;
static std::wstring g_EncServerKeyPath;
static std::wstring g_EncEnrollCode;
static std::wstring g_EncServerCertPin;
static std::wstring g_EncOneShotCertUrl;
BOOL g_EncServerPolicyEnabled = FALSE;
static std::wstring g_EncKekFile;
std::wstring g_EncPolicyFile;
static std::wstring g_EncLogPath;

//
// Server URL (Doc/02 §7, Doc/04 §2.4). Enabled by --server <url>, which must be
// https://. The driver-facing contract is unchanged: the lease and delivery
// workers only feed ENC_MSG_SET_LEASE / ENC_MSG_SET_BOX_STATE and the ingest
// command.
//
std::wstring g_EncServerUrl;

//
// Test-only: some control-plane probes need a plaintext file to stay in the
// box long enough for --convert-file to see it. The production service always
// sweeps; the flag is never enabled by default.
//
bool g_EncNoSweep = false;

//
// Phase-1b rollout switch: create %ProgramData%\EncVault\work\views and let
// the driver use the work B-image layout. It is OFF by default: the 2026-12-09
// WPS rounds showed the work-views B images failing paging reads with
// BlockAuthTagMismatch (4782 events) and WPS reporting the documents as
// corrupted, while the legacy <box>\__@BFiles layout worked. Legacy test runs
// and production both use the legacy layout until the work-view B paging path
// is fixed; --work-views re-enables it for the investigation.
//
bool g_EncWorkViews = false;

//
// B14 one-shot service control commands (no Agent/UI, no second port
// connection): query one file's EDLP state, or ask the driver to convert a
// plaintext in-box file by the same rename-to-sibling trick the sweep uses.
// These are service-process commands; the query path is read-only and works
// with the driver unloaded too.
//
static std::wstring g_EncOneShotFile;
static std::wstring g_EncOneShotBoxState;
static std::wstring g_EncOneShotPermFile;
static ULONG g_EncOneShotPermMask = 0;
static std::wstring g_EncOneShotIngestStaging;
static std::wstring g_EncOneShotIngestTarget;
static ULONG g_EncOneShotIngestMask = 0;
static std::wstring g_EncOneShotMkdirTarget;
static ULONG g_EncOneShotMkdirMask = 0;
static bool g_EncOneShotInitDeviceKey = false;
static bool g_EncOneShotDeviceSelfTest = false;
static bool g_EncOneShotPrepareWorkViews = false;
std::wstring g_EncDeviceKeyDir;
static bool g_EncOneShotConvert = false;
static bool g_EncOneShotDecrypt = false;
static std::wstring g_EncOneShotDestination;
static std::wstring g_EncOneShotReason;
bool g_EncOneShotConfirm = false;

//
// B13 second slice: one-time approval token for decrypt/export. --approve-export
// issues it (local administrator approval); --decrypt-export consumes it.
//
static std::wstring g_EncOneShotToken;
static bool g_EncOneShotApprove = false;
static bool g_EncOneShotVerifyAudit = false;
static std::wstring g_EncOneShotAuditPath;
ULONG g_EncOneShotTtlSeconds = 300;

int
EncRunOneShot(    VOID
    )
{
    if (g_EncOneShotPrepareWorkViews) {
        std::wstring error;

        if (!EncWorkPrepareViewsRoot(error)) {
            wprintf(L"work views: %s\n", error.c_str());
            return 1;
        }

        wprintf(L"work views: %s\n",
                EncProgramDataPath(L"\\EncVault\\work\\views").c_str());
        return 0;
    }

    if (!g_EncEnrollCode.empty()) {

        if (!g_EncLogPath.empty()) {
            (void)EncLogOpen(g_EncLogPath.c_str());
        }

        int result = EncEnrollDevice(g_EncEnrollCode);

        //
        // Enrollment is a one-shot command: no worker thread ever started, and
        // the only state it loaded is the device private key.
        //
        EncDeviceKeyUnload(g_EncDeviceKey);
        return result;
    }

    if (g_EncOneShotInitDeviceKey ||
        g_EncOneShotDeviceSelfTest) {

        std::wstring directory = g_EncDeviceKeyDir.empty()
                                     ? EncDeviceKeyDefaultDirectory()
                                     : g_EncDeviceKeyDir;
        std::wstring error;
        EncDeviceKeyState state = {};

        if (g_EncOneShotInitDeviceKey) {

            std::wstring keyId;

            if (!EncDeviceKeyGenerate(directory, keyId, error)) {
                wprintf(L"ERR: %s\n", error.c_str());
                return 1;
            }

            wprintf(L"STATE: DEVICE KEY READY\n");
            wprintf(L"DEVICE_KEY_ID: %s\n", keyId.c_str());
            wprintf(L"PRIVATE: %s\n", (directory + L"\\device-key.dpapi").c_str());
            wprintf(L"PUBLIC_XML: %s\n", (directory + L"\\device-key.pub.xml").c_str());
            return 0;
        }

        if (g_EncOneShotDeviceSelfTest) {

            unsigned char dek[ENC_PROTO_DEK_BYTES] = {};
            unsigned char recovered[ENC_PROTO_DEK_BYTES] = {};
            std::string wrapped;

            if (!EncDeviceKeyEnsureLoaded(state, directory, error) ||
                BCryptGenRandom(NULL,
                                dek,
                                sizeof(dek),
                                BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0 ||
                !EncDeviceKeyWrapDek(directory, dek, wrapped, error) ||
                !EncDeviceKeyUnwrapDek(state, wrapped, recovered, error) ||
                memcmp(dek, recovered, sizeof(dek)) != 0) {

                wprintf(L"ERR: %s\n", error.empty() ? L"device key self-test failed" : error.c_str());
                EncDeviceKeyUnload(state);
                return 1;
            }

            wprintf(L"STATE: DEVICE KEY OK\n");
            wprintf(L"DEVICE_KEY_ID: %s\n", state.KeyId.c_str());
            EncDeviceKeyUnload(state);
            return 0;
        }

    }
    if (!g_EncOneShotMkdirTarget.empty()) {

        std::wstring argument = g_EncOneShotMkdirTarget + L"|" +
                                std::to_wstring(g_EncOneShotMkdirMask);
        std::wstring reply;
        bool answered = false;
        bool ok = EncControlTryCommand(L"MKDIR", argument, reply, &answered);

        if (ok) {
            wprintf(L"%s\n", reply.c_str());
            return 0;
        }

        if (answered) {
            wprintf(L"%s\n", reply.c_str());
            return 1;
        }

        wprintf(L"STATE: FAILED\nREASON: no running EncService answered "
                L"the control request\n");
        return 1;
    }

    if (!g_EncOneShotIngestStaging.empty()) {

        std::wstring argument = g_EncOneShotIngestStaging + L"|" +
                                g_EncOneShotIngestTarget + L"|" +
                                std::to_wstring(g_EncOneShotIngestMask);
        std::wstring reply;
        bool answered = false;
        bool ok = EncControlTryCommand(L"INGEST", argument, reply, &answered);

        if (ok) {
            wprintf(L"%s\n", reply.c_str());
            return 0;
        }

        if (answered) {
            wprintf(L"%s\n", reply.c_str());
            return 1;
        }

        wprintf(L"STATE: FAILED\nREASON: no running EncService answered "
                L"the control request\n");
        return 1;
    }

    if (!g_EncOneShotPermFile.empty()) {

        std::wstring argument = g_EncOneShotPermFile + L"|" +
                                std::to_wstring(g_EncOneShotPermMask);
        std::wstring reply;
        bool answered = false;
        bool ok = EncControlTryCommand(L"PERM", argument, reply, &answered);

        if (ok) {
            wprintf(L"%s\n", reply.c_str());
            return 0;
        }

        if (answered) {
            wprintf(L"%s\n", reply.c_str());
            return 1;
        }

        wprintf(L"STATE: FAILED\nREASON: no running EncService answered "
                L"the control request\n");
        return 1;
    }

    if (!g_EncOneShotBoxState.empty()) {
        std::wstring reply;
        bool answered = false;
        bool ok = EncControlTryCommand(L"SETBOX",
                                       g_EncOneShotBoxState,
                                       reply,
                                       &answered);

        if (ok) {
            wprintf(L"%s\n", reply.c_str());
            return 0;
        }

        if (answered) {
            wprintf(L"%s\n", reply.c_str());
            return 1;
        }

        wprintf(L"STATE: FAILED\nREASON: no running EncService answered "
                L"the control request\n");
        return 1;
    }

    if (g_EncOneShotFile.empty()) {
        return 2;
    }

    std::wstring reply;
    bool answered = false;

    if (EncControlTryCommand(g_EncOneShotConvert ? L"CONVERT" : L"QUERY",
                             g_EncOneShotFile,
                             reply,
                             &answered)) {
        wprintf(L"%s\n", reply.c_str());
        return 0;
    }

    if (answered) {
        wprintf(L"%s\n", reply.c_str());
        return 1;
    }

    //
    // No running service: keep the original direct behavior for host/offline
    // use. Convert's rename path still works with the driver loaded.
    //
    if (g_EncOneShotConvert) {
        return EncConvertFile(g_EncOneShotFile) ? 0 : 1;
    }

    return EncQueryFileState(g_EncOneShotFile) ? 0 : 1;
}

static
bool
EncParseArgs(
    _In_ int Argc,
    _In_ wchar_t **Argv,
    _Out_ bool &DevMode
    )
{
    DevMode = false;
    g_EncKekFile = EncProgramDataPath(ENC_DEFAULT_KEK_FILE);
    g_EncPolicyFile = EncProgramDataPath(ENC_DEFAULT_POLICY_FILE);

    for (int i = 1; i < Argc; i++) {

        if (_wcsicmp(Argv[i], L"--dev-key") == 0) {
            DevMode = true;
        } else if (_wcsicmp(Argv[i], L"--kek-file") == 0 && i + 1 < Argc) {
            g_EncKekFile = Argv[++i];
        } else if (_wcsicmp(Argv[i], L"--policy-file") == 0 && i + 1 < Argc) {
            g_EncPolicyFile = Argv[++i];
        } else if (_wcsicmp(Argv[i], L"--log") == 0 && i + 1 < Argc) {
            g_EncLogPath = Argv[++i];
        } else if (_wcsicmp(Argv[i], L"--server") == 0 && i + 1 < Argc) {
            g_EncServerUrl = Argv[++i];
        } else if (_wcsicmp(Argv[i], L"--init-device-key") == 0) {
            g_EncOneShotInitDeviceKey = true;
        } else if (_wcsicmp(Argv[i], L"--device-selftest") == 0) {
            g_EncOneShotDeviceSelfTest = true;
        } else if (_wcsicmp(Argv[i], L"--device-key-dir") == 0 && i + 1 < Argc) {
            g_EncDeviceKeyDir = Argv[++i];
        } else if (_wcsicmp(Argv[i], L"--server-key") == 0 && i + 1 < Argc) {
            g_EncServerKeyPath = Argv[++i];
        } else if (_wcsicmp(Argv[i], L"--enroll-device") == 0 && i + 1 < Argc) {
            g_EncEnrollCode = Argv[++i];
        } else if (_wcsicmp(Argv[i], L"--server-cert-pin") == 0 && i + 1 < Argc) {
            g_EncServerCertPin = Argv[++i];
        } else if (_wcsicmp(Argv[i], L"--server-cert-check") == 0 && i + 1 < Argc) {
            // One-shot: print the certificate fingerprint and the pin state.
            g_EncOneShotCertUrl = Argv[++i];
        } else if (_wcsicmp(Argv[i], L"--deliver") == 0) {
            g_EncDeliverEnabled = TRUE;
        } else if (_wcsicmp(Argv[i], L"--staging") == 0 && i + 1 < Argc) {
            g_EncStagingDir = Argv[++i];
        } else if (_wcsicmp(Argv[i], L"--ingest-file") == 0 && i + 3 < Argc) {
            g_EncOneShotIngestStaging = Argv[++i];
            g_EncOneShotIngestTarget = Argv[++i];
            g_EncOneShotIngestMask = (ULONG)_wtoi(Argv[++i]);
        } else if (_wcsicmp(Argv[i], L"--ingest-directory") == 0 && i + 2 < Argc) {
            g_EncOneShotMkdirTarget = Argv[++i];
            g_EncOneShotMkdirMask = (ULONG)_wtoi(Argv[++i]);
        } else if (_wcsicmp(Argv[i], L"--set-file-permission") == 0 && i + 2 < Argc) {
            g_EncOneShotPermFile = Argv[++i];
            g_EncOneShotPermMask = (ULONG)_wtoi(Argv[++i]);
        } else if (_wcsicmp(Argv[i], L"--query-file") == 0 && i + 1 < Argc) {
            g_EncOneShotFile = Argv[++i];
            g_EncOneShotConvert = false;
        } else if (_wcsicmp(Argv[i], L"--convert-file") == 0 && i + 1 < Argc) {
            g_EncOneShotFile = Argv[++i];
            g_EncOneShotConvert = true;
        } else if (_wcsicmp(Argv[i], L"--set-box-state") == 0 && i + 1 < Argc) {
            g_EncOneShotBoxState = Argv[++i];
        } else if (_wcsicmp(Argv[i], L"--no-sweep") == 0) {
            g_EncNoSweep = true;
        } else if (_wcsicmp(Argv[i], L"--prepare-work-views") == 0) {
            g_EncOneShotPrepareWorkViews = true;
        } else if (_wcsicmp(Argv[i], L"--work-views") == 0) {
            g_EncWorkViews = true;
        } else if (_wcsicmp(Argv[i], L"--no-work-views") == 0) {
            g_EncWorkViews = false;
        } else if (_wcsicmp(Argv[i], L"--decrypt-export") == 0 && i + 2 < Argc) {
            g_EncOneShotDecrypt = true;
            g_EncOneShotFile = Argv[++i];
            g_EncOneShotDestination = Argv[++i];
        } else if (_wcsicmp(Argv[i], L"--approve-export") == 0 && i + 2 < Argc) {
            g_EncOneShotApprove = true;
            g_EncOneShotFile = Argv[++i];
            g_EncOneShotDestination = Argv[++i];
        } else if (_wcsicmp(Argv[i], L"--token") == 0 && i + 1 < Argc) {
            g_EncOneShotToken = Argv[++i];
        } else if (_wcsicmp(Argv[i], L"--verify-audit") == 0 && i + 1 < Argc) {
            g_EncOneShotVerifyAudit = true;
            g_EncOneShotAuditPath = Argv[++i];
        } else if (_wcsicmp(Argv[i], L"--ttl") == 0 && i + 1 < Argc) {
            g_EncOneShotTtlSeconds = (ULONG)_wtoi(Argv[++i]);
        } else if (_wcsicmp(Argv[i], L"--reason") == 0 && i + 1 < Argc) {
            g_EncOneShotReason = Argv[++i];
        } else if (_wcsicmp(Argv[i], L"--confirm") == 0) {
            g_EncOneShotConfirm = true;
        } else {
            wprintf(L"usage: EncService.exe [--dev-key] [--kek-file <path>] "
                    L"[--policy-file <path>] [--log <path>] "
                    L"[--server <url>]\n"
                    L"       EncService.exe --query-file <path>\n"
                    L"       EncService.exe --convert-file <path>\n"
                    L"       EncService.exe --set-box-state <active|locked>\n"
                    L"       EncService.exe --set-file-permission <path> <mask>\n"
                    L"       EncService.exe --ingest-file <staging> <target> <mask>\n"
                    L"       EncService.exe --ingest-directory <path> <mask>\n"
                    L"       EncService.exe --approve-export <source> <destination> "
                    L"--reason <text> --confirm [--ttl <seconds>]\n"
                    L"       EncService.exe --decrypt-export <source> <destination> "
                    L"--reason <text> --token <token> --confirm\n"
                    L"  --dev-key      use the phase-3 test KEK (KeyId all zero)\n"
                    L"                 instead of the DPAPI-protected KEK file\n"
                    L"                 (this is what the test corpus uses)\n"
                    L"  --query-file   one-shot: print STATE/PLAIN_SIZE/KEY_ID for a file\n"
                    L"  --convert-file one-shot: convert one plaintext in-box file\n"
                    L"  --set-box-state one-shot: lock/unlock the plaintext view through\n"
                    L"                 the running service and driver (B14 control)\n"
                    L"  --ingest-file one-shot: copy a verified EDLP file from a staging\n"
                    L"                 directory outside the box into an in-box target\n"
                    L"                 without re-encrypting it, then apply the mask\n"
                    L"  --ingest-directory one-shot: create one server-owned box directory\n"
                    L"                 and apply its permission mask; parent must exist\n"
                    L"  --set-file-permission one-shot: set the server permission mask for\n"
                    L"                 one in-box file (0=none, 1=read, 2=write,\n"
                    L"                 4=delete, 8=rename; bits OR together)\n"
                    L"  --no-sweep    test-only: do not start the box sweep after a policy push\n"
                    L"  --work-views / --no-work-views\n"
                    L"                use/disable the phase-1b work B-image root\n"
                    L"                (default: work views; legacy tests pass --no-work-views)\n"
                    L"  --prepare-work-views  one-shot: create/repair the work views root and exit\n"
                    L"  --server <url>      server base URL (https only)\n"
                    L"  --deliver           poll /v1/files and ingest ready server files\n"
                    L"  --server-key <xml>  pinned server signing public key (manifest verify)\n"
                    L"  --server-cert-pin <sha256> exact TLS certificate pin (cert DER hash)\n"
                    L"  --server-cert-check <url> one-shot: print the server certificate\n"
                    L"                             SHA-256 and the pin state\n"
                    L"  --enroll-device <code> one-shot: enroll this device (public key)\n"
                    L"  --init-device-key   one-shot: create the device RSA key pair (DPAPI)\n"
                    L"  --device-key-dir <dir>   device key directory (default ProgramData)\n"
                    L"  --device-selftest   one-shot: wrap/unwrap a random DEK\n"
                    L"  --staging <dir>     delivery staging directory (OUTSIDE the box)\n"
                    L"  --decrypt-export one-shot, elevated admin: decrypt one in-box\n"
                    L"                 EDLP file to a plaintext destination outside the box\n"
                    L"  --approve-export one-shot, elevated admin: issue a one-time token\n"
                    L"                 bound to the source hash, destination and operator\n"
                    L"  --token <hex> one-time approval token for --decrypt-export\n"
                    L"  --verify-audit <jsonl> verify the signed decrypt audit chain\n"
                    L"  --ttl <seconds> approval token lifetime (default 300)\n");
            return false;
        }
    }

    // The status file lives next to policy.txt; the Agent reads it from the same directory.
    {
        size_t slash = g_EncPolicyFile.find_last_of(L"\\\\/");
        g_EncBoxStatusFile = (slash == std::wstring::npos)
            ? L"box-status.json"
            : g_EncPolicyFile.substr(0, slash + 1) + L"box-status.json";
        g_EncEventFile = (slash == std::wstring::npos)
            ? L"events.jsonl"
            : g_EncPolicyFile.substr(0, slash + 1) + L"events.jsonl";
        g_EncEventSeqFile = (slash == std::wstring::npos)
            ? L"events.seq"
            : g_EncPolicyFile.substr(0, slash + 1) + L"events.seq";
        g_EncEventUploadSeqFile = (slash == std::wstring::npos)
            ? L"events.upload.seq"
            : g_EncPolicyFile.substr(0, slash + 1) + L"events.upload.seq";
        g_EncFileOpFile = (slash == std::wstring::npos)
            ? L"file-ops.jsonl"
            : g_EncPolicyFile.substr(0, slash + 1) + L"file-ops.jsonl";
        g_EncFileOpSeqFile = (slash == std::wstring::npos)
            ? L"file-ops.seq"
            : g_EncPolicyFile.substr(0, slash + 1) + L"file-ops.seq";
        g_EncControlRequestFile = (slash == std::wstring::npos)
            ? L"control.req"
            : g_EncPolicyFile.substr(0, slash + 1) + L"control.req";
        g_EncControlResponseFile = (slash == std::wstring::npos)
            ? L"control.resp"
            : g_EncPolicyFile.substr(0, slash + 1) + L"control.resp";
    }

    return true;
}

static HANDLE g_EncJanitorThread = NULL;
static volatile LONG g_EncJanitorStop = 0;

static DWORD WINAPI
EncSandboxJanitorWorker(
    _In_ LPVOID Parameter
    )
{
    UNREFERENCED_PARAMETER(Parameter);

    int ticks = 0;

    while (InterlockedCompareExchange(&g_EncJanitorStop, 0, 0) == 0) {
        std::wstring error;

        if (!EncScratchJanitorRun(error)) {
            EncLog(L"scratch janitor: %s", error.c_str());
        }

        if ((ticks % 12) == 0 && !EncSandboxJanitorRun(error)) {
            EncLog(L"sandbox janitor: %s", error.c_str());
        }
        ticks++;

        for (int second = 0; second < 300; second++) {
            if (InterlockedCompareExchange(&g_EncJanitorStop, 0, 0) != 0) {
                return 0;
            }
            Sleep(1000);
        }
    }

    return 0;
}


int
wmain(
    _In_ int Argc,
    _In_ wchar_t **Argv
    )
{
    std::wstring error;
    bool devMode = false;
    HANDLE watcher = NULL;

    if (!EncParseArgs(Argc, Argv, devMode)) {
        return 2;
    }

    if (g_EncWorkViews) {
        //
        // The work-views B layout is withdrawn: its B images are raw copies of
        // the A ciphertext (same size and header) and the B paging reads fail
        // with BlockAuthTagMismatch / EncPagingRead (0xC000A002), which made
        // WPS report documents as corrupted (2026-12-09 rounds). The legacy
        // <box>\__@BFiles layout is supported; --work-views is refused until
        // the B-image copy is fixed.
        //
        EncLog(L"work views: unsupported in this build (B-image copy bug); using legacy __@BFiles");
        g_EncWorkViews = false;
    }

    g_EncServerPolicyEnabled = !g_EncServerUrl.empty() &&
                               !g_EncServerKeyPath.empty();

    //
    // TLS certificate pinning self-checks (no driver, no key store). The pin is
    // process-wide and applies to every gateway request when configured.
    //
    if (!g_EncServerCertPin.empty()) {

        std::string pin = EncUtf8(g_EncServerCertPin);
        EncGatewaySetCertificatePin(pin);

        if (!EncGatewayCertificatePinSet()) {
            wprintf(L"ERR: --server-cert-pin expects 64 hex characters\n");
            return 1;
        }
    }

    if (!g_EncOneShotCertUrl.empty()) {

        std::string fingerprint;

        if (!EncGatewayGetCertificate(g_EncOneShotCertUrl,
                                      5000,
                                      fingerprint,
                                      error)) {
            wprintf(L"STATE: CERT FAILED\n");
            wprintf(L"REASON: %s\n", error.c_str());
            return 1;
        }

        wprintf(L"STATE: CERT OK\n");
        wprintf(L"CERT_SHA256: %hs\n", fingerprint.c_str());
        wprintf(L"PIN_MODE: %u\n", EncGatewayCertificatePinSet() ? 1u : 0u);
        return 0;
    }

    //
    // B13 audit verification: no keys and no driver; only the machine-protected
    // audit key and the JSONL file.
    //
    if (g_EncOneShotVerifyAudit) {
        if (!g_EncLogPath.empty()) {
            (void)EncLogOpen(g_EncLogPath.c_str());
        }
        return EncVerifyAudit(g_EncOneShotAuditPath) ? 0 : 1;
    }

    //
    // B13 approval issue: no key material is needed; the token binds the
    // ciphertext hash, paths, operator, device and expiry.
    //
    if (g_EncOneShotApprove) {
        if (!g_EncLogPath.empty()) {
            (void)EncLogOpen(g_EncLogPath.c_str());
        }
        return EncApproveExport(g_EncOneShotFile,
                                g_EncOneShotDestination,
                                g_EncOneShotReason);
    }

    //
    // B13 one-shot decrypt/export: it needs the KEK/DEK, so load the key store
    // before running. The audit and destination failures are handled inside
    // EncDecryptExport; no port or service loop is started.
    //
    if (g_EncOneShotDecrypt) {
        if (!g_EncLogPath.empty()) {
            (void)EncLogOpen(g_EncLogPath.c_str());
        }

        if (!EncKeyStoreLoad(g_EncKeys, g_EncKekFile, devMode, error)) {
            wprintf(L"STATE: FAILED\nREASON: key store: %s\n", error.c_str());
            return 1;
        }

        int exportResult = EncDecryptExport(g_EncOneShotFile,
                                            g_EncOneShotDestination,
                                            g_EncOneShotReason,
                                            g_EncOneShotToken);

        EncKeyStoreWipe(g_EncKeys);
        return exportResult;
    }

    //
    // B14 one-shot control command: no key store, no port, no service loop.
    // Query is read-only; convert relies on the driver's rename conversion.
    //
    if (!g_EncOneShotFile.empty() || !g_EncOneShotBoxState.empty() ||
        !g_EncOneShotPermFile.empty() || !g_EncOneShotIngestStaging.empty() ||
        !g_EncOneShotMkdirTarget.empty() ||
        g_EncOneShotInitDeviceKey || g_EncOneShotDeviceSelfTest ||
        !g_EncEnrollCode.empty() || g_EncOneShotPrepareWorkViews) {
        if (!g_EncLogPath.empty()) {
            (void)EncLogOpen(g_EncLogPath.c_str());
        }
        return EncRunOneShot();
    }

    //
    // Open the log before anything that can fail: a key-store error used to be
    // printed to a console nobody was looking at, and the acceptance script saw
    // only "the service did not come up" (2026-10-15).
    //
    if (!g_EncLogPath.empty() && !EncLogOpen(g_EncLogPath.c_str())) {
        EncLog(L"cannot write the log file %s", g_EncLogPath.c_str());
        return 1;
    }

    EncInitDiagnostics();

    if (!EncKeyStoreLoad(g_EncKeys, g_EncKekFile, devMode, error)) {
        EncLog(L"key store: %s", error.c_str());
        return 1;
    }

    if (!SetConsoleCtrlHandler(EncConsoleHandler, TRUE)) {
        EncLog(L"cannot install the Ctrl+C handler");
        return 1;
    }

    EncLog(L"EncVault key service");
    EncLog(L"  key:    %s (KeyId %s)",
           devMode ? L"phase-3 test KEK (dev mode)" : g_EncKekFile.c_str(),
           EncHexKeyId(g_EncKeys.KeyId).c_str());
    EncLog(L"  policy: %s", g_EncPolicyFile.c_str());

    if (!g_EncServerUrl.empty()) {
        EncLog(L"  server: %s (%s)",
               g_EncServerUrl.c_str(),
               EncGatewayIsHttpsUrl(g_EncServerUrl)
                   ? L"TLS"
                   : L"not https: requests will be refused");
    }
    if (!g_EncServerKeyPath.empty()) {

        std::wstring trustError;

        if (!EncServerTrustLoadFromXml(g_EncServerKeyPath,
                                       g_EncServerTrust,
                                       trustError)) {
            EncLog(L"server trust: %s", trustError.c_str());
            EncKeyStoreWipe(g_EncKeys);
            return 1;
        }

        EncLog(L"  server trust: pinned manifest key loaded from %s",
               g_EncServerKeyPath.c_str());
    } else if (EncGatewayIsHttpsUrl(g_EncServerUrl)) {
        EncLog(L"  server trust: WARNING no --server-key; signed manifests will be refused");
    }

    if (EncGatewayCertificatePinSet()) {
        EncLog(L"  TLS: exact server certificate pin enforced");
    }

    EncLog(L"  Ctrl+C to stop. While this process is gone the driver denies "
           L"access to encrypted files (fail closed).");

    InitializeCriticalSection(&g_EncSweepLock);
    g_EncSweepLockReady = true;

    if (g_EncDeliverEnabled) {
        if (g_EncStagingDir.empty()) {
            g_EncStagingDir = EncProgramDataPath(L"\\EncVault\\staging");
        }

        if (!EncEnsureDirectory(EncProgramDataPath(L"\\EncVault")) ||
            !EncEnsureDirectory(g_EncStagingDir)) {
            EncLog(L"delivery: cannot create the staging directory %s",
                   g_EncStagingDir.c_str());
            g_EncDeliverEnabled = FALSE;
        } else {
            EncDeliveryLoadState();
            EncLog(L"  delivery: %s -> %s (%u already delivered)",
                   g_EncServerUrl.c_str(),
                   g_EncStagingDir.c_str(),
                   (unsigned)g_EncDeliveredIds.size());

            {
                std::wstring deviceError;
                std::wstring deviceDir = g_EncDeviceKeyDir.empty()
                                             ? EncDeviceKeyDefaultDirectory()
                                             : g_EncDeviceKeyDir;

                if (EncDeviceKeyEnsureLoaded(g_EncDeviceKey, deviceDir, deviceError)) {
                    EncLog(L"  device key: %s (%s)",
                           g_EncDeviceKey.KeyId.c_str(),
                           deviceDir.c_str());
                } else {
                    EncLog(L"  device key: unavailable (%s); device-envelope deliveries will fail closed",
                           deviceError.c_str());
                }
            }
        }
    }

    EncBoxInit();

    {
        std::wstring scratchError;

        if (EncScratchPrepareRoot(scratchError)) {
            EncLog(L"  scratch: %s",
                   EncProgramDataPath(L"\\EncVault\\scratch").c_str());
        } else {
            EncLog(L"  scratch: unavailable (%s); trusted save temps stay in the box",
                   scratchError.c_str());
        }
    }

    {
        std::wstring janitorError;
        if (!EncSandboxJanitorRun(janitorError)) {
            EncLog(L"sandbox janitor: %s", janitorError.c_str());
        }
    }

    {
        std::wstring scratchJanitorError;
        if (!EncScratchJanitorRun(scratchJanitorError)) {
            EncLog(L"scratch janitor: %s", scratchJanitorError.c_str());
        }
    }

    if (g_EncWorkViews) {
        std::wstring workError;

        if (EncWorkPrepareViewsRoot(workError)) {
            EncLog(L"  work views: %s",
                   EncProgramDataPath(L"\\EncVault\\work\\views").c_str());
        } else {
            EncLog(L"  work views: unavailable (%s); using legacy __@BFiles",
                   workError.c_str());
        }
    } else {
        std::wstring workError;

        if (EncWorkViewsDisableCleanup(workError)) {
            EncLog(L"  work views: disabled (legacy __@BFiles layout)");
        } else {
            EncLog(L"  work views: disabled but the stale root remains (%s)",
                   workError.c_str());
        }
    }

    //
    // B14: resume the event stream if the sidecar belongs to this driver load;
    // the handshake verifies the StreamId before trusting it.
    //
    EncEventLoadSequence();
    EncEventLoadUploadedSequence();
    EncFileOpLoadSequence();
    EncLog(L"  events: %s (resume stream %llu, sequence %llu)",
           g_EncEventFile.c_str(),
           (unsigned long long)g_EncEventStreamId,
           (unsigned long long)g_EncEventSequence);
    EncLog(L"  file-ops: %s (resume stream %llu, sequence %llu)",
           g_EncFileOpFile.c_str(),
           (unsigned long long)g_EncFileOpStreamId,
           (unsigned long long)g_EncFileOpSequence);

    if (!g_EncServerPolicyEnabled) {
        watcher = CreateThread(NULL, 0, EncPolicyWatcher, NULL, 0, NULL);
    } else {
        EncLog(L"policy: source = server (local policy file is not pushed)");
    }
    g_EncEventThread = CreateThread(NULL, 0, EncEventPoller, NULL, 0, NULL);

    if (!g_EncServerUrl.empty()) {
        g_EncEventUploadThread = CreateThread(NULL, 0, EncEventUploader, NULL, 0, NULL);
    }
    g_EncFileOpThread = CreateThread(NULL, 0, EncFileOpPoller, NULL, 0, NULL);

    if (EncServerNetworkEnabled()) {
        g_EncLeaseThread = CreateThread(NULL, 0, EncLeaseWorker, NULL, 0, NULL);
        if (g_EncLeaseThread == NULL) {
            EncLog(L"lease: thread could not be started");
        }
    }

    if (g_EncDeliverEnabled) {
        g_EncDeliveryThread = CreateThread(NULL, 0, EncDeliveryWorker, NULL, 0, NULL);
        if (g_EncDeliveryThread == NULL) {
            EncLog(L"delivery: thread could not be started");
        }
    }

    if (g_EncServerPolicyEnabled) {
        g_EncServerPolicyThread = CreateThread(NULL, 0, EncServerPolicyWorker, NULL, 0, NULL);
        if (g_EncServerPolicyThread == NULL) {
            EncLog(L"policy: server policy thread could not be started");
        }

        g_EncPermissionsThread = CreateThread(NULL, 0, EncServerPermissionsWorker, NULL, 0, NULL);
        if (g_EncPermissionsThread == NULL) {
            EncLog(L"permissions: server permission thread could not be started");
        }

        g_EncDeletionsThread = CreateThread(NULL, 0, EncServerDeletionsWorker, NULL, 0, NULL);
        if (g_EncDeletionsThread == NULL) {
            EncLog(L"deletions: server deletion thread could not be started");
        }
    }

    DeleteFileW(g_EncControlRequestFile.c_str());
    DeleteFileW(g_EncControlResponseFile.c_str());
    EncControlStart();

    InterlockedExchange(&g_EncJanitorStop, 0);
    g_EncJanitorThread = CreateThread(NULL, 0, EncSandboxJanitorWorker,
                                       NULL, 0, NULL);
    if (g_EncJanitorThread == NULL) {
        EncLog(L"sandbox janitor: thread could not be started");
    }

    EncRun();

    InterlockedExchange(&g_EncJanitorStop, 1);

    if (g_EncJanitorThread != NULL) {
        WaitForSingleObject(g_EncJanitorThread, 5000);
        CloseHandle(g_EncJanitorThread);
        g_EncJanitorThread = NULL;
    }

    EncCtlPortReset();

    EncControlStop();
    DeleteFileW(g_EncControlRequestFile.c_str());
    DeleteFileW(g_EncControlResponseFile.c_str());

    InterlockedExchange(&g_EncEventStop, 1);
    InterlockedExchange(&g_EncFileOpStop, 1);

    if (g_EncEventThread != NULL) {
        WaitForSingleObject(g_EncEventThread, 5000);
        CloseHandle(g_EncEventThread);
        g_EncEventThread = NULL;
    }

    if (g_EncFileOpThread != NULL) {
        WaitForSingleObject(g_EncFileOpThread, 5000);
        CloseHandle(g_EncFileOpThread);
        g_EncFileOpThread = NULL;
    }

    InterlockedExchange(&g_EncLeaseStop, 1);

    if (g_EncLeaseThread != NULL) {
        WaitForSingleObject(g_EncLeaseThread, 3000);
        CloseHandle(g_EncLeaseThread);
        g_EncLeaseThread = NULL;
    }

    InterlockedExchange(&g_EncEventUploadStop, 1);

    if (g_EncEventUploadThread != NULL) {
        WaitForSingleObject(g_EncEventUploadThread, 5000);
        CloseHandle(g_EncEventUploadThread);
        g_EncEventUploadThread = NULL;
    }

    InterlockedExchange(&g_EncDeletionsStop, 1);

    if (g_EncDeletionsThread != NULL) {
        WaitForSingleObject(g_EncDeletionsThread, 5000);
        CloseHandle(g_EncDeletionsThread);
        g_EncDeletionsThread = NULL;
    }

    InterlockedExchange(&g_EncPermissionsStop, 1);

    if (g_EncPermissionsThread != NULL) {
        WaitForSingleObject(g_EncPermissionsThread, 5000);
        CloseHandle(g_EncPermissionsThread);
        g_EncPermissionsThread = NULL;
    }

    InterlockedExchange(&g_EncServerPolicyStop, 1);

    if (g_EncServerPolicyThread != NULL) {
        WaitForSingleObject(g_EncServerPolicyThread, 5000);
        CloseHandle(g_EncServerPolicyThread);
        g_EncServerPolicyThread = NULL;
    }

    EncDeviceKeyUnload(g_EncDeviceKey);
    EncServerTrustUnload(g_EncServerTrust);

    InterlockedExchange(&g_EncDeliveryStop, 1);

    if (g_EncDeliveryThread != NULL) {
        WaitForSingleObject(g_EncDeliveryThread, 5000);
        CloseHandle(g_EncDeliveryThread);
        g_EncDeliveryThread = NULL;
    }

    EncSweepStop();
    EncBoxSetLocked(L"locked", L"service stopped");

    if (watcher != NULL) {
        WaitForSingleObject(watcher, 3000);
        CloseHandle(watcher);
    }

    DeleteCriticalSection(&g_EncSweepLock);
    g_EncSweepLockReady = false;

    EncKeyStoreWipe(g_EncKeys);

    EncLog(L"stopped");

    return 0;
}
