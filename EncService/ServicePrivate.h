/*++

Module Name:

    ServicePrivate.h

Abstract:

    Internal contract shared by the EncService translation units: constants,
    shared types, process state and the cross-module prototypes. Everything
    here used to be one translation unit (EncService.cpp); a symbol is
    declared here only when more than one module uses it, module-private
    helpers stay static in their .cpp.

Environment:

    User mode.

--*/


#pragma once

#include "Common.h"
#include "DeviceKey.h"
#include "EncKeys.h"
#include "EncPolicy.h"
#include "ServerGateway.h"
#include "ServerTrust.h"
#include "../Shared/EncRecoveryFormat.h"

#include <fltuser.h>
#include <bcrypt.h>
#include <dpapi.h>
#include <aclapi.h>

#include <string>
#include <vector>
#include <map>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "fltlib.lib")

//
// Default locations. Both are overridable from the command line.
//
#define ENC_DEFAULT_KEK_FILE    L"\\EncVault\\kek.dat"
#define ENC_DEFAULT_POLICY_FILE L"\\EncVault\\policy.txt"

#define ENC_RECONNECT_DELAY_MS  1000
#define ENC_POLICY_POLL_MS      1000
#define ENC_PORT_WATCHDOG_MS    500
#define ENC_LEASE_POLL_MS       1000
#define ENC_LEASE_DISCONNECT_GRACE_MS 10000
#define ENC_SERVER_TIMEOUT_MS   4000

//
// Sweep cadence. The first sweep starts with each policy push; after that the
// worker rescans the last roots every 30 s so a directory move-in or an
// out-of-band copy that missed the rename/adoption path is still picked up.
//
#define ENC_SWEEP_INTERVAL_MS   30000
#define ENC_SWEEP_EDLP_OVERHEAD 4096ull

//
// B13 local decrypt-export limits (first slice). The EDLP layout constants
// mirror DrvEncVault/Layout.h; the 64 MiB cap keeps the whole plaintext in
// memory so a failed/tampered export can never leave a partial plaintext file.
//
#define ENC_EXPORT_MAX_PLAIN       (64ull * 1024ull * 1024ull)
#define ENC_EXPORT_HEADER_SIZE     4096u
#define ENC_EXPORT_BLOCK_SIZE      4096u
#define ENC_EXPORT_NONCE_SIZE      12u
#define ENC_EXPORT_TAG_SIZE        16u
#define ENC_EXPORT_STRIDE          (ENC_EXPORT_BLOCK_SIZE + ENC_EXPORT_NONCE_SIZE + ENC_EXPORT_TAG_SIZE)
#define ENC_EXPORT_KEYID_OFFSET    8u
#define ENC_EXPORT_PLAINSIZE_OFFSET 44u
#define ENC_EXPORT_ALGORITHM_OFFSET 48u
#define ENC_EXPORT_WRAPPED_OFFSET  56u
#define ENC_EXPORT_MAGIC           0x504C4445u
#define ENC_EXPORT_VERSION_OFFSET  4u
#define ENC_EXPORT_HEADERSIZE_OFFSET 6u
#define ENC_EXPORT_BLOCKSIZE_OFFSET 40u
#define ENC_EXPORT_FLAGS_OFFSET    52u
#define ENC_EXPORT_KEYID_SIZE      16u
#define ENC_EXPORT_WRAPPED_SIZE    64u

// Use the same temporary states as the kernel. A truncated payload still
// needs recovery when its v1 prefix carries a pending flag: do not let a
// structural-validation failure send it down the force-conversion path.
inline bool EncEdlpHeaderNeedsRecovery(const unsigned char* Header, size_t Bytes)
{
    if (Bytes < ENC_EXPORT_FLAGS_OFFSET + sizeof(ULONG)) return false;
    ULONG magic = 0, flags = 0;
    USHORT version = 0;
    CopyMemory(&magic, Header, sizeof(magic));
    CopyMemory(&version, Header + ENC_EXPORT_VERSION_OFFSET, sizeof(version));
    CopyMemory(&flags, Header + ENC_EXPORT_FLAGS_OFFSET, sizeof(flags));
    return magic == ENC_EXPORT_MAGIC && version == 1 &&
           ENC_RECOVERY_FLAGS_PENDING(flags);
}

//
// Types shared by more than one module.
//

//
// Per-file counters of one box sweep. Shared with BoxStatus.cpp, which
// publishes them in box-status.json.
//

struct EncSweepStats {
    unsigned long long Scanned;
    unsigned long long AlreadyEncrypted;
    unsigned long long PeSkipped;
    unsigned long long Converted;
    unsigned long long Failed;
};

//
// One file a sweep could not convert; published in box-status.json.
//
struct EncSweepFailure {
    std::wstring Path;
    std::wstring Reason;
};

//
// Process state. Each block is defined by the module named above it; the
// other modules see only these declarations.
//

//
// EncService.cpp
//

extern volatile LONG g_EncStop;
extern EncKeyStore g_EncKeys;
extern EncDeviceKeyState g_EncDeviceKey;
extern EncServerTrustState g_EncServerTrust;
extern BOOL g_EncServerPolicyEnabled;
extern std::wstring g_EncPolicyFile;
extern std::wstring g_EncServerUrl;
extern bool g_EncNoSweep;
extern std::wstring g_EncDeviceKeyDir;
extern bool g_EncOneShotConfirm;
extern ULONG g_EncOneShotTtlSeconds;

//
// Support.cpp
//

extern BOOL g_EncPortDebug;
extern BOOL g_EncDisableWatchdog;
extern BOOL g_EncDisableEventPoll;
extern BOOL g_EncDisableFileOpPoll;

//
// ControlBridge.cpp
//

extern std::wstring g_EncControlRequestFile;
extern std::wstring g_EncControlResponseFile;

//
// Events.cpp
//

extern std::wstring g_EncEventFile;
extern std::wstring g_EncEventSeqFile;
extern HANDLE g_EncEventThread;
extern volatile LONG g_EncEventStop;
extern ULONGLONG g_EncEventSequence;
extern ULONGLONG g_EncEventUploadedSequence;
extern std::wstring g_EncEventUploadSeqFile;
extern HANDLE g_EncEventUploadThread;
extern volatile LONG g_EncEventUploadStop;
extern ULONGLONG g_EncEventStreamId;

//
// FileOps.cpp
//

extern std::wstring g_EncFileOpFile;
extern std::wstring g_EncFileOpSeqFile;
extern HANDLE g_EncFileOpThread;
extern volatile LONG g_EncFileOpStop;
extern ULONGLONG g_EncFileOpSequence;
extern ULONGLONG g_EncFileOpStreamId;

//
// BoxStatus.cpp
//

extern std::wstring g_EncBoxStatusFile;
extern bool g_EncBoxHadActive;
extern EncSweepStats g_EncBoxStats;

//
// Sweep.cpp
//

extern CRITICAL_SECTION g_EncSweepLock;
extern bool g_EncSweepLockReady;

//
// PolicySync.cpp
//

extern HANDLE g_EncServerPolicyThread;
extern volatile LONG g_EncServerPolicyStop;
extern ULONGLONG g_EncPushedStamp;

//
// ServerSync.cpp
//

extern HANDLE g_EncPermissionsThread;
extern volatile LONG g_EncPermissionsStop;
extern HANDLE g_EncDeletionsThread;
extern volatile LONG g_EncDeletionsStop;
extern HANDLE g_EncLeaseThread;
extern volatile LONG g_EncLeaseStop;
extern int g_EncLeaseLastState;

//
// Delivery.cpp
//

extern BOOL g_EncDeliverEnabled;
extern std::wstring g_EncStagingDir;
extern HANDLE g_EncDeliveryThread;
extern volatile LONG g_EncDeliveryStop;
extern std::vector<std::wstring> g_EncDeliveredIds;

//
// Cross-module functions. A module that needs one of these includes this
// header; everything else stays static in its own .cpp.
//

//
// Support.cpp
//

//
// Server access requires https://; plain http is refused by the gateway.
//
bool
EncServerNetworkEnabled(
    VOID
    );

bool
EncLogOpen(
    _In_z_ PCWSTR Path
    );

void
EncLog(
    _In_z_ PCWSTR Format,
    ...
    );

VOID
EncInitDiagnostics(
    VOID
    );

std::wstring
EncHexKeyId(
    _In_reads_bytes_(ENC_PROTO_KEY_ID_BYTES) const unsigned char *KeyId
    );

std::wstring
EncProgramDataPath(
    _In_z_ PCWSTR Suffix
    );

std::string
EncUtf8(
    _In_ const std::wstring &Text
    );

void
EncJsonAppendString(
    _Inout_ std::string &Json,
    _In_ const std::wstring &Text
    );

std::wstring
EncControlUtf8ToWide(
    _In_ const std::string &Text
    );

bool
EncEnsureDirectory(
    _In_ const std::wstring &Path
    );

//
// SandboxPolicy.cpp: creates/repairs the overlay root and returns its NT
// device path (protocol v14 sandbox profiles). Fails when the directory cannot
// be created or ACLed, which makes the policy push fail closed.
//
bool
EncSandboxPrepareOverlayRoot(
    _Out_ std::wstring &DevicePath,
    _Out_ std::wstring &Error
    );

//
// SandboxPolicy.cpp: creates/repairs %ProgramData%\EncVault\work\views. The
// driver uses this root only when it exists; failure keeps legacy __@BFiles.
//
bool
EncWorkPrepareViewsRoot(
    _Out_ std::wstring &Error
    );

bool
EncScratchPrepareRoot(
    _Out_ std::wstring &Error
    );

bool
EncSandboxJanitorRun(
    _Out_ std::wstring &Error
    );

bool
EncScratchJanitorRun(
    _Out_ std::wstring &Error
    );

bool
EncWorkViewsDisableCleanup(
    _Out_ std::wstring &Error
    );

std::string
EncGatewayJsonEscape(
    _In_ const std::wstring &Text
    );

//
// DriverPort.cpp
//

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
    );

HANDLE
EncCtlPortSelect(
    VOID
    );

BOOL
WINAPI
EncConsoleHandler(
    _In_ DWORD CtrlType
    );

void
EncRun(
    VOID
    );

//
// ControlBridge.cpp
//

bool
EncControlTryCommand(
    _In_ const std::wstring &Command,
    _In_ const std::wstring &Argument,
    _Out_ std::wstring &Reply,
    _Out_opt_ bool *Answered = NULL
    );

bool
EncControlQueryActiveSandboxes(
    _Out_ std::vector<ULONGLONG> &Ids,
    _Out_ std::wstring &Error
    );

bool
EncControlStart(
    VOID
    );

void
EncControlStop(
    VOID
    );

bool
EncQueryFileState(
    _In_ const std::wstring &Path,
    _Out_opt_ bool *Encrypted = NULL
    );

bool
EncConvertFile(
    _In_ const std::wstring &Path
    );

//
// Events.cpp
//

void
EncEventLoadSequence(
    VOID
    );

void
EncEventSaveSequence(
    VOID
    );

DWORD
WINAPI
EncEventPoller(
    _In_ LPVOID Parameter
    );

void
EncEventLoadUploadedSequence(
    VOID
    );

void
EncEventSaveUploadedSequence(
    VOID
    );

DWORD
WINAPI
EncEventUploader(
    _In_ LPVOID Parameter
    );

//
// FileOps.cpp
//

void
EncFileOpLoadSequence(
    VOID
    );

void
EncFileOpSaveSequence(
    VOID
    );

DWORD
WINAPI
EncFileOpPoller(
    _In_ LPVOID Parameter
    );

//
// BoxStatus.cpp
//

void
EncBoxSetLocked(
    _In_ const wchar_t *State,
    _In_ const std::wstring &Message
    );

void
EncBoxBegin(
    _In_ int RootCount,
    _In_ bool Initial
    );

void
EncBoxFinish(
    VOID
    );

void
EncBoxProgress(
    VOID
    );

void
EncBoxFail(
    _In_ const std::wstring &Path,
    _In_ const wchar_t *Reason
    );

void
EncBoxSetCurrent(
    _In_ const std::wstring &Path
    );

void
EncBoxSetTotal(
    _In_ unsigned long long Total
    );

void
EncBoxInit(
    VOID
    );

void
EncBoxPolicyPending(
    _In_ int RootCount
    );

void
EncBoxClosed(
    VOID
    );

//
// Sweep.cpp
//

bool
EncSweepPrefix(
    _In_ const std::wstring &Text,
    _In_ const std::wstring &Prefix
    );

void
EncSweepSchedule(
    _In_ const std::vector<std::wstring> &Roots
    );

void
EncSweepStop(
    VOID
    );

//
// PolicySync.cpp
//

bool
EncPolicyStamp(
    _Out_ ULONGLONG &Stamp
    );

bool
EncGatewayVerifySignedEnvelope(
    _In_ const std::string &Body,
    _In_ bool AllowUnsigned,
    _Out_ std::string &Payload,
    _Out_ bool &Signed,
    _Out_ std::wstring &Error
    );

void
EncPushPolicy(
    _In_ HANDLE Port
    );

DWORD
WINAPI
EncServerPolicyWorker(
    _In_ LPVOID Parameter
    );

DWORD
WINAPI
EncPolicyWatcher(
    _In_ LPVOID Parameter
    );

//
// ServerSync.cpp
//

DWORD
WINAPI
EncLeaseWorker(
    _In_ LPVOID Parameter
    );

DWORD
WINAPI
EncServerPermissionsWorker(
    _In_ LPVOID Parameter
    );

DWORD
WINAPI
EncServerDeletionsWorker(
    _In_ LPVOID Parameter
    );

//
// Delivery.cpp
//

void
EncDeliveryLoadState(
    VOID
    );

//
// The staging file was created by this service (admin) under ProgramData; a
// rename into the box preserves that file's DACL, which usually lets normal
// users read but not write. Re-apply the target directory's DACL after ingest
// so the file behaves like any other file in C:\testbox.
//
void
EncApplyTargetDirectoryAcl(
    _In_ const std::wstring &TargetPath
    );

DWORD
WINAPI
EncDeliveryWorker(
    _In_ LPVOID Parameter
    );

//
// Export.cpp
//

std::wstring
EncExportOperator(
    VOID
    );

bool
EncExportFullPath(
    _In_ const std::wstring &Path,
    _Out_ std::wstring &FullPath
    );

bool
EncExportDosToDevicePath(
    _In_ const std::wstring &FullPath,
    _Out_ std::wstring &DevicePath
    );

bool
EncExportSha256Hex(
    _In_reads_bytes_(Length) const unsigned char *Data,
    _In_ ULONG Length,
    _Out_ std::wstring &Hex
    );

int
EncApproveExport(
    _In_ const std::wstring &Source,
    _In_ const std::wstring &Destination,
    _In_ const std::wstring &Reason
    );

int
EncDecryptExport(
    _In_ const std::wstring &Source,
    _In_ const std::wstring &Destination,
    _In_ const std::wstring &Reason,
    _In_ const std::wstring &Token
    );

//
// Audit.cpp
//

bool
EncVerifyAudit(
    _In_ const std::wstring &Path
    );

bool
EncExportAudit(
    _In_ const std::wstring &Source,
    _In_ const std::wstring &Destination,
    _In_ const std::wstring &PlainSha256,
    _In_ const std::wstring &Reason,
    _In_ const std::wstring &Result,
    _In_ const std::wstring &Error,
    _In_opt_ const std::wstring *Token = NULL
    );

//
// DeviceEnroll.cpp
//

int
EncEnrollDevice(
    _In_ const std::wstring &Code
    );
