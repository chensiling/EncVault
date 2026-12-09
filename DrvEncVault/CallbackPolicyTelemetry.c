/*++

Module Name:

    CallbackPolicyTelemetry.c

Abstract:

    B21 export guard plus the B22 file-operation telemetry (dedupe table,
    JSON event records).

    Part of the Callbacks.c split (2026-11-01): one IRP family or one coherent
    piece of the data path per file. Cross-file helpers are declared in
    CallbacksPrivate.h; the public entry points of the original translation
    unit are unchanged and still declared in Driver.h / Service.h.

Environment:

    Kernel mode (file system minifilter)

--*/

#include "Driver.h"
#include "CallbacksPrivate.h"
//
// B21 write-protection export guard.
//
// A process that has a write-protected in-box file open for reading can
// otherwise "Save As" the plaintext it already holds to any other location.
// The guard is per process, not tied to the source handle: Notepad closes its
// read handle before showing the Save As dialog. An entry survives the handle
// and expires after a bounded idle window, so the write attempt that follows
// is still denied.
//
#define ENC_EXPORT_GUARD_MAX 128
#define ENC_EXPORT_GUARD_TTL_100NS (10ULL * 60ULL * 10000000ULL)

typedef struct _ENC_EXPORT_GUARD_ENTRY {
    ULONGLONG ProcessStartKey;
    ULONGLONG LastProtectedReadTick;
} ENC_EXPORT_GUARD_ENTRY;

static
KSPIN_LOCK g_EncExportGuardLock;
static ENC_EXPORT_GUARD_ENTRY g_EncExportGuards[ENC_EXPORT_GUARD_MAX];
static ULONG g_EncExportGuardCount;

//
// Local helpers defined in this file.
//

static
VOID
EncExportGuardAdd(
    VOID
    );
static
BOOLEAN
EncFileOpDedupe(
    _In_ ULONG Operation,
    _In_opt_ PVOID FileObject
    );
static
ULONG
EncResolveFileOpEncryption(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING Path,
    _In_ ULONG Encryption
    );
static
ULONG
EncSetInfoOperation(
    _In_ ULONG InformationClass
    );

VOID
EncExportGuardInitialize(
    VOID
    )
{
    KeInitializeSpinLock(&g_EncExportGuardLock);
    g_EncExportGuardCount = 0;
    RtlZeroMemory(g_EncExportGuards, sizeof(g_EncExportGuards));
}


VOID
EncExportGuardReset(
    VOID
    )
{
    KIRQL oldIrql;

    KeAcquireSpinLock(&g_EncExportGuardLock, &oldIrql);
    g_EncExportGuardCount = 0;
    RtlZeroMemory(g_EncExportGuards, sizeof(g_EncExportGuards));
    KeReleaseSpinLock(&g_EncExportGuardLock, oldIrql);
}


BOOLEAN
EncExportGuardProcessHasProtectedRead(
    VOID
    )
{
    ULONGLONG processKey = PsGetProcessStartKey(PsGetCurrentProcess());
    ULONGLONG now = KeQueryInterruptTime();
    KIRQL oldIrql;
    BOOLEAN found = FALSE;
    ULONG index;

    KeAcquireSpinLock(&g_EncExportGuardLock, &oldIrql);

    for (index = 0; index < g_EncExportGuardCount; index++) {
        if (g_EncExportGuards[index].ProcessStartKey == processKey) {
            if (now - g_EncExportGuards[index].LastProtectedReadTick <=
                ENC_EXPORT_GUARD_TTL_100NS) {
                found = TRUE;
            }
            break;
        }
    }

    KeReleaseSpinLock(&g_EncExportGuardLock, oldIrql);
    return found;
}


static
VOID
EncExportGuardAdd(
    VOID
    )
{
    ULONGLONG processKey = PsGetProcessStartKey(PsGetCurrentProcess());
    ULONGLONG now = KeQueryInterruptTime();
    KIRQL oldIrql;
    ULONG index;

    KeAcquireSpinLock(&g_EncExportGuardLock, &oldIrql);

    for (index = 0; index < g_EncExportGuardCount; index++) {
        if (g_EncExportGuards[index].ProcessStartKey == processKey) {
            g_EncExportGuards[index].LastProtectedReadTick = now;
            KeReleaseSpinLock(&g_EncExportGuardLock, oldIrql);
            return;
        }
    }

    if (g_EncExportGuardCount < ENC_EXPORT_GUARD_MAX) {
        g_EncExportGuards[g_EncExportGuardCount].ProcessStartKey = processKey;
        g_EncExportGuards[g_EncExportGuardCount].LastProtectedReadTick = now;
        g_EncExportGuardCount++;
    }

    KeReleaseSpinLock(&g_EncExportGuardLock, oldIrql);
}


VOID
EncExportGuardClassify(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _Out_ PBOOLEAN OutOfBox,
    _Out_ PBOOLEAN Scratch,
    _Out_ PBOOLEAN Sandbox,
    _Out_ PBOOLEAN Shadow
    )
/*++

Routine Description:

    The B21 verdict's exemptions in one name query: is the write target
    outside every policy root, and is it one of the paths this driver itself
    routes around B21 (WPS's AppData/Temp cache, the scratch save-temp area,
    the sandbox overlay)? The create-side guard already exempts the first two;
    the write-side guard did not, so WPS's cache writes were denied after it
    had read an in-box document (VM 2026-11-20: 349
    write:protected-read-export denials on
    AppData\Roaming\kingsoft\office6\cache\*.keys/.values, WPS then hung).
    The overlay is the third: a sandboxed application's write there is the
    sandbox's own copy, not an export of the document.

--*/
{
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;

    *OutOfBox = TRUE;
    *Scratch = FALSE;
    *Sandbox = FALSE;
    *Shadow = FALSE;

    if (NT_SUCCESS(FltGetFileNameInformation(
                       Data,
                       FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
                       &nameInfo)) &&
        nameInfo != NULL) {

        *OutOfBox = !EncPolicyPathIsInBox(&nameInfo->Name);
        *Scratch = EncScratchIsPath(&nameInfo->Name);
        *Sandbox = EncSandboxIsInternalPath(&nameInfo->Name);
        *Shadow = EncViewIsShadowPath(&nameInfo->Name);
    }

    ENC_RELEASE_NAME_INFO(nameInfo);
}


VOID
EncExportGuardMaybeAdd(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PENC_STREAM_CONTEXT Context
    )
{
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    PCUNICODE_STRING path = NULL;

    UNREFERENCED_PARAMETER(FltObjects);

    if (Data->RequestorMode != UserMode ||
        !EncPolicyIsActive() ||
        EncPolicyIsCallerManagementImage() ||
        !EncCreateWantsReadData(Data)) {

        return;
    }

    if (Context != NULL && EncContextOriginalPath(Context)->Length > 0) {
        path = EncContextOriginalPath(Context);
    } else if (NT_SUCCESS(FltGetFileNameInformation(
                              Data,
                              FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
                              &nameInfo)) &&
               nameInfo != NULL) {
        path = &nameInfo->Name;
    }

    if (path != NULL &&
        EncPolicyPathIsInBox(path) &&
        EncPolicyIsCallerTrusted()) {

        EncExportGuardAdd();
    }

    ENC_RELEASE_NAME_INFO(nameInfo);
}


//
// B22-2c: dashboard file-operation telemetry. This is intentionally a small
// recent-handle dedupe table (no allocation, best-effort under race): the page
// wants "which process touched which box file", not one row per read IRP.
//
#define ENC_FILE_OP_ENCRYPTION_UNSET 0xFFFFFFFFu
#define ENC_FILE_OP_DEDUPE_SLOTS 64
#define ENC_FILE_OP_DEDUPE_MS 2000


typedef struct _ENC_FILE_OP_DEDUPE_SLOT {
    volatile LONG Pid;
    PVOID FileObject;
    volatile LONG Operation;
    volatile LONG TickMs;
} ENC_FILE_OP_DEDUPE_SLOT;

static ENC_FILE_OP_DEDUPE_SLOT g_EncFileOpDedupe[ENC_FILE_OP_DEDUPE_SLOTS];

static
BOOLEAN
EncFileOpDedupe(
    _In_ ULONG Operation,
    _In_opt_ PVOID FileObject
    )
{
    ULONG pid = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
    ULONG tick = (ULONG)(KeQueryInterruptTime() / 10000);
    ULONG slot = (pid ^ (ULONG)(ULONG_PTR)FileObject ^ Operation) %
                 ENC_FILE_OP_DEDUPE_SLOTS;
    ENC_FILE_OP_DEDUPE_SLOT *entry = &g_EncFileOpDedupe[slot];

    if (entry->Pid == (LONG)pid &&
        entry->FileObject == FileObject &&
        entry->Operation == (LONG)Operation &&
        (ULONG)(tick - (ULONG)entry->TickMs) < ENC_FILE_OP_DEDUPE_MS) {
        return FALSE;
    }

    entry->Pid = (LONG)pid;
    entry->FileObject = FileObject;
    entry->Operation = (LONG)Operation;
    entry->TickMs = (LONG)tick;
    return TRUE;
}


static
ULONG
EncResolveFileOpEncryption(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING Path,
    _In_ ULONG Encryption
    )
{
    ULONG fileState = ENC_FILE_STATE_MISSING;
    ULONG physicalSize = 0;
    ULONG plainSize = 0;

    if (Encryption != ENC_FILE_OP_ENCRYPTION_UNSET) {
        return Encryption;
    }

    if (KeGetCurrentIrql() != PASSIVE_LEVEL ||
        IoGetTopLevelIrp() != NULL) {
        return ENC_FILE_OP_PLAINTEXT;
    }

    if (NT_SUCCESS(EncQueryFileStateByPath(Instance,
                                           Path,
                                           &fileState,
                                           &physicalSize,
                                           &plainSize)) &&
        fileState == ENC_FILE_STATE_ENCRYPTED) {
        return ENC_FILE_OP_ENCRYPTED;
    }

    return ENC_FILE_OP_PLAINTEXT;
}


VOID
EncRecordFileOp(
    _In_ ULONG Operation,
    _In_ ULONG Result,
    _In_ ULONG Encryption,
    _In_ NTSTATUS Status,
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PCUNICODE_STRING PathOverride,
    _In_opt_ PCUNICODE_STRING PreviousPath,
    _In_ BOOLEAN Dedupe
    )
{
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;

    if (Data->RequestorMode != UserMode ||
        !EncPolicyIsActive() ||
        EncPolicyIsCallerManagementImage() ||
        FlagOn(Data->Iopb->IrpFlags, IRP_PAGING_IO)) {
        return;
    }

    if (Dedupe && !EncFileOpDedupe(Operation, FltObjects->FileObject)) {
        return;
    }

    if (PathOverride != NULL && PathOverride->Buffer != NULL &&
        PathOverride->Length != 0) {

        if (EncPolicyPathIsInBox(PathOverride) &&
            !EncViewIsShadowPath(PathOverride)) {
            EncServiceRecordFileOp(Operation,
                                   Result,
                                   EncResolveFileOpEncryption(FltObjects->Instance, PathOverride, Encryption),
                                   Status,
                                   PathOverride,
                                   PreviousPath);
        }

        return;
    }

    if (!NT_SUCCESS(FltGetFileNameInformation(
            Data,
            FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
            &nameInfo)) ||
        nameInfo == NULL) {
        return;
    }

    if (EncPolicyPathIsInBox(&nameInfo->Name) &&
        !EncViewIsShadowPath(&nameInfo->Name)) {
        EncServiceRecordFileOp(Operation,
                               Result,
                                   EncResolveFileOpEncryption(FltObjects->Instance, &nameInfo->Name, Encryption),
                               Status,
                               &nameInfo->Name,
                               PreviousPath);
    }

    ENC_RELEASE_NAME_INFO(nameInfo);
}


static
ULONG
EncSetInfoOperation(
    _In_ ULONG InformationClass
    )
{
    switch (InformationClass) {
    case FileRenameInformation:
    case FileRenameInformationEx:
    case FileRenameInformationBypassAccessCheck:
    case FileRenameInformationExBypassAccessCheck:
        return ENC_FILE_OP_RENAME;
    case FileDispositionInformation:
    case FileDispositionInformationEx:
        return ENC_FILE_OP_DELETE;
    default:
        return 0;
    }
}


VOID
EncRecordSetInfoFileOp(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ ULONG Result
    )
{
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    PFLT_FILE_NAME_INFORMATION destInfo = NULL;
    PENC_STREAM_CONTEXT context = NULL;
    ULONG operation;
    ULONG encryption = ENC_FILE_OP_PLAINTEXT;
    BOOLEAN sourceInBox;
    BOOLEAN destInBox = FALSE;
    BOOLEAN renameOperation;

    if (Data->RequestorMode != UserMode ||
        !EncPolicyIsActive() ||
        EncPolicyIsCallerManagementImage()) {
        return;
    }

    operation = EncSetInfoOperation(
        Data->Iopb->Parameters.SetFileInformation.FileInformationClass);

    if (operation == 0) {
        return;
    }

    renameOperation = (operation == ENC_FILE_OP_RENAME);

    if (!NT_SUCCESS(FltGetFileNameInformation(
            Data,
            FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
            &nameInfo)) ||
        nameInfo == NULL) {
        return;
    }

    if (renameOperation) {
        (void)EncGetRenameDestinationInfo(Data, FltObjects, &destInfo);
        if (destInfo != NULL) {
            destInBox = EncPolicyPathIsInBox(&destInfo->Name);
        }
    }

    sourceInBox = EncPolicyPathIsInBox(&nameInfo->Name);

    //
    // B22-2c follow-up (VM 2026-11-01): Explorer renames/deletes are
    // metadata-only handles without a stream context, so the context flag
    // alone reported an encrypted file as plaintext. Probe the header at
    // PASSIVE when there is no context; the query opens the file with the
    // driver's own handle, so it is not on a hot data path.
    //
    if (NT_SUCCESS(FltGetStreamContext(FltObjects->Instance,
                                       FltObjects->FileObject,
                                       &context)) &&
        context != NULL) {

        encryption = context->IsEncrypted ? ENC_FILE_OP_ENCRYPTED
                                          : ENC_FILE_OP_PLAINTEXT;
        FltReleaseContext(context);
    } else if (KeGetCurrentIrql() == PASSIVE_LEVEL &&
               IoGetTopLevelIrp() == NULL) {

        ULONG fileState = ENC_FILE_STATE_MISSING;
        ULONG physicalSize = 0;
        ULONG plainSize = 0;

        if (NT_SUCCESS(EncQueryFileStateByPath(FltObjects->Instance,
                                               &nameInfo->Name,
                                               &fileState,
                                               &physicalSize,
                                               &plainSize)) &&
            fileState == ENC_FILE_STATE_ENCRYPTED) {
            encryption = ENC_FILE_OP_ENCRYPTED;
        }
    }

    if (renameOperation) {

        if (destInfo != NULL) {

            if (sourceInBox && !destInBox) {
                operation = ENC_FILE_OP_MOVE_OUT;
            } else if (!sourceInBox && destInBox) {
                operation = ENC_FILE_OP_MOVE_IN;
            }

            if (!sourceInBox && !destInBox) {
                ENC_RELEASE_NAME_INFO(destInfo);
                ENC_RELEASE_NAME_INFO(nameInfo);
                return;
            }

            EncServiceRecordFileOp(operation,
                                   Result,
                                   encryption,
                                   Result == ENC_FILE_OP_ALLOW
                                       ? STATUS_SUCCESS
                                       : STATUS_ACCESS_DENIED,
                                   &destInfo->Name,
                                   &nameInfo->Name);
            ENC_RELEASE_NAME_INFO(destInfo);
            ENC_RELEASE_NAME_INFO(nameInfo);
            return;
        }

        if (!sourceInBox) {
            ENC_RELEASE_NAME_INFO(nameInfo);
            return;
        }
    } else if (!sourceInBox) {
        ENC_RELEASE_NAME_INFO(nameInfo);
        return;
    }

    EncServiceRecordFileOp(operation,
                           Result,
                           encryption,
                           Result == ENC_FILE_OP_ALLOW
                               ? STATUS_SUCCESS
                               : STATUS_ACCESS_DENIED,
                           &nameInfo->Name,
                           NULL);

    ENC_RELEASE_NAME_INFO(nameInfo);
}
