/*++

Module Name:

    CallbackSetInfo.c

Abstract:

    IRP_MJ_SET_INFORMATION pre-operation: size translation, cross-box rename
    purge, and the destination-shadow guard.

    Part of the Callbacks.c split (2026-11-01): one IRP family or one coherent
    piece of the data path per file. Cross-file helpers are declared in
    CallbacksPrivate.h; the public entry points of the original translation
    unit are unchanged and still declared in Driver.h / Service.h.

Environment:

    Kernel mode (file system minifilter)

--*/

#include "Driver.h"
#include "CallbacksPrivate.h"
#include "EncFileOps.h"
#include "FilePermissions.h"
//
// Local helpers defined in this file.
//

static
FLT_PREOP_CALLBACK_STATUS
EncCheckRenameOutOfBox(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PENC_STREAM_CONTEXT Context
    );
static
FLT_PREOP_CALLBACK_STATUS
EncCheckDestinationShadow(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects
    );


//
// Recycle-bin namespace detection. Explorer's "delete" is a rename into
// <volume>\$Recycle.Bin\<sid>\$R..., and the shell's "restore" is the rename
// back into the box. Both must be governed by the file's DELETE permission,
// not by RENAME: a UI that grants "read + write + delete" has no rename bit.
//
static
BOOLEAN
EncNameIsRecycleBinName(
    _In_ PCUNICODE_STRING Name
    )
{
    static const WCHAR needle[] = L"\\$Recycle.Bin\\";
    const USHORT needleChars = (USHORT)(RTL_NUMBER_OF(needle) - 1);
    USHORT chars;
    USHORT i;
    USHORT j;

    if (Name == NULL || Name->Buffer == NULL || Name->Length == 0) {
        return FALSE;
    }

    chars = (USHORT)(Name->Length / sizeof(WCHAR));

    if (chars < needleChars) {
        return FALSE;
    }

    for (i = 0; i + needleChars <= chars; i++) {
        for (j = 0; j < needleChars; j++) {
            WCHAR a = Name->Buffer[i + j];
            WCHAR b = needle[j];

            if (a >= L'a' && a <= L'z') {
                a = (WCHAR)(a - (L'a' - L'A'));
            }

            if (b >= L'a' && b <= L'z') {
                b = (WCHAR)(b - (L'a' - L'A'));
            }

            if (a != b) {
                break;
            }
        }

        if (j == needleChars) {
            return TRUE;
        }
    }

    return FALSE;
}

static
BOOLEAN
EncSetInfoIsRecycleMove(
    _In_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects
    )
{
    PFLT_FILE_NAME_INFORMATION info = NULL;
    BOOLEAN recycle = FALSE;

    if (NT_SUCCESS(FltGetFileNameInformation(Data,
                                             FLT_FILE_NAME_NORMALIZED |
                                                 FLT_FILE_NAME_QUERY_DEFAULT,
                                             &info)) &&
        info != NULL) {

        recycle = EncNameIsRecycleBinName(&info->Name);
        ENC_RELEASE_NAME_INFO(info);

        if (recycle) {
            return TRUE;
        }
    }

    if (NT_SUCCESS(EncGetRenameDestinationInfo(Data, FltObjects, &info)) &&
        info != NULL) {

        recycle = EncNameIsRecycleBinName(&info->Name);
        ENC_RELEASE_NAME_INFO(info);
    }

    return recycle;
}


//
// The fail-closed half of a move out of the box.
//
// The rename post-op purges the stream cache after the file has already
// moved; a purge that cannot run there (the file still has a mapped view -
// CcPurgeCacheSection does not purge mapped files) can only be logged, and
// the stale plaintext pages/mapping keep serving the old verdict. The
// pre-operation callback is the last place where refusing the move is still
// possible, so the check and the purge happen here: if the destination is
// outside the box and the cache cannot be flushed and purged, the rename is
// denied and the file stays where it was.
//
// Returns FLT_PREOP_SUCCESS_WITH_CALLBACK when the rename may proceed (not a
// move-out, or purged successfully) and FLT_PREOP_COMPLETE with IoStatus set
// when it is refused. The caller owns the context reference in both cases.
//
static
FLT_PREOP_CALLBACK_STATUS
EncCheckRenameOutOfBox(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PENC_STREAM_CONTEXT Context
    )
{
    NTSTATUS status;
    PFLT_FILE_NAME_INFORMATION destInfo = NULL;
    HANDLE rootDirectory = NULL;
    PWSTR fileName = NULL;
    ULONG fileNameLength = 0;
    ULONG infoLength;
    ULONG nameOffset;
    BOOLEAN parsed = FALSE;

    infoLength = Data->Iopb->Parameters.SetFileInformation.Length;
    nameOffset = FIELD_OFFSET(FILE_RENAME_INFORMATION, FileName);

    //
    // FileRenameInformationEx puts a ULONG Flags between FileNameLength and
    // FileName; parsing it with the classic offset reads the name four bytes
    // early (the destination then looked like an in-box path and a cross-box
    // directory rename was allowed). Use the class-aware offset for both
    // destination lookups and the destination-shadow check.
    //
    if (Data->Iopb->Parameters.SetFileInformation.FileInformationClass ==
            FileRenameInformationEx ||
        Data->Iopb->Parameters.SetFileInformation.FileInformationClass ==
            FileRenameInformationExBypassAccessCheck) {
        nameOffset += sizeof(ULONG);
    }

    if (Data->Iopb->Parameters.SetFileInformation.InfoBuffer == NULL ||
        infoLength < nameOffset) {
        ENC_TRACE_WARNING("rename-out:no-buffer", STATUS_INVALID_PARAMETER);
        return FLT_PREOP_SUCCESS_WITH_CALLBACK;
    }

    if (FlagOn(Data->Flags, FLTFL_CALLBACK_DATA_SYSTEM_BUFFER) ||
        Data->RequestorMode != UserMode) {
        PFILE_RENAME_INFORMATION info =
            (PFILE_RENAME_INFORMATION)Data->Iopb->Parameters.SetFileInformation.InfoBuffer;

        rootDirectory = info->RootDirectory;
        fileName = (PWSTR)((PUCHAR)info + nameOffset);
        fileNameLength = info->FileNameLength;
        parsed = fileNameLength <= infoLength - nameOffset;
    } else {
        //
        // A user buffer is probed for exactly the bytes this decision reads;
        // the application is blocked inside the set-information call, so the
        // pages stay valid for the duration (same rule as the read path).
        //
        try {
            PFILE_RENAME_INFORMATION info =
                (PFILE_RENAME_INFORMATION)Data->Iopb->Parameters.SetFileInformation.InfoBuffer;

            ProbeForRead(info, nameOffset, sizeof(UCHAR));

            rootDirectory = info->RootDirectory;
            fileName = (PWSTR)((PUCHAR)info + nameOffset);
            fileNameLength = info->FileNameLength;
            parsed = fileNameLength <= infoLength - nameOffset;

            if (parsed && fileNameLength > 0) {
                ProbeForRead(fileName, fileNameLength, sizeof(UCHAR));
            }
        } except (EXCEPTION_EXECUTE_HANDLER) {
            parsed = FALSE;
        }
    }

    TraceLoggingWrite(g_hEncVaultTraceProvider,
                      "EncRenameRaw",
                      TraceLoggingLevel(TRACE_LEVEL_INFORMATION),
                      TraceLoggingUInt32(infoLength, "InfoLength"),
                      TraceLoggingUInt32(fileNameLength, "NameLength"),
                      TraceLoggingUInt64((ULONG64)(ULONG_PTR)rootDirectory,
                                         "RootDirectory"),
                      TraceLoggingUInt32((ULONG)parsed, "Parsed"));

    if (!parsed) {
        //
        // A malformed rename: the file system will reject it. Let the post-op
        // do its best-effort refresh.
        //
        ENC_TRACE_WARNING("rename-out:bad-buffer", STATUS_INVALID_PARAMETER);
        return FLT_PREOP_SUCCESS_WITH_CALLBACK;
    }

    //
    // Above APC_LEVEL the destination name cannot be queried. This shape is
    // rare; the post-op still refreshes the verdict (and cannot purge).
    //
    if (KeGetCurrentIrql() > APC_LEVEL) {
        ENC_TRACE_WARNING("rename-out:prepurge-irql", STATUS_INVALID_DEVICE_STATE);
        return FLT_PREOP_SUCCESS_WITH_CALLBACK;
    }

    status = FltGetDestinationFileNameInformation(
                 FltObjects->Instance,
                 FltObjects->FileObject,
                 rootDirectory,
                 fileName,
                 fileNameLength,
                 FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
                 &destInfo);

    if (!NT_SUCCESS(status) || destInfo == NULL) {
        //
        // The destination could not be resolved; the file system still has
        // the final say on the rename itself. Leave the verdict to the
        // post-op rather than denying a rename we cannot classify.
        //
        ENC_TRACE_WARNING("rename-out:destination-name", status);
        return FLT_PREOP_SUCCESS_WITH_CALLBACK;
    }

    //
    // The verdict breadcrumb: renames are rare, and this event is the only
    // way to tell "the destination really is inside the box" apart from
    // "the pre-op never classified this request".
    //
    {
        BOOLEAN inBoxNow = EncPolicyPathIsInBox(&destInfo->Name);

        TraceLoggingWrite(g_hEncVaultTraceProvider,
                          "EncRenameCheck",
                          TraceLoggingLevel(TRACE_LEVEL_INFORMATION),
                          TraceLoggingCountedWideString(
                              destInfo->Name.Buffer,
                              (unsigned)(destInfo->Name.Length / sizeof(WCHAR)),
                              "Destination"),
                          TraceLoggingUInt32((ULONG)inBoxNow, "InBox"),
                          TraceLoggingUInt32(KeGetCurrentIrql(), "Irql"));

        if (inBoxNow) {
            ENC_RELEASE_NAME_INFO(destInfo);
            return FLT_PREOP_SUCCESS_WITH_CALLBACK;
        }
    }

    //
    // The destination is outside the box. The verdict must not change while
    // the cache can still hold plaintext, and a purge that cannot run is a
    // denial - not a log line.
    //
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        ENC_RELEASE_NAME_INFO(destInfo);
        ENC_TRACE_WARNING("rename-out:prepurge-irql", STATUS_ACCESS_DENIED);
        EncCompleteRequest(Data, STATUS_ACCESS_DENIED, 0);
        return FLT_PREOP_COMPLETE;
    }

    status = EncPagingPurgeStreamCache(FltObjects->Instance,
                                       FltObjects->FileObject,
                                       Context);

    ENC_RELEASE_NAME_INFO(destInfo);

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_WARNING("rename-out:prepurge", status);
        EncCompleteRequest(Data, STATUS_ACCESS_DENIED, 0);
        return FLT_PREOP_COMPLETE;
    }

    ENC_DBG_LVL(DPFLTR_TRACE_LEVEL,
                "rename-out: pre-op flush+purge succeeded\n");

    return FLT_PREOP_SUCCESS_WITH_CALLBACK;
}


//
// The private B-image namespace is reserved: no application rename or hard
// link may target it. Without this check a process could move its own file
// over `<root>\__@BFiles\<FileId>\...`, replacing the shadow the driver
// maintains (shadow DoS, and - because the "current shadow" test is
// metadata-only by design - planting attacker-chosen ciphertext blocks that
// the trusted view would then decrypt). The destination is resolved exactly
// like the move-out check does it, and any destination inside the shadow
// namespace is denied, trusted or not.
//
// The check runs in the pre-op before the source stream context is looked up:
// a rename of a *directory* or of a plaintext file (no context) must be
// refused as well. Only the classic link class is covered by
// FltGetDestinationFileNameInformation; the Ex link variant keeps the
// pre-multi-image behavior until the phase-3 namespace lock-down.
//
// Returns FLT_PREOP_COMPLETE with IoStatus set when the rename/link is
// refused, FLT_PREOP_SUCCESS_WITH_CALLBACK otherwise.
//
static
FLT_PREOP_CALLBACK_STATUS
EncCheckDestinationShadow(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects
    )
{
    NTSTATUS status;
    PFLT_FILE_NAME_INFORMATION destInfo = NULL;
    HANDLE rootDirectory = NULL;
    PWSTR fileName = NULL;
    ULONG fileNameLength = 0;
    ULONG infoLength;
    ULONG nameOffset;
    BOOLEAN parsed = FALSE;
    BOOLEAN inShadow = FALSE;

    infoLength = Data->Iopb->Parameters.SetFileInformation.Length;
    nameOffset = FIELD_OFFSET(FILE_RENAME_INFORMATION, FileName);

    //
    // FileRenameInformationEx puts a ULONG Flags between FileNameLength and
    // FileName; parsing it with the classic offset reads the name four bytes
    // early (the destination then looked like an in-box path and a cross-box
    // directory rename was allowed). Use the class-aware offset for both
    // destination lookups and the destination-shadow check.
    //
    if (Data->Iopb->Parameters.SetFileInformation.FileInformationClass ==
            FileRenameInformationEx ||
        Data->Iopb->Parameters.SetFileInformation.FileInformationClass ==
            FileRenameInformationExBypassAccessCheck) {
        nameOffset += sizeof(ULONG);
    }

    if (infoLength < nameOffset ||
        Data->Iopb->Parameters.SetFileInformation.InfoBuffer == NULL) {
        return FLT_PREOP_SUCCESS_WITH_CALLBACK;
    }

    if (FlagOn(Data->Flags, FLTFL_CALLBACK_DATA_SYSTEM_BUFFER) ||
        Data->RequestorMode != UserMode) {
        PFILE_RENAME_INFORMATION info =
            (PFILE_RENAME_INFORMATION)Data->Iopb->Parameters.SetFileInformation.InfoBuffer;

        rootDirectory = info->RootDirectory;
        fileName = (PWSTR)((PUCHAR)info + nameOffset);
        fileNameLength = info->FileNameLength;
        parsed = fileNameLength <= infoLength - nameOffset;
    } else {
        try {
            PFILE_RENAME_INFORMATION info =
                (PFILE_RENAME_INFORMATION)Data->Iopb->Parameters.SetFileInformation.InfoBuffer;

            ProbeForRead(info, nameOffset, sizeof(UCHAR));

            rootDirectory = info->RootDirectory;
            fileName = (PWSTR)((PUCHAR)info + nameOffset);
            fileNameLength = info->FileNameLength;
            parsed = fileNameLength <= infoLength - nameOffset;

            if (parsed && fileNameLength > 0) {
                ProbeForRead(fileName, fileNameLength, sizeof(UCHAR));
            }
        } except (EXCEPTION_EXECUTE_HANDLER) {
            parsed = FALSE;
        }
    }

    if (!parsed) {
        //
        // A malformed request: the file system will reject it.
        //
        return FLT_PREOP_SUCCESS_WITH_CALLBACK;
    }

    //
    // The destination name cannot be queried above APC_LEVEL. This shape is
    // rare; the driver cannot prove the destination safe, but the file system
    // still validates the structure.
    //
    if (KeGetCurrentIrql() > APC_LEVEL) {
        return FLT_PREOP_SUCCESS_WITH_CALLBACK;
    }

    status = FltGetDestinationFileNameInformation(
                 FltObjects->Instance,
                 FltObjects->FileObject,
                 rootDirectory,
                 fileName,
                 fileNameLength,
                 FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
                 &destInfo);

    if (!NT_SUCCESS(status) || destInfo == NULL) {
        return FLT_PREOP_SUCCESS_WITH_CALLBACK;
    }

    if (EncViewIsShadowPath(&destInfo->Name)) {
        inShadow = TRUE;

        TraceLoggingWrite(g_hEncVaultTraceProvider,
                          "EncRenameShadowDeny",
                          TraceLoggingLevel(TRACE_LEVEL_INFORMATION),
                          TraceLoggingCountedWideString(
                              destInfo->Name.Buffer,
                              (unsigned)(destInfo->Name.Length / sizeof(WCHAR)),
                              "Destination"));
    }

    ENC_RELEASE_NAME_INFO(destInfo);

    if (inShadow) {
        ENC_TRACE_WARNING("set-info:shadow-destination", STATUS_ACCESS_DENIED);
        EncCompleteRequest(Data, STATUS_ACCESS_DENIED, 0);
        return FLT_PREOP_COMPLETE;
    }

    return FLT_PREOP_SUCCESS_WITH_CALLBACK;
}


//
// EncPreSetInformation's gate groups, extracted so the 631-line pre-op reads as
// the ordered decision list it is (2026-11-02 function split). Behaviour, trace
// strings/events and the context-release rule are unchanged.
//

typedef enum _ENC_SETINFO_DECISION {
    EncSetInfoContinue = 0,
    EncSetInfoPassThrough,
    EncSetInfoWithCallback,
    EncSetInfoDeny
} ENC_SETINFO_DECISION;


//
// Box creation is closed: a user-mode rename/link whose source is outside the
// box and whose destination is inside it would pull an ordinary file into the
// box. Server ingest is kernel-side and does not reach this user-mode branch;
// renames/moves entirely inside the box remain allowed.
//
static
FLT_PREOP_CALLBACK_STATUS
EncCheckRenameIntoBox(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects
    )
{
    NTSTATUS status;
    PFLT_FILE_NAME_INFORMATION sourceInfo = NULL;
    PFLT_FILE_NAME_INFORMATION destInfo = NULL;
    HANDLE rootDirectory = NULL;
    PWSTR fileName = NULL;
    ULONG fileNameLength = 0;
    ULONG infoLength;
    ULONG nameOffset;
    BOOLEAN parsed = FALSE;

    infoLength = Data->Iopb->Parameters.SetFileInformation.Length;
    nameOffset = FIELD_OFFSET(FILE_RENAME_INFORMATION, FileName);

    if (Data->Iopb->Parameters.SetFileInformation.FileInformationClass ==
            FileRenameInformationEx ||
        Data->Iopb->Parameters.SetFileInformation.FileInformationClass ==
            FileRenameInformationExBypassAccessCheck) {
        nameOffset += sizeof(ULONG);
    }

    if (infoLength < nameOffset ||
        Data->Iopb->Parameters.SetFileInformation.InfoBuffer == NULL) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    if (FlagOn(Data->Flags, FLTFL_CALLBACK_DATA_SYSTEM_BUFFER) ||
        Data->RequestorMode != UserMode) {
        PFILE_RENAME_INFORMATION info =
            (PFILE_RENAME_INFORMATION)Data->Iopb->Parameters.SetFileInformation.InfoBuffer;

        rootDirectory = info->RootDirectory;
        fileName = (PWSTR)((PUCHAR)info + nameOffset);
        fileNameLength = info->FileNameLength;
        parsed = fileNameLength <= infoLength - nameOffset;
    } else {
        try {
            PFILE_RENAME_INFORMATION info =
                (PFILE_RENAME_INFORMATION)Data->Iopb->Parameters.SetFileInformation.InfoBuffer;

            ProbeForRead(info, nameOffset, sizeof(UCHAR));

            rootDirectory = info->RootDirectory;
            fileName = (PWSTR)((PUCHAR)info + nameOffset);
            fileNameLength = info->FileNameLength;
            parsed = fileNameLength <= infoLength - nameOffset;

            if (parsed && fileNameLength > 0) {
                ProbeForRead(fileName, fileNameLength, sizeof(UCHAR));
            }
        } except (EXCEPTION_EXECUTE_HANDLER) {
            parsed = FALSE;
        }
    }

    if (!parsed) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    status = FltGetFileNameInformation(Data,
                                       FLT_FILE_NAME_NORMALIZED |
                                           FLT_FILE_NAME_QUERY_DEFAULT,
                                       &sourceInfo);

    if (!NT_SUCCESS(status) || sourceInfo == NULL) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    //
    // Source already inside the box: this is an ordinary in-box rename.
    //
    if (EncPolicyPathIsInBox(&sourceInfo->Name)) {
        ENC_RELEASE_NAME_INFO(sourceInfo);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    //
    // A managed file restored from the recycle bin keeps its NTFS file id, so
    // its permission entry still answers. Restoring is a delete undo, not the
    // creation of a new in-box file; the ordinary "box creation is closed"
    // rule would refuse it. A recycled file without a permission entry (a
    // foreign file dropped into $Recycle.Bin) stays refused.
    //
    if (EncNameIsRecycleBinName(&sourceInfo->Name)) {
        ULONGLONG sourceFileId = 0;
        ULONG sourceMask = 0;
        BOOLEAN managed =
            NT_SUCCESS(EncFileQueryFileId(FltObjects->Instance,
                                          FltObjects->FileObject,
                                          &sourceFileId)) &&
            sourceFileId != 0 &&
            EncFilePermissionQuery(sourceFileId, NULL, &sourceMask);

        if (!managed) {
            managed =
                NT_SUCCESS(EncViewQueryFileIdByPath(FltObjects->Instance,
                                                    &sourceInfo->Name,
                                                    &sourceFileId)) &&
                sourceFileId != 0 &&
                EncFilePermissionQuery(sourceFileId, NULL, &sourceMask);
        }

        ENC_RELEASE_NAME_INFO(sourceInfo);

        if (managed) {
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }
    } else {
        ENC_RELEASE_NAME_INFO(sourceInfo);
    }

    status = FltGetDestinationFileNameInformation(
                 FltObjects->Instance,
                 FltObjects->FileObject,
                 rootDirectory,
                 fileName,
                 fileNameLength,
                 FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
                 &destInfo);

    if (!NT_SUCCESS(status) || destInfo == NULL) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    if (EncPolicyPathIsInBox(&destInfo->Name)) {
        ENC_RELEASE_NAME_INFO(destInfo);
        ENC_TRACE_WARNING("rename-into-box", STATUS_ACCESS_DENIED);
        EncServiceRecordEvent(ENC_EVENT_OPEN_DENIED,
                              STATUS_ACCESS_DENIED,
                              NULL);
        EncCompleteRequest(Data, STATUS_ACCESS_DENIED, 0);
        return FLT_PREOP_COMPLETE;
    }

    ENC_RELEASE_NAME_INFO(destInfo);

    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

static
ENC_SETINFO_DECISION
EncSetInfoContextlessLifecycle(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ BOOLEAN WantsPost,
    _In_ FILE_INFORMATION_CLASS InfoClass,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
    )
/*++

Routine Description:

    Multi-image stage 4.1: the create router leaves metadata-only handles (the
    shape Explorer/PowerShell use for rename and delete) without a stream
    context. The B images are keyed by file id, so those operations are synced
    here, before the context lookup.

--*/
{
    if (!(Data->RequestorMode == UserMode &&
          KeGetCurrentIrql() == PASSIVE_LEVEL &&
          EncPolicyIsActive() &&
          (WantsPost ||
           InfoClass == FileDispositionInformation ||
           InfoClass == FileDispositionInformationEx))) {
        return EncSetInfoContinue;
    }

    {
        PENC_STREAM_CONTEXT contextProbe = NULL;
        BOOLEAN hasContext = FALSE;

        if (NT_SUCCESS(FltGetStreamContext(FltObjects->Instance,
                                           FltObjects->FileObject,
                                           &contextProbe)) &&
            contextProbe != NULL) {

            hasContext = TRUE;
            FltReleaseContext(contextProbe);
        }

        if (!hasContext) {

            FLT_PREOP_CALLBACK_STATUS syncStatus;

            syncStatus = EncPreLifecycleSyncForContextless(Data,
                                                           FltObjects,
                                                           CompletionContext);

            if (syncStatus == FLT_PREOP_COMPLETE) {
                return EncSetInfoDeny;
            }

            if (*CompletionContext != NULL) {
                return EncSetInfoWithCallback;
            }
        }
    }

    return EncSetInfoContinue;
}


static
ENC_SETINFO_DECISION
EncSetInfoPreViewGates(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_ FILE_INFORMATION_CLASS InfoClass,
    _In_ BOOLEAN WantsPost,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
    )
/*++
    Policy-off denial, the in-context shadow-namespace / A-image-untrusted
    refusals, the move-out cache purge gate, and the A/B rename/delete
    lifecycle sync. Terminal branches release the context; EncSetInfoContinue
    leaves it held.
--*/
{
    ENC_SETINFO_DECISION decision = EncSetInfoContinue;
    NTSTATUS denyStatus = STATUS_SUCCESS;
    BOOLEAN alreadyCompleted = FALSE;

    //
    // No policy roots: user-mode set-information on an encrypted stream is
    // denied. Kernel-issued set-information still passes - the kernel's view
    // is physical, and denying e.g. FileValidDataLengthInformation breaks
    // write-behind.
    //
    if (Context->IsEncrypted &&
        !EncPolicyIsActive() &&
        Context->ViewKind != EncViewKindSandbox) {
        if (Data->RequestorMode == UserMode) {
            ENC_TRACE_WARNING("set-info:policy-off", STATUS_ACCESS_DENIED);
            denyStatus = STATUS_ACCESS_DENIED;
            decision = EncSetInfoDeny;
            goto Exit;
        }

        decision = EncSetInfoPassThrough;
        goto Exit;
    }

    //
    // B2b-1: validate an already-open B context against O before set-info.
    //
    if (Context->IsEncrypted &&
        Context->ViewKind == EncViewKindShadow &&
        !EncB2bValidateOpenShadowSource(FltObjects->Instance,
                                        FltObjects->FileObject,
                                        Context,
                                        TRUE)) {
        denyStatus = STATUS_ACCESS_DENIED;
        decision = EncSetInfoDeny;
        goto Exit;
    }

    //
    // Multi-image phase 1: the B image (shadow) and the A image (original)
    // have different metadata owners. A size change on the original by an
    // untrusted process is refused as well - except for the adoption creator
    // itself, which must be able to finish ShellNew's create+write+
    // SetEndOfFile sequence.
    //
    if (Context->IsEncrypted && EncPolicyIsActive() &&
        Data->RequestorMode == UserMode) {

        BOOLEAN adoptionCreator = FALSE;

        if (Context->ViewKind == EncViewKindOriginal &&
            Context->CreatorStartKey != 0 &&
            KeGetCurrentIrql() == PASSIVE_LEVEL) {

            adoptionCreator =
                (Context->CreatorStartKey ==
                 (ULONGLONG)PsGetProcessStartKey(PsGetCurrentProcess()));
        }

        if (Context->ViewKind == EncViewKindShadow &&
            (WantsPost ||
             InfoClass == FileDispositionInformation ||
             InfoClass == FileDispositionInformationEx ||
             InfoClass == FileLinkInformation ||
             InfoClass == FileLinkInformationEx)) {

            ENC_TRACE_WARNING("set-info:shadow-namespace", STATUS_ACCESS_DENIED);
            denyStatus = STATUS_ACCESS_DENIED;
            decision = EncSetInfoDeny;
            goto Exit;
        }

        if (Context->ViewKind == EncViewKindOriginal &&
            !adoptionCreator &&
            !EncPlaintextViewAllowed(Context) &&
            FltObjects->FileObject->WriteAccess &&
            (InfoClass == FileEndOfFileInformation ||
             InfoClass == FileAllocationInformation)) {

            ENC_TRACE_WARNING("set-info:a-image-untrusted", STATUS_ACCESS_DENIED);
            denyStatus = STATUS_ACCESS_DENIED;
            decision = EncSetInfoDeny;
            goto Exit;
        }
    }

    //
    // A rename that takes this encrypted stream out of the box must purge the
    // stream cache *before* the position verdict changes; if the purge cannot
    // run (a mapped view still exists), the rename is denied here. The gate
    // completes its own denial.
    //
    if (WantsPost &&
        Context->IsEncrypted &&
        EncPolicyIsActive() &&
        Context->InBox) {

        if (EncCheckRenameOutOfBox(Data, FltObjects, Context) ==
            FLT_PREOP_COMPLETE) {

            decision = EncSetInfoDeny;
            alreadyCompleted = TRUE;
            goto Exit;
        }
    }

    //
    // Multi-image stage 4.1: A/B lifecycle sync for a main-image rename or
    // delete (the post-op commits/rolls back, deletes shadows on move-out).
    // A COMPLETE result means the sync already denied and completed.
    //
    if (Data->RequestorMode == UserMode &&
        KeGetCurrentIrql() == PASSIVE_LEVEL &&
        Context->IsEncrypted &&
        EncPolicyIsActive() &&
        Context->InBox &&
        Context->ViewKind == EncViewKindOriginal &&
        (WantsPost ||
         InfoClass == FileDispositionInformation ||
         InfoClass == FileDispositionInformationEx)) {

        FLT_PREOP_CALLBACK_STATUS syncStatus;

        syncStatus = EncPrepareLifecycleSync(Data,
                                             FltObjects,
                                             Context,
                                             CompletionContext);

        if (syncStatus == FLT_PREOP_COMPLETE) {
            decision = EncSetInfoDeny;
            alreadyCompleted = TRUE;
            goto Exit;
        }

        if (*CompletionContext != NULL) {
            decision = EncSetInfoWithCallback;
            goto Exit;
        }
    }

Exit:
    //
    // The context is released exactly once here; a deny completes the request
    // unless the gate it delegated to already completed it.
    //
    if (decision != EncSetInfoContinue) {
        if (decision == EncSetInfoDeny && !alreadyCompleted) {
            EncCompleteRequest(Data, denyStatus, 0);
        }

        FltReleaseContext(Context);
    }

    return decision;
}


static
ENC_SETINFO_DECISION
EncSetInfoShadowViewGates(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_ FILE_INFORMATION_CLASS InfoClass
    )
/*++
    The write-access requirement, the B-view stale/plaintext/original-path
    gates, and the FileBasicInformation-through-the-B-view mirror to O.
    Terminal branches release the context; EncSetInfoContinue leaves it held.
--*/
{
    ENC_SETINFO_DECISION decision = EncSetInfoContinue;
    NTSTATUS denyStatus = STATUS_SUCCESS;

    //
    // The translation runs the size change through the driver's own
    // write-capable handle, so it must only run for a handle that was
    // actually granted write access; otherwise the file system's own access
    // check has to stay in charge.
    //
    if (!FltObjects->FileObject->WriteAccess) {
        decision = EncSetInfoPassThrough;
        goto Exit;
    }

    //
    // Multi-image stage 2: a size change on the B image is a plaintext-view
    // operation. Require the per-operation plaintext verdict and a non-stale
    // shadow; an inherited handle from a trusted process must not let an
    // untrusted one truncate the file.
    //
    if (Context->IsEncrypted && Context->ViewKind == EncViewKindShadow) {

        BOOLEAN failedWriteBack = Context->WriteBackStale;

        if (!EncViewShadowContextCurrent(Context) || Context->WriteBackStale) {

            if (!failedWriteBack &&
                !FlagOn(Data->Iopb->IrpFlags, IRP_PAGING_IO) &&
                EncRecoverShadowView(FltObjects->Instance,
                                     FltObjects->FileObject,
                                     Context,
                                     TRUE)) {

                ENC_DBG_LVL(DPFLTR_TRACE_LEVEL,
                            "set-info: stale B recovered transparently\n");

            } else {

                ENC_TRACE_WARNING("set-info:shadow-stale", STATUS_ACCESS_DENIED);
                EncServiceRecordEvent(ENC_EVENT_SHADOW_STALE,
                                      STATUS_ACCESS_DENIED,
                                      NULL);
                denyStatus = STATUS_ACCESS_DENIED;
                decision = EncSetInfoDeny;
                goto Exit;
            }
        }

        if (!EncPlaintextViewAllowed(Context)) {
            ENC_TRACE_WARNING("set-info:shadow-untrusted", STATUS_ACCESS_DENIED);
            denyStatus = STATUS_ACCESS_DENIED;
            decision = EncSetInfoDeny;
            goto Exit;
        }

        if (EncContextOriginalPath(Context)->Buffer == NULL) {
            ENC_TRACE_WARNING("set-info:shadow-no-original",
                              STATUS_INVALID_DEVICE_STATE);
            denyStatus = STATUS_INVALID_DEVICE_STATE;
            decision = EncSetInfoDeny;
            goto Exit;
        }

        //
        // Stage 4.3: attributes and timestamps set through the B view belong to
        // O. A failure denies the request rather than letting the two views
        // diverge.
        //
        if (InfoClass == FileBasicInformation &&
            KeGetCurrentIrql() == PASSIVE_LEVEL) {

            FILE_BASIC_INFORMATION basicInfo;
            NTSTATUS status;
            NTSTATUS copyStatus = STATUS_SUCCESS;

            if (Data->Iopb->Parameters.SetFileInformation.InfoBuffer == NULL ||
                Data->Iopb->Parameters.SetFileInformation.Length <
                    sizeof(FILE_BASIC_INFORMATION)) {

                denyStatus = STATUS_INVALID_PARAMETER;
                decision = EncSetInfoDeny;
                goto Exit;
            }

            try {
                RtlCopyMemory(
                    &basicInfo,
                    Data->Iopb->Parameters.SetFileInformation.InfoBuffer,
                    sizeof(basicInfo));
            } except (EXCEPTION_EXECUTE_HANDLER) {
                copyStatus = GetExceptionCode();
            }

            if (!NT_SUCCESS(copyStatus)) {
                denyStatus = copyStatus;
                decision = EncSetInfoDeny;
                goto Exit;
            }

            status = EncViewSetOriginalBasicInformation(
                         FltObjects->Instance,
                         Context,
                         &basicInfo,
                         sizeof(basicInfo));

            if (!NT_SUCCESS(status)) {
                ENC_TRACE_ERROR("set-info:metadata-original", status);
                denyStatus = status;
                decision = EncSetInfoDeny;
                goto Exit;
            }
        }
    }

Exit:
    //
    // Every terminal path releases the context here and nowhere else; a deny
    // additionally completes the request with the status the branch chose.
    //
    if (decision != EncSetInfoContinue) {
        if (decision == EncSetInfoDeny) {
            EncCompleteRequest(Data, denyStatus, 0);
        }

        FltReleaseContext(Context);
    }

    return decision;
}


//
// A3: a FileBasicInformation set that adds compressed / EFS / sparse to a
// stream this driver serves as ciphertext is refused. FSCTL-based setters
// (compact /c, cipher /e, fsutil sparse setflag) are caught by the create gate
// on the next data open; this covers SetFileAttributes/FileBasicInformation.
//
static
BOOLEAN
EncSetInfoUnsupportedAttributes(
    _In_ PFLT_CALLBACK_DATA Data
    )
{
    FILE_BASIC_INFORMATION basicInfo;
    NTSTATUS copyStatus = STATUS_SUCCESS;

    RtlZeroMemory(&basicInfo, sizeof(basicInfo));

    if (Data->Iopb->Parameters.SetFileInformation.FileInformationClass !=
        FileBasicInformation) {
        return FALSE;
    }

    if (Data->Iopb->Parameters.SetFileInformation.InfoBuffer == NULL ||
        Data->Iopb->Parameters.SetFileInformation.Length <
            sizeof(FILE_BASIC_INFORMATION)) {
        return FALSE;
    }

    try {
        RtlCopyMemory(&basicInfo,
                      Data->Iopb->Parameters.SetFileInformation.InfoBuffer,
                      sizeof(basicInfo));
    } except (EXCEPTION_EXECUTE_HANDLER) {
        copyStatus = GetExceptionCode();
    }

    if (!NT_SUCCESS(copyStatus)) {
        return FALSE;
    }

    return EncFileAttributesUnsupported(basicInfo.FileAttributes);
}


//
// Draft rename rule (Doc/06 §4.3).
//
// A file with no permission-table entry is an uncommitted draft: the create
// router lets a trusted process create any new in-box file, and only a rename
// that replaces an existing server-managed file may turn it into a permanent
// box file. The commit right is the TARGET's WRITE bit - not the source's
// RENAME bit - so a read-only delivery cannot be overwritten with tmp+rename,
// and a draft can never acquire a new name of its own.
//
// A managed source keeps the existing mask rules (its RENAME bit was already
// checked). The function completes the request itself when it denies and
// returns FALSE.
//
static
BOOLEAN
EncIsReplaceFileBackupName(
    _In_ PCUNICODE_STRING Source,
    _In_ PCUNICODE_STRING Destination
    )
{
    USHORT destParent = 0;
    USHORT i;

    UNREFERENCED_PARAMETER(Source);

    if (Destination == NULL || Destination->Buffer == NULL) {
        return FALSE;
    }

    for (i = 0; i < Destination->Length / sizeof(WCHAR); i++) {
        if (Destination->Buffer[i] == L'\\') destParent = i;
    }

    if (destParent == 0) {
        return FALSE;
    }

    for (i = destParent + 1;
         i + 3 < Destination->Length / sizeof(WCHAR);
         i++) {
        if (Destination->Buffer[i] == L'~' &&
            (Destination->Buffer[i + 1] == L'R' ||
             Destination->Buffer[i + 1] == L'r') &&
            (Destination->Buffer[i + 2] == L'F' ||
             Destination->Buffer[i + 2] == L'f')) {
            return TRUE;
        }
    }

    return FALSE;
}


static
BOOLEAN
EncSetInfoDraftCommitAllowed(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects
    )
{
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    PFLT_FILE_NAME_INFORMATION destInfo = NULL;
    ULONGLONG fileId = 0;
    ULONG mask = 0;
    ULONG attributes = 0;
    BOOLEAN managed = FALSE;
    BOOLEAN draft = FALSE;
    BOOLEAN allowed = TRUE;

    //
    // Which rule refused the commit. The four rules used to share one trace
    // string (set-info:draft-not-commit), which left the 19:56 round's denial
    // unidentifiable: the event carried no path, so neither the ETL nor the
    // event ring could say whether the caller, the destination classification,
    // the box test or the target's existence/permission refused it.
    //
    ULONG denyBranch = 0;

    if (Data->RequestorMode != UserMode ||
        !EncPolicyIsActive() ||
        KeGetCurrentIrql() != PASSIVE_LEVEL) {
        return TRUE;
    }

    if (EncPolicyIsCallerManagementImage()) {
        return TRUE;
    }

    if (!NT_SUCCESS(FltGetFileNameInformation(
                        Data,
                        FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
                        &nameInfo)) ||
        nameInfo == NULL) {
        return TRUE;
    }

    //
    // Renames outside the box are ordinary file-system operations: the
    // permission table only describes box files, so a path outside every root
    // must never be classified as a draft.
    //
    if (!EncPolicyPathIsInBox(&nameInfo->Name)) {
        goto Exit;
    }

    //
    // Directories: the create router now refuses NEW in-box directories for
    // user-mode callers, so a rename may only keep an existing directory name
    // or replace an existing target. It must not create a new in-box name.
    // Directories are never drafts; their source attribute is read with
    // FILE_OPEN_REPARSE_POINT so the helper retries for a directory instead of
    // returning STATUS_FILE_IS_A_DIRECTORY.
    //
    {
        ULONG sourceAttributes = 0;
        NTSTATUS sourceStatus =
            EncFileQueryBasicAttributesEx(FltObjects->Instance,
                                          &nameInfo->Name,
                                          FILE_OPEN_REPARSE_POINT,
                                          &sourceAttributes);

        if (NT_SUCCESS(sourceStatus) &&
            FlagOn(sourceAttributes, FILE_ATTRIBUTE_DIRECTORY)) {

            ULONG infoClass =
                Data->Iopb->Parameters.SetFileInformation.FileInformationClass;
            BOOLEAN isLink = (infoClass == FileLinkInformation);

            if (!EncIsRenameInformationClass(infoClass) && !isLink) {
                goto Exit;
            }

            if (!NT_SUCCESS(EncGetRenameDestinationInfo(Data, FltObjects,
                                                        &destInfo)) ||
                destInfo == NULL) {
                denyBranch = 2;
                allowed = FALSE;
                goto Exit;
            }

            if (!EncPolicyPathIsInBox(&destInfo->Name)) {
                goto Exit;
            }

            if (isLink) {
                denyBranch = 7;
                allowed = FALSE;
                goto Exit;
            }

            {
                ULONG destAttributes = 0;
                NTSTATUS destStatus =
                    EncFileQueryBasicAttributesEx(FltObjects->Instance,
                                                  &destInfo->Name,
                                                  FILE_OPEN_REPARSE_POINT,
                                                  &destAttributes);

                if (!NT_SUCCESS(destStatus)) {
                    denyBranch = 8;
                    allowed = FALSE;
                }
            }

            goto Exit;
        }
    }

    //
    // Classify the source. A draft is a file this driver session created
    // through the create gate (the draft table is keyed by file id and reset
    // on load); a managed file has a permission entry; anything else is a
    // pre-existing file - created while the driver was unloaded, or left over
    // from an older box - and keeps the pre-draft rename behavior.
    //
    // The application's rename handle is often metadata-only (DELETE), where
    // FileInternalInformation fails; fall back to the driver's own path open,
    // exactly like the lifecycle sync does.
    //
    if (!NT_SUCCESS(EncFileQueryFileId(FltObjects->Instance,
                                       FltObjects->FileObject,
                                       &fileId))) {

        (VOID)EncViewQueryFileIdByPath(FltObjects->Instance,
                                       &nameInfo->Name,
                                       &fileId);
    }

    //
    // Managed first: a permission entry always wins, so a recycled file id
    // that still has a stale draft record cannot turn a delivered file into a
    // draft.
    //
    if (fileId != 0 &&
        EncFilePermissionQuery(fileId, &nameInfo->Name, &mask)) {

        managed = TRUE;

    } else if (EncFilePermissionQueryPath(&nameInfo->Name, &mask)) {

        managed = TRUE;

    } else if (fileId != 0 && EncDraftIsDraft(fileId)) {

        draft = TRUE;
    }

    //
    // Strict no-new-in-box-name rule (2026-12-04): a managed file may rename
    // over an existing in-box name, but it must not acquire a brand-new one.
    // A managed hard link is refused for the same reason: both would create a
    // new persistent directory entry. Moving a managed file out of the box
    // and renames to an existing target keep their existing mask rules.
    //
    if (managed) {

        ULONG infoClass =
            Data->Iopb->Parameters.SetFileInformation.FileInformationClass;
        BOOLEAN isLink = (infoClass == FileLinkInformation);

        if (!EncIsRenameInformationClass(infoClass) && !isLink) {
            goto Exit;
        }

        if (!NT_SUCCESS(EncGetRenameDestinationInfo(Data, FltObjects,
                                                    &destInfo)) ||
            destInfo == NULL) {
            denyBranch = 2;
            allowed = FALSE;
            goto Exit;
        }

        if (!EncPolicyPathIsInBox(&destInfo->Name)) {
            goto Exit;
        }

        if (isLink) {
            denyBranch = 6;
            allowed = FALSE;
            goto Exit;
        }

        if (!NT_SUCCESS(EncFileQueryBasicAttributes(FltObjects->Instance,
                                                    &destInfo->Name,
                                                    &attributes))) {
            denyBranch = 5;
            allowed = FALSE;
        }

        goto Exit;
    }

    //
    // A hard link always creates a second directory entry. Even a pre-existing
    // unmanaged source must not link into the box; links to an out-of-box
    // destination remain ordinary.
    //
    if (Data->Iopb->Parameters.SetFileInformation.FileInformationClass ==
        FileLinkInformation) {

        if (!NT_SUCCESS(EncGetRenameDestinationInfo(Data, FltObjects,
                                                    &destInfo)) ||
            destInfo == NULL) {
            denyBranch = 2;
            allowed = FALSE;
            goto Exit;
        }

        if (EncPolicyPathIsInBox(&destInfo->Name)) {
            denyBranch = 7;
            allowed = FALSE;
        }

        goto Exit;
    }

    //
    // A pre-existing unmanaged file keeps the old rename behavior. Only a
    // draft has to pass the commit rule below.
    //
    if (!draft) {
        goto Exit;
    }

    //
    // Draft source: only a trusted caller may commit one, and only by a
    // rename (a hard link would give it a second name).
    //
    if (!EncPolicyIsCallerTrusted() ||
        !EncIsRenameInformationClass(
            Data->Iopb->Parameters.SetFileInformation.FileInformationClass)) {

        denyBranch = 1;
        allowed = FALSE;
        goto Exit;
    }

    if (!NT_SUCCESS(EncGetRenameDestinationInfo(Data, FltObjects, &destInfo)) ||
        destInfo == NULL) {
        //
        // The destination cannot be classified; a draft must not fall through
        // to the file system's rename without proving it is a commit.
        //
        denyBranch = 2;
        allowed = FALSE;
        goto Exit;
    }

    if (!EncPolicyPathIsInBox(&destInfo->Name)) {
        //
        // Moving a draft out of the box would hand the application raw EDLP
        // bytes; a save is a replacement, not an export.
        //
        denyBranch = 3;
        allowed = FALSE;
        goto Exit;
    }

    //
    // The destination must already exist (a new name would create a
    // persistent file) and must grant content WRITE - the commit right, so a
    // read-only delivery stays unmodifiable.
    //
    // A destination with NO permission entry is an unmanaged in-box file: the
    // table only describes files the box delivered (ingest) or adopted, and an
    // ordinary create by a trusted application can leave an in-box file
    // without an entry. Requiring the entry to exist made every such file
    // unreplaceable - the 19:36 probe reproduced exactly that with
    // "PERMISSION: none", and it is the PowerPoint save failure (WPS writes a
    // draft and renames it over its own document). The permission, when it
    // does exist, still wins: a read-only delivery stays unmodifiable.
    //
    {
        NTSTATUS destStatus = EncFileQueryBasicAttributes(FltObjects->Instance,
                                                          &destInfo->Name,
                                                          &attributes);
        BOOLEAN backupMatch =
            EncIsReplaceFileBackupName(&nameInfo->Name, &destInfo->Name);

        TraceLoggingWrite(g_hEncVaultTraceProvider,
                          "EncReplaceGate",
                          TraceLoggingLevel(TRACE_LEVEL_INFORMATION),
                          TraceLoggingUInt32(backupMatch ? 1u : 0u,
                                             "BackupMatch"),
                          TraceLoggingUInt32((ULONG)destStatus,
                                             "DestinationStatus"),
                          TraceLoggingCountedWideString(
                              nameInfo->Name.Buffer,
                              (unsigned)(nameInfo->Name.Length / sizeof(WCHAR)),
                              "Source"),
                          TraceLoggingCountedWideString(
                              destInfo->Name.Buffer,
                              (unsigned)(destInfo->Name.Length / sizeof(WCHAR)),
                              "Destination"));

        if (backupMatch) {
            //
            // ReplaceFile's backup is the standard ~RF....TMP sibling. The
            // earlier broad "existing prefix" rule was only needed while the
            // probe passed ReplaceFileW's arguments in reverse order; the
            // correct call uses ~RF and the narrow rule is sufficient.
            //
            ENC_TRACE_WARNING("set-info:replace-backup", STATUS_SUCCESS);
            allowed = TRUE;

        } else if (!NT_SUCCESS(destStatus) ||
                   (EncFilePermissionQueryPath(&destInfo->Name, &mask) &&
                    (mask & ENC_PERM_WRITE) == 0)) {

            denyBranch = 4;
            allowed = FALSE;
        }
    }

Exit:
    if (!allowed) {
        switch (denyBranch) {
        case 1:
            ENC_TRACE_WARNING("set-info:draft-not-commit:caller",
                              STATUS_ACCESS_DENIED);
            break;
        case 2:
            ENC_TRACE_WARNING("set-info:draft-not-commit:dest",
                              STATUS_ACCESS_DENIED);
            break;
        case 3:
            ENC_TRACE_WARNING("set-info:draft-not-commit:outside",
                              STATUS_ACCESS_DENIED);
            break;
        case 4:
            ENC_TRACE_WARNING("set-info:draft-not-commit:target",
                              STATUS_ACCESS_DENIED);
            break;
        case 5:
            ENC_TRACE_WARNING("set-info:managed-new-name",
                              STATUS_ACCESS_DENIED);
            break;
        case 6:
            ENC_TRACE_WARNING("set-info:managed-link",
                              STATUS_ACCESS_DENIED);
            break;
        case 7:
            ENC_TRACE_WARNING("set-info:box-link",
                              STATUS_ACCESS_DENIED);
            break;
        case 8:
            ENC_TRACE_WARNING("set-info:directory-new-name",
                              STATUS_ACCESS_DENIED);
            break;
        default:
            ENC_TRACE_WARNING("set-info:draft-not-commit", STATUS_ACCESS_DENIED);
            break;
        }
        EncServiceRecordEvent(ENC_EVENT_SETINFO_DENIED,
                              STATUS_ACCESS_DENIED,
                              destInfo != NULL ? &destInfo->Name
                                               : &nameInfo->Name);
        EncRecordSetInfoFileOp(Data, FltObjects, ENC_FILE_OP_DENY);
        EncCompleteRequest(Data, STATUS_ACCESS_DENIED, 0);
    }

    if (destInfo != NULL) {
        ENC_RELEASE_NAME_INFO(destInfo);
    }

    if (nameInfo != NULL) {
        ENC_RELEASE_NAME_INFO(nameInfo);
    }

    return allowed;
}


FLT_PREOP_CALLBACK_STATUS
EncPreSetInformation(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
    )
/*++

Routine Description:

    Maps a size change an application asked for in *plaintext* terms onto the
 file's physical layout. FileEndOfFileInformation is translated:
    the request is carried out here - zeroing the tail of a partially cut
    block and shrinking the physical file on truncation, writing encrypted
    zero blocks on growth, then publishing the new PlainSize - and the
    application's IRP is completed without ever reaching the file system,
    which must never see a plaintext length.

    FileAllocationInformation is handled because PowerShell's Set-Content
    uses it as its truncation primitive: the file system documents that an
    allocation below the end-of-file adjusts the end-of-file down to match -
    so a value below PlainSize is mapped exactly like a truncation, and a
    value at or above it (a pure preallocation hint, which never moves the
    end-of-file) is answered as a no-op. Forwarding it raw was observed to
    cut the PHYSICAL file to the plaintext number, destroying the layout.
    FileValidDataLengthInformation passes through *because the cache manager
    itself issues it*: the lazy writer's write-behind flushes our dirty
    ciphertext pages and then calls CcSetValidData, which sends exactly this
    set-information down the filter stack. Denying it (the first version did)
    made every write-behind fail, the lazy writer retried in a tight loop,
 and the VM died with a hypervisor NMI (bugcheck 0x80).
    Passing it through is safe for an encrypted file: it only marks physical
    bytes as already valid, and every physical byte this driver creates is a
    written ciphertext block. Rename and disposition requests pass too:
    neither touches the layout.

--*/
{
    NTSTATUS status;
    PENC_STREAM_CONTEXT context = NULL;
    PFILE_OBJECT dataFileObject = NULL;
    HANDLE dataHandle = NULL;
    FILE_INFORMATION_CLASS infoClass;
    PVOID infoBuffer;
    ULONG infoLength;
    ULONGLONG newEnd;
    BOOLEAN wantsPost;
    BOOLEAN mappingGrowth = FALSE;
    ENC_SETINFO_DECISION decision;
    ENC_SCRATCH_DECISION scratchDecision = EncScratchNotHandled;

    *CompletionContext = NULL;

    //
    // The pre-op is the post-op's gatekeeper: this function answering
    // NO_CALLBACK for a rename would silently suppress EncPostSetInformation's
    // rename handling (the directory-cache flush and the InBox refresh).
    // Rename classes pass WITH_CALLBACK so the post-op can see them.
    //
    wantsPost = EncIsRenameInformationClass(
                    Data->Iopb->Parameters.SetFileInformation.FileInformationClass);

    infoClass = Data->Iopb->Parameters.SetFileInformation.FileInformationClass;

    //
    // Sandbox (Doc/10): a sandbox member may modify only its own overlay
    // files. Delete/truncate/attributes of a real out-of-box file would change
    // data the sandbox leaves untouched (tombstones are phase 2), and a rename
    // of an overlay file would break the path mapping - both fail closed.
    //
    if (EncSandboxSetInfoGate(Data, FltObjects, infoClass)) {
        return FLT_PREOP_COMPLETE;
    }

    //
    // v11 server permissions: delete/rename are independent of the view gates
    // below (they also apply to untrusted callers and to directories' files).
    //
    if ((infoClass == FileDispositionInformation ||
         infoClass == FileDispositionInformationEx) &&
        !EncFilePermissionCheck(Data, FltObjects, ENC_PERM_DELETE)) {

        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }

    if (EncIsRenameInformationClass(infoClass)) {
        //
        // Explorer's recycle-bin move and restore are renames, but they are
        // delete operations for the user (and for the server-issued mask): a
        // grant of read+write+delete must be enough. A normal rename still
        // requires ENC_PERM_RENAME.
        //
        ULONG requiredBit = EncSetInfoIsRecycleMove(Data, FltObjects)
            ? ENC_PERM_DELETE : ENC_PERM_RENAME;

        if (!EncFilePermissionCheck(Data, FltObjects, requiredBit)) {

            Data->IoStatus.Status = STATUS_ACCESS_DENIED;
            Data->IoStatus.Information = 0;
            return FLT_PREOP_COMPLETE;
        }
    }

    //
    // A draft (no permission entry) may only be renamed over an existing
    // managed file that grants WRITE; it may not acquire a new name. A
    // managed source keeps the mask rules checked above.
    //
    if (Data->RequestorMode == UserMode &&
        EncPolicyIsActive() &&
        (EncIsRenameInformationClass(infoClass) ||
         infoClass == FileLinkInformation) &&
        !EncSetInfoDraftCommitAllowed(Data, FltObjects)) {

        return FLT_PREOP_COMPLETE;
    }

    //
    // Scratch commit: a rename whose source is a trusted save temp outside the
    // box may replace an existing managed file that grants WRITE. The helper
    // converts the temp to EDLP before the rename and lets the ordinary
    // box-creation check be skipped for this one case.
    //
    if (Data->RequestorMode == UserMode &&
        EncPolicyIsActive() &&
        EncIsRenameInformationClass(infoClass) &&
        !EncPolicyIsCallerManagementImage()) {

        scratchDecision = EncScratchCommitPrepare(Data, FltObjects);

        if (scratchDecision == EncScratchHandledDeny) {
            return FLT_PREOP_COMPLETE;
        }
    }


    EncRecordSetInfoFileOp(Data, FltObjects, ENC_FILE_OP_ALLOW);

    //
    // A rename or hard link whose destination lies in the private B-image
    // namespace is refused before the source stream context is looked up: the
    // destination check has to cover directories and plaintext files too.
    //
    if (Data->RequestorMode == UserMode &&
        (wantsPost || infoClass == FileLinkInformation)) {

        if (EncCheckDestinationShadow(Data, FltObjects) == FLT_PREOP_COMPLETE) {
            return FLT_PREOP_COMPLETE;
        }
    }

    //
    // Scratch commit: the source is outside the box, so there is no stream
    // context or shadow to sync, and EncPrepareLifecycleSync would deny it as
    // "not in box". EncScratchCommitPrepare already converted the file and
    // stored the destination mask against the scratch FileId; the rename
    // post-op refreshes the directory verdict and probes the (already EDLP)
    // destination.
    //
    if (scratchDecision == EncScratchHandledAllow) {
        return wantsPost ? FLT_PREOP_SUCCESS_WITH_CALLBACK
                         : FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    //
    // Box creation is closed: deny a user-mode rename/link from outside into
    // the box (server ingest is kernel-side; in-box renames are allowed).
    //
    if (scratchDecision != EncScratchHandledAllow &&
        Data->RequestorMode == UserMode &&
        EncPolicyIsActive() &&
        !EncPolicyIsCallerManagementImage() &&
        (EncIsRenameInformationClass(infoClass) ||
         infoClass == FileLinkInformation)) {

        if (EncCheckRenameIntoBox(Data, FltObjects) == FLT_PREOP_COMPLETE) {
            return FLT_PREOP_COMPLETE;
        }
    }

    decision = EncSetInfoContextlessLifecycle(Data,
                                             FltObjects,
                                             wantsPost,
                                             infoClass,
                                             CompletionContext);

    if (decision == EncSetInfoDeny) {
        return FLT_PREOP_COMPLETE;
    }
    if (decision == EncSetInfoWithCallback) {
        return FLT_PREOP_SUCCESS_WITH_CALLBACK;
    }

    status = FltGetStreamContext(FltObjects->Instance,
                                 FltObjects->FileObject,
                                 &context);

    if (!NT_SUCCESS(status) || context == NULL) {
        return wantsPost ? FLT_PREOP_SUCCESS_WITH_CALLBACK
                         : FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    //
    // A3: refuse a FileBasicInformation set that would switch an encrypted
    // stream to compressed / EFS / sparse. FSCTL setters are covered by the
    // create gate on the next data open.
    //
    if (context->IsEncrypted && EncSetInfoUnsupportedAttributes(Data)) {

        ENC_TRACE_WARNING("set-info:unsupported-attributes",
                          STATUS_NOT_SUPPORTED);
        EncServiceRecordEvent(ENC_EVENT_SETINFO_DENIED,
                              STATUS_NOT_SUPPORTED,
                              NULL);
        EncRecordSetInfoFileOp(Data, FltObjects, ENC_FILE_OP_DENY);
        EncCompleteRequest(Data, STATUS_NOT_SUPPORTED, 0);
        FltReleaseContext(context);

        return FLT_PREOP_COMPLETE;
    }

    // NtExtendSection issues a synchronous paging EOF with AdvanceOnly=FALSE
    // on the application's B file object. Its size is LOGICAL, despite
    // RequestorMode=KernelMode. Treating it as physical leaves PlainSize at
    // the old EOF and makes subsequent paging writes discard the new bytes.
    // AdvanceOnly=TRUE is the lazy writer's physical EOF maintenance; the
    // filter's own data objects and non-paging kernel setters are physical too.
    // Do not use the current PID to distinguish these two operations.
    if (Data->RequestorMode == KernelMode &&
        (infoClass == FileEndOfFileInformation ||
         infoClass == FileAllocationInformation ||
         infoClass == FileValidDataLengthInformation)) {
        mappingGrowth = infoClass == FileEndOfFileInformation &&
            !Data->Iopb->Parameters.SetFileInformation.AdvanceOnly &&
            FlagOn(Data->Iopb->IrpFlags, IRP_PAGING_IO) &&
            FlagOn(Data->Iopb->IrpFlags, IRP_SYNCHRONOUS_PAGING_IO) &&
            context->IsEncrypted && context->ViewKind == EncViewKindShadow &&
            !EncIsOwnDataFile(context, FltObjects->FileObject);

        if (!mappingGrowth) {
            EncTraceIo(Data, context, "set-size-physical", "kernel-size-passthrough",
                       STATUS_PENDING, 0, FLT_PREOP_SUCCESS_NO_CALLBACK, TRUE);
            FltReleaseContext(context);
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }

        // A read-only / inherited untrusted handle cannot acquire a write
        // capability through this kernel request. Check before any own I/O.
        if (!FltObjects->FileObject->WriteAccess ||
            !EncPlaintextViewAllowed(context)) {
            EncTraceIo(Data, context, "mm-extend-deny", "plaintext-write-required",
                       STATUS_ACCESS_DENIED, 0, FLT_PREOP_COMPLETE, TRUE);
            return EncFinishRequest(Data, STATUS_ACCESS_DENIED, 0,
                                    context, NULL, NULL);
        }
        EncTraceIo(Data, context, "mm-extend-plaintext", "section-growth",
                   STATUS_PENDING, 0, 0, TRUE);
    }

    // MM can hold section/filesystem resources. Never initiate a B rebuild
    // here. The shadow gate below still checks generation/WriteBackStale and
    // refuses a stale paging request without attempting recovery.
    decision = mappingGrowth ? EncSetInfoContinue : EncSetInfoPreViewGates(Data,
                                     FltObjects,
                                     context,
                                     infoClass,
                                     wantsPost,
                                     CompletionContext);

    if (decision == EncSetInfoDeny) {
        return FLT_PREOP_COMPLETE;
    }
    if (decision == EncSetInfoWithCallback) {
        return FLT_PREOP_SUCCESS_WITH_CALLBACK;
    }
    if (decision == EncSetInfoPassThrough) {
        return wantsPost ? FLT_PREOP_SUCCESS_WITH_CALLBACK
                         : FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    decision = EncSetInfoShadowViewGates(Data, FltObjects, context, infoClass);

    if (decision == EncSetInfoDeny) {
        return FLT_PREOP_COMPLETE;
    }
    if (decision == EncSetInfoPassThrough) {
        return wantsPost ? FLT_PREOP_SUCCESS_WITH_CALLBACK
                         : FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    //
    // Raw view (out-of-box), plaintext stream, or adopt-pending: size changes
    // are physical here, so the translation below must not run. (A policy-off
    // encrypted stream was denied above; only a kernel-issued set-information
    // can reach this point in that state.)
    //
    if (!(context->IsEncrypted &&
          (EncPolicyIsActive() || context->ViewKind == EncViewKindSandbox) &&
          (context->InBox || context->ViewKind == EncViewKindSandbox))) {

        FltReleaseContext(context);
        return wantsPost ? FLT_PREOP_SUCCESS_WITH_CALLBACK
                         : FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    infoClass = Data->Iopb->Parameters.SetFileInformation.FileInformationClass;

    ENC_DBG_LVL(DPFLTR_TRACE_LEVEL,
                "set-info: class=%u length=%u mode=%u\n",
                (ULONG)infoClass, Data->Iopb->Parameters.SetFileInformation.Length,
                (ULONG)Data->RequestorMode);

    //
    // Kernel-issued size changes describe the file in its real, physical terms
    // and must pass through untouched (the lazy writer's write-behind extends
    // the physical EOF; translating it as a plaintext length caused the
    // amplification loop that killed the VM with an NMI).
    //
    if (Data->RequestorMode != UserMode && !mappingGrowth) {
        FltReleaseContext(context);
        return wantsPost ? FLT_PREOP_SUCCESS_WITH_CALLBACK
                         : FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    if (infoClass != FileEndOfFileInformation &&
        infoClass != FileAllocationInformation) {

        FltReleaseContext(context);
        return wantsPost ? FLT_PREOP_SUCCESS_WITH_CALLBACK
                         : FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    infoBuffer = Data->Iopb->Parameters.SetFileInformation.InfoBuffer;
    infoLength = Data->Iopb->Parameters.SetFileInformation.Length;

    if (infoBuffer == NULL || infoLength < sizeof(LARGE_INTEGER)) {
        return EncFinishRequest(Data, STATUS_INVALID_PARAMETER, 0, context, dataFileObject, dataHandle);
    }

    try {
        newEnd = (ULONGLONG)((PLARGE_INTEGER)infoBuffer)->QuadPart;
    } except (EXCEPTION_EXECUTE_HANDLER) {
        return EncFinishRequest(Data, GetExceptionCode(), 0, context, dataFileObject, dataHandle);
    }

    // The recognized MM operation only extends a section. Never treat a
    // physical shrink from another kernel source as a logical truncation.
    if (mappingGrowth && newEnd < (ULONGLONG)context->PlainSize) {
        return EncFinishRequest(Data, STATUS_INVALID_PARAMETER, 0,
                                context, dataFileObject, dataHandle);
    }

    // MM growth cannot wait on the user EOF queue while holding section
    // resources. Refuse a growth racing an active shrink rather than publish
    // another header length during its temporary paging-read boundary.
    if (mappingGrowth &&
        InterlockedCompareExchange64(&context->PagingTruncateLimit, 0, 0) != 0) {
        return EncFinishRequest(Data, STATUS_RETRY, 0,
                                context, dataFileObject, dataHandle);
    }

    if (infoClass == FileAllocationInformation &&
        newEnd >= (ULONGLONG)context->PlainSize) {
        //
        // A preallocation hint at or above the current size: the file system
        // documents that this never moves the end-of-file, and the block
        // layout needs no reserved space - so the hint is simply answered.
        //
        ENC_DBG_LVL(DPFLTR_TRACE_LEVEL,
                    "set-info: allocation hint (%I64u) answered as a no-op\n",
                    newEnd);
        return EncFinishRequest(Data, STATUS_SUCCESS, 0, context, dataFileObject, dataHandle);
    }

    //
    // PlainSize is a ULONG in the header; the file cannot be described past
 // that.
    //
    if (newEnd > (ULONGLONG)MAXULONG) {
        return EncFinishRequest(Data, STATUS_FILE_TOO_LARGE, 0, context, dataFileObject, dataHandle);
    }

    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        ENC_TRACE_WARNING("EncPreSetInformation:unexpected-irql", STATUS_INVALID_DEVICE_STATE);
        return EncFinishRequest(Data, STATUS_INVALID_DEVICE_STATE, 0, context, dataFileObject, dataHandle);
    }

    status = EncEnsureDekLoaded(context);

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("EncEnsureDekLoaded", status);
        return EncFinishRequest(Data, status, 0, context, dataFileObject, dataHandle);
    }

    status = mappingGrowth ?
        EncOpenShadowDataFileForGrowth(FltObjects->Instance,
                                      FltObjects->FileObject,
                                      context,
                                      &dataFileObject,
                                      &dataHandle) :
        EncOpenDataFile(FltObjects->Instance,
                             FltObjects->FileObject,
                             context,
                             &dataFileObject,
                             &dataHandle);

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("EncOpenDataFile", status);
        return EncFinishRequest(Data, status, 0, context, dataFileObject, dataHandle);
    }

    //
    // A truncating create (FILE_OVERWRITE_IF et al.) may still be pending;
    // settle it before applying this length on top.
    //
    if (context->NeedsReset) {
        status = EncApplyPendingReset(FltObjects->Instance,
                                      FltObjects->FileObject,
                                      context,
                                      dataFileObject);

        if (!NT_SUCCESS(status)) {
            ENC_TRACE_ERROR("EncApplyPendingReset", status);
            return EncFinishRequest(Data, status, 0, context, dataFileObject, dataHandle);
        }
    }

    // User EOF must be ordered after acknowledged but still deferred paging
    // writes. MM growth stays inline: its caller may own section resources.
    status = !mappingGrowth && context->ViewKind == EncViewKindShadow ?
        EncPagingSetEndOfFile(FltObjects->Instance,
                              FltObjects->FileObject,
                              context,
                              dataFileObject,
                              (ULONG)newEnd) :
        EncApplySetEndOfFile(FltObjects->Instance,
                                  FltObjects->FileObject,
                                  context,
                                  dataFileObject,
                                  (ULONG)newEnd);

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("EncApplySetEndOfFile", status);
    }

    return EncFinishRequest(Data, status, 0, context, dataFileObject, dataHandle);
}
