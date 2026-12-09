/*++

Module Name:

    CallbackLifecycle.c

Abstract:

    Rename/delete lifecycle sync: rename-buffer parsing, A/B shadow-tree moves,
    post-op bookkeeping and the SET_INFORMATION post-operation.

    Part of the Callbacks.c split (2026-11-01): one IRP family or one coherent
    piece of the data path per file. Cross-file helpers are declared in
    CallbacksPrivate.h; the public entry points of the original translation
    unit are unchanged and still declared in Driver.h / Service.h.

Environment:

    Kernel mode (file system minifilter)

--*/

#include "Driver.h"
#include "CallbacksPrivate.h"
#include "FilePermissions.h"
//
typedef struct _ENC_SYNC_INFO {

    ULONGLONG SourceFileId;
    ULONGLONG ReplaceFileId;
    UNICODE_STRING OldRoot;
    UNICODE_STRING OldRelative;
    UNICODE_STRING NewRoot;
    UNICODE_STRING NewRelative;
    BOOLEAN Moved;
    BOOLEAN SourceInBox;
    BOOLEAN DestInBox;
    BOOLEAN IsDelete;
    BOOLEAN IsDirectory;
    PENC_PATH_REVISION PathUpdates;

} ENC_SYNC_INFO, *PENC_SYNC_INFO;

// Local helpers defined in this file.
//

static
VOID
EncSyncFreeString(
    _Inout_ PUNICODE_STRING String
    );
static
VOID
EncSyncFreeInfo(
    _Inout_ PENC_SYNC_INFO Info
    );
static
BOOLEAN
EncSyncCopyString(
    _Out_ PUNICODE_STRING Destination,
    _In_opt_ PCUNICODE_STRING Source
    );
static
FLT_PREOP_CALLBACK_STATUS
EncPrepareDirectoryLifecycleSync(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PFLT_FILE_NAME_INFORMATION NameInfo,
    _In_ PCUNICODE_STRING OldRoot,
    _In_ PCUNICODE_STRING OldRelative,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
    );
static
VOID
EncFinishLifecycleSync(
    _In_ PFLT_INSTANCE Instance,
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PVOID CompletionContext
    );


//
// The rename-information classes: the classic and the POSIX-style "Ex" pair,
// each with a BypassAccessCheck variant. Everything that keys off a rename -
// the phase-6 directory-verdict flush and the phase-5 InBox refresh - must
// recognize all four spellings.
//
BOOLEAN
EncIsRenameInformationClass(
    _In_ FILE_INFORMATION_CLASS InfoClass
    )
{
    return InfoClass == FileRenameInformation ||
           InfoClass == FileRenameInformationBypassAccessCheck ||
           InfoClass == FileRenameInformationEx ||
           InfoClass == FileRenameInformationExBypassAccessCheck;
}


//
// Multi-image stage 4.1: A/B lifecycle sync (rename / delete of the main image)
//

static
VOID
EncSyncFreeString(
    _Inout_ PUNICODE_STRING String
    )
{
    if (String->Buffer != NULL) {
        ExFreePoolWithTag(String->Buffer, ENC_POOL_TAG);
    }

    RtlZeroMemory(String, sizeof(*String));
}


static
VOID
EncSyncFreeInfo(
    _Inout_ PENC_SYNC_INFO Info
    )
{
    if (Info == NULL) {
        return;
    }

    EncContextFinishRenames(&Info->PathUpdates, FALSE);
    EncSyncFreeString(&Info->OldRoot);
    EncSyncFreeString(&Info->OldRelative);
    EncSyncFreeString(&Info->NewRoot);
    EncSyncFreeString(&Info->NewRelative);
    ExFreePoolWithTag(Info, ENC_POOL_TAG);
}


static
BOOLEAN
EncSyncCopyString(
    _Out_ PUNICODE_STRING Destination,
    _In_opt_ PCUNICODE_STRING Source
    )
{
    RtlZeroMemory(Destination, sizeof(*Destination));

    if (Source == NULL || Source->Length == 0) {
        return TRUE;
    }

    Destination->Buffer = ExAllocatePool2(POOL_FLAG_NON_PAGED,
                                          (SIZE_T)Source->Length + sizeof(WCHAR),
                                          ENC_POOL_TAG);

    if (Destination->Buffer == NULL) {
        return FALSE;
    }

    RtlCopyMemory(Destination->Buffer, Source->Buffer, Source->Length);
    Destination->Buffer[Source->Length / sizeof(WCHAR)] = L'\0';
    Destination->Length = Source->Length;
    Destination->MaximumLength = (USHORT)(Source->Length + sizeof(WCHAR));

    return TRUE;
}


static
BOOLEAN
EncNormalizeRenameDestination(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PCWSTR Name,
    _In_ ULONG NameBytes,
    _Out_ PUNICODE_STRING Normalized
    )
/*++

Routine Description:

    ReplaceFile's FileRenameInformationEx carries a Win32 \\?\ path
    (\\?\C:\testbox\...). FltGetDestinationFileNameInformation expects an
    NT path and returns STATUS_OBJECT_NAME_INVALID for the Win32 form. Convert
    the same-volume DOS form into \\Device\\<volume>\\... before the query.

--*/
{
    UNICODE_STRING volume;
    WCHAR volumeBuffer[96];
    ULONG needed = 0;
    ULONG chars;
    ULONG skip;
    ULONG drivePos = 0;
    BOOLEAN haveDrive = FALSE;
    ULONG volumeChars;
    ULONG totalChars;
    PWCH buffer;

    RtlZeroMemory(Normalized, sizeof(*Normalized));
    RtlZeroMemory(&volume, sizeof(volume));

    if (Name == NULL || NameBytes < 2 * sizeof(WCHAR)) {
        return FALSE;
    }

    chars = NameBytes / sizeof(WCHAR);

    //
    // FILE_RENAME_INFORMATION.FileNameLength includes the terminating NUL.
    // Copying it as part of the path left a trailing NUL/garbage and made the
    // resolved destination look like a prefix of the real name.
    //
    if (chars > 0 && Name[chars - 1] == L'\0') {
        chars--;
    }

    skip = 0;

    //
    // ReplaceFile has shipped several prefixes (\\?\, \??\ and bare \?\).
    // Do not depend on the prefix form: locate the drive-letter root and use
    // everything after "C:\".
    //
    for (ULONG i = 0; i + 2 < chars && i < 8; i++) {
        if (((Name[i] >= L'A' && Name[i] <= L'Z') ||
             (Name[i] >= L'a' && Name[i] <= L'z')) &&
            Name[i + 1] == L':' && Name[i + 2] == L'\\') {
            drivePos = i;
            haveDrive = TRUE;
            break;
        }
    }

    if (!haveDrive) {
        return FALSE;
    }

    skip = drivePos + 2;

    if (chars <= skip + 1) {
        return FALSE;
    }

    volume.Buffer = volumeBuffer;
    volume.MaximumLength = sizeof(volumeBuffer);
    volume.Length = 0;

    if (!NT_SUCCESS(FltGetVolumeName(FltObjects->Volume, &volume, &needed)) ||
        volume.Length == 0) {
        //
        // Some set-info paths do not populate FltObjects->Volume. The source
        // file object is on the same volume as ReplaceFile's destination, so
        // its opened name supplies the volume prefix.
        //
        PFLT_FILE_NAME_INFORMATION sourceInfo = NULL;
        NTSTATUS sourceStatus = FltGetFileNameInformationUnsafe(
            FltObjects->FileObject,
            FltObjects->Instance,
            FLT_FILE_NAME_OPENED | FLT_FILE_NAME_QUERY_DEFAULT,
            &sourceInfo);

        if (NT_SUCCESS(sourceStatus) && sourceInfo != NULL &&
            sourceInfo->Volume.Length != 0 &&
            sourceInfo->Volume.Length <= volume.MaximumLength) {
            RtlCopyMemory(volumeBuffer,
                          sourceInfo->Volume.Buffer,
                          sourceInfo->Volume.Length);
            volume.Buffer = volumeBuffer;
            volume.Length = sourceInfo->Volume.Length;
            volume.MaximumLength = sizeof(volumeBuffer);
        }

        ENC_RELEASE_NAME_INFO(sourceInfo);

        if (volume.Length == 0) {
            return FALSE;
        }
    }

    volumeChars = volume.Length / sizeof(WCHAR);

    while (volumeChars > 0 &&
           (volumeBuffer[volumeChars - 1] == L'\\' ||
            volumeBuffer[volumeChars - 1] == L'\0')) {
        volumeChars--;
    }

    totalChars = volumeChars + 1 + (chars - skip - 1) + 1;
    buffer = ExAllocatePool2(POOL_FLAG_NON_PAGED,
                             totalChars * sizeof(WCHAR),
                             ENC_POOL_TAG);

    if (buffer == NULL) {
        return FALSE;
    }

    RtlCopyMemory(buffer, volumeBuffer, volumeChars * sizeof(WCHAR));
    buffer[volumeChars] = L'\\';
    RtlCopyMemory(buffer + volumeChars + 1,
                  Name + skip + 1,
                  (chars - skip - 1) * sizeof(WCHAR));
    buffer[totalChars - 1] = L'\0';

    Normalized->Buffer = buffer;
    Normalized->Length = (USHORT)((totalChars - 1) * sizeof(WCHAR));
    Normalized->MaximumLength = (USHORT)(totalChars * sizeof(WCHAR));
    return TRUE;
}


NTSTATUS
EncGetRenameDestinationInfo(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Out_ PFLT_FILE_NAME_INFORMATION *DestInfo
    )
{
    NTSTATUS status;
    HANDLE rootDirectory = NULL;
    PWSTR fileName = NULL;
    ULONG fileNameLength = 0;
    ULONG infoLength;
    ULONG nameOffset;
    BOOLEAN parsed = FALSE;
    BOOLEAN absolute = FALSE;
    BOOLEAN normalized = FALSE;
    UNICODE_STRING normalizedName;
    NTSTATUS firstStatus = STATUS_SUCCESS;

    *DestInfo = NULL;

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
        return STATUS_INVALID_PARAMETER;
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

    if (!parsed || KeGetCurrentIrql() > APC_LEVEL) {
        return STATUS_INVALID_PARAMETER;
    }

    RtlZeroMemory(&normalizedName, sizeof(normalizedName));
    normalized = EncNormalizeRenameDestination(FltObjects,
                                               fileName,
                                               fileNameLength,
                                               &normalizedName);
    absolute = (fileNameLength >= sizeof(WCHAR) && fileName[0] == L'\\');

    status = FltGetDestinationFileNameInformation(
                 FltObjects->Instance,
                 FltObjects->FileObject,
                 normalized ? NULL : rootDirectory,
                 normalized ? normalizedName.Buffer : fileName,
                 normalized ? normalizedName.Length : fileNameLength,
                 FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
                 DestInfo);
    firstStatus = status;

    if (!NT_SUCCESS(status) || *DestInfo == NULL) {
        //
        // ReplaceFile's internal rename can carry RootDirectory as a handle
        // instead of a fully resolved destination name; FltGetDestination can
        // then fail with OBJECT_NAME_INVALID even though the directory is
        // valid. Resolve the parent by handle and retry with a full path.
        //
        if (rootDirectory != NULL && fileNameLength != 0) {
            PFILE_OBJECT parent = NULL;
            PFLT_FILE_NAME_INFORMATION parentInfo = NULL;
            UNICODE_STRING full;
            SIZE_T bytes;
            PWCH buffer;

            RtlZeroMemory(&full, sizeof(full));
            status = ObReferenceObjectByHandle(
                         rootDirectory,
                         0,
                         *IoFileObjectType,
                         Data->RequestorMode == UserMode ? UserMode : KernelMode,
                         (PVOID *)&parent,
                         NULL);

            if (NT_SUCCESS(status) && parent != NULL) {
                status = FltGetFileNameInformationUnsafe(
                             parent,
                             FltObjects->Instance,
                             FLT_FILE_NAME_OPENED | FLT_FILE_NAME_QUERY_DEFAULT,
                             &parentInfo);
                ObDereferenceObject(parent);
            } else {
                parentInfo = NULL;
            }

            if (NT_SUCCESS(status) && parentInfo != NULL) {
                USHORT parentChars = parentInfo->Name.Length / sizeof(WCHAR);
                USHORT fileChars = (USHORT)(fileNameLength / sizeof(WCHAR));

                bytes = (parentChars + 1 + fileChars + 1) * sizeof(WCHAR);
                buffer = ExAllocatePool2(POOL_FLAG_NON_PAGED,
                                         bytes,
                                         ENC_POOL_TAG);

                if (buffer == NULL) {
                    status = STATUS_INSUFFICIENT_RESOURCES;
                } else {
                    RtlCopyMemory(buffer, parentInfo->Name.Buffer,
                                  parentInfo->Name.Length);

                    if (absolute) {
                        RtlCopyMemory(buffer, fileName, fileNameLength);
                        full.Length = fileChars * sizeof(WCHAR);
                    } else {
                        buffer[parentChars] = L'\\';
                        RtlCopyMemory(buffer + parentChars + 1,
                                      fileName,
                                      fileNameLength);
                        full.Length = (USHORT)((parentChars + 1 + fileChars) *
                                              sizeof(WCHAR));
                    }

                    buffer[full.Length / sizeof(WCHAR)] = L'\0';
                    full.Buffer = buffer;
                    full.MaximumLength = (USHORT)bytes;

                    status = FltGetDestinationFileNameInformation(
                                 FltObjects->Instance,
                                 FltObjects->FileObject,
                                 NULL,
                                 buffer,
                                 full.Length,
                                 FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
                                 DestInfo);

                    ExFreePoolWithTag(buffer, ENC_POOL_TAG);
                }
            }

            ENC_RELEASE_NAME_INFO(parentInfo);
        }
    }

    TraceLoggingWrite(g_hEncVaultTraceProvider,
                      "EncRenameDest",
                      TraceLoggingLevel(TRACE_LEVEL_INFORMATION),
                      TraceLoggingUInt32(
                          Data->Iopb->Parameters.SetFileInformation.FileInformationClass,
                          "InfoClass"),
                      TraceLoggingUInt32(rootDirectory != NULL ? 1u : 0u,
                                         "HasRoot"),
                      TraceLoggingUInt32(fileNameLength, "NameBytes"),
                      TraceLoggingUInt32(absolute ? 1u : 0u, "Absolute"),
                      TraceLoggingUInt32(normalized ? 1u : 0u, "Normalized"),
                      TraceLoggingCountedWideString(
                          normalized ? normalizedName.Buffer : L"",
                          normalized
                              ? (unsigned)(normalizedName.Length / sizeof(WCHAR))
                              : 0,
                          "NormalizedPath"),
                      TraceLoggingInt32((LONG)firstStatus, "FirstStatus"),
                      TraceLoggingInt32((LONG)status, "FinalStatus"),
                      TraceLoggingCountedWideString(
                          parsed && fileName != NULL ? fileName : L"",
                          parsed && fileName != NULL
                              ? (unsigned)((fileNameLength / sizeof(WCHAR)) > 128
                                               ? 128
                                               : (fileNameLength / sizeof(WCHAR)))
                              : 0,
                          "Name"));

    if (normalizedName.Buffer != NULL) {
        ExFreePoolWithTag(normalizedName.Buffer, ENC_POOL_TAG);
    }

    return status;
}


static
FLT_PREOP_CALLBACK_STATUS
EncPrepareDirectoryLifecycleSync(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PFLT_FILE_NAME_INFORMATION NameInfo,
    _In_ PCUNICODE_STRING OldRoot,
    _In_ PCUNICODE_STRING OldRelative,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
    )
/*++

Routine Description:

    Stage 4.2a pre-op half for a main-image directory rename/delete. A
    directory has no FileId of its own: its shadow namespace is the union of
    every file id below it at <root>\__@BFiles\<FileId>\IMG-*\...\<directory>.
    An in-box rename therefore renames that whole directory once per
    (FileId, ImageId) before the file system rename (rollback + deny on
    failure). A delete records only what the post-op has to clean up. A
    move-out directory rename is refused: the per-stream flush+purge cannot be
    expressed for an arbitrary subtree, and allowing it would expose cached
    plaintext after the position verdict changes.

--*/
{
    NTSTATUS status;
    FILE_INFORMATION_CLASS infoClass;
    BOOLEAN isRename;
    BOOLEAN isDelete;
    BOOLEAN destInBox = FALSE;
    BOOLEAN moved = FALSE;
    UNICODE_STRING newRoot;
    UNICODE_STRING newRelative;
    PFLT_FILE_NAME_INFORMATION destInfo = NULL;
    PENC_SYNC_INFO sync = NULL;

    RtlZeroMemory(&newRoot, sizeof(newRoot));
    RtlZeroMemory(&newRelative, sizeof(newRelative));

    infoClass = Data->Iopb->Parameters.SetFileInformation.FileInformationClass;
    isRename = EncIsRenameInformationClass(infoClass);
    isDelete = (infoClass == FileDispositionInformation ||
                infoClass == FileDispositionInformationEx);

    if (isRename) {

        status = EncGetRenameDestinationInfo(Data, FltObjects, &destInfo);

        if (!NT_SUCCESS(status) || destInfo == NULL) {
            ENC_TRACE_WARNING("sync:dir-destination-name", status);
            goto Deny;
        }

        destInBox = EncPolicyFindRoot(&destInfo->Name,
                                      &newRoot,
                                      &newRelative);

        if (!destInBox) {
            ENC_TRACE_WARNING("sync:dir-move-out", STATUS_ACCESS_DENIED);
            goto Deny;
        }

        if (!(RtlEqualUnicodeString(OldRoot, &newRoot, TRUE) &&
              RtlEqualUnicodeString(OldRelative, &newRelative, TRUE))) {

            status = EncViewMoveShadowDirectory(FltObjects->Instance,
                                                OldRoot,
                                                OldRelative,
                                                &newRoot,
                                                &newRelative,
                                                FALSE);

            if (!NT_SUCCESS(status)) {

                NTSTATUS rollbackStatus = EncViewMoveShadowDirectory(
                                             FltObjects->Instance,
                                             &newRoot,
                                             &newRelative,
                                             OldRoot,
                                             OldRelative,
                                             FALSE);

                if (!NT_SUCCESS(rollbackStatus)) {
                    ENC_TRACE_ERROR("sync:dir-rename-rollback",
                                    rollbackStatus);
                }

                ENC_TRACE_ERROR("sync:dir-rename-move", status);
                goto Deny;
            }

            moved = TRUE;
        }
    }

    sync = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*sync), ENC_POOL_TAG);

    if (sync == NULL) {
        ENC_TRACE_WARNING("sync:dir-alloc", STATUS_INSUFFICIENT_RESOURCES);
        goto Deny;
    }

    RtlZeroMemory(sync, sizeof(*sync));
    sync->Moved = moved;
    sync->SourceInBox = TRUE;
    sync->DestInBox = destInBox;
    sync->IsDelete = isDelete;
    sync->IsDirectory = TRUE;

    if (!EncSyncCopyString(&sync->OldRoot, OldRoot) ||
        !EncSyncCopyString(&sync->OldRelative, OldRelative) ||
        !EncSyncCopyString(&sync->NewRoot, &newRoot) ||
        !EncSyncCopyString(&sync->NewRelative, &newRelative)) {

        ENC_TRACE_WARNING("sync:dir-copy", STATUS_INSUFFICIENT_RESOURCES);
        goto Deny;
    }

    *CompletionContext = sync;

    TraceLoggingWrite(g_hEncVaultTraceProvider,
                      "EncSyncPrepare",
                      TraceLoggingLevel(TRACE_LEVEL_INFORMATION),
                      TraceLoggingUInt32(1u, "Directory"),
                      TraceLoggingUInt32(0u, "Directory"),
                      TraceLoggingUInt32(isDelete ? 1u : 0u, "Delete"),
                      TraceLoggingUInt32(destInBox ? 1u : 0u, "DestInBox"),
                      TraceLoggingUInt32(moved ? 1u : 0u, "Moved"));

    ENC_RELEASE_NAME_INFO(destInfo);
    ENC_RELEASE_NAME_INFO(NameInfo);
    return FLT_PREOP_SUCCESS_WITH_CALLBACK;

Deny:

    if (moved) {

        NTSTATUS rollbackStatus = EncViewMoveShadowDirectory(FltObjects->Instance,
                                                             &newRoot,
                                                             &newRelative,
                                                             OldRoot,
                                                             OldRelative,
                                                             FALSE);

        if (!NT_SUCCESS(rollbackStatus)) {
            ENC_TRACE_ERROR("sync:dir-rename-rollback", rollbackStatus);
        }
    }


    if (sync != NULL) {
        EncSyncFreeInfo(sync);
        sync = NULL;
    }

    ENC_RELEASE_NAME_INFO(destInfo);
    ENC_RELEASE_NAME_INFO(NameInfo);
    *CompletionContext = NULL;
    EncCompleteRequest(Data, STATUS_ACCESS_DENIED, 0);
    return FLT_PREOP_COMPLETE;
}


FLT_PREOP_CALLBACK_STATUS
EncPrepareLifecycleSync(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PENC_STREAM_CONTEXT Context,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
    )
{
    NTSTATUS status;
    FILE_INFORMATION_CLASS infoClass;
    BOOLEAN isRename;
    BOOLEAN isDelete;
    BOOLEAN oldInBox;
    BOOLEAN destInBox = FALSE;
    BOOLEAN moved = FALSE;
    ULONGLONG sourceFileId = 0;
    ULONGLONG replaceFileId = 0;
    UNICODE_STRING oldRoot;
    UNICODE_STRING oldRelative;
    UNICODE_STRING newRoot;
    UNICODE_STRING newRelative;
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    PFLT_FILE_NAME_INFORMATION destInfo = NULL;
    PENC_SYNC_INFO sync = NULL;
    PENC_PATH_REVISION pathUpdates = NULL;

    UNREFERENCED_PARAMETER(Context);

    RtlZeroMemory(&oldRoot, sizeof(oldRoot));
    RtlZeroMemory(&oldRelative, sizeof(oldRelative));
    RtlZeroMemory(&newRoot, sizeof(newRoot));
    RtlZeroMemory(&newRelative, sizeof(newRelative));

    infoClass = Data->Iopb->Parameters.SetFileInformation.FileInformationClass;
    isRename = EncIsRenameInformationClass(infoClass);
    isDelete = (infoClass == FileDispositionInformation ||
                infoClass == FileDispositionInformationEx);

    if (!isRename && !isDelete) {
        return FLT_PREOP_SUCCESS_WITH_CALLBACK;
    }

    status = FltGetFileNameInformation(Data,
                                       FLT_FILE_NAME_NORMALIZED |
                                           FLT_FILE_NAME_QUERY_DEFAULT,
                                       &nameInfo);

    if (!NT_SUCCESS(status) || nameInfo == NULL) {
        ENC_TRACE_WARNING("sync:name", status);
        goto Deny;
    }

    oldInBox = EncPolicyFindRoot(&nameInfo->Name, &oldRoot, &oldRelative);

    if (!oldInBox) {
        ENC_TRACE_WARNING("sync:not-in-box", STATUS_ACCESS_DENIED);
        goto Deny;
    }

    //
    // Resolve the file id through our own attributes-capable handle instead of
    // querying the application's file object: a rename/delete handle can be
    // opened with DELETE only, and FileInternalInformation would then fail the
    // A directory has no FileId tree of its own; the 4.2a branch below moves its
    // whole shadow subtree (per FileId/ImageId) instead of being skipped.
    //
    status = EncViewQueryFileIdByPath(FltObjects->Instance,
                                      &nameInfo->Name,
                                      &sourceFileId);

    if (status == STATUS_FILE_IS_A_DIRECTORY) {
        return EncPrepareDirectoryLifecycleSync(Data,
                                              FltObjects,
                                              nameInfo,
                                              &oldRoot,
                                              &oldRelative,
                                              CompletionContext);
    }

    if (!NT_SUCCESS(status) || sourceFileId == 0) {

        //
        // Delete-pending is the normal failure here for a second handle of
        // the same shell delete: the path open in EncViewQueryFileIdByPath
        // cannot re-open a file that is already marked for deletion. The
        // application's own file object is still valid (Explorer opens a
        // delete handle with FILE_READ_ATTRIBUTES), so query its file id
        // through that object instead of opening the path again.
        //
        status = EncFileQueryFileId(FltObjects->Instance,
                                    FltObjects->FileObject,
                                    &sourceFileId);
    }

    if (!NT_SUCCESS(status) || sourceFileId == 0) {

        if (isDelete) {
            //
            // The file is already delete-pending or gone. A delete must not
            // fail with an access-denied popup after Windows has removed the
            // directory entry; skip the shadow sync (orphan B images are
            // encrypted and clean-orphan-shadows.ps1 removes them) and let
            // the file system answer the delete.
            //
            ENC_TRACE_WARNING("sync:file-id-delete-skip", status);

            if (nameInfo != NULL) {
                ENC_RELEASE_NAME_INFO(nameInfo);
            }

            *CompletionContext = NULL;
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }

        ENC_TRACE_WARNING("sync:file-id", status);
        goto Deny;
    }

    if (isRename) {

        status = EncGetRenameDestinationInfo(Data, FltObjects, &destInfo);

        if (!NT_SUCCESS(status) || destInfo == NULL) {
            ENC_TRACE_WARNING("sync:destination-name", status);
            goto Deny;
        }

        destInBox = EncPolicyFindRoot(&destInfo->Name, &newRoot, &newRelative);

        if (!destInBox) {
            //
            // Move-out: the stream cache may hold plaintext pages from earlier
            // in-box reads. The context-bearing path purges them through
            // EncCheckRenameOutOfBox; a metadata-only rename handle has no
            // context, so purge through a driver-opened read-write handle here
            // and fail closed when that is impossible (a mapped view would
            // otherwise keep serving plaintext after the move).
            //
            status = EncViewPurgeMainImageCache(FltObjects->Instance,
                                                &nameInfo->Name);

            if (!NT_SUCCESS(status)) {
                ENC_TRACE_ERROR("sync:move-out-purge", status);
                goto Deny;
            }
        }

        if (destInBox) {

            BOOLEAN sameRoot = RtlEqualUnicodeString(&oldRoot, &newRoot, TRUE);
            BOOLEAN sameRelative = RtlEqualUnicodeString(&oldRelative,
                                                         &newRelative,
                                                         TRUE);

            if (!sameRoot || !sameRelative) {

                status = EncViewMoveShadowTree(FltObjects->Instance,
                                               &oldRoot,
                                               &oldRelative,
                                               &newRoot,
                                               &newRelative,
                                               sourceFileId,
                                               FALSE, &destInfo->Name, &pathUpdates);

                if (!NT_SUCCESS(status)) {

                    NTSTATUS rollbackStatus = EncViewMoveShadowTree(
                                                  FltObjects->Instance,
                                                  &newRoot,
                                                  &newRelative,
                                                  &oldRoot,
                                                  &oldRelative,
                                                  sourceFileId,
                                                  FALSE, NULL, NULL);

                    if (!NT_SUCCESS(rollbackStatus)) {
                        ENC_TRACE_ERROR("sync:rename-rollback", rollbackStatus);
                    }

                    ENC_TRACE_ERROR("sync:rename-move", status);
                    goto Deny;
                }

                moved = TRUE;
            }

            if (NT_SUCCESS(EncViewQueryFileIdByPath(FltObjects->Instance,
                                                     &destInfo->Name,
                                                     &replaceFileId)) &&
                replaceFileId == sourceFileId) {
                replaceFileId = 0;
            }
        }
    }

    sync = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*sync), ENC_POOL_TAG);

    if (sync == NULL) {
        ENC_TRACE_WARNING("sync:alloc", STATUS_INSUFFICIENT_RESOURCES);
        goto Deny;
    }

    RtlZeroMemory(sync, sizeof(*sync));

    sync->PathUpdates = pathUpdates;
    pathUpdates = NULL;
    sync->SourceFileId = sourceFileId;
    sync->ReplaceFileId = replaceFileId;
    sync->Moved = moved;
    sync->SourceInBox = oldInBox;
    sync->DestInBox = destInBox;
    sync->IsDelete = isDelete;

    if (!EncSyncCopyString(&sync->OldRoot, &oldRoot) ||
        !EncSyncCopyString(&sync->OldRelative, &oldRelative) ||
        !EncSyncCopyString(&sync->NewRoot, &newRoot) ||
        !EncSyncCopyString(&sync->NewRelative, &newRelative)) {

        ENC_TRACE_WARNING("sync:copy", STATUS_INSUFFICIENT_RESOURCES);
        goto Deny;
    }

    *CompletionContext = sync;

    TraceLoggingWrite(g_hEncVaultTraceProvider,
                      "EncSyncPrepare",
                      TraceLoggingLevel(TRACE_LEVEL_INFORMATION),
                      TraceLoggingUInt32(0u, "Directory"),
                      TraceLoggingUInt32(isDelete ? 1u : 0u, "Delete"),
                      TraceLoggingUInt32(destInBox ? 1u : 0u, "DestInBox"),
                      TraceLoggingUInt32(moved ? 1u : 0u, "Moved"),
                      TraceLoggingUInt64(sourceFileId, "SourceFileId"),
                      TraceLoggingUInt64(replaceFileId, "ReplaceFileId"));

    if (destInfo != NULL) {
        ENC_RELEASE_NAME_INFO(destInfo);
    }

    if (nameInfo != NULL) {
        ENC_RELEASE_NAME_INFO(nameInfo);
    }

    return FLT_PREOP_SUCCESS_WITH_CALLBACK;

Deny:

    if (moved && !isDelete) {

        //
        // The forward move already succeeded and a later step failed (sync
        // allocation / string copy): put the B set back before denying the
        // rename, so a refused rename never leaves a half-applied move.
        //
        NTSTATUS rollbackStatus = EncViewMoveShadowTree(FltObjects->Instance,
                                                        &newRoot,
                                                        &newRelative,
                                                        &oldRoot,
                                                        &oldRelative,
                                                        sourceFileId,
                                                        FALSE, NULL, NULL);

        if (!NT_SUCCESS(rollbackStatus)) {
            ENC_TRACE_ERROR("sync:rename-rollback", rollbackStatus);
        }
    }


    EncContextFinishRenames(&pathUpdates, FALSE);
    if (sync != NULL) {
        EncSyncFreeInfo(sync);
        sync = NULL;
    }

    if (destInfo != NULL) {
        ENC_RELEASE_NAME_INFO(destInfo);
    }

    if (nameInfo != NULL) {
        ENC_RELEASE_NAME_INFO(nameInfo);
    }

    *CompletionContext = NULL;
    EncCompleteRequest(Data, STATUS_ACCESS_DENIED, 0);
    return FLT_PREOP_COMPLETE;
}


FLT_PREOP_CALLBACK_STATUS
EncPreLifecycleSyncForContextless(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
    )
/*++

Routine Description:

    Stage 4.1 for a rename/delete of an in-box main image whose create left no
    stream context (the create router keeps metadata-only handles, which is
    exactly the shape Explorer/PowerShell use for rename and delete, on the
    raw A-image path). The shadow tree is keyed by the file id, so no context
    is needed: resolve the path, confirm it is in the box and not in the
    private namespace, then reuse EncPrepareLifecycleSync.

--*/
{
    NTSTATUS status;
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;

    status = FltGetFileNameInformation(Data,
                                       FLT_FILE_NAME_NORMALIZED |
                                           FLT_FILE_NAME_QUERY_DEFAULT,
                                       &nameInfo);

    if (!NT_SUCCESS(status) || nameInfo == NULL) {
        return FLT_PREOP_SUCCESS_WITH_CALLBACK;
    }

    if (EncViewIsShadowPath(&nameInfo->Name) ||
        !EncPolicyPathIsInBox(&nameInfo->Name)) {

        ENC_RELEASE_NAME_INFO(nameInfo);
        return FLT_PREOP_SUCCESS_WITH_CALLBACK;
    }

    ENC_RELEASE_NAME_INFO(nameInfo);

    return EncPrepareLifecycleSync(Data, FltObjects, NULL, CompletionContext);
}


//
// Permission bookkeeping for a rename-replace (Doc/06 §4.2).
//
// The replacement deletes the destination file and moves the source onto its
// path, so the destination path's server policy must follow the surviving
// file id. Without this the replaced file's entry would linger (keyed by an id
// that no longer exists) while the surviving file had none - the create gate
// would see the old mask and the data paths would see none.
//
// The source's own entry (a managed file renamed over another managed file) is
// dropped for the same reason: the surviving path is governed by the
// destination's mask, not by the source's old one.
//
static
VOID
EncSyncReKeyPermissions(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFLT_CALLBACK_DATA Data,
    _In_ PENC_SYNC_INFO Sync
    )
{
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    ULONGLONG newFileId = 0;
    ULONG targetMask = 0;
    NTSTATUS status;

    if (Sync->IsDelete ||
        Sync->ReplaceFileId == 0 ||
        Data->Iopb->TargetFileObject == NULL) {
        return;
    }

    if (!NT_SUCCESS(FltGetFileNameInformationUnsafe(
                        Data->Iopb->TargetFileObject,
                        Instance,
                        FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
                        &nameInfo)) ||
        nameInfo == NULL) {
        return;
    }

    //
    // Resolve the surviving file id through the driver's own
    // attributes-capable handle: a rename/delete handle can be opened with
    // DELETE only, where FileInternalInformation on the application's file
    // object fails. The path now names the surviving file, so the path open
    // cannot race the rename (the post-op already committed it).
    //
    if (!NT_SUCCESS(EncViewQueryFileIdByPath(Instance,
                                             &nameInfo->Name,
                                             &newFileId)) ||
        newFileId == 0) {

        if (!NT_SUCCESS(EncFileQueryFileId(Instance,
                                           Data->Iopb->TargetFileObject,
                                           &newFileId)) ||
            newFileId == 0) {
            ENC_TRACE_WARNING("commit:new-file-id", STATUS_INVALID_DEVICE_STATE);
            goto Exit;
        }
    }

    if (!EncFilePermissionQuery(Sync->ReplaceFileId, NULL, &targetMask)) {
        //
        // The replaced file was not a managed file; the surviving file keeps
        // whatever entry it had (a draft stays a draft).
        //
        goto Exit;
    }

    //
    // Re-key, do not merge: the path now holds the surviving file and the
    // server policy for that path is the destination's mask. Store first, so
    // a failure (table full, over-long path) leaves the old entry in place -
    // its path is the destination path, so the path-keyed create gate keeps
    // working.
    //
    status = EncFilePermissionSetByFileId(newFileId,
                                          &nameInfo->Name,
                                          targetMask);

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("commit:permission-set", status);
        goto Exit;
    }

    EncFilePermissionRemoveByFileId(Sync->ReplaceFileId);

    ENC_DBG("commit: mask 0x%X re-keyed to fileid 0x%llX\n",
            targetMask,
            newFileId);

Exit:
    ENC_RELEASE_NAME_INFO(nameInfo);
}


static
VOID
EncFinishLifecycleSync(
    _In_ PFLT_INSTANCE Instance,
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PVOID CompletionContext
    )
{
    PENC_SYNC_INFO sync = (PENC_SYNC_INFO)CompletionContext;

    if (sync == NULL) {
        return;
    }

    if (NT_SUCCESS(Data->IoStatus.Status)) {
        EncContextFinishRenames(&sync->PathUpdates, TRUE);
    }

    if (sync->IsDirectory) {

        //
        // Stage 4.2a: a directory has no FileId; the pre-op moved (or, for a
        // delete, only recorded) the shadow directory tree. Cleanup below is
        // best effort and honours application share modes.
        //
        if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
            ENC_TRACE_WARNING("sync:dir-finish-irql",
                              STATUS_INVALID_DEVICE_STATE);
        } else if (NT_SUCCESS(Data->IoStatus.Status)) {

            if (sync->IsDelete) {
                (VOID)EncViewCleanupShadowDirectory(Instance,
                                                    &sync->OldRoot,
                                                    &sync->OldRelative);
            } else if (!sync->DestInBox) {
                (VOID)EncViewCleanupShadowDirectory(Instance,
                                                    &sync->OldRoot,
                                                    &sync->OldRelative);
            }

        } else if (sync->Moved) {

            NTSTATUS rollbackStatus = EncViewMoveShadowDirectory(Instance,
                                                                 &sync->NewRoot,
                                                                 &sync->NewRelative,
                                                                 &sync->OldRoot,
                                                                 &sync->OldRelative,
                                                                 FALSE);

            if (!NT_SUCCESS(rollbackStatus)) {
                ENC_TRACE_ERROR("sync:dir-post-rollback", rollbackStatus);
            }
        }

        TraceLoggingWrite(g_hEncVaultTraceProvider,
                          "EncSyncFinish",
                          TraceLoggingLevel(TRACE_LEVEL_INFORMATION),
                          TraceLoggingInt32((LONG)Data->IoStatus.Status, "Status"),
                          TraceLoggingUInt32(1u, "Directory"),
                          TraceLoggingUInt32(sync->IsDelete ? 1u : 0u, "Delete"),
                          TraceLoggingUInt32(sync->Moved ? 1u : 0u, "Moved"),
                          TraceLoggingUInt32(sync->DestInBox ? 1u : 0u, "DestInBox"));

        EncSyncFreeInfo(sync);
        return;
    }
    if (NT_SUCCESS(Data->IoStatus.Status)) {

        //
        // The cleanup below opens/deletes shadow files; that needs PASSIVE.
        // A post-op above PASSIVE leaves the shadows to the orphan sweep
        // rather than issuing I/O at a bad IRQL.
        //
        if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
            ENC_TRACE_WARNING("sync:finish-irql", STATUS_INVALID_DEVICE_STATE);
            EncSyncFreeInfo(sync);
            return;
        }

        if (sync->IsDelete) {

            (VOID)EncViewDeleteShadowTree(Instance,
                                          &sync->OldRoot,
                                          &sync->OldRelative,
                                          sync->SourceFileId);

        } else if (!sync->DestInBox && sync->SourceInBox) {

            (VOID)EncViewDeleteShadowTree(Instance,
                                          &sync->OldRoot,
                                          &sync->OldRelative,
                                          sync->SourceFileId);

        } else if (sync->ReplaceFileId != 0) {

            //
            // Phase 3a: a temp file replaced an existing target. The target's
            // still-open B handles must follow the new O, not die with the old
            // shadow. Recreate a B shadow for the new O per open image id and
            // remap every matching context before retiring the old shadow.
            //
            NTSTATUS remapStatus = EncContextRemapRenameOver(Instance,
                                                            &sync->NewRoot,
                                                            &sync->NewRelative,
                                                            sync->ReplaceFileId,
                                                            sync->SourceFileId);

            TraceLoggingWrite(g_hEncVaultTraceProvider,
                              "EncContextRemap",
                              TraceLoggingLevel(TRACE_LEVEL_INFORMATION),
                              TraceLoggingInt32((LONG)remapStatus, "Status"),
                              TraceLoggingUInt64(sync->ReplaceFileId, "ReplacedFileId"),
                              TraceLoggingUInt64(sync->SourceFileId, "SourceFileId"));

            //
            // No open context (the common Explorer/rename case) or a complete
            // remap: the old shadow is now unreferenced. On a remap failure we
            // keep it rather than turning a recoverable mismatch into a silent
            // unlink of the only B copy; the orphan cleaner can retire it.
            //
            if (remapStatus == STATUS_NOT_FOUND || NT_SUCCESS(remapStatus)) {
                (VOID)EncViewDeleteShadowTree(Instance,
                                              &sync->NewRoot,
                                              &sync->NewRelative,
                                              sync->ReplaceFileId);
            } else {
                ENC_TRACE_ERROR("sync:rename-over-remap", remapStatus);
            }
        }

        //
        // A successful rename of a draft is a commit (the set-info gate only
        // allows a draft rename over a managed destination), and a successful
        // delete retires the file; either way the draft record must go. The
        // file id survives the rename, so SourceFileId is the right key.
        //
        EncDraftClear(sync->SourceFileId);

        if (sync->ReplaceFileId != 0) {
            EncDraftClear(sync->ReplaceFileId);
        }

        //
        // A successful replace re-keys the destination's mask to the
        // surviving file id (a draft commit lands here too).
        //
        EncSyncReKeyPermissions(Instance, Data, sync);

    } else if (sync->Moved && !sync->IsDelete) {

        if (KeGetCurrentIrql() == PASSIVE_LEVEL) {

            NTSTATUS rollbackStatus = EncViewMoveShadowTree(Instance,
                                                            &sync->NewRoot,
                                                            &sync->NewRelative,
                                                            &sync->OldRoot,
                                                            &sync->OldRelative,
                                                            sync->SourceFileId,
                                                            FALSE, NULL, NULL);

            if (!NT_SUCCESS(rollbackStatus)) {
                ENC_TRACE_ERROR("sync:post-rollback", rollbackStatus);
            }
        } else {
            ENC_TRACE_WARNING("sync:post-rollback-irql",
                              STATUS_INVALID_DEVICE_STATE);
        }
    }

    TraceLoggingWrite(g_hEncVaultTraceProvider,
                      "EncSyncFinish",
                      TraceLoggingLevel(TRACE_LEVEL_INFORMATION),
                      TraceLoggingInt32((LONG)Data->IoStatus.Status, "Status"),
                      TraceLoggingUInt32(sync->IsDirectory ? 1u : 0u, "Directory"),
                      TraceLoggingUInt32(sync->IsDelete ? 1u : 0u, "Delete"),
                      TraceLoggingUInt32(sync->Moved ? 1u : 0u, "Moved"),
                      TraceLoggingUInt32(sync->DestInBox ? 1u : 0u, "DestInBox"),
                      TraceLoggingUInt64(sync->SourceFileId, "SourceFileId"),
                      TraceLoggingUInt64(sync->ReplaceFileId, "ReplaceFileId"),
                      TraceLoggingCountedWideString(
                          sync->OldRoot.Buffer != NULL ? sync->OldRoot.Buffer : L"",
                          (USHORT)(sync->OldRoot.Length / sizeof(WCHAR)),
                          "OldRoot"),
                      TraceLoggingCountedWideString(
                          sync->OldRelative.Buffer != NULL ? sync->OldRelative.Buffer : L"",
                          (USHORT)(sync->OldRelative.Length / sizeof(WCHAR)),
                          "OldRelative"),
                      TraceLoggingCountedWideString(
                          sync->NewRoot.Buffer != NULL ? sync->NewRoot.Buffer : L"",
                          (USHORT)(sync->NewRoot.Length / sizeof(WCHAR)),
                          "NewRoot"),
                      TraceLoggingCountedWideString(
                          sync->NewRelative.Buffer != NULL ? sync->NewRelative.Buffer : L"",
                          (USHORT)(sync->NewRelative.Length / sizeof(WCHAR)),
                          "NewRelative"));

    EncSyncFreeInfo(sync);
}


FLT_POSTOP_CALLBACK_STATUS
EncPostSetInformation(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID CompletionContext,
    _In_ FLT_POST_OPERATION_FLAGS Flags
    )
/*++

Routine Description:

    After a successful rename three pieces of phase-5/6 state are refreshed,
    from one name query at the file's new name:

      * the directory-verdict cache is flushed (its entries are keyed by
        full path, so a rename invalidates at least the renamed file's
        entry - and renames are rare enough that dropping the whole cache is
        simpler than tracking which names changed);
      * the renamed stream's InBox bit is re-evaluated. A rename is the only
        way a file changes box membership without a new stream being
        created, so this is where "moving the file out locks it" (and
        moving it back restores it) is realized for streams that already
        carry a context;
      * phase 5d: a PLAINTEXT file that just moved into the box is converted
        in place (EncConvertFileInPlace) - mv-in must not leave plaintext
 inside the box. Already-encrypted files and MZ images are
        skipped by the conversion itself; the rename cannot be failed from
        here, so a conversion error is reported and the file is left alone.

--*/
{
    PENC_STREAM_CONTEXT context = NULL;
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    NTSTATUS status;

    

    if (FlagOn(Flags, FLTFL_POST_OPERATION_DRAINING)) {
        //
        // Draining cannot do I/O; drop the sync state (the orphan sweep is the
        // backstop for the unload-drain window).
        //
        if (CompletionContext != NULL) {
            EncSyncFreeInfo((PENC_SYNC_INFO)CompletionContext);
        }
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    //
    // Multi-image stage 4.1: commit or roll back the rename/delete sync the
    // pre-op prepared (see EncPrepareLifecycleSync).
    //
    if (CompletionContext != NULL) {
        EncFinishLifecycleSync(FltObjects->Instance, Data, CompletionContext);
    }

    if (NT_SUCCESS(Data->IoStatus.Status) &&
        EncIsRenameInformationClass(
            Data->Iopb->Parameters.SetFileInformation.FileInformationClass)) {

        EncDirCacheFlush();

        ENC_DBG_LVL(DPFLTR_TRACE_LEVEL,
                    "rename: directory verdict cache flushed\n");

        if (!EncPolicyIsActive()) {
            return FLT_POSTOP_FINISHED_PROCESSING;
        }

        //
        // Unsafe variant: this is a post-operation callback, and the name it
        // must see is the NEW one the file system just applied.
        //
        status = FltGetFileNameInformationUnsafe(FltObjects->FileObject,
                                                 FltObjects->Instance,
                                                 FLT_FILE_NAME_NORMALIZED |
                                                     FLT_FILE_NAME_QUERY_DEFAULT,
                                                 &nameInfo);

        if (!NT_SUCCESS(status) || nameInfo == NULL) {
            return FLT_POSTOP_FINISHED_PROCESSING;
        }
        //
        // v11 server permissions: the entry is keyed by file id; its path is
        // the create-gate key and must follow the rename.
        //
        EncFilePermissionRefreshPathForFileObject(FltObjects->Instance,
                                                  FltObjects->FileObject,
                                                  &nameInfo->Name);

        //
        // Streams without a context have nothing to refresh: the plaintext
        // view was never attached, and a later open allocates a context with
        // the fresh verdict.
        //
        if (NT_SUCCESS(FltGetStreamContext(FltObjects->Instance,
                                           FltObjects->FileObject,
                                           &context)) &&
            context != NULL) {

            BOOLEAN inBoxNow = EncPolicyPathIsInBox(&nameInfo->Name);
            BOOLEAN wasInBox = context->InBox;

            //
            // A change of box membership invalidates the stream's cached
            // pages: they were produced under the old view (plaintext while
            // in the box, on-disk physical layout while out of it). Flush +
            // purge before the verdict flips - the flush's paging writes must
            // still take the old view's path.
            //
            // Move OUT: a stale plaintext page must not be handed out after
            // the position verdict changed; only a successful purge proves no
            // mapped view can still interpret the page space as plaintext.
            // Purge success and CcPurgeCacheSection's "will not purge mapped
            // files" rule are the discriminator.
            //
            // Move IN: drop the raw physical-layout pages the out-of-box
            // reads may have cached before the stream starts serving
            // plaintext again.
            //
            // The fail-closed check is the pre-op (EncCheckRenameOutOfBox):
            // it purges before the verdict changes and denies the rename
            // when the purge cannot run. This post-op purge is the
            // best-effort catch for the race window between the two (a
            // mapping created after the pre-op), and a failed purge here
            // leaves the stream fail-closed (paging reads denied).
            //
            if (context->IsEncrypted && wasInBox != inBoxNow) {
                if (KeGetCurrentIrql() == PASSIVE_LEVEL) {
                    NTSTATUS purgeStatus = EncPagingPurgeStreamCache(
                                               FltObjects->Instance,
                                               FltObjects->FileObject,
                                               context);

                    if (!NT_SUCCESS(purgeStatus)) {
                        ENC_TRACE_ERROR(wasInBox ? "rename-out:purge"
                                                 : "rename-in:purge",
                                        purgeStatus);
                    }

                } else {
                    ENC_TRACE_WARNING("rename-out:purge-irql",
                                      STATUS_INVALID_DEVICE_STATE);
                }
            }

            context->InBox = inBoxNow;
            FltReleaseContext(context);

            ENC_DBG_LVL(DPFLTR_TRACE_LEVEL,
                        "rename: stream InBox refreshed to %u\n",
                        (ULONG)inBoxNow);
        }

        //
        // Phase 5d: the conversion does I/O, so it needs PASSIVE_LEVEL. A
        // rename that completed above it (rare) leaves the file to be
        // converted by the next... nothing does; report it.
        //
        if (EncPolicyPathIsInBox(&nameInfo->Name)) {
            if (KeGetCurrentIrql() == PASSIVE_LEVEL) {
                status = EncConvertFileInPlace(FltObjects, &nameInfo->Name, FALSE);

                if (!NT_SUCCESS(status)) {
                    ENC_TRACE_ERROR("EncConvertFileInPlace", status);
                }
            } else {
                ENC_TRACE_WARNING("EncConvertFileInPlace:irql", STATUS_INVALID_DEVICE_STATE);
            }
        }

        ENC_RELEASE_NAME_INFO(nameInfo);
    }

    return FLT_POSTOP_FINISHED_PROCESSING;
}
