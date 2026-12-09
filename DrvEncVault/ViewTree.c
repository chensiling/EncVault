/*++

Module Name:

    ViewTree.c

Abstract:

    Shadow-tree lifecycle: enumerate file-id/image-id shadows and rename/move/delete
    them together with the main image.

    Part of the View.c split (2026-11-01). The public contract, the shadow
    model and the path layout stay in View.h; helpers shared across the split
    files and the path-layout constants are declared in ViewPrivate.h.

Environment:

    Kernel mode (file system minifilter)

--*/

#include "Driver.h"
#include "ViewPrivate.h"
//
// Local helpers defined in this file.
//

static
NTSTATUS
EncViewEnumerateImageIds(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING Root,
    _In_ ULONGLONG FileId,
    _Out_writes_(MaxIds) PULONGLONG ImageIds,
    _In_ ULONG MaxIds,
    _Out_ PULONG Count
    );
static
VOID
EncViewTryDeletePath(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING Path,
    _In_ BOOLEAN Directory
    );
static
NTSTATUS
EncViewRenameShadowFile(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING OldPath,
    _In_ PCUNICODE_STRING NewPath,
    _In_ BOOLEAN ReplaceIfExists,
    _In_ ULONGLONG FileId,
    _In_opt_ PCUNICODE_STRING NewOriginalPath,
    _Inout_opt_ PENC_PATH_REVISION *PathUpdates
    );
static
NTSTATUS
EncViewEnumerateFileIds(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING Root,
    _Out_writes_(MaxIds) PULONGLONG FileIds,
    _In_ ULONG MaxIds,
    _Out_ PULONG Count
    );
static
NTSTATUS
EncViewRenameShadowDirectoryPath(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING OldPath,
    _In_ PCUNICODE_STRING NewPath
    );
static
VOID
EncViewTryDeleteDirectoryPath(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING Path
    );


static
VOID
EncViewTryDeletePath(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING Path,
    _In_ BOOLEAN Directory
    )
{
    NTSTATUS status;
    HANDLE handle = NULL;
    PFILE_OBJECT fileObject = NULL;
    FILE_DISPOSITION_INFORMATION disposition;

    status = EncFileOpenPath(Instance,
                             (PCUNICODE_STRING)Path,
                             DELETE | SYNCHRONIZE,
                             FILE_OPEN,
                             Directory ? FILE_DIRECTORY_FILE
                                       : FILE_NON_DIRECTORY_FILE,
                             0,
                             FILE_ATTRIBUTE_NORMAL,
                             &handle,
                             &fileObject);

    if (NT_SUCCESS(status)) {

        disposition.DeleteFile = TRUE;

        status = FltSetInformationFile(Instance,
                                       fileObject,
                                       &disposition,
                                       sizeof(disposition),
                                       FileDispositionInformation);
    }

    EncViewCloseHandle(&fileObject, &handle);
}


static
NTSTATUS
EncViewRenameShadowFile(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING OldPath,
    _In_ PCUNICODE_STRING NewPath,
    _In_ BOOLEAN ReplaceIfExists,
    _In_ ULONGLONG FileId,
    _In_opt_ PCUNICODE_STRING NewOriginalPath,
    _Inout_opt_ PENC_PATH_REVISION *PathUpdates
    )
{
    NTSTATUS status;
    HANDLE handle = NULL;
    PFILE_OBJECT fileObject = NULL;
    PFILE_RENAME_INFORMATION renameInfo = NULL;
    ULONG renameSize;
    PENC_STREAM_CONTEXT context = NULL;
    PENC_PATH_REVISION revision = NULL;

    status = EncFileOpenPath(Instance,
                             (PCUNICODE_STRING)OldPath,
                             DELETE | SYNCHRONIZE,
                             FILE_OPEN,
                             FILE_NON_DIRECTORY_FILE,
                             0,
                             FILE_ATTRIBUTE_NORMAL,
                             &handle,
                             &fileObject);

    if (!NT_SUCCESS(status)) {
        return status;
    }

    renameSize = FIELD_OFFSET(FILE_RENAME_INFORMATION, FileName) +
                 NewPath->Length;

    renameInfo = ExAllocatePool2(POOL_FLAG_NON_PAGED,
                                 renameSize,
                                 ENC_POOL_TAG);

    if (renameInfo == NULL) {
        EncViewCloseHandle(&fileObject, &handle);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    RtlZeroMemory(renameInfo, renameSize);
    renameInfo->ReplaceIfExists = ReplaceIfExists ? TRUE : FALSE;
    renameInfo->RootDirectory = NULL;
    renameInfo->FileNameLength = NewPath->Length;
    RtlCopyMemory(renameInfo->FileName,
                  NewPath->Buffer,
                  NewPath->Length);

    if (PathUpdates != NULL && NewOriginalPath != NULL) {
        status = FltGetStreamContext(Instance, fileObject, &context);
        if (NT_SUCCESS(status)) {
            if (context->ViewKind == EncViewKindShadow && context->ShadowFileId == FileId) {
                status = EncContextPrepareRename(context, NewOriginalPath, NewPath,
                                                  PathUpdates, &revision);
            } else {
                status = STATUS_INVALID_DEVICE_STATE;
            }
            FltReleaseContext(context);
        } else if (status == STATUS_NOT_FOUND) {
            status = STATUS_SUCCESS; // unopened B has no live context to update
        }
        if (!NT_SUCCESS(status)) {
            ExFreePoolWithTag(renameInfo, ENC_POOL_TAG);
            EncViewCloseHandle(&fileObject, &handle);
            return status;
        }
    }

    status = FltSetInformationFile(Instance,
                                   fileObject,
                                   renameInfo,
                                   renameSize,
                                   FileRenameInformation);

    if (revision != NULL && NT_SUCCESS(status)) {
        InterlockedExchange(&revision->State, 1);
    }
    ExFreePoolWithTag(renameInfo, ENC_POOL_TAG);
    EncViewCloseHandle(&fileObject, &handle);

    return status;
}


NTSTATUS
EncViewMoveShadowTree(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING OldRoot,
    _In_ PCUNICODE_STRING OldRelative,
    _In_ PCUNICODE_STRING NewRoot,
    _In_ PCUNICODE_STRING NewRelative,
    _In_ ULONGLONG FileId,
    _In_ BOOLEAN Reverse,
    _In_opt_ PCUNICODE_STRING NewOriginalPath,
    _Inout_opt_ PENC_PATH_REVISION *PathUpdates
    )
/*++

Routine Description:

    Moves (or, with Reverse, moves back) the B images of one main image after
    a rename inside the box: every ImageId's <relative> file is renamed from
    the old root/relative to the new root/relative pair. Missing source images
    are skipped (a B image that was never created needs no move). The first
    failure is returned; the caller rolls back with Reverse=TRUE.

--*/
{
    ULONGLONG imageIds[ENC_VIEW_MAX_IMAGE_IDS];
    ULONG count = 0;
    ULONG i;
    NTSTATUS status;
    PCUNICODE_STRING sourceRoot = Reverse ? NewRoot : OldRoot;
    PCUNICODE_STRING sourceRelative = Reverse ? NewRelative : OldRelative;
    PCUNICODE_STRING targetRoot = Reverse ? OldRoot : NewRoot;
    PCUNICODE_STRING targetRelative = Reverse ? OldRelative : NewRelative;

    if (OldRoot->Length == NewRoot->Length &&
        RtlEqualUnicodeString(OldRoot, NewRoot, TRUE) &&
        RtlEqualUnicodeString(OldRelative, NewRelative, TRUE)) {
        return STATUS_SUCCESS;
    }

    status = EncViewEnumerateImageIds(Instance,
                                      sourceRoot,
                                      FileId,
                                      imageIds,
                                      ENC_VIEW_MAX_IMAGE_IDS,
                                      &count);

    if (!NT_SUCCESS(status)) {
        return status;
    }

    for (i = 0; i < count; i++) {

        UNICODE_STRING sourcePath;
        UNICODE_STRING targetPath;

        RtlZeroMemory(&sourcePath, sizeof(sourcePath));
        RtlZeroMemory(&targetPath, sizeof(targetPath));

        status = EncViewBuildShadowPath(Instance, sourceRoot,
                                        sourceRelative,
                                        FileId,
                                        imageIds[i],
                                        &sourcePath);

        if (NT_SUCCESS(status)) {
            status = EncViewBuildShadowPath(Instance, targetRoot,
                                            targetRelative,
                                            FileId,
                                            imageIds[i],
                                            &targetPath);
        }

        if (!NT_SUCCESS(status)) {
            EncViewFreePath(&sourcePath);
            EncViewFreePath(&targetPath);
            return status;
        }

        //
        // The target directories (root, __@BFiles, FileId, IMG-, and the
        // intermediate relative components) may not exist after a move to a
        // new root/subdirectory. EncViewCreateShadowDirectories builds them
        // from the target path buffer itself.
        //
        status = EncViewCreateShadowDirectories(Instance, &targetPath);

        if (NT_SUCCESS(status)) {
            status = EncViewRenameShadowFile(Instance,
                                             &sourcePath,
                                             &targetPath,
                                             FALSE, FileId, NewOriginalPath, PathUpdates);
        }

        EncViewFreePath(&sourcePath);
        EncViewFreePath(&targetPath);

        if (status == STATUS_OBJECT_NAME_NOT_FOUND ||
            status == STATUS_OBJECT_PATH_NOT_FOUND ||
            status == STATUS_OBJECT_PATH_NOT_FOUND) {
            //
            // This image has no shadow of the file (it never opened it).
            //
            continue;
        }

        if (!NT_SUCCESS(status)) {
            return status;
        }
    }

    TraceLoggingWrite(g_hEncVaultTraceProvider,
                      "EncViewMove",
                      TraceLoggingLevel(TRACE_LEVEL_INFORMATION),
                      TraceLoggingUInt32(Reverse ? 1u : 0u, "Reverse"),
                      TraceLoggingUInt64(FileId, "FileId"),
                      TraceLoggingUInt32(count, "Images"));

    return STATUS_SUCCESS;
}


NTSTATUS
EncViewDeleteShadowTree(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING Root,
    _In_ PCUNICODE_STRING Relative,
    _In_ ULONGLONG FileId
    )
/*++

Routine Description:

    Deletes every B image of one main image after the main image itself was
    deleted: for each ImageId the <relative> file, then the now-empty
    intermediate relative directories, the IMG- directory and the FileId
    directory. Best effort: a path that cannot be removed (open handle, mapped
    view) is left for clean-orphan-shadows.ps1, which is the documented 3.2
    backstop.

--*/
{
    ULONGLONG imageIds[ENC_VIEW_MAX_IMAGE_IDS];
    ULONG count = 0;
    ULONG i;
    NTSTATUS status;
    UNICODE_STRING emptyRelative;
    UNICODE_STRING basePath;

    RtlZeroMemory(&emptyRelative, sizeof(emptyRelative));
    RtlZeroMemory(&basePath, sizeof(basePath));

    status = EncViewEnumerateImageIds(Instance,
                                      Root,
                                      FileId,
                                      imageIds,
                                      ENC_VIEW_MAX_IMAGE_IDS,
                                      &count);

    if (!NT_SUCCESS(status)) {
        return status;
    }

    for (i = 0; i < count; i++) {

        UNICODE_STRING shadowPath;
        UNICODE_STRING imageDirPath;
        ULONG shadowChars;
        ULONG imageDirChars;
        USHORT length;

        RtlZeroMemory(&shadowPath, sizeof(shadowPath));
        RtlZeroMemory(&imageDirPath, sizeof(imageDirPath));

        status = EncViewBuildShadowPath(Instance, Root,
                                        Relative,
                                        FileId,
                                        imageIds[i],
                                        &shadowPath);

        if (!NT_SUCCESS(status)) {
            return status;
        }

        EncViewTryDeletePath(Instance, &shadowPath, FALSE);

        //
        // Remove the intermediate directories of the relative path, deepest
        // first, stopping at the IMG- directory.
        //
        status = EncViewBuildShadowPath(Instance, Root,
                                        &emptyRelative,
                                        FileId,
                                        imageIds[i],
                                        &imageDirPath);

        if (NT_SUCCESS(status)) {

            shadowChars = shadowPath.Length / sizeof(WCHAR);
            imageDirChars = imageDirPath.Length / sizeof(WCHAR);
            length = (USHORT)shadowChars;

            while (length > imageDirChars) {

                USHORT index = (USHORT)(length - 1);

                while (index > 0 && shadowPath.Buffer[index] != L'\\') {
                    index--;
                }

                if (index <= imageDirChars) {
                    break;
                }

                shadowPath.Length = (USHORT)(index * sizeof(WCHAR));
                EncViewTryDeletePath(Instance, &shadowPath, TRUE);
                length = index;
            }

            EncViewTryDeletePath(Instance, &imageDirPath, TRUE);
        }

        EncViewFreePath(&shadowPath);
        EncViewFreePath(&imageDirPath);
    }

    TraceLoggingWrite(g_hEncVaultTraceProvider,
                      "EncViewDelete",
                      TraceLoggingLevel(TRACE_LEVEL_INFORMATION),
                      TraceLoggingUInt64(FileId, "FileId"),
                      TraceLoggingUInt32(count, "Images"));

    //
    // The per-file directory itself, and (if now empty) __@BFiles. The latter
    // is best effort only: another file's shadows usually keep it alive.
    //
    status = EncViewBuildShadowBasePath(Instance, Root, FileId, &basePath);

    if (NT_SUCCESS(status)) {
        EncViewTryDeletePath(Instance, &basePath, TRUE);
        EncViewFreePath(&basePath);
    }

    return STATUS_SUCCESS;
}


NTSTATUS
EncViewQueryFileIdByPath(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING Path,
    _Out_ PULONGLONG FileId
    )
/*++

Routine Description:

    Looks up the NTFS file id of O at Path through the driver's own handle
    (below this filter, so no view routing). Used by the rename-sync pre-op to
    learn the id of the file a replacing rename will overwrite. A missing file
    yields STATUS_OBJECT_NAME_NOT_FOUND with *FileId = 0; callers treat that as
    "no replacement shadow to clean up".

--*/
{
    NTSTATUS status;
    HANDLE handle = NULL;
    PFILE_OBJECT fileObject = NULL;

    *FileId = 0;

    status = EncFileOpenPath(Instance,
                             (PCUNICODE_STRING)Path,
                             FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                             FILE_OPEN,
                             FILE_NON_DIRECTORY_FILE,
                             IO_IGNORE_SHARE_ACCESS_CHECK,
                             FILE_ATTRIBUTE_NORMAL,
                             &handle,
                             &fileObject);

    if (NT_SUCCESS(status)) {
        status = EncFileQueryFileId(Instance, fileObject, FileId);
    }

    EncViewCloseHandle(&fileObject, &handle);

    return status;
}


NTSTATUS
EncViewPurgeMainImageCache(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING MainPath
    )
/*++

Routine Description:

    Flush + purge of the main image's cached pages through a driver-opened
    read-write handle. Used by the contextless rename pre-op: a metadata-only
    rename handle carries no stream context, so the context-based
    EncCheckRenameOutOfBox purge cannot run, yet moving the file out of the box
    must not leave plaintext pages behind (a later out-of-box read would be
    served from them). A failed purge is fail-closed at the caller.

--*/
{
    NTSTATUS status;
    HANDLE handle = NULL;
    PFILE_OBJECT fileObject = NULL;

    status = EncFileOpenPath(Instance,
                             (PCUNICODE_STRING)MainPath,
                             FILE_READ_DATA | FILE_WRITE_DATA | SYNCHRONIZE,
                             FILE_OPEN,
                             FILE_NON_DIRECTORY_FILE,
                             IO_IGNORE_SHARE_ACCESS_CHECK,
                             FILE_ATTRIBUTE_NORMAL,
                             &handle,
                             &fileObject);

    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = FltFlushBuffers2(Instance,
                              fileObject,
                              FLT_FLUSH_TYPE_FLUSH_AND_PURGE,
                              NULL);

    if (status == STATUS_CACHE_PAGE_LOCKED) {
        //
        // Success severity, but page invalidation failed; the caller must not
        // treat the cache as clean.
        //
        status = STATUS_SHARING_VIOLATION;
    }

    EncViewCloseHandle(&fileObject, &handle);

    return status;
}


static
NTSTATUS
EncViewEnumerateImageIds(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING Root,
    _In_ ULONGLONG FileId,
    _Out_writes_(MaxIds) PULONGLONG ImageIds,
    _In_ ULONG MaxIds,
    _Out_ PULONG Count
    )
/*++

Routine Description:

    Lists the IMG-<ImageId> directories below
    <root>\__@BFiles\<FileId>. Missing directory = zero images (the file has no
    B image yet). More than MaxIds images is refused rather than partially
    processed, so a caller cannot move half of a multi-B set.

--*/
{
    NTSTATUS status;
    UNICODE_STRING basePath;
    HANDLE handle = NULL;
    PFILE_OBJECT fileObject = NULL;
    PVOID buffer = NULL;
    ULONG returned = 0;
    BOOLEAN first = TRUE;
    ULONG idCount = 0;

    *Count = 0;

    status = EncViewBuildShadowBasePath(Instance, Root, FileId, &basePath);

    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = EncFileOpenPath(Instance,
                             &basePath,
                             FILE_LIST_DIRECTORY | SYNCHRONIZE,
                             FILE_OPEN,
                             FILE_DIRECTORY_FILE,
                             IO_IGNORE_SHARE_ACCESS_CHECK,
                             FILE_ATTRIBUTE_NORMAL,
                             &handle,
                             &fileObject);

    EncViewFreePath(&basePath);

    if (status == STATUS_OBJECT_NAME_NOT_FOUND ||
        status == STATUS_OBJECT_PATH_NOT_FOUND ||
        status == STATUS_OBJECT_PATH_NOT_FOUND) {
        return STATUS_SUCCESS;
    }

    if (!NT_SUCCESS(status)) {
        return status;
    }

    buffer = FltAllocatePoolAlignedWithTag(Instance,
                                           NonPagedPoolNx,
                                           4096,
                                           ENC_POOL_TAG);

    if (buffer == NULL) {
        EncViewCloseHandle(&fileObject, &handle);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    status = STATUS_SUCCESS;

    for (;;) {

        PUCHAR cursor;
        PUCHAR end;

        returned = 0;

        status = FltQueryDirectoryFile(Instance,
                                       fileObject,
                                       buffer,
                                       4096,
                                       FileNamesInformation,
                                       FALSE,
                                       NULL,
                                       first,
                                       &returned);

        first = FALSE;

        if (status == STATUS_NO_MORE_FILES) {
            status = STATUS_SUCCESS;
            break;
        }

        if (status == STATUS_OBJECT_NAME_NOT_FOUND ||
            status == STATUS_OBJECT_PATH_NOT_FOUND ||
            status == STATUS_OBJECT_PATH_NOT_FOUND) {
            status = STATUS_SUCCESS;
            break;
        }

        if (!NT_SUCCESS(status) && status != STATUS_BUFFER_OVERFLOW) {
            break;
        }

        if (returned == 0) {
            break;
        }

        cursor = (PUCHAR)buffer;
        end = cursor + returned;

        for (;;) {

            PFILE_NAMES_INFORMATION entry = (PFILE_NAMES_INFORMATION)cursor;
            ULONGLONG imageId = 0;

            if (entry->FileNameLength != 0 &&
                (cursor + FIELD_OFFSET(FILE_NAMES_INFORMATION, FileName) +
                 entry->FileNameLength) <= end &&
                EncViewImageNameToId(entry->FileName,
                                     entry->FileNameLength / sizeof(WCHAR),
                                     &imageId)) {

                if (idCount >= MaxIds) {
                    status = STATUS_BUFFER_OVERFLOW;
                    break;
                }

                ImageIds[idCount++] = imageId;
            }

            if (entry->NextEntryOffset == 0) {
                break;
            }

            cursor += entry->NextEntryOffset;

            if (cursor >= end) {
                break;
            }
        }

        if (status == STATUS_SUCCESS) {
            //
            // The whole directory fit in this call.
            //
            break;
        }

        if (status != STATUS_BUFFER_OVERFLOW) {
            break;
        }
    }

    FltFreePoolAlignedWithTag(Instance, buffer, ENC_POOL_TAG);
    EncViewCloseHandle(&fileObject, &handle);

    if (NT_SUCCESS(status)) {
        *Count = idCount;
    }

    return status;
}


static
NTSTATUS
EncViewEnumerateFileIds(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING Root,
    _Out_writes_(MaxIds) PULONGLONG FileIds,
    _In_ ULONG MaxIds,
    _Out_ PULONG Count
    )
/*++

Routine Description:

    Lists the per-file directories below <root>\__@BFiles. Missing directory =
    no shadows (success, zero ids). More than MaxIds dirs is refused so a
    directory rename is never applied to only part of its file set.

--*/
{
    NTSTATUS status;
    UNICODE_STRING rootPath;
    HANDLE handle = NULL;
    PFILE_OBJECT fileObject = NULL;
    PVOID buffer = NULL;
    BOOLEAN first = TRUE;
    ULONG idCount = 0;
    ULONG returned = 0;

    RtlZeroMemory(&rootPath, sizeof(rootPath));
    *Count = 0;

    status = EncViewBuildShadowRootPath(Instance, Root, &rootPath);

    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = EncFileOpenPath(Instance,
                             &rootPath,
                             FILE_LIST_DIRECTORY | SYNCHRONIZE,
                             FILE_OPEN,
                             FILE_DIRECTORY_FILE,
                             IO_IGNORE_SHARE_ACCESS_CHECK,
                             FILE_ATTRIBUTE_NORMAL,
                             &handle,
                             &fileObject);

    EncViewFreePath(&rootPath);

    if (status == STATUS_OBJECT_NAME_NOT_FOUND ||
        status == STATUS_OBJECT_PATH_NOT_FOUND) {
        return STATUS_SUCCESS;
    }

    if (!NT_SUCCESS(status)) {
        return status;
    }

    buffer = FltAllocatePoolAlignedWithTag(Instance,
                                           NonPagedPoolNx,
                                           4096,
                                           ENC_POOL_TAG);

    if (buffer == NULL) {
        EncViewCloseHandle(&fileObject, &handle);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    status = STATUS_SUCCESS;

    for (;;) {

        PUCHAR cursor;
        PUCHAR end;

        returned = 0;

        status = FltQueryDirectoryFile(Instance,
                                       fileObject,
                                       buffer,
                                       4096,
                                       FileNamesInformation,
                                       FALSE,
                                       NULL,
                                       first,
                                       &returned);

        first = FALSE;

        if (status == STATUS_NO_MORE_FILES ||
            status == STATUS_OBJECT_NAME_NOT_FOUND ||
            status == STATUS_OBJECT_PATH_NOT_FOUND) {
            status = STATUS_SUCCESS;
            break;
        }

        if (!NT_SUCCESS(status) && status != STATUS_BUFFER_OVERFLOW) {
            break;
        }

        if (returned == 0) {
            break;
        }

        cursor = (PUCHAR)buffer;
        end = cursor + returned;

        for (;;) {

            PFILE_NAMES_INFORMATION entry = (PFILE_NAMES_INFORMATION)cursor;
            ULONG nameChars = entry->FileNameLength / sizeof(WCHAR);
            BOOLEAN isFileId = (nameChars == ENC_SHADOW_ID_CHARS);

            if (isFileId) {
                ULONG i;

                for (i = 0; i < ENC_SHADOW_ID_CHARS; i++) {
                    if (!EncViewIsHexDigit(entry->FileName[i])) {
                        isFileId = FALSE;
                        break;
                    }
                }
            }

            if (isFileId &&
                (cursor + FIELD_OFFSET(FILE_NAMES_INFORMATION, FileName) +
                 entry->FileNameLength) <= end) {

                if (idCount >= MaxIds) {
                    status = STATUS_BUFFER_OVERFLOW;
                    break;
                }

                FileIds[idCount++] = EncViewHexToUlong64(entry->FileName,
                                                         ENC_SHADOW_ID_CHARS);
            }

            if (entry->NextEntryOffset == 0) {
                break;
            }

            cursor += entry->NextEntryOffset;

            if (cursor >= end) {
                break;
            }
        }

        if (status == STATUS_SUCCESS) {
            break;
        }

        if (status != STATUS_BUFFER_OVERFLOW) {
            break;
        }
    }

    FltFreePoolAlignedWithTag(Instance, buffer, ENC_POOL_TAG);
    EncViewCloseHandle(&fileObject, &handle);

    if (NT_SUCCESS(status)) {
        *Count = idCount;
    }

    return status;
}


static
NTSTATUS
EncViewRenameShadowDirectoryPath(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING OldPath,
    _In_ PCUNICODE_STRING NewPath
    )
{
    NTSTATUS status;
    HANDLE handle = NULL;
    PFILE_OBJECT fileObject = NULL;
    PFILE_RENAME_INFORMATION renameInfo = NULL;
    ULONG renameSize;

    //
    // Share modes are honoured (no IO_IGNORE_SHARE_ACCESS_CHECK): if an
    // application still holds a file below this directory without DELETE
    // sharing, the directory rename must fail (and the caller deny the rename)
    // rather than move a namespace under a live handle (FV10).
    //
    status = EncFileOpenPath(Instance,
                             (PCUNICODE_STRING)OldPath,
                             DELETE | SYNCHRONIZE,
                             FILE_OPEN,
                             FILE_DIRECTORY_FILE,
                             0,
                             FILE_ATTRIBUTE_NORMAL,
                             &handle,
                             &fileObject);

    if (!NT_SUCCESS(status)) {
        return status;
    }

    renameSize = FIELD_OFFSET(FILE_RENAME_INFORMATION, FileName) +
                 NewPath->Length;

    renameInfo = ExAllocatePool2(POOL_FLAG_NON_PAGED,
                                 renameSize,
                                 ENC_POOL_TAG);

    if (renameInfo == NULL) {
        EncViewCloseHandle(&fileObject, &handle);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    RtlZeroMemory(renameInfo, renameSize);
    renameInfo->ReplaceIfExists = FALSE;
    renameInfo->RootDirectory = NULL;
    renameInfo->FileNameLength = NewPath->Length;
    RtlCopyMemory(renameInfo->FileName,
                  NewPath->Buffer,
                  NewPath->Length);

    status = FltSetInformationFile(Instance,
                                   fileObject,
                                   renameInfo,
                                   renameSize,
                                   FileRenameInformation);

    ExFreePoolWithTag(renameInfo, ENC_POOL_TAG);
    EncViewCloseHandle(&fileObject, &handle);

    return status;
}


static
VOID
EncViewTryDeleteDirectoryPath(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING Path
    )
{
    NTSTATUS status;
    HANDLE handle = NULL;
    PFILE_OBJECT fileObject = NULL;
    FILE_DISPOSITION_INFORMATION disposition;

    status = EncFileOpenPath(Instance,
                             (PCUNICODE_STRING)Path,
                             DELETE | SYNCHRONIZE,
                             FILE_OPEN,
                             FILE_DIRECTORY_FILE,
                             0,
                             FILE_ATTRIBUTE_NORMAL,
                             &handle,
                             &fileObject);

    if (NT_SUCCESS(status)) {
        disposition.DeleteFile = TRUE;
        (VOID)FltSetInformationFile(Instance,
                                    fileObject,
                                    &disposition,
                                    sizeof(disposition),
                                    FileDispositionInformation);
    }

    EncViewCloseHandle(&fileObject, &handle);
}


NTSTATUS
EncViewMoveShadowDirectory(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING OldRoot,
    _In_ PCUNICODE_STRING OldRelative,
    _In_ PCUNICODE_STRING NewRoot,
    _In_ PCUNICODE_STRING NewRelative,
    _In_ BOOLEAN Reverse
    )
/*++

Routine Description:

    Moves (or, with Reverse, moves back) the B-image subtree of one main-image
    directory: for every FileId and every ImageId, the shadow directory
    <root>\__@BFiles\<FileId>\IMG-<ImageId>\<relative> is renamed to the new
    root/relative pair. Directories that do not exist are skipped (the file set
    under the directory may be empty). The first failure is returned; the
    caller rolls back with Reverse=TRUE.

--*/
{
    NTSTATUS status;
    PULONGLONG fileIds = NULL;
    ULONG fileIdCount = 0;
    ULONG fileIndex;
    ULONG moved = 0;
    PCUNICODE_STRING sourceRoot = Reverse ? NewRoot : OldRoot;
    PCUNICODE_STRING sourceRelative = Reverse ? NewRelative : OldRelative;
    PCUNICODE_STRING targetRoot = Reverse ? OldRoot : NewRoot;
    PCUNICODE_STRING targetRelative = Reverse ? OldRelative : NewRelative;

    if (OldRoot->Length == NewRoot->Length &&
        RtlEqualUnicodeString(OldRoot, NewRoot, TRUE) &&
        RtlEqualUnicodeString(OldRelative, NewRelative, TRUE)) {
        return STATUS_SUCCESS;
    }

    fileIds = ExAllocatePool2(POOL_FLAG_NON_PAGED,
                              ENC_VIEW_MAX_SHADOW_FILE_IDS * sizeof(ULONGLONG),
                              ENC_POOL_TAG);

    if (fileIds == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    status = EncViewEnumerateFileIds(Instance,
                                     sourceRoot,
                                     fileIds,
                                     ENC_VIEW_MAX_SHADOW_FILE_IDS,
                                     &fileIdCount);

    if (!NT_SUCCESS(status)) {
        ExFreePoolWithTag(fileIds, ENC_POOL_TAG);
        return status;
    }

    for (fileIndex = 0; fileIndex < fileIdCount; fileIndex++) {

        ULONGLONG imageIds[ENC_VIEW_MAX_IMAGE_IDS];
        ULONG imageCount = 0;
        ULONG imageIndex;

        status = EncViewEnumerateImageIds(Instance,
                                          sourceRoot,
                                          fileIds[fileIndex],
                                          imageIds,
                                          ENC_VIEW_MAX_IMAGE_IDS,
                                          &imageCount);

        if (!NT_SUCCESS(status)) {
            break;
        }

        for (imageIndex = 0; imageIndex < imageCount; imageIndex++) {

            UNICODE_STRING sourcePath;
            UNICODE_STRING targetPath;

            RtlZeroMemory(&sourcePath, sizeof(sourcePath));
            RtlZeroMemory(&targetPath, sizeof(targetPath));

            status = EncViewBuildShadowPath(Instance, sourceRoot,
                                            sourceRelative,
                                            fileIds[fileIndex],
                                            imageIds[imageIndex],
                                            &sourcePath);

            if (NT_SUCCESS(status)) {
                status = EncViewBuildShadowPath(Instance, targetRoot,
                                                targetRelative,
                                                fileIds[fileIndex],
                                                imageIds[imageIndex],
                                                &targetPath);
            }

            if (!NT_SUCCESS(status)) {
                EncViewFreePath(&sourcePath);
                EncViewFreePath(&targetPath);
                break;
            }

            //
            // Create the target's parent directories (the target directory
            // itself is created by the rename). EncViewCreateShadowDirectories
            // creates every component up to the last backslash.
            //
            status = EncViewCreateShadowDirectories(Instance, &targetPath);

            if (NT_SUCCESS(status)) {
                status = EncViewRenameShadowDirectoryPath(Instance,
                                                          &sourcePath,
                                                          &targetPath);
            }

            EncViewFreePath(&sourcePath);
            EncViewFreePath(&targetPath);

            if (status == STATUS_OBJECT_NAME_NOT_FOUND ||
                status == STATUS_OBJECT_PATH_NOT_FOUND) {
                status = STATUS_SUCCESS;
                continue;
            }

            if (!NT_SUCCESS(status)) {
                break;
            }

            moved++;
        }

        if (!NT_SUCCESS(status)) {
            break;
        }
    }

    ExFreePoolWithTag(fileIds, ENC_POOL_TAG);

    if (NT_SUCCESS(status)) {
        TraceLoggingWrite(g_hEncVaultTraceProvider,
                          "EncViewMoveDir",
                          TraceLoggingLevel(TRACE_LEVEL_INFORMATION),
                          TraceLoggingUInt32(Reverse ? 1u : 0u, "Reverse"),
                          TraceLoggingUInt32(fileIdCount, "FileIds"),
                          TraceLoggingUInt32(moved, "Moved"));
    }

    return status;
}


NTSTATUS
EncViewCleanupShadowDirectory(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING Root,
    _In_ PCUNICODE_STRING Relative
    )
/*++

Routine Description:

    Best-effort removal of the (now empty) shadow directories belonging to a
    deleted main-image directory: for every FileId/ImageId try the
    <relative> directory, its empty parents up to the IMG- directory, the IMG-
    directory, and finally the per-file directory. Non-empty paths are left for
    the next file delete / clean-orphan-shadows.ps1.

--*/
{
    NTSTATUS status;
    PULONGLONG fileIds = NULL;
    ULONG fileIdCount = 0;
    ULONG fileIndex;
    ULONG cleaned = 0;
    UNICODE_STRING emptyRelative;

    RtlZeroMemory(&emptyRelative, sizeof(emptyRelative));

    fileIds = ExAllocatePool2(POOL_FLAG_NON_PAGED,
                              ENC_VIEW_MAX_SHADOW_FILE_IDS * sizeof(ULONGLONG),
                              ENC_POOL_TAG);

    if (fileIds == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    status = EncViewEnumerateFileIds(Instance,
                                     Root,
                                     fileIds,
                                     ENC_VIEW_MAX_SHADOW_FILE_IDS,
                                     &fileIdCount);

    if (!NT_SUCCESS(status)) {
        ExFreePoolWithTag(fileIds, ENC_POOL_TAG);
        return status;
    }

    for (fileIndex = 0; fileIndex < fileIdCount; fileIndex++) {

        ULONGLONG imageIds[ENC_VIEW_MAX_IMAGE_IDS];
        ULONG imageCount = 0;
        ULONG imageIndex;

        status = EncViewEnumerateImageIds(Instance,
                                          Root,
                                          fileIds[fileIndex],
                                          imageIds,
                                          ENC_VIEW_MAX_IMAGE_IDS,
                                          &imageCount);

        if (!NT_SUCCESS(status)) {
            break;
        }

        for (imageIndex = 0; imageIndex < imageCount; imageIndex++) {

            UNICODE_STRING shadowPath;
            UNICODE_STRING imageDirPath;
            ULONG shadowChars;
            ULONG imageDirChars;
            USHORT length;

            RtlZeroMemory(&shadowPath, sizeof(shadowPath));
            RtlZeroMemory(&imageDirPath, sizeof(imageDirPath));

            status = EncViewBuildShadowPath(Instance, Root,
                                            Relative,
                                            fileIds[fileIndex],
                                            imageIds[imageIndex],
                                            &shadowPath);

            if (!NT_SUCCESS(status)) {
                break;
            }

            EncViewTryDeleteDirectoryPath(Instance, &shadowPath);

            status = EncViewBuildShadowPath(Instance, Root,
                                            &emptyRelative,
                                            fileIds[fileIndex],
                                            imageIds[imageIndex],
                                            &imageDirPath);

            if (NT_SUCCESS(status)) {

                shadowChars = shadowPath.Length / sizeof(WCHAR);
                imageDirChars = imageDirPath.Length / sizeof(WCHAR);
                length = (USHORT)shadowChars;

                while (length > imageDirChars) {

                    USHORT index = (USHORT)(length - 1);

                    while (index > 0 && shadowPath.Buffer[index] != L'\\') {
                        index--;
                    }

                    if (index <= imageDirChars) {
                        break;
                    }

                    shadowPath.Length = (USHORT)(index * sizeof(WCHAR));
                    EncViewTryDeleteDirectoryPath(Instance, &shadowPath);
                    length = index;
                }

                EncViewTryDeleteDirectoryPath(Instance, &imageDirPath);
            }

            EncViewFreePath(&shadowPath);
            EncViewFreePath(&imageDirPath);
            cleaned++;
        }

        if (!NT_SUCCESS(status)) {
            break;
        }

        {
            UNICODE_STRING basePath;

            RtlZeroMemory(&basePath, sizeof(basePath));

            if (NT_SUCCESS(EncViewBuildShadowBasePath(Instance, Root,
                                                      fileIds[fileIndex],
                                                      &basePath))) {
                EncViewTryDeleteDirectoryPath(Instance, &basePath);
                EncViewFreePath(&basePath);
            }
        }
    }

    ExFreePoolWithTag(fileIds, ENC_POOL_TAG);

    if (NT_SUCCESS(status)) {
        TraceLoggingWrite(g_hEncVaultTraceProvider,
                          "EncViewCleanupDir",
                          TraceLoggingLevel(TRACE_LEVEL_INFORMATION),
                          TraceLoggingUInt32(fileIdCount, "FileIds"),
                          TraceLoggingUInt32(cleaned, "Images"));
    }

    return status;
}
