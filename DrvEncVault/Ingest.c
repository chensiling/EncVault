/*++

Module Name:

    Ingest.c

Abstract:

    Commit a verified, already-encrypted EDLP file from the delivery staging
    directory into the box by an atomic rename on the same volume.

    Why not copy through the normal create/write path: the ordinary path would
    run adoption (second encryption) and expose a partial target while the copy
    is in progress. The rename is atomic: the target either does not exist or is
    the complete staged EDLP.

    Permission publication is split around the rename:
      * before it, a restrictive interim entry (RENAME only) is keyed by the
        (unchanged) file id, so a reader cannot open the target between rename
        and the final mask;
      * after it, the server mask is stored on the same file id with the final
        target path used by the create gate.

Environment:

    Kernel mode (file system minifilter)

--*/

#include "Driver.h"
#include "EncFileOps.h"
#include "FilePermissions.h"
#include "Header.h"
#include "Ingest.h"
#include "Layout.h"
#include "Policy.h"

static
NTSTATUS
EncIngestReadHeader(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT FileObject,
    _Out_writes_bytes_(ENC_HEADER_SIZE) PUCHAR Buffer
    )
{
    LARGE_INTEGER offset;
    ULONG bytesRead = 0;
    NTSTATUS status;

    offset.QuadPart = 0;

    status = FltReadFile(Instance,
                         FileObject,
                         &offset,
                         ENC_HEADER_SIZE,
                         Buffer,
                         FLTFL_IO_OPERATION_DO_NOT_UPDATE_BYTE_OFFSET,
                         &bytesRead,
                         NULL,
                         NULL);

    if (!NT_SUCCESS(status)) {
        return status;
    }

    return bytesRead == ENC_HEADER_SIZE ? STATUS_SUCCESS : STATUS_FILE_CORRUPT_ERROR;
}

NTSTATUS
EncIngestFromStaging(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING StagingPath,
    _In_ PCUNICODE_STRING TargetPath,
    _In_ ULONG PermissionMask,
    _In_ ULONG Flags,
    _Out_ PULONGLONG FileId,
    _Out_ PULONG PhysicalSize
    )
{
    NTSTATUS status;
    HANDLE stagingHandle = NULL;
    PFILE_OBJECT stagingObject = NULL;
    HANDLE existingHandle = NULL;
    PFILE_OBJECT existingObject = NULL;
    FILE_STANDARD_INFORMATION standardInfo;
    PENC_FILE_HEADER header = NULL;
    PFILE_RENAME_INFORMATION renameInfo = NULL;
    ULONG renameInfoSize;
    ULONG physicalSize = 0;
    ULONGLONG targetFileId = 0;
    BOOLEAN permissionSeeded = FALSE;
    BOOLEAN renamed = FALSE;
    BOOLEAN headerValidated = FALSE;
    BOOLEAN replace = (Flags & ENC_INGEST_FLAG_REPLACE) != 0;
    BOOLEAN targetExists = FALSE;
    ULONGLONG totalBlocks;
    ULONGLONG expectedSize;

    *FileId = 0;
    *PhysicalSize = 0;

    if (StagingPath == NULL || TargetPath == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    //
    // Staging must be outside the box (so no encryption/adoption/decryption
    // rule applies there), target inside it.
    //
    if (EncPolicyIsActive() && EncPolicyPathIsInBox(StagingPath)) {
        return STATUS_INVALID_PARAMETER;
    }

    if (!EncPolicyPathIsInBox(TargetPath)) {
        return STATUS_INVALID_PARAMETER;
    }

    //
    // Without ENC_INGEST_FLAG_REPLACE the target must be new: a failed ingest
    // must never delete a pre-existing file. With REPLACE the rename below
    // overwrites it atomically (old file or new file, never a partial one).
    //
    status = EncFileOpenPath(Instance,
                             TargetPath,
                             FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                             FILE_OPEN,
                             FILE_NON_DIRECTORY_FILE,
                             IO_IGNORE_SHARE_ACCESS_CHECK,
                             FILE_ATTRIBUTE_NORMAL,
                             &existingHandle,
                             &existingObject);

    if (NT_SUCCESS(status)) {
        EncFileCloseHandle(&existingObject, &existingHandle);

        if (!replace) {
            return STATUS_OBJECT_NAME_COLLISION;
        }

        targetExists = TRUE;
    }

    EncFileCloseHandle(&existingObject, &existingHandle);

    if (replace && targetExists) {
        //
        // The old file's permission entry is keyed by its file id; after the
        // replace that id is gone. Drop any entries stored for this path so
        // they cannot linger (the new entry is seeded below).
        //
        EncFilePermissionRemoveByPath(TargetPath);
    }

    //
    // DELETE is needed for the rename of the source.
    //
    status = EncFileOpenPath(Instance,
                             StagingPath,
                             DELETE | FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                             FILE_OPEN,
                             FILE_NON_DIRECTORY_FILE,
                             IO_IGNORE_SHARE_ACCESS_CHECK,
                             FILE_ATTRIBUTE_NORMAL,
                             &stagingHandle,
                             &stagingObject);

    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = FltQueryInformationFile(Instance,
                                     stagingObject,
                                     &standardInfo,
                                     sizeof(standardInfo),
                                     FileStandardInformation,
                                     NULL);

    if (!NT_SUCCESS(status)) {
        goto Done;
    }

    physicalSize = (ULONG)standardInfo.EndOfFile.QuadPart;

    if (physicalSize < ENC_HEADER_SIZE) {
        status = STATUS_FILE_CORRUPT_ERROR;
        goto Done;
    }

    header = FltAllocatePoolAlignedWithTag(Instance,
                                           NonPagedPoolNx,
                                           ENC_HEADER_SIZE,
                                           ENC_POOL_TAG);

    if (header == NULL) {
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto Done;
    }

    status = EncIngestReadHeader(Instance, stagingObject, (PUCHAR)header);

    if (!NT_SUCCESS(status)) {
        goto Done;
    }

    status = EncValidateFileHeaderBuffer(header);

    if (!NT_SUCCESS(status)) {
        goto Done;
    }

    totalBlocks = ((ULONGLONG)header->PlainSize + ENC_DATA_BLOCK_SIZE - 1) /
                  ENC_DATA_BLOCK_SIZE;
    expectedSize = ENC_HEADER_SIZE + totalBlocks * ENC_BLOCK_STRIDE;

    if ((ULONGLONG)physicalSize != expectedSize) {
        status = STATUS_FILE_CORRUPT_ERROR;
        goto Done;
    }

    headerValidated = TRUE;

    status = FltFlushBuffers(Instance, stagingObject);

    if (!NT_SUCCESS(status)) {
        goto Done;
    }

    status = EncFileQueryFileId(Instance, stagingObject, &targetFileId);

    if (!NT_SUCCESS(status)) {
        goto Done;
    }

    //
    // Seed a restrictive interim mask: only RENAME (needed by the commit
    // rename) is allowed, so the window between rename and the final mask
    // cannot serve a read/write/delete. The file id survives the rename.
    //
    status = EncFilePermissionSetByFileId(targetFileId,
                                          TargetPath,
                                          ENC_PERM_RENAME);

    if (!NT_SUCCESS(status)) {
        goto Done;
    }

    permissionSeeded = TRUE;

    renameInfoSize = sizeof(FILE_RENAME_INFORMATION) + TargetPath->Length;
    renameInfo = FltAllocatePoolAlignedWithTag(Instance,
                                               NonPagedPoolNx,
                                               renameInfoSize,
                                               ENC_POOL_TAG);

    if (renameInfo == NULL) {
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto Done;
    }

    RtlZeroMemory(renameInfo, renameInfoSize);
    renameInfo->ReplaceIfExists = replace ? TRUE : FALSE;
    renameInfo->RootDirectory = NULL;
    renameInfo->FileNameLength = TargetPath->Length;
    RtlCopyMemory(renameInfo->FileName,
                  TargetPath->Buffer,
                  TargetPath->Length);

    status = FltSetInformationFile(Instance,
                                   stagingObject,
                                   renameInfo,
                                   renameInfoSize,
                                   FileRenameInformation);

    if (!NT_SUCCESS(status)) {
        goto Done;
    }

    renamed = TRUE;

    //
    // Final server mask, keyed by the same file id but stored with the final
    // path (the create gate uses the path; the post-rename refresh would also
    // set it, but doing it explicitly pins the final mask).
    //
    status = EncFilePermissionSetByFileId(targetFileId,
                                          TargetPath,
                                          PermissionMask);

    if (!NT_SUCCESS(status)) {
        goto Done;
    }

    *FileId = targetFileId;
    *PhysicalSize = physicalSize;

Done:

    if (renameInfo != NULL) {
        FltFreePoolAlignedWithTag(Instance, renameInfo, ENC_POOL_TAG);
    }

    if (header != NULL) {
        FltFreePoolAlignedWithTag(Instance, header, ENC_POOL_TAG);
    }

    EncFileCloseHandle(&stagingObject, &stagingHandle);

    if (!NT_SUCCESS(status)) {

        if (renamed) {
            //
            // The file is already visible at the target; leave the interim
            // restrictive mask in place (fail closed) rather than removing the
            // entry and exposing the file with default permissions.
            //
        } else if (permissionSeeded) {
            //
            // Nothing was renamed; drop the staging file's interim entry.
            //
            EncFilePermissionRemoveByFileId(targetFileId);
        }

        (void)headerValidated;
        *FileId = 0;
        *PhysicalSize = 0;
    }

    return status;
}

NTSTATUS
EncIngestDirectory(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING TargetPath,
    _In_ ULONG PermissionMask,
    _Out_ PULONGLONG FileId
    )
{
    HANDLE handle = NULL;
    PFILE_OBJECT fileObject = NULL;
    ULONGLONG targetFileId = 0;
    NTSTATUS status;

    *FileId = 0;

    if (Instance == NULL || TargetPath == NULL || TargetPath->Buffer == NULL ||
        TargetPath->Length == 0 || !EncPolicyPathIsInBox(TargetPath)) {
        return STATUS_INVALID_PARAMETER;
    }

    status = EncFileOpenPath(Instance,
                             TargetPath,
                             FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES |
                                 SYNCHRONIZE,
                             FILE_OPEN_IF,
                             FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT |
                                 FILE_SYNCHRONOUS_IO_NONALERT,
                             IO_IGNORE_SHARE_ACCESS_CHECK,
                             FILE_ATTRIBUTE_NORMAL,
                             &handle,
                             &fileObject);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = EncFileQueryFileId(Instance, fileObject, &targetFileId);
    EncFileCloseHandle(&fileObject, &handle);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = EncFilePermissionSetByFileId(targetFileId, TargetPath,
                                          PermissionMask);
    if (NT_SUCCESS(status)) {
        *FileId = targetFileId;
    }
    return status;
}

NTSTATUS
EncDeleteFileByPath(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING TargetPath
    )
/*++

Routine Description:

    Server-requested delete. The driver's own kernel handle deletes the A image;
    the ordinary lifecycle callbacks clean the B shadow. The path's server
    permission entry is removed first so a READ-only mask cannot block the
    server's own deletion, and so the entry does not survive the file id.

--*/
{
    NTSTATUS status;
    HANDLE handle = NULL;
    PFILE_OBJECT fileObject = NULL;
    FILE_DISPOSITION_INFORMATION disposition;

    if (TargetPath == NULL || TargetPath->Buffer == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    if (!EncPolicyPathIsInBox(TargetPath)) {
        return STATUS_INVALID_PARAMETER;
    }

    EncFilePermissionRemoveByPath(TargetPath);

    status = EncFileOpenPath(Instance,
                             TargetPath,
                             DELETE | SYNCHRONIZE,
                             FILE_OPEN,
                             FILE_NON_DIRECTORY_FILE,
                             IO_IGNORE_SHARE_ACCESS_CHECK,
                             FILE_ATTRIBUTE_NORMAL,
                             &handle,
                             &fileObject);

    if (status == STATUS_OBJECT_NAME_NOT_FOUND ||
        status == STATUS_OBJECT_PATH_NOT_FOUND) {
        return STATUS_SUCCESS;
    }

    if (!NT_SUCCESS(status)) {
        return status;
    }

    disposition.DeleteFile = TRUE;

    status = FltSetInformationFile(Instance,
                                   fileObject,
                                   &disposition,
                                   sizeof(disposition),
                                   FileDispositionInformation);

    EncFileCloseHandle(&fileObject, &handle);
    return status;
}