/*++

Module Name:

    EncFileOps.c

Abstract:

    The driver's shared file-operation primitives (see EncFileOps.h). This file
    intentionally has no policy logic: it only owns the mechanical shaping of
    opens, closes, sector-size and file-id queries so the call sites cannot drift
    apart.

Environment:

    Kernel mode (file system minifilter)

--*/

#include "Driver.h"

NTSTATUS
EncFileOpenPath(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING Path,
    _In_ ACCESS_MASK DesiredAccess,
    _In_ ULONG CreateDisposition,
    _In_ ULONG CreateOptions,
    _In_ ULONG CreateFlags,
    _In_ ULONG FileAttributes,
    _Out_ PHANDLE Handle,
    _Out_ PFILE_OBJECT *FileObject
    )
/*++

Routine Description:

    Opens a file or directory by normalized NT device path with the shaping the
    whole driver shares. See EncFileOps.h for the argument contract.

Return Value:

    STATUS_SUCCESS (or the create's informational success) with *Handle and
    *FileObject set; otherwise the create's failure and both outputs NULL.

--*/
{
    OBJECT_ATTRIBUTES objectAttributes;
    IO_STATUS_BLOCK ioStatusBlock;

    *Handle = NULL;
    *FileObject = NULL;

    InitializeObjectAttributes(&objectAttributes,
                               (PUNICODE_STRING)Path,
                               OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE,
                               NULL,
                               NULL);

    return FltCreateFileEx2(g_EncFilter,
                            Instance,
                            Handle,
                            FileObject,
                            DesiredAccess,
                            &objectAttributes,
                            &ioStatusBlock,
                            NULL,                     // AllocationSize
                            FileAttributes,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            CreateDisposition,
                            CreateOptions,
                            NULL,                     // EaBuffer
                            0,                        // EaLength
                            CreateFlags,
                            NULL);                    // DriverContext
}


VOID
EncFileCloseHandle(
    _Inout_ PFILE_OBJECT *FileObject,
    _Inout_ HANDLE *Handle
    )
/*++

Routine Description:

    Closes a handle/reference pair and clears both variables. The object
    reference is dropped before the handle is closed, matching the order
    Context.c's EncCloseDataFile uses for the driver's own data handles.

--*/
{
    if (*FileObject != NULL) {
        ObDereferenceObject(*FileObject);
        *FileObject = NULL;
    }

    if (*Handle != NULL) {
        FltClose(*Handle);
        *Handle = NULL;
    }
}


ULONG
EncFileSectorSize(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT FileObject
    )
/*++

Routine Description:

    Queries the volume's sector size and falls back to 4096 when the query is
    unusable (failed, below 512, or not a power of two). The fallback is valid
    on every volume this filter attaches to, so a failure is never a reason to
    fail the caller's I/O.

Return Value:

    The alignment to round offsets, lengths and non-cached buffers to.

--*/
{
    NTSTATUS status;
    FILE_FS_SIZE_INFORMATION fsInfo;
    ULONG sector;

    RtlZeroMemory(&fsInfo, sizeof(fsInfo));

    status = FltQueryVolumeInformationFile(Instance,
                                           FileObject,
                                           &fsInfo,
                                           sizeof(fsInfo),
                                           FileFsSizeInformation,
                                           NULL);

    sector = fsInfo.BytesPerSector;

    if (!NT_SUCCESS(status) || sector < 512 || (sector & (sector - 1)) != 0) {
        sector = 4096;
    }

    return sector;
}


NTSTATUS
EncFileQueryFileId(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT FileObject,
    _Out_ PULONGLONG FileId
    )
/*++

Routine Description:

    Queries the handle's NTFS file id through FILE_INTERNAL_INFORMATION.

Return Value:

    The query's status; *FileId is written only on success.

--*/
{
    NTSTATUS status;
    FILE_INTERNAL_INFORMATION internalInfo;

    RtlZeroMemory(&internalInfo, sizeof(internalInfo));

    status = FltQueryInformationFile(Instance,
                                     FileObject,
                                     &internalInfo,
                                     sizeof(internalInfo),
                                     FileInternalInformation,
                                     NULL);

    if (NT_SUCCESS(status)) {
        *FileId = (ULONGLONG)internalInfo.IndexNumber.QuadPart;
    }

    return status;
}


NTSTATUS
EncFileQueryBasicAttributes(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING Path,
    _Out_ PULONG Attributes
    )
{
    return EncFileQueryBasicAttributesEx(Instance, Path, 0, Attributes);
}


NTSTATUS
EncFileQueryBasicAttributesEx(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING Path,
    _In_ ULONG CreateOptions,
    _Out_ PULONG Attributes
    )
/*++

Routine Description:

    A3/A6 metadata query. CreateOptions 0 follows a link (normal A3 check);
    FILE_OPEN_REPARSE_POINT queries the link/junction itself (A6 check). A
    directory junction first fails FILE_NON_DIRECTORY_FILE; it is retried with
    FILE_DIRECTORY_FILE on the same no-follow shape.

    IRQL: PASSIVE_LEVEL.

Return Value:

    The open/query status; *Attributes is written only on success.

--*/
{
    NTSTATUS status;
    HANDLE handle = NULL;
    PFILE_OBJECT fileObject = NULL;
    FILE_BASIC_INFORMATION basicInfo;
    ULONG options = FILE_NON_DIRECTORY_FILE | CreateOptions;

    *Attributes = 0;

    status = EncFileOpenPath(Instance,
                             (PCUNICODE_STRING)Path,
                             FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                             FILE_OPEN,
                             options,
                             IO_IGNORE_SHARE_ACCESS_CHECK,
                             FILE_ATTRIBUTE_NORMAL,
                             &handle,
                             &fileObject);

    if (status == STATUS_FILE_IS_A_DIRECTORY &&
        FlagOn(CreateOptions, FILE_OPEN_REPARSE_POINT)) {

        status = EncFileOpenPath(Instance,
                                 (PCUNICODE_STRING)Path,
                                 FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                                 FILE_OPEN,
                                 FILE_DIRECTORY_FILE | CreateOptions,
                                 IO_IGNORE_SHARE_ACCESS_CHECK,
                                 FILE_ATTRIBUTE_NORMAL,
                                 &handle,
                                 &fileObject);
    }

    if (!NT_SUCCESS(status)) {
        return status;
    }

    RtlZeroMemory(&basicInfo, sizeof(basicInfo));

    status = FltQueryInformationFile(Instance,
                                     fileObject,
                                     &basicInfo,
                                     sizeof(basicInfo),
                                     FileBasicInformation,
                                     NULL);

    if (NT_SUCCESS(status)) {
        *Attributes = basicInfo.FileAttributes;
    }

    EncFileCloseHandle(&fileObject, &handle);

    return status;
}


NTSTATUS
EncFileCreateHiddenDirectory(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING DirectoryPath
    )
/*++

Routine Description:

    Opens or creates one directory of a driver-private tree (the B-image
    shadow tree, the sandbox overlay tree) and marks it hidden + system. All
    share modes plus IO_IGNORE_SHARE_ACCESS_CHECK are requested, so the
    filter-manager I/O neither collides with nor is blocked by an
    application's own opens. FILE_OPEN_IF also succeeds for a directory an
    earlier load created, so the attributes are set explicitly; a failed
    attribute set is logged and not fatal (the create router refuses direct
    opens of the private trees anyway).

    IRQL: PASSIVE_LEVEL.

Return Value:

    The open's status; STATUS_SUCCESS when the directory exists afterwards.

--*/
{
    NTSTATUS status;
    HANDLE handle = NULL;
    PFILE_OBJECT fileObject = NULL;
    FILE_BASIC_INFORMATION basicInfo;

    status = EncFileOpenPath(Instance,
                             (PCUNICODE_STRING)DirectoryPath,
                             FILE_READ_ATTRIBUTES |
                                 FILE_WRITE_ATTRIBUTES |
                                 SYNCHRONIZE,
                             FILE_OPEN_IF,
                             FILE_DIRECTORY_FILE,
                             IO_IGNORE_SHARE_ACCESS_CHECK,
                             FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM,
                             &handle,
                             &fileObject);

    if (NT_SUCCESS(status)) {

        RtlZeroMemory(&basicInfo, sizeof(basicInfo));
        basicInfo.FileAttributes = FILE_ATTRIBUTE_HIDDEN |
                                   FILE_ATTRIBUTE_SYSTEM |
                                   FILE_ATTRIBUTE_DIRECTORY;

        status = FltSetInformationFile(Instance,
                                       fileObject,
                                       &basicInfo,
                                       sizeof(basicInfo),
                                       FileBasicInformation);

        if (!NT_SUCCESS(status)) {
            ENC_TRACE_WARNING("EncFileSetDirectoryHidden", status);
            status = STATUS_SUCCESS;
        }

        EncFileCloseHandle(&fileObject, &handle);
    }

    return status;
}


NTSTATUS
EncFileHashUpcasedPath(
    _In_ PCUNICODE_STRING Path,
    _Out_writes_(32) PUCHAR Digest
    )
/*++

Routine Description:

    SHA-256 over the up-cased path. Case-insensitive NTFS means two spellings
    of one path must hash the same, or a lookup by a differently-cased name
    would create a second private file for the same original. Shared by the
    scratch area (Scratch.c) and the sandbox overlay (Sandbox.c).

    IRQL: PASSIVE_LEVEL.

Return Value:

    The BCrypt status; *Digest is written only on success.

--*/
{
    NTSTATUS status;
    BCRYPT_ALG_HANDLE algorithm = NULL;
    PWCH buffer;
    USHORT chars;
    USHORT index;

    if (Path == NULL || Path->Buffer == NULL || Path->Length == 0) {
        return STATUS_INVALID_PARAMETER;
    }

    chars = (USHORT)(Path->Length / sizeof(WCHAR));
    buffer = ExAllocatePool2(POOL_FLAG_NON_PAGED,
                             Path->Length,
                             ENC_POOL_TAG);

    if (buffer == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    RtlCopyMemory(buffer, Path->Buffer, Path->Length);

    for (index = 0; index < chars; index++) {
        buffer[index] = RtlUpcaseUnicodeChar(buffer[index]);
    }

    status = BCryptOpenAlgorithmProvider(&algorithm,
                                         BCRYPT_SHA256_ALGORITHM,
                                         NULL,
                                         0);

    if (NT_SUCCESS(status)) {
        status = BCryptHash(algorithm,
                            NULL,
                            0,
                            (PUCHAR)buffer,
                            Path->Length,
                            Digest,
                            32);

        BCryptCloseAlgorithmProvider(algorithm, 0);
    }

    ExFreePoolWithTag(buffer, ENC_POOL_TAG);

    return status;
}
