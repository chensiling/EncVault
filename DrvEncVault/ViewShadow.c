/*++

Module Name:

    ViewShadow.c

Abstract:

    B-image shadow build/classify/ensure: open the source, classify an existing shadow
    against a fresh ESTM stamp, rebuild it data-first/stamped-header-last, and copy
    the source metadata.

    Part of the View.c split (2026-11-01). The public contract, the shadow
    model and the path layout stay in View.h; helpers shared across the split
    files and the path-layout constants are declared in ViewPrivate.h.

Environment:

    Kernel mode (file system minifilter)

--*/

#include "Driver.h"
#include "ViewRecovery.h"
#include "ViewPrivate.h"

//
// Serializes the shadow rebuild path only. Concurrent trusted first opens all
// see "missing" and would otherwise copy O to the same S path at once; the
// fast current-shadow path does not take this lock. Initialized by
// EncViewShadowLockInitialize from DriverEntry and deleted after the filter is
// unregistered.
//
static ERESOURCE g_EncShadowBuildLock;
static BOOLEAN g_EncShadowBuildLockReady;

NTSTATUS
EncViewShadowLockInitialize(
    VOID
    )
{
    NTSTATUS status;

    if (g_EncShadowBuildLockReady) {
        return STATUS_SUCCESS;
    }

    status = ExInitializeResourceLite(&g_EncShadowBuildLock);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    EncRecoveryInitialize();
    g_EncShadowBuildLockReady = TRUE;
    return STATUS_SUCCESS;
}

NTSTATUS
EncViewShadowBuildLockAcquire(
    VOID
    )
{
    if (!g_EncShadowBuildLockReady) {
        return STATUS_INVALID_DEVICE_STATE;
    }

    ExAcquireResourceExclusiveLite(&g_EncShadowBuildLock, TRUE);
    return STATUS_SUCCESS;
}


VOID
EncViewShadowBuildLockRelease(
    VOID
    )
{
    if (g_EncShadowBuildLockReady) {
        ExReleaseResourceLite(&g_EncShadowBuildLock);
    }
}


VOID
EncViewShadowLockUninitialize(
    VOID
    )
{
    if (g_EncShadowBuildLockReady) {
        EncRecoveryUninitialize();
        ExDeleteResourceLite(&g_EncShadowBuildLock);
        g_EncShadowBuildLockReady = FALSE;
    }
}

//
// Local helpers defined in this file.
//

static NTSTATUS
EncViewOpenSourceReadOnly(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING MainPath,
    _Out_ PHANDLE Handle,
    _Out_ PFILE_OBJECT *FileObject
    );
static NTSTATUS
EncViewReopenSourceWritable(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING MainPath,
    _Inout_ PHANDLE Handle,
    _Inout_ PFILE_OBJECT *FileObject
    );
static NTSTATUS
EncViewOpenShadowReadOnly(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING ShadowPath,
    _Out_ PHANDLE Handle,
    _Out_ PFILE_OBJECT *FileObject
    );
static NTSTATUS
EncViewTryExistingShadow(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING ShadowPath,
    _In_ ULONG Sector,
    _In_reads_bytes_(ENC_HEADER_SIZE) const UCHAR *SourceHeader,
    _In_ ULONGLONG SourceFileId,
    _In_ ULONGLONG SourceEndOfFile,
    _In_ LONGLONG SourceChangeTime,
    _In_ ULONGLONG RequestImageId,
    _Out_writes_bytes_(ENC_HEADER_SIZE) PUCHAR ShadowHeader,
    _Out_ PENC_SHADOW_STATE State,
    _Out_ PENC_SHADOW_STAMP Stamp,
    _Out_ PULONGLONG ShadowEndOfFile
    );
static NTSTATUS
EncViewOverwriteShadow(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING ShadowPath,
    _Out_ PHANDLE Handle,
    _Out_ PFILE_OBJECT *FileObject
    );
static NTSTATUS
EncViewCopySourceData(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT SourceFileObject,
    _In_ PFILE_OBJECT ShadowFileObject,
    _In_ ULONG Sector,
    _In_reads_bytes_(BufferBytes) PUCHAR Buffer,
    _In_ ULONG BufferBytes,
    _In_ ULONGLONG SourceBytes
    );
static NTSTATUS
EncViewRebuildShadow(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT SourceFileObject,
    _In_ PFILE_OBJECT ShadowFileObject,
    _In_ ULONG Sector,
    _In_reads_bytes_(ENC_HEADER_SIZE) const UCHAR *SourceHeader,
    _In_ const ENC_SHADOW_STAMP *Stamp,
    _In_ ULONGLONG SourceBytes
    );
static
NTSTATUS
EncViewQuerySourceGeneration(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT SourceFileObject,
    _Out_ PULONGLONG FileId,
    _Out_ PULONGLONG EndOfFile,
    _Out_ PLONGLONG ChangeTime
    )
{
    NTSTATUS status;
    FILE_INTERNAL_INFORMATION internalInfo;
    FILE_STANDARD_INFORMATION standardInfo;
    FILE_BASIC_INFORMATION basicInfo;

    RtlZeroMemory(&internalInfo, sizeof(internalInfo));
    RtlZeroMemory(&standardInfo, sizeof(standardInfo));
    RtlZeroMemory(&basicInfo, sizeof(basicInfo));

    status = FltQueryInformationFile(Instance,
                                     SourceFileObject,
                                     &internalInfo,
                                     sizeof(internalInfo),
                                     FileInternalInformation,
                                     NULL);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = FltQueryInformationFile(Instance,
                                     SourceFileObject,
                                     &standardInfo,
                                     sizeof(standardInfo),
                                     FileStandardInformation,
                                     NULL);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = FltQueryInformationFile(Instance,
                                     SourceFileObject,
                                     &basicInfo,
                                     sizeof(basicInfo),
                                     FileBasicInformation,
                                     NULL);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    *FileId = (ULONGLONG)internalInfo.IndexNumber.QuadPart;
    *EndOfFile = (ULONGLONG)standardInfo.EndOfFile.QuadPart;
    *ChangeTime = basicInfo.ChangeTime.QuadPart;
    return STATUS_SUCCESS;
}


static
NTSTATUS
EncViewQuerySourceGenerationByPath(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING MainPath,
    _Out_ PULONGLONG FileId,
    _Out_ PULONGLONG EndOfFile,
    _Out_ PLONGLONG ChangeTime
    )
{
    NTSTATUS status;
    HANDLE handle = NULL;
    PFILE_OBJECT fileObject = NULL;

    status = EncFileOpenPath(Instance,
                             (PCUNICODE_STRING)MainPath,
                             FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                             FILE_OPEN,
                             FILE_NON_DIRECTORY_FILE,
                             IO_IGNORE_SHARE_ACCESS_CHECK,
                             FILE_ATTRIBUTE_NORMAL,
                             &handle,
                             &fileObject);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = EncViewQuerySourceGeneration(Instance,
                                          fileObject,
                                          FileId,
                                          EndOfFile,
                                          ChangeTime);
    EncViewCloseHandle(&fileObject, &handle);
    return status;
}


static
BOOLEAN
EncViewSourceGenerationMatches(
    _In_ ULONGLONG FileId,
    _In_ ULONGLONG EndOfFile,
    _In_ LONGLONG ChangeTime,
    _In_ const ENC_SHADOW_STAMP *Stamp,
    _In_ ULONGLONG ExpectedEndOfFile
    )
{
    return FileId == Stamp->SourceFileId &&
           EndOfFile == ExpectedEndOfFile &&
           ChangeTime == Stamp->SourceChangeTime;
}


static NTSTATUS
EncViewClassifyShadow(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT ShadowFileObject,
    _In_ ULONG Sector,
    _In_reads_bytes_(ENC_HEADER_SIZE) const UCHAR *SourceHeader,
    _In_ ULONGLONG SourceFileId,
    _In_ ULONGLONG SourceEndOfFile,
    _In_ LONGLONG SourceChangeTime,
    _In_ ULONGLONG RequestImageId,
    _Out_writes_bytes_(ENC_HEADER_SIZE) PUCHAR ShadowHeader,
    _Out_ PENC_SHADOW_STATE State,
    _Out_ PENC_SHADOW_STAMP Stamp,
    _Out_ PULONGLONG ShadowEndOfFile
    );
static
VOID
EncViewDeleteLegacyShadow(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING Root,
    _In_ PCUNICODE_STRING Relative,
    _In_ ULONGLONG FileId
    );
static NTSTATUS
EncViewOpenOriginalSecurity(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING MainPath,
    _Out_ PHANDLE Handle,
    _Out_ PFILE_OBJECT *FileObject
    );
static NTSTATUS
EncViewApplySourceMetadata(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING MainPath,
    _In_ PFILE_OBJECT SourceFileObject,
    _In_ PFILE_OBJECT ShadowFileObject,
    _In_ const FILE_BASIC_INFORMATION *SourceBasicInfo
    );


//
// File opens
//

static NTSTATUS
EncViewOpenSourceReadOnly(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING MainPath,
    _Out_ PHANDLE Handle,
    _Out_ PFILE_OBJECT *FileObject
    )
/*++

Routine Description:

    Opens O (the main-image file, which is also the A image) by its normalized
    path, read-only. That is enough for the steady state: the currency check
    only reads O, and a trusted read of a read-only archive file (read-only
    attribute or read-only ACL) must work. The writable open is deferred to
    EncViewReopenSourceWritable, which the caller runs only when the shadow
    actually has to be rebuilt.

    Every share mode plus IO_IGNORE_SHARE_ACCESS_CHECK: the application's own
    create on the main path is in flight while this runs.

--*/
{
    return EncFileOpenPath(Instance,
                           (PCUNICODE_STRING)MainPath,
                           FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                           FILE_OPEN,
                           FILE_NON_DIRECTORY_FILE,
                           IO_IGNORE_SHARE_ACCESS_CHECK,
                           FILE_ATTRIBUTE_NORMAL,
                           Handle,
                           FileObject);
}


static NTSTATUS
EncViewReopenSourceWritable(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING MainPath,
    _Inout_ PHANDLE Handle,
    _Inout_ PFILE_OBJECT *FileObject
    )
/*++

Routine Description:

    Tries to replace the caller's read-only O handle with a writable one, so a
    rebuild can flush O's cache before copying its physical bytes. Only the
    rebuild path needs this; the steady state never asks for write access.

    The caller's handle is untouched on failure. STATUS_ACCESS_DENIED means O
    is genuinely not writable (read-only attribute or ACL) - the caller then
    skips the flush and copies through the read-only handle instead: a file
    nobody can write has no dirty cache writers, so its physical bytes are
    current.

Return Value:

    STATUS_SUCCESS with the writable handle installed in *Handle/*FileObject,
    otherwise the open's failure and the original handle still in place.

--*/
{
    NTSTATUS status;
    HANDLE writableHandle = NULL;
    PFILE_OBJECT writableFileObject = NULL;

    status = EncFileOpenPath(Instance,
                             (PCUNICODE_STRING)MainPath,
                             FILE_READ_DATA | FILE_WRITE_DATA |
                                 FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                             FILE_OPEN,
                             FILE_NON_DIRECTORY_FILE,
                             IO_IGNORE_SHARE_ACCESS_CHECK,
                             FILE_ATTRIBUTE_NORMAL,
                             &writableHandle,
                             &writableFileObject);

    if (!NT_SUCCESS(status)) {
        return status;
    }

    EncViewCloseHandle(FileObject, Handle);

    *Handle = writableHandle;
    *FileObject = writableFileObject;

    return STATUS_SUCCESS;
}


static NTSTATUS
EncViewOpenShadowReadOnly(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING ShadowPath,
    _Out_ PHANDLE Handle,
    _Out_ PFILE_OBJECT *FileObject
    )
/*++

Routine Description:

    Opens an existing S read-only for the currency check. The check only reads,
    so the steady state needs no write access to the shadow either; a stale
    shadow is later replaced through a separate FILE_OVERWRITE_IF open.

    Every share mode plus IO_IGNORE_SHARE_ACCESS_CHECK, like all opens here.

Return Value:

    STATUS_SUCCESS, STATUS_OBJECT_NAME_NOT_FOUND when S does not exist, or the
    open's failure.

--*/
{
    return EncFileOpenPath(Instance,
                           (PCUNICODE_STRING)ShadowPath,
                           FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                           FILE_OPEN,
                           FILE_NON_DIRECTORY_FILE,
                           IO_IGNORE_SHARE_ACCESS_CHECK,
                           FILE_ATTRIBUTE_NORMAL,
                           Handle,
                           FileObject);
}


static NTSTATUS
EncViewTryExistingShadow(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING ShadowPath,
    _In_ ULONG Sector,
    _In_reads_bytes_(ENC_HEADER_SIZE) const UCHAR *SourceHeader,
    _In_ ULONGLONG SourceFileId,
    _In_ ULONGLONG SourceEndOfFile,
    _In_ LONGLONG SourceChangeTime,
    _In_ ULONGLONG RequestImageId,
    _Out_writes_bytes_(ENC_HEADER_SIZE) PUCHAR ShadowHeader,
    _Out_ PENC_SHADOW_STATE State,
    _Out_ PENC_SHADOW_STAMP Stamp,
    _Out_ PULONGLONG ShadowEndOfFile
    )
/*++

Routine Description:

    Opens an existing S read-only, classifies it against the O generation the
    caller just read, closes it and reports the verdict. This is the steady
    state's only access to S - read-only, no write access to O or S needed.

    A shadow that does not exist comes back as STATUS_OBJECT_NAME_NOT_FOUND
    (STATUS_OBJECT_PATH_NOT_FOUND before the directory tree exists); any other
    failure means S could not be inspected. Both are for the caller to decide:
    the rebuild path treats "not found" as "create it", and everything else as
    "try to replace it".

--*/
{
    NTSTATUS status;
    HANDLE shadowHandle = NULL;
    PFILE_OBJECT shadowFileObject = NULL;

    *State = EncShadowStateInvalid;
    RtlZeroMemory(Stamp, sizeof(*Stamp));
    *ShadowEndOfFile = 0;

    status = EncViewOpenShadowReadOnly(Instance,
                                       ShadowPath,
                                       &shadowHandle,
                                       &shadowFileObject);

    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = EncViewClassifyShadow(Instance,
                                   shadowFileObject,
                                   Sector,
                                   SourceHeader,
                                   SourceFileId,
                                   SourceEndOfFile,
                                   SourceChangeTime,
                                   RequestImageId,
                                   ShadowHeader,
                                   State,
                                   Stamp,
                                   ShadowEndOfFile);

    EncViewCloseHandle(&shadowFileObject, &shadowHandle);

    return status;
}


static NTSTATUS
EncViewOverwriteShadow(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING ShadowPath,
    _Out_ PHANDLE Handle,
    _Out_ PFILE_OBJECT *FileObject
    )
/*++

Routine Description:

    Opens S with FILE_OVERWRITE_IF: creates it when missing, and replaces the
    previous generation when present. The overwrite truncates the file as it
    opens, so a stale or half-written shadow is gone before the first data
    chunk is written (and an old mapped view of S, if one still exists, makes
    this the open that has to fail - which is the correct fail-closed answer).

    This open needs write access; there is no read-only fallback (a read-only
    shadow cannot be rebuilt, and the caller fails closed for it).

--*/
{
    return EncFileOpenPath(Instance,
                           (PCUNICODE_STRING)ShadowPath,
                           FILE_READ_DATA | FILE_WRITE_DATA |
                               FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                           FILE_OVERWRITE_IF,
                           FILE_NON_DIRECTORY_FILE,
                           IO_IGNORE_SHARE_ACCESS_CHECK,
                           FILE_ATTRIBUTE_NORMAL,
                           Handle,
                           FileObject);
}


//
// The copy itself
//

static NTSTATUS
EncViewCopySourceData(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT SourceFileObject,
    _In_ PFILE_OBJECT ShadowFileObject,
    _In_ ULONG Sector,
    _In_reads_bytes_(BufferBytes) PUCHAR Buffer,
    _In_ ULONG BufferBytes,
    _In_ ULONGLONG SourceBytes
    )
/*++

Routine Description:

    Copies O's physical bytes [0, SourceBytes) into S, non-cached and
    sector-aligned in both directions. The final partial sector is zero-padded
    on read (the source read comes back short at end-of-file) and written in
    full; EncViewRebuildShadow sets S's exact end-of-file afterwards, which
    trims that padding back off.

    Data only: the caller writes the stamped header last.

--*/
{
    NTSTATUS status;
    ULONGLONG offset;
    ULONG bytesRead;
    ULONG bytesWritten;
    ULONG length;
    ULONG rounded;
    LARGE_INTEGER byteOffset;

    //
    // The 2026-11-23 Excel hang left the ETL ending right after a
    // shadow-stale, with no sandbox event at all: the suspect moved to this
    // copy loop (the driver's own FltReadFile/FltWriteFile of O). Stage 1 marks
    // the copy start and Stage 3 marks every chunk it is about to move, so a
    // hang names the exact offset that never completed.
    //
    TraceLoggingWrite(g_hEncVaultTraceProvider,
                      "EncShadowCopy",
                      TraceLoggingLevel(TRACE_LEVEL_INFORMATION),
                      TraceLoggingUInt32(1, "Stage"),
                      TraceLoggingUInt64(SourceBytes, "SourceBytes"),
                      TraceLoggingUInt32(BufferBytes, "BufferBytes"));

    offset = 0;

    while (offset < SourceBytes) {

        ULONGLONG remaining = SourceBytes - offset;

        length = (remaining > BufferBytes) ? BufferBytes : (ULONG)remaining;

        rounded = (ULONG)(((ULONGLONG)length + Sector - 1) &
                          ~((ULONGLONG)Sector - 1));

        TraceLoggingWrite(g_hEncVaultTraceProvider,
                          "EncShadowCopy",
                          TraceLoggingLevel(TRACE_LEVEL_INFORMATION),
                          TraceLoggingUInt32(3, "Stage"),
                          TraceLoggingUInt64(offset, "Offset"),
                          TraceLoggingUInt32(length, "Length"));

        RtlZeroMemory(Buffer, rounded);

        byteOffset.QuadPart = (LONGLONG)offset;
        bytesRead = 0;

        status = FltReadFile(Instance,
                             SourceFileObject,
                             &byteOffset,
                             rounded,
                             Buffer,
                             FLTFL_IO_OPERATION_NON_CACHED |
                                 FLTFL_IO_OPERATION_DO_NOT_UPDATE_BYTE_OFFSET,
                             &bytesRead,
                             NULL,
                             NULL);

        if (!NT_SUCCESS(status) && status != STATUS_END_OF_FILE) {
            ENC_TRACE_ERROR("EncViewCopySourceData:read", status);
            return status;
        }

        //
        // The rounded read may cross end-of-file by less than one sector; that
        // is the zero-padded tail above. Fewer bytes than the caller actually
        // needs means O was truncated underneath the copy - fail closed.
        //
        if (bytesRead < length) {
            ENC_TRACE_ERROR("EncViewCopySourceData:short-source",
                            STATUS_FILE_CORRUPT_ERROR);
            return STATUS_FILE_CORRUPT_ERROR;
        }

        byteOffset.QuadPart = (LONGLONG)offset;
        bytesWritten = 0;

        status = FltWriteFile(Instance,
                              ShadowFileObject,
                              &byteOffset,
                              rounded,
                              Buffer,
                              FLTFL_IO_OPERATION_NON_CACHED |
                                  FLTFL_IO_OPERATION_DO_NOT_UPDATE_BYTE_OFFSET,
                              &bytesWritten,
                              NULL,
                              NULL);

        if (!NT_SUCCESS(status)) {
            ENC_TRACE_ERROR("EncViewCopySourceData:write", status);
            return status;
        }

        if (bytesWritten != rounded) {
            ENC_TRACE_ERROR("EncViewCopySourceData:short-write",
                            STATUS_DATA_ERROR);
            return STATUS_DATA_ERROR;
        }

        offset += length;
    }

    return STATUS_SUCCESS;
}


static NTSTATUS
EncViewRebuildShadow(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT SourceFileObject,
    _In_ PFILE_OBJECT ShadowFileObject,
    _In_ ULONG Sector,
    _In_reads_bytes_(ENC_HEADER_SIZE) const UCHAR *SourceHeader,
    _In_ const ENC_SHADOW_STAMP *Stamp,
    _In_ ULONGLONG SourceBytes
    )
/*++
Routine Description:

    Rebuilds S from O: truncate, copy the data, then write O's header with the
    fresh stamp in its Reserved area, and finally set S's size to O's exact
    physical size.

 The order is the recovery contract: the stamped header is
    the commit point. Truncating first destroys any previous generation; the
    data copy leaves no valid header; only the last step makes S usable. A
    rebuild interrupted at any point therefore never leaves a valid stamp over
    partial data - the next open sees an invalid or stale shadow and rebuilds
    again.

--*/
{
    NTSTATUS status;
    PUCHAR chunk;
    PUCHAR stampedHeader;
    ULONG chunkBytes;
    FILE_END_OF_FILE_INFORMATION endOfFile;
    ULONGLONG currentFileId;
    ULONGLONG currentEndOfFile;
    LONGLONG currentChangeTime;

    chunkBytes = (Sector > ENC_VIEW_COPY_CHUNK) ? Sector : ENC_VIEW_COPY_CHUNK;

    //
    // B2a: the stamp is a promise about the O generation copied below. Take a
    // pre-copy snapshot and refuse to publish anything if O already disagrees.
    //
    status = EncViewQuerySourceGeneration(Instance,
                                          SourceFileObject,
                                          &currentFileId,
                                          &currentEndOfFile,
                                          &currentChangeTime);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    if (!EncViewSourceGenerationMatches(currentFileId,
                                        currentEndOfFile,
                                        currentChangeTime,
                                        Stamp,
                                        SourceBytes)) {
        ENC_TRACE_WARNING("view: source changed before shadow copy",
                          STATUS_RETRY);
        return STATUS_RETRY;
    }

    //
    // 1. Truncate. The FILE_OVERWRITE_IF open the caller used has already
    //    truncated the old generation; repeating it here keeps this routine
    //    self-contained (and safe for a caller that reuses an existing
    //    handle), and guarantees no old data or previous stamp survives.
    //
    endOfFile.EndOfFile.QuadPart = 0;

    status = FltSetInformationFile(Instance,
                                   ShadowFileObject,
                                   &endOfFile,
                                   sizeof(endOfFile),
                                   FileEndOfFileInformation);

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("EncViewRebuildShadow:truncate", status);
        return status;
    }

    //
    // 2. Data first.
    //
    chunk = FltAllocatePoolAlignedWithTag(Instance,
                                         NonPagedPoolNx,
                                         chunkBytes,
                                         ENC_POOL_TAG);

    if (chunk == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    status = EncViewCopySourceData(Instance,
                                   SourceFileObject,
                                   ShadowFileObject,
                                   Sector,
                                   chunk,
                                   chunkBytes,
                                   SourceBytes);

    FltFreePoolAlignedWithTag(Instance, chunk, ENC_POOL_TAG);

    if (!NT_SUCCESS(status)) {
        return status;
    }

    //
    // B2a: O may have changed while the copy was in flight. Do not write the
    // stamped header unless the generation is still the one we copied; a
    // retry re-reads the header and copies again.
    //
    status = EncViewQuerySourceGeneration(Instance,
                                          SourceFileObject,
                                          &currentFileId,
                                          &currentEndOfFile,
                                          &currentChangeTime);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    if (!EncViewSourceGenerationMatches(currentFileId,
                                        currentEndOfFile,
                                        currentChangeTime,
                                        Stamp,
                                        SourceBytes)) {
        ENC_TRACE_WARNING("view: source changed during shadow copy",
                          STATUS_RETRY);
        return STATUS_RETRY;
    }

    //
    // 3. The stamped header last.
    //
    stampedHeader = FltAllocatePoolAlignedWithTag(Instance,
                                                 NonPagedPoolNx,
                                                 ENC_HEADER_SIZE,
                                                 ENC_POOL_TAG);

    if (stampedHeader == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    RtlCopyMemory(stampedHeader, SourceHeader, ENC_HEADER_SIZE);
    RtlCopyMemory(stampedHeader + FIELD_OFFSET(ENC_FILE_HEADER, Reserved),
                  Stamp,
                  sizeof(*Stamp));

    status = EncViewWriteHeader(Instance,
                                ShadowFileObject,
                                Sector,
                                stampedHeader);

    FltFreePoolAlignedWithTag(Instance, stampedHeader, ENC_POOL_TAG);

    if (!NT_SUCCESS(status)) {
        return status;
    }

    //
    // 4. The copy wrote sector-rounded chunks; S's size is O's exact physical
    //    size, so that the stamp's SourceEndOfFile is S's end-of-file as well.
    //    (A crash between step 3 and this one leaves the stamp valid but the
    //    size rounded - ClassifyShadow compares the size too and rebuilds.)
    //
    endOfFile.EndOfFile.QuadPart = (LONGLONG)SourceBytes;

    status = FltSetInformationFile(Instance,
                                   ShadowFileObject,
                                   &endOfFile,
                                   sizeof(endOfFile),
                                   FileEndOfFileInformation);

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("EncViewRebuildShadow:set-eof", status);
        return status;
    }

    //
    // B2a: close the transaction only if O did not move while the header was
    // being published. The next open's ClassifyShadow would catch a stale
    // stamp anyway, but returning STATUS_RETRY lets this rebuild retry with
    // the current generation instead of denying a legitimate reader.
    //
    status = EncViewQuerySourceGeneration(Instance,
                                          SourceFileObject,
                                          &currentFileId,
                                          &currentEndOfFile,
                                          &currentChangeTime);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    if (!EncViewSourceGenerationMatches(currentFileId,
                                        currentEndOfFile,
                                        currentChangeTime,
                                        Stamp,
                                        SourceBytes)) {
        ENC_TRACE_WARNING("view: source changed while publishing shadow",
                          STATUS_RETRY);
        return STATUS_RETRY;
    }

    return STATUS_SUCCESS;
}


static NTSTATUS
EncViewClassifyShadow(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT ShadowFileObject,
    _In_ ULONG Sector,
    _In_reads_bytes_(ENC_HEADER_SIZE) const UCHAR *SourceHeader,
    _In_ ULONGLONG SourceFileId,
    _In_ ULONGLONG SourceEndOfFile,
    _In_ LONGLONG SourceChangeTime,
    _In_ ULONGLONG RequestImageId,
    _Out_writes_bytes_(ENC_HEADER_SIZE) PUCHAR ShadowHeader,
    _Out_ PENC_SHADOW_STATE State,
    _Out_ PENC_SHADOW_STAMP Stamp,
    _Out_ PULONGLONG ShadowEndOfFile
    )
/*++

Routine Description:

    Decides what an existing S is, relative to the O state just read:

      Current   an EDLP header whose named fields and Reserved stamp all match
                O, and whose size is O's physical size. No I/O needed.
      Stale     a valid EDLP header with a valid stamp, but a different O
                generation (file id, size or change time), a different header
                payload, or a size that does not match the stamp. Rebuilt.
      Invalid   no usable EDLP header or stamp (empty, foreign, corrupt or a
                half-written rebuild). Rebuilt.

    A failure of the metadata query is returned as a failure (the caller fails
    closed); a failure of the header read is treated as Invalid, because the
    rebuild is about to overwrite the header anyway and its own failures will
    surface there.

--*/
{
    NTSTATUS status;
    FILE_STANDARD_INFORMATION standardInfo;
    ULONG bytesRead = 0;
    const ENC_SHADOW_STAMP *stamp;

    *State = EncShadowStateInvalid;
    RtlZeroMemory(Stamp, sizeof(*Stamp));
    *ShadowEndOfFile = 0;

    status = FltQueryInformationFile(Instance,
                                     ShadowFileObject,
                                     &standardInfo,
                                     sizeof(standardInfo),
                                     FileStandardInformation,
                                     NULL);

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("EncViewClassifyShadow:query", status);
        return status;
    }

    *ShadowEndOfFile = (ULONGLONG)standardInfo.EndOfFile.QuadPart;

    status = EncViewReadHeader(Instance,
                               ShadowFileObject,
                               Sector,
                               ShadowHeader,
                               &bytesRead);

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_WARNING("EncViewClassifyShadow:read", status);
        return STATUS_SUCCESS;
    }

    if (bytesRead < ENC_HEADER_SIZE || !EncViewHeaderLooksOurs(ShadowHeader)) {
        return STATUS_SUCCESS;
    }

    stamp = (const ENC_SHADOW_STAMP *)(ShadowHeader +
                                      FIELD_OFFSET(ENC_FILE_HEADER, Reserved));

    if (!EncViewStampLooksValid(stamp)) {
        return STATUS_SUCCESS;
    }

    RtlCopyMemory(Stamp, stamp, sizeof(*Stamp));

    //
    // The header outside the stamp is part of the mirror: a rekey or a
    // re-encrypted O must invalidate the shadow even if the file id and the
    // change time happened to match.
    //
    if (!RtlEqualMemory(SourceHeader,
                        ShadowHeader,
                        (SIZE_T)FIELD_OFFSET(ENC_FILE_HEADER, Reserved))) {
        *State = EncShadowStateStale;
        return STATUS_SUCCESS;
    }

    if (stamp->SourceFileId != SourceFileId ||
        stamp->SourceEndOfFile != SourceEndOfFile ||
        *ShadowEndOfFile != SourceEndOfFile) {
        *State = EncShadowStateStale;
        return STATUS_SUCCESS;
    }

    if (stamp->SourceChangeTime != SourceChangeTime) {
        //
        // ChangeTime can advance after the paging writeback stamped S. If the
        // last writer of O is the same B image that is opening now, S is still
        // the source of those bytes and must not be rebuilt underneath a live
        // mapping (WPP/WPS save). A different image - or an untracked writer -
        // is a real content generation and forces the rebuild (acceptance
        // step 13's two-image case).
        //
        ULONGLONG lastWriter = EncViewGetFileLastWriterImage(SourceFileId);

        if (lastWriter == 0 || lastWriter != RequestImageId) {
            *State = EncShadowStateStale;
            return STATUS_SUCCESS;
        }
    }

    *State = EncShadowStateCurrent;

    return STATUS_SUCCESS;
}


//
// The numbered steps of EncViewEnsureShadow, extracted so the orchestrator
// stays readable (2026-11-02 function split). The behaviour, trace strings and
// fail-closed decisions are unchanged; the orchestrator keeps the stage
// numbering in its comments.
//

static
NTSTATUS
EncViewMatchMainImage(
    _In_ PCUNICODE_STRING MainPath,
    _Out_ PUNICODE_STRING Root,
    _Out_ PUNICODE_STRING Relative
    )
/*++

Routine Description:

    Step 1: match the main path against the policy and reject the shapes that
    cannot have a shadow (the root itself, the shadow namespace).

Return Value:

    STATUS_SUCCESS with Root/Relative set, or the fail-closed status.

--*/
{
    if (!EncPolicyFindRoot(MainPath, Root, Relative)) {
        ENC_TRACE_ERROR("EncViewEnsureShadow:no-policy-root", STATUS_NOT_FOUND);
        return STATUS_NOT_FOUND;
    }

    //
    // The main image must be a file under the root, not the root directory:
    // with no relative component there is nothing to mirror. EncPolicyFindRoot
    // reports the root itself as Length 0 and a NULL Buffer.
    //
    if (Relative->Length == 0 || Relative->Buffer == NULL ||
        Relative->Buffer[0] != L'\\') {
        ENC_TRACE_ERROR("EncViewEnsureShadow:root-itself",
                        STATUS_INVALID_PARAMETER);
        return STATUS_INVALID_PARAMETER;
    }

    //
    // A shadow path is not a main image. This is the recursion guard: the
    // redirected create arrives at the shadow path, and it must never build a
    // shadow of the shadow.
    //
    if (EncViewIsShadowPath(MainPath)) {
        ENC_TRACE_ERROR("EncViewEnsureShadow:is-shadow-path",
                        STATUS_INVALID_PARAMETER);
        return STATUS_INVALID_PARAMETER;
    }

    return STATUS_SUCCESS;
}


static
NTSTATUS
EncViewOpenAndValidateSource(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING MainPath,
    _Out_ ENC_FILE_ACCESS *Access,
    _Out_ PULONG Sector,
    _Out_ PHANDLE SourceHandle,
    _Out_ PFILE_OBJECT *SourceFileObject,
    _Out_ PENC_FILE_HEADER *SourceHeader,
    _Out_ PENC_FILE_HEADER *ShadowHeader,
    _Out_ PFILE_BASIC_INFORMATION BasicInfo,
    _Out_ PULONGLONG SourceFileId,
    _Out_ PULONGLONG SourceEndOfFile,
    _Out_ PLONGLONG SourceChangeTime
    )
/*++

Routine Description:

    Steps 2-3: open O read-only, then validate its EDLP header and read the
    metadata the ESTM stamp mirrors. The two header buffers are allocated here
    and owned by the caller (freed on its Exit path).

--*/
{
    NTSTATUS status;
    FILE_STANDARD_INFORMATION standardInfo;
    ULONGLONG layoutEnd;
    ULONG bytesRead;

    //
    // 2. Open O read-only. The steady state - an existing, current shadow -
    //    needs nothing more, and a trusted read of a read-only archive file
    //    (read-only attribute or read-only ACL) must work. Write access to O
    //    is requested later, and only when the shadow has to be rebuilt.
    //
    status = EncViewOpenSourceReadOnly(Instance,
                                       MainPath,
                                       SourceHandle,
                                       SourceFileObject);

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("EncViewEnsureShadow:open-source", status);
        return status;
    }

    *Sector = EncViewSectorSize(Instance, *SourceFileObject);

    //
    // 3. Validate O's EDLP header and read the metadata the stamp mirrors.
    //
    *SourceHeader = FltAllocatePoolAlignedWithTag(Instance,
                                                 NonPagedPoolNx,
                                                 ENC_HEADER_SIZE,
                                                 ENC_POOL_TAG);

    *ShadowHeader = FltAllocatePoolAlignedWithTag(Instance,
                                                 NonPagedPoolNx,
                                                 ENC_HEADER_SIZE,
                                                 ENC_POOL_TAG);

    if (*SourceHeader == NULL || *ShadowHeader == NULL) {
        status = STATUS_INSUFFICIENT_RESOURCES;
        ENC_TRACE_ERROR("EncViewEnsureShadow:header-pool", status);
        return status;
    }

    status = EncFileQueryFileId(Instance, *SourceFileObject, SourceFileId);
    if (!NT_SUCCESS(status)) return status;

    //
    // A paging writer holds its reservation until after it has written O and
    // refreshed S's stamp. Do not classify/rebuild S in the middle of that
    // window: wait briefly for the writer to finish, then read the final
    // generation. Without this a WPP save can rebuild S under its own live
    // mapping (0x80004005).
    //
    if (KeGetCurrentIrql() == PASSIVE_LEVEL) {
        for (ULONG wait = 0;
             wait < 20 && EncFileAccessActive(Instance, *SourceFileId);
             wait++) {

            LARGE_INTEGER delay;
            delay.QuadPart = -10000LL * 5; // 5 ms
            KeDelayExecutionThread(KernelMode, FALSE, &delay);
        }
    }

    status = EncEnterFileAccess(Access, Instance, *SourceFileId, FALSE);
    if (!NT_SUCCESS(status)) return status;
    status = EncViewReadHeader(Instance,
                               *SourceFileObject,
                               *Sector,
                               (PUCHAR)*SourceHeader,
                               &bytesRead);

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("EncViewEnsureShadow:read-source-header", status);
        return status;
    }

    if (bytesRead == ENC_HEADER_SIZE && EncTailNeedsRecovery(Instance, *SourceFileId, *SourceHeader)) {
        EncLeaveFileAccess(Access);
        status = EncRecoverMarkedHeader(Instance, MainPath, *SourceFileObject, *SourceHeader);
        if (!NT_SUCCESS(status)) return status;
        status = EncEnterFileAccess(Access, Instance, *SourceFileId, FALSE);
        if (!NT_SUCCESS(status)) return status;
        status = EncViewReadHeader(Instance, *SourceFileObject, *Sector,
                                   (PUCHAR)*SourceHeader, &bytesRead);
        if (!NT_SUCCESS(status)) return status;
    }
    if (bytesRead < ENC_HEADER_SIZE ||
        !EncViewHeaderLooksOurs((PUCHAR)*SourceHeader)) {
        status = STATUS_INVALID_IMAGE_FORMAT;
        ENC_TRACE_ERROR("EncViewEnsureShadow:source-header", status);
        return status;
    }

    status = FltQueryInformationFile(Instance,
                                     *SourceFileObject,
                                     BasicInfo,
                                     sizeof(*BasicInfo),
                                     FileBasicInformation,
                                     NULL);

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("EncViewEnsureShadow:query-basic", status);
        return status;
    }

    status = FltQueryInformationFile(Instance,
                                     *SourceFileObject,
                                     &standardInfo,
                                     sizeof(standardInfo),
                                     FileStandardInformation,
                                     NULL);

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("EncViewEnsureShadow:query-standard", status);
        return status;
    }

    if (standardInfo.Directory) {
        status = STATUS_FILE_IS_A_DIRECTORY;
        ENC_TRACE_ERROR("EncViewEnsureShadow:source-directory", status);
        return status;
    }

    *SourceEndOfFile = (ULONGLONG)standardInfo.EndOfFile.QuadPart;
    *SourceChangeTime = BasicInfo->ChangeTime.QuadPart;

    if (*SourceEndOfFile < ENC_HEADER_SIZE) {
        status = STATUS_FILE_CORRUPT_ERROR;
        ENC_TRACE_ERROR("EncViewEnsureShadow:source-too-small", status);
        return status;
    }

    //
    // A physical file smaller than the EDLP layout its own header describes is
    // a truncated (or never finished) encrypted file. Copying it would create
    // an equally truncated shadow; fail closed instead.
    //
    layoutEnd = EncPhysicalSizeForPlainSize((*SourceHeader)->PlainSize);

    if (*SourceEndOfFile < layoutEnd) {
        status = STATUS_FILE_CORRUPT_ERROR;
        ENC_TRACE_ERROR("EncViewEnsureShadow:source-truncated", status);
        return status;
    }

    return STATUS_SUCCESS;
}


static
VOID
EncViewClassifyExistingShadow(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING MainPath,
    _In_ PCUNICODE_STRING ShadowPath,
    _In_ ULONG Sector,
    _In_reads_bytes_(ENC_HEADER_SIZE) const UCHAR *SourceHeader,
    _In_ ULONGLONG SourceFileId,
    _In_ ULONGLONG SourceEndOfFile,
    _In_ LONGLONG SourceChangeTime,
    _In_ ULONGLONG RequestImageId,
    _Out_writes_bytes_(ENC_HEADER_SIZE) PUCHAR ShadowHeader,
    _Out_ PENC_SHADOW_STATE ShadowState,
    _Out_ PENC_SHADOW_STAMP ShadowStamp,
    _Out_ PULONGLONG ShadowEndOfFile,
    _Out_ ENC_SHADOW_REBUILD_REASON *RebuildReason,
    _Out_ PBOOLEAN Current
    )
/*++

Routine Description:

    Step 5: initialize the expected stamp and classify an existing S. Never
    fails - an uninspectable S is reported as "rebuild" and the rebuild path
    produces the actionable error.

--*/
{
    NTSTATUS status;
    ENC_SHADOW_STAMP sourceStamp;

    *Current = FALSE;
    *RebuildReason = EncShadowRebuildInvalid;

    EncViewInitializeStamp(&sourceStamp,
                           SourceFileId,
                           SourceEndOfFile,
                           SourceChangeTime);

    status = EncViewTryExistingShadow(Instance,
                                      ShadowPath,
                                      Sector,
                                      SourceHeader,
                                      SourceFileId,
                                      SourceEndOfFile,
                                      SourceChangeTime,
                                      RequestImageId,
                                      ShadowHeader,
                                      ShadowState,
                                      ShadowStamp,
                                      ShadowEndOfFile);

    if (NT_SUCCESS(status)) {

        if (*ShadowState == EncShadowStateCurrent) {
            //
            // The common case after the first open: nothing to do.
            //
            ENC_DBG_LVL(DPFLTR_TRACE_LEVEL, "view: shadow is current\n");
            *Current = TRUE;
            return;
        }

        *RebuildReason = (*ShadowState == EncShadowStateStale)
                             ? EncShadowRebuildStale
                             : EncShadowRebuildInvalid;

        if (*ShadowState == EncShadowStateStale) {
            TraceLoggingWrite(g_hEncVaultTraceProvider,
                              "EncShadowStampMismatch",
                              TraceLoggingLevel(TRACE_LEVEL_INFORMATION),
                              TraceLoggingCountedWideString(
                                  MainPath->Buffer,
                                  (unsigned)(MainPath->Length / sizeof(WCHAR)),
                                  "MainPath"),
                              TraceLoggingUInt64(SourceFileId, "SourceFileId"),
                              TraceLoggingUInt64(ShadowStamp->SourceFileId,
                                                 "ShadowSourceFileId"),
                              TraceLoggingUInt64(SourceEndOfFile,
                                                 "SourceEndOfFile"),
                              TraceLoggingUInt64(ShadowStamp->SourceEndOfFile,
                                                 "ShadowSourceEndOfFile"),
                              TraceLoggingInt64(SourceChangeTime,
                                                "SourceChangeTime"),
                              TraceLoggingInt64(ShadowStamp->SourceChangeTime,
                                                "ShadowSourceChangeTime"));
        }

        return;
    }

    if (status == STATUS_OBJECT_NAME_NOT_FOUND ||
        status == STATUS_OBJECT_PATH_NOT_FOUND) {
        //
        // No shadow yet: create one with the copy below.
        //
        *RebuildReason = EncShadowRebuildCreated;
        ENC_DBG_LVL(DPFLTR_TRACE_LEVEL, "view: shadow does not exist yet\n");
        return;
    }

    //
    // S exists but could not be inspected (a concurrent open, a transient
    // error). Try to replace it below rather than denying the trusted open
    // here; if that also fails, its own error is the actionable one.
    //
    ENC_DBG_LVL(DPFLTR_TRACE_LEVEL,
                "view: shadow not inspectable (0x%08X) - attempting rebuild\n",
                status);
    *RebuildReason = EncShadowRebuildInvalid;
}


static
NTSTATUS
EncViewRebuildShadowAtPath(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING MainPath,
    _In_ PCUNICODE_STRING ShadowPath,
    _In_ ULONG Sector,
    _In_reads_bytes_(ENC_HEADER_SIZE) const UCHAR *SourceHeader,
    _In_ const ENC_SHADOW_STAMP *SourceStamp,
    _In_ ULONGLONG SourceEndOfFile,
    _In_ const FILE_BASIC_INFORMATION *BasicInfo,
    _Inout_ PHANDLE SourceHandle,
    _Inout_ PFILE_OBJECT *SourceFileObject,
    _Out_writes_bytes_(ENC_HEADER_SIZE) PUCHAR ShadowHeader,
    _In_ ENC_SHADOW_REBUILD_REASON RebuildReason,
    _Out_ PBOOLEAN Built
    )
/*++

Routine Description:

    Step 6: the only path that writes. Flush O when it is writable, create the
    shadow directories, replace S, copy O's ciphertext, then copy its metadata.
    The source handle/reference stay with the caller (the writable upgrade is
    applied in place); the short-lived shadow handle is opened and closed here.

--*/
{
    NTSTATUS status;
    NTSTATUS upgradeStatus;
    NTSTATUS flushStatus;
    NTSTATUS overwriteStatus;
    NTSTATUS retryStatus;
    HANDLE shadowHandle = NULL;
    PFILE_OBJECT shadowFileObject = NULL;
    ENC_SHADOW_STATE retryState = EncShadowStateInvalid;
    ENC_SHADOW_STAMP shadowStamp;
    ULONGLONG shadowEndOfFile = 0;
    ENC_SHADOW_STAMP attemptStamp;
    UCHAR attemptHeader[ENC_HEADER_SIZE];
    ULONGLONG attemptFileId = 0;
    ULONGLONG attemptEndOfFile = 0;
    LONGLONG attemptChangeTime = 0;
    ULONG attempt;
    ULONG headerBytes = 0;

    *Built = FALSE;

    RtlZeroMemory(&shadowStamp, sizeof(shadowStamp));

    //
    // A writable O gets flushed first: the copy reads physical bytes
    // non-cached, so dirty cached ciphertext (from a v1 handle, an A-image
    // write path, or a previous driver instance) must reach the volume first
    // or the shadow would be one generation behind. A read-only O has no dirty
    // cache writers by definition, so the flush is skipped and the copy reads
    // through the read-only handle - that is what lets a trusted read of a
    // read-only archive file rebuild its shadow too.
    //
    // A plain flush, not flush-and-purge: O's cache is *supposed* to hold the
    // ciphertext (it is the A image), so purging it buys nothing - and it
    // would fail with STATUS_CACHE_PAGE_LOCKED whenever an untrusted process
    // has a read-only A-image mapping open, denying a trusted open for no
    // security benefit.
    //
    upgradeStatus = EncViewReopenSourceWritable(Instance,
                                                MainPath,
                                                SourceHandle,
                                                SourceFileObject);

    if (NT_SUCCESS(upgradeStatus)) {

        flushStatus = FltFlushBuffers(Instance, *SourceFileObject);

        if (!NT_SUCCESS(flushStatus)) {
            ENC_TRACE_ERROR("EncViewEnsureShadow:flush-source", flushStatus);
            return flushStatus;
        }

    } else if (upgradeStatus == STATUS_ACCESS_DENIED) {

        ENC_DBG("view: source is read-only - copying without a flush\n");

    } else {

        //
        // Any other writable-open failure means the source could be changing
        // under a handle we could not get; do not copy a possibly stale
        // generation into a stamp that would call it current. Fail closed.
        //
        ENC_TRACE_ERROR("EncViewEnsureShadow:reopen-source", upgradeStatus);
        return upgradeStatus;
    }

    status = EncViewCreateShadowDirectories(Instance, ShadowPath);

    if (!NT_SUCCESS(status)) {
        return status;
    }

    TraceLoggingWrite(g_hEncVaultTraceProvider,
                      "EncShadowRebuild",
                      TraceLoggingLevel(TRACE_LEVEL_INFORMATION),
                      TraceLoggingCountedWideString(
                          ShadowPath->Buffer,
                          (unsigned)(ShadowPath->Length / sizeof(WCHAR)),
                          "ShadowPath"),
                      TraceLoggingCountedWideString(
                          MainPath->Buffer,
                          (unsigned)(MainPath->Length / sizeof(WCHAR)),
                          "MainPath"),
                      TraceLoggingUInt64(SourceEndOfFile, "SourceBytes"),
                      TraceLoggingUInt32((ULONG)RebuildReason, "Reason"));

    overwriteStatus = EncViewOverwriteShadow(Instance,
                                             ShadowPath,
                                             &shadowHandle,
                                             &shadowFileObject);

    if (!NT_SUCCESS(overwriteStatus)) {

        //
        // A concurrent trusted open of the same main path may have rebuilt S
        // between the fast-path check and this open; the content this caller
        // needs is then already on disk, and the failure says nothing about
        // the shadow's validity. Classify once more and succeed if it is now
        // current; only otherwise deny.
        //
        ENC_TRACE_WARNING("EncViewEnsureShadow:overwrite-shadow",
                          overwriteStatus);

        retryStatus = EncViewTryExistingShadow(Instance,
                                               ShadowPath,
                                               Sector,
                                               SourceHeader,
                                               SourceStamp->SourceFileId,
                                               SourceEndOfFile,
                                               SourceStamp->SourceChangeTime,
                                               0,
                                               ShadowHeader,
                                               &retryState,
                                               &shadowStamp,
                                               &shadowEndOfFile);

        if (NT_SUCCESS(retryStatus) && retryState == EncShadowStateCurrent) {
            ENC_DBG("view: shadow built by a concurrent open - using it\n");
            EncViewCloseHandle(&shadowFileObject, &shadowHandle);
            return STATUS_SUCCESS;
        }

        ENC_TRACE_ERROR("EncViewEnsureShadow:overwrite-shadow", overwriteStatus);
        EncViewCloseHandle(&shadowFileObject, &shadowHandle);
        return overwriteStatus;
    }

    status = STATUS_RETRY;

    for (attempt = 0; attempt < 2; attempt++) {

        RtlZeroMemory(&attemptStamp, sizeof(attemptStamp));
        headerBytes = 0;

        status = EncViewQuerySourceGenerationByPath(Instance,
                                                    MainPath,
                                                    &attemptFileId,
                                                    &attemptEndOfFile,
                                                    &attemptChangeTime);
        if (!NT_SUCCESS(status)) {
            break;
        }

        status = EncViewReadHeader(Instance,
                                   *SourceFileObject,
                                   Sector,
                                   attemptHeader,
                                   &headerBytes);
        if (!NT_SUCCESS(status)) {
            break;
        }

        if (headerBytes < ENC_HEADER_SIZE ||
            !EncViewHeaderLooksOurs(attemptHeader)) {
            status = STATUS_INVALID_IMAGE_FORMAT;
            break;
        }

        EncViewInitializeStamp(&attemptStamp,
                               attemptFileId,
                               attemptEndOfFile,
                               attemptChangeTime);

        status = EncViewRebuildShadow(Instance,
                                      *SourceFileObject,
                                      shadowFileObject,
                                      Sector,
                                      attemptHeader,
                                      &attemptStamp,
                                      attemptEndOfFile);

        //
        // B2a: the source handle's cached FileBasicInformation can lag a
        // SetFileTime done through another handle. Re-open O by path after the
        // copy and compare the fresh generation; if it moved, this shadow
        // header must not become current - retry the copy.
        //
        if (NT_SUCCESS(status)) {
            ULONGLONG freshFileId = 0;
            ULONGLONG freshEndOfFile = 0;
            LONGLONG freshChangeTime = 0;

            status = EncViewQuerySourceGenerationByPath(Instance,
                                                        MainPath,
                                                        &freshFileId,
                                                        &freshEndOfFile,
                                                        &freshChangeTime);
            if (NT_SUCCESS(status) &&
                !EncViewSourceGenerationMatches(freshFileId,
                                                freshEndOfFile,
                                                freshChangeTime,
                                                &attemptStamp,
                                                attemptEndOfFile)) {
                ENC_TRACE_WARNING("EncViewEnsureShadow:source-moved-after-copy",
                                  STATUS_RETRY);
                status = STATUS_RETRY;
            }
        }

        if (status != STATUS_RETRY) {
            break;
        }

        ENC_TRACE_WARNING("EncViewEnsureShadow:rebuild-source-raced",
                          STATUS_RETRY);
        EncServiceRecordEvent(ENC_EVENT_SHADOW_STALE,
                              STATUS_RETRY,
                              ShadowPath);
    }

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("EncViewEnsureShadow:rebuild-shadow", status);
        EncViewCloseHandle(&shadowFileObject, &shadowHandle);
        return status;
    }

    //
    // Keep the caller's header buffer in sync with the generation that was
    // actually copied (it may differ from the one read before the retry).
    //
    RtlCopyMemory(ShadowHeader, attemptHeader, ENC_HEADER_SIZE);

    //
    // Stage 4.3: S was just made a byte copy of O; make its metadata a copy of
    // O's as well (timestamps/attributes + protected DACL).
    //
    status = EncViewApplySourceMetadata(Instance,
                                        MainPath,
                                        *SourceFileObject,
                                        shadowFileObject,
                                        BasicInfo);

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("EncViewEnsureShadow:metadata", status);
        EncViewCloseHandle(&shadowFileObject, &shadowHandle);
        return status;
    }

    EncViewCloseHandle(&shadowFileObject, &shadowHandle);

    *Built = TRUE;
    return STATUS_SUCCESS;
}


NTSTATUS
EncViewEnsureShadow(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING MainPath,
    _In_ ULONGLONG ImageId,
    _Out_ PUNICODE_STRING ShadowPath
    )
/*++

Routine Description:

    Makes sure the B-image backing of MainPath exists and mirrors the current
    O; see View.h for the contract and the fail-closed rule.

    The shadow is a copy of O, not a re-encryption: O is already EDLP and the
    v1 carrier only needs a second, independent stream for the plaintext cache
The copy runs with this driver's own non-cached
    sector-aligned I/O - the same discipline the data path uses for ciphertext
    - so no plaintext ever passes through the shadow's cache here.

Arguments:

    Instance - the volume instance, for filter-manager I/O.

    MainPath - FLT_FILE_NAME_NORMALIZED path of the main-image file (also O,
        the A image), e.g. "\Device\HarddiskVolume3\test\a.enc".

    ShadowPath - receives the allocated shadow path on success; the caller
        frees it with EncViewFreePath.

Return Value:

    STATUS_SUCCESS when S exists and is current (or was just rebuilt),
    otherwise the failure that stopped it. The caller must deny the open.

--*/
{
    NTSTATUS status;
    UNICODE_STRING root;
    UNICODE_STRING relative;
    ENC_FILE_ACCESS access = {0};
    HANDLE sourceHandle;
    PFILE_OBJECT sourceFileObject;
    PENC_FILE_HEADER sourceHeader;
    PENC_FILE_HEADER shadowHeader;
    FILE_BASIC_INFORMATION basicInfo;
    ENC_SHADOW_STAMP sourceStamp;
    ENC_SHADOW_STAMP shadowStamp;
    ENC_SHADOW_STATE shadowState;
    ENC_SHADOW_REBUILD_REASON rebuildReason;
    ULONGLONG sourceFileId;
    ULONGLONG sourceEndOfFile;
    ULONGLONG shadowEndOfFile;
    LONGLONG sourceChangeTime;
    ULONG sector;
    BOOLEAN rebuilt;
    BOOLEAN built;
    BOOLEAN current;

    status = STATUS_UNSUCCESSFUL;

    if (ShadowPath == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    RtlZeroMemory(ShadowPath, sizeof(*ShadowPath));

    if (Instance == NULL || MainPath == NULL || MainPath->Buffer == NULL) {
        ENC_TRACE_ERROR("EncViewEnsureShadow:arguments", STATUS_INVALID_PARAMETER);
        return STATUS_INVALID_PARAMETER;
    }

    //
    // The whole routine opens handles, flushes and copies; none of that is
    // possible above PASSIVE_LEVEL. The create pre-operation always runs here.
    //
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        ENC_TRACE_ERROR("EncViewEnsureShadow:irql", STATUS_INVALID_DEVICE_STATE);
        return STATUS_INVALID_DEVICE_STATE;
    }

    sourceHandle = NULL;
    sourceFileObject = NULL;
    sourceHeader = NULL;
    shadowHeader = NULL;
    sourceFileId = 0;
    sourceEndOfFile = 0;
    shadowEndOfFile = 0;
    sourceChangeTime = 0;
    sector = 0;
    rebuilt = FALSE;
    built = FALSE;
    current = FALSE;
    shadowState = EncShadowStateInvalid;
    rebuildReason = EncShadowRebuildInvalid;
    RtlZeroMemory(&sourceStamp, sizeof(sourceStamp));
    RtlZeroMemory(&shadowStamp, sizeof(shadowStamp));
    RtlZeroMemory(&basicInfo, sizeof(basicInfo));

    ENC_DBG_LVL(DPFLTR_TRACE_LEVEL, "view: ensure shadow for %wZ\n", MainPath);

    //
    // 1. Match the main path against the policy. No root means the box or the
    //    path changed underneath the open: fail closed.
    //
    status = EncViewMatchMainImage(MainPath, &root, &relative);

    if (!NT_SUCCESS(status)) {
        goto Exit;
    }

    //
    // 2-3. Open O read-only and validate its EDLP header/metadata.
    //
    status = EncViewOpenAndValidateSource(Instance,
                                          MainPath,
                                          &access,
                                          &sector,
                                          &sourceHandle,
                                          &sourceFileObject,
                                          &sourceHeader,
                                          &shadowHeader,
                                          &basicInfo,
                                          &sourceFileId,
                                          &sourceEndOfFile,
                                          &sourceChangeTime);

    if (!NT_SUCCESS(status)) {
        goto Exit;
    }

    //
    // 4. Build the shadow path. The directory tree is created only on the
    //    rebuild path below, so the steady state touches nothing writable.
    //
    status = EncViewBuildShadowPath(Instance, &root,
                                    &relative,
                                    sourceFileId,
                                    ImageId,
                                    ShadowPath);

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("EncViewEnsureShadow:build-path", status);
        goto Exit;
    }

    //
    // 5. Fast path: is there already a current shadow? That is the steady
    //    state, and it needs no write access to O or S at all.
    //
    EncViewInitializeStamp(&sourceStamp,
                           sourceFileId,
                           sourceEndOfFile,
                           sourceChangeTime);

    EncViewClassifyExistingShadow(Instance,
                                  MainPath,
                                  ShadowPath,
                                  sector,
                                  (const UCHAR *)sourceHeader,
                                  sourceFileId,
                                  sourceEndOfFile,
                                  sourceChangeTime,
                                  ImageId,
                                  (PUCHAR)shadowHeader,
                                  &shadowState,
                                  &shadowStamp,
                                  &shadowEndOfFile,
                                  &rebuildReason,
                                  &current);

    if (current) {
        status = STATUS_SUCCESS;
        goto Exit;
    }

    //
    // 6. Rebuild path - the only part that writes (see
    //    EncViewRebuildShadowAtPath for the flush/flush-and-purge rationale).
    //
    // B1: concurrent trusted first opens all see "not current" above. Only one
    // may build S; the others wait, then re-classify and see the finished
    // shadow. The lock covers the rebuild only, never the steady-state fast
    // path. It is held at PASSIVE and across the copy I/O on purpose.
    //
    if (!g_EncShadowBuildLockReady) {
        status = STATUS_INVALID_DEVICE_STATE;
        goto Exit;
    }

    ExAcquireResourceExclusiveLite(&g_EncShadowBuildLock, TRUE);

    current = FALSE;
    EncViewClassifyExistingShadow(Instance,
                                  MainPath,
                                  ShadowPath,
                                  sector,
                                  (const UCHAR *)sourceHeader,
                                  sourceFileId,
                                  sourceEndOfFile,
                                  sourceChangeTime,
                                  ImageId,
                                  (PUCHAR)shadowHeader,
                                  &shadowState,
                                  &shadowStamp,
                                  &shadowEndOfFile,
                                  &rebuildReason,
                                  &current);

    if (current) {
        ExReleaseResourceLite(&g_EncShadowBuildLock);
        status = STATUS_SUCCESS;
        goto Exit;
    }

    status = EncViewRebuildShadowAtPath(Instance,
                                        MainPath,
                                        ShadowPath,
                                        sector,
                                        (const UCHAR *)sourceHeader,
                                        &sourceStamp,
                                        sourceEndOfFile,
                                        &basicInfo,
                                        &sourceHandle,
                                        &sourceFileObject,
                                        (PUCHAR)shadowHeader,
                                        rebuildReason,
                                        &built);

    ExReleaseResourceLite(&g_EncShadowBuildLock);

    if (!NT_SUCCESS(status)) {
        goto Exit;
    }

    rebuilt = built;
    status = STATUS_SUCCESS;

    ENC_DBG("view: B shadow ready for %wZ (%I64u bytes, rebuilt=%u)\n",
            MainPath,
            sourceEndOfFile,
            rebuilt ? 1u : 0u);

Exit:

    //
    // Diagnostic breadcrumb for the VM rounds (TRACE-level DbgPrint, so it
    // only shows with IHVDRIVER mask bit 2): the caller reports its own
    // failure with ENC_TRACE_ERROR("EncViewEnsureShadow:<stage>", ...), and
    // this line carries the final status plus the source size the stamp was
    // computed from, which is what tells an access-denied from a
    // corrupt-source from a shadow-open failure.
    //
    ENC_DBG_LVL(DPFLTR_TRACE_LEVEL,
                "view: ensure shadow %wZ -> 0x%08X rebuilt=%u sourceBytes=%I64u state=%u\n",
                MainPath,
                status,
                rebuilt ? 1u : 0u,
                sourceEndOfFile,
                (ULONG)shadowState);
    EncViewCloseHandle(&sourceFileObject, &sourceHandle);
    EncLeaveFileAccess(&access);

    //
    // Multi-B migration (the only remaining stage 1/2 handling): once the new
    // IMG-<ImageId> layout exists, the old shadow at the legacy location is
    // dead weight; delete it best-effort.
    //
    if (NT_SUCCESS(status) && ImageId != 0) {
        EncViewDeleteLegacyShadow(Instance, &root, &relative, sourceFileId);
    }

    if (sourceHeader != NULL) {
        FltFreePoolAlignedWithTag(Instance, sourceHeader, ENC_POOL_TAG);
    }

    if (shadowHeader != NULL) {
        FltFreePoolAlignedWithTag(Instance, shadowHeader, ENC_POOL_TAG);
    }

    if (!NT_SUCCESS(status)) {
        EncViewFreePath(ShadowPath);
    }

    //
    // One event per ensure: Status tells whether the open may proceed, Rebuilt
    // whether this call had to write the shadow. Together with the
    // EncShadowRebuild / EncShadowStampMismatch events it makes a VM round
    // self-diagnosing without a kernel debugger.
    //
    TraceLoggingWrite(g_hEncVaultTraceProvider,
                      "EncShadowEnsure",
                      TraceLoggingLevel(TRACE_LEVEL_INFORMATION),
                      TraceLoggingCountedWideString(
                          MainPath->Buffer,
                          (unsigned)(MainPath->Length / sizeof(WCHAR)),
                          "MainPath"),
                      TraceLoggingUInt32((ULONG)status, "Status"),
                      TraceLoggingUInt32(rebuilt ? 1u : 0u, "Rebuilt"),
                      TraceLoggingUInt64(sourceEndOfFile, "SourceBytes"));

    return status;
}


NTSTATUS
EncViewRefreshContextFromShadowEx(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT ShadowFileObject,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_ BOOLEAN AllowKeyChange
    )
/*++
Routine Description:

    B4 helper: EncViewEnsureShadow has just rebuilt or validated S. Reload the
    EDLP header through the B file object and copy its format fields into the
    stream context, so the retried operation uses O's current PlainSize and
    format instead of the stale values cached when the old S was opened.

    The key identity must not change: another B image's write-back reuses the
    same DEK, while a replaced/re-encrypted file would carry a different
    WrappedDek/KeyId. In that case the context's loaded DEK is no longer valid,
    so fail closed rather than decrypt with the old key.

--*/
{
    NTSTATUS status;
    PUCHAR buffer;
    ULONG sector;
    ULONG bytesRead = 0;
    PENC_FILE_HEADER header;

    if (Instance == NULL || ShadowFileObject == NULL || Context == NULL ||
        Context->ViewKind != EncViewKindShadow ||
        !Context->IsEncrypted) {
        return STATUS_INVALID_PARAMETER;
    }

    sector = EncViewSectorSize(Instance, ShadowFileObject);

    buffer = FltAllocatePoolAlignedWithTag(Instance,
                                           NonPagedPoolNx,
                                           ENC_HEADER_SIZE,
                                           ENC_POOL_TAG);

    if (buffer == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    status = EncViewReadHeader(Instance,
                               ShadowFileObject,
                               sector,
                               buffer,
                               &bytesRead);

    if (!NT_SUCCESS(status) || bytesRead < ENC_HEADER_SIZE ||
        !EncViewHeaderLooksOurs(buffer)) {

        if (NT_SUCCESS(status)) {
            status = STATUS_FILE_CORRUPT_ERROR;
        }

        ENC_TRACE_ERROR("EncViewRefreshContextFromShadow:header", status);
        FltFreePoolAlignedWithTag(Instance, buffer, ENC_POOL_TAG);
        return status;
    }

    header = (PENC_FILE_HEADER)buffer;

    if (!RtlEqualMemory(header->KeyId,
                        Context->KeyId,
                        ENC_KEY_ID_SIZE) ||
        !RtlEqualMemory(header->WrappedDek,
                        Context->WrappedDek,
                        ENC_WRAPPED_DEK_SIZE)) {

        if (!AllowKeyChange) {
            ENC_TRACE_WARNING("EncViewRefreshContextFromShadow:key-changed",
                              STATUS_ACCESS_DENIED);
            FltFreePoolAlignedWithTag(Instance, buffer, ENC_POOL_TAG);
            return STATUS_ACCESS_DENIED;
        }

        //
        // Phase 3a: a rename-over remap adopts the new file's key material.
        // Destroy the old DEK before the next access lazily unwraps the new
        // WrappedDek; never keep the old key for the new image.
        //
        if (Context->DekKey != NULL) {
            EncCryptoDestroyKey(Context->DekKey);
            Context->DekKey = NULL;
        }

        RtlSecureZeroMemory(Context->Dek, sizeof(Context->Dek));
        Context->DekLoaded = FALSE;
    }

    Context->PlainSize = (LONGLONG)header->PlainSize;
    Context->BlockSize = header->BlockSize;
    Context->Algorithm = header->Algorithm;
    Context->HeaderSize = header->HeaderSize;
    RtlCopyMemory(Context->KeyId, header->KeyId, ENC_KEY_ID_SIZE);
    RtlCopyMemory(Context->WrappedDek, header->WrappedDek,
                  ENC_WRAPPED_DEK_SIZE);
    RtlCopyMemory(Context->FileNonce,
                  header->FileNonce,
                  ENC_FILE_NONCE_SIZE);

    FltFreePoolAlignedWithTag(Instance, buffer, ENC_POOL_TAG);

    return STATUS_SUCCESS;
}


NTSTATUS
EncViewRefreshContextFromShadow(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT ShadowFileObject,
    _Inout_ PENC_STREAM_CONTEXT Context
    )
{
    return EncViewRefreshContextFromShadowEx(Instance,
                                             ShadowFileObject,
                                             Context,
                                             FALSE);
}


NTSTATUS
EncViewOpenOriginalAttributes(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING MainPath,
    _In_ BOOLEAN ForWrite,
    _Out_ PHANDLE Handle,
    _Out_ PFILE_OBJECT *FileObject
    )
{
    ACCESS_MASK access = FILE_READ_ATTRIBUTES | SYNCHRONIZE;

    if (ForWrite) {
        access |= FILE_WRITE_ATTRIBUTES;
    }

    return EncFileOpenPath(Instance,
                           (PCUNICODE_STRING)MainPath,
                           access,
                           FILE_OPEN,
                           FILE_NON_DIRECTORY_FILE,
                           IO_IGNORE_SHARE_ACCESS_CHECK,
                           FILE_ATTRIBUTE_NORMAL,
                           Handle,
                           FileObject);
}


static NTSTATUS
EncViewOpenOriginalSecurity(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING MainPath,
    _Out_ PHANDLE Handle,
    _Out_ PFILE_OBJECT *FileObject
    )
{
    return EncFileOpenPath(Instance,
                           (PCUNICODE_STRING)MainPath,
                           READ_CONTROL | SYNCHRONIZE,
                           FILE_OPEN,
                           FILE_NON_DIRECTORY_FILE,
                           IO_IGNORE_SHARE_ACCESS_CHECK,
                           FILE_ATTRIBUTE_NORMAL,
                           Handle,
                           FileObject);
}


NTSTATUS
EncViewOpenShadowAttributes(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING ShadowPath,
    _Out_ PHANDLE Handle,
    _Out_ PFILE_OBJECT *FileObject
    )
{
    return EncFileOpenPath(Instance,
                           (PCUNICODE_STRING)ShadowPath,
                           FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE,
                           FILE_OPEN,
                           FILE_NON_DIRECTORY_FILE,
                           IO_IGNORE_SHARE_ACCESS_CHECK,
                           FILE_ATTRIBUTE_NORMAL,
                           Handle,
                           FileObject);
}


static NTSTATUS
EncViewApplySourceMetadata(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING MainPath,
    _In_ PFILE_OBJECT SourceFileObject,
    _In_ PFILE_OBJECT ShadowFileObject,
    _In_ const FILE_BASIC_INFORMATION *SourceBasicInfo
    )
/*++

Routine Description:

    Stage 4.3: S is created by the driver (and rebuilt by overwriting), so its
    timestamps/attributes and ACL would otherwise be those of the private
    __@BFiles namespace rather than O's. Copy O's FileBasicInformation and DACL
    onto S after the data copy.

    The DACL copy sets SE_DACL_PROTECTED so the private parent's inherited ACEs
    do not change the answer. A DACL copy failure is logged but does not fail the
    trusted open: the filter still denies direct access to the shadow namespace,
    and refusing to serve a readable O because its ACL could not be copied would
    be a worse availability failure. FileBasicInformation failure is fail-closed.

--*/
{
    NTSTATUS status;
    FILE_BASIC_INFORMATION basicInfo = *SourceBasicInfo;
    ULONG needed = 0;
    PSECURITY_DESCRIPTOR descriptor = NULL;
    UNREFERENCED_PARAMETER(SourceFileObject);

    status = FltSetInformationFile(Instance,
                                   ShadowFileObject,
                                   &basicInfo,
                                   sizeof(basicInfo),
                                   FileBasicInformation);

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("EncViewApplySourceMetadata:basic", status);
        return status;
    }

    descriptor = FltAllocatePoolAlignedWithTag(Instance,
                                              NonPagedPoolNx,
                                              65536,
                                              ENC_POOL_TAG);

    if (descriptor == NULL) {
        status = STATUS_INSUFFICIENT_RESOURCES;
    } else {
        HANDLE securityHandle = NULL;
        PFILE_OBJECT securityFileObject = NULL;
        NTSTATUS securityStatus;

        securityStatus = EncViewOpenOriginalSecurity(Instance,
                                                     MainPath,
                                                     &securityHandle,
                                                     &securityFileObject);

        if (NT_SUCCESS(securityStatus)) {
            status = FltQuerySecurityObject(Instance,
                                            securityFileObject,
                                            DACL_SECURITY_INFORMATION,
                                            descriptor,
                                            65536,
                                            &needed);
            if (NT_SUCCESS(status)) {
                status = FltSetSecurityObject(Instance,
                                              ShadowFileObject,
                                              DACL_SECURITY_INFORMATION |
                                                  PROTECTED_DACL_SECURITY_INFORMATION,
                                              descriptor);
            }
        } else {
            status = securityStatus;
        }

        EncViewCloseHandle(&securityFileObject, &securityHandle);
    }

    if (descriptor != NULL) {
        FltFreePoolAlignedWithTag(Instance, descriptor, ENC_POOL_TAG);
        descriptor = NULL;
    }

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_WARNING("EncViewApplySourceMetadata:dacl", status);
    }

    return STATUS_SUCCESS;
}


static
VOID
EncViewDeleteLegacyShadow(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING Root,
    _In_ PCUNICODE_STRING Relative,
    _In_ ULONGLONG FileId
    )
/*++

Routine Description:

    Multi-B migration (stage 3): removes the stage 1/2 shadow at
    <root>\__@BFiles\<FileId>\<relative>, which the multi-B layout no longer
    addresses once IMG-<ImageId> exists. Best effort - an absent legacy shadow
    is the normal case after the first run, and a failure only leaves a copy
    behind for clean-orphan-shadows.ps1.

--*/
{
    ULONG rootChars;
    ULONG relativeChars;
    ULONG totalChars;
    ULONG cursor;
    ULONG i;
    PWCH buffer = NULL;
    WCHAR fileId[ENC_SHADOW_ID_CHARS];
    UNICODE_STRING legacyPath;
    HANDLE handle = NULL;
    PFILE_OBJECT fileObject = NULL;
    FILE_DISPOSITION_INFORMATION disposition;
    NTSTATUS status;

    RtlZeroMemory(&legacyPath, sizeof(legacyPath));

    rootChars = Root->Length / sizeof(WCHAR);
    relativeChars = (Relative->Length != 0 && Relative->Buffer != NULL)
                        ? Relative->Length / sizeof(WCHAR)
                        : 0;
    totalChars = rootChars + ENC_SHADOW_INSERT_CHARS + relativeChars;

    if (totalChars > ENC_VIEW_MAX_PATH_CHARS) {
        return;
    }

    buffer = ExAllocatePool2(POOL_FLAG_NON_PAGED,
                             (totalChars + 1) * sizeof(WCHAR),
                             ENC_POOL_TAG);

    if (buffer == NULL) {
        return;
    }

    cursor = 0;

    RtlCopyMemory(buffer + cursor, Root->Buffer, Root->Length);
    cursor += rootChars;

    buffer[cursor++] = L'\\';

    for (i = 0; i < ENC_SHADOW_DIR_NAME_LENGTH; i++) {
        buffer[cursor++] = ENC_SHADOW_DIR_NAME[i];
    }

    buffer[cursor++] = L'\\';

    EncViewFormatFileId(fileId, FileId);
    RtlCopyMemory(buffer + cursor, fileId, sizeof(fileId));
    cursor += ENC_SHADOW_ID_CHARS;

    if (relativeChars != 0) {
        RtlCopyMemory(buffer + cursor, Relative->Buffer, Relative->Length);
        cursor += relativeChars;
    }

    buffer[cursor] = L'\0';

    legacyPath.Buffer = buffer;
    legacyPath.Length = (USHORT)(totalChars * sizeof(WCHAR));
    legacyPath.MaximumLength = (USHORT)((totalChars + 1) * sizeof(WCHAR));

    status = EncFileOpenPath(Instance,
                             &legacyPath,
                             DELETE | SYNCHRONIZE,
                             FILE_OPEN,
                             FILE_NON_DIRECTORY_FILE,
                             IO_IGNORE_SHARE_ACCESS_CHECK,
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

        if (!NT_SUCCESS(status)) {
            ENC_TRACE_WARNING("EncViewDeleteLegacyShadow", status);
        }
    } else if (status != STATUS_OBJECT_NAME_NOT_FOUND &&
               status != STATUS_OBJECT_PATH_NOT_FOUND) {
        ENC_TRACE_WARNING("EncViewDeleteLegacyShadow", status);
    }

    EncViewCloseHandle(&fileObject, &handle);
    ExFreePoolWithTag(buffer, ENC_POOL_TAG);
}
