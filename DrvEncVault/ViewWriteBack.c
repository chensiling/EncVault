/*++

Module Name:

    ViewWriteBack.c

Abstract:

    Multi-image stage 2: mirror the B-image ciphertext records, header and end-of-file
    back into the original file O, refresh the shadow stamp, and purge O's cache.

    Part of the View.c split (2026-11-01). The public contract, the shadow
    model and the path layout stay in View.h; helpers shared across the split
    files and the path-layout constants are declared in ViewPrivate.h.

Environment:

    Kernel mode (file system minifilter)

--*/

#include "Driver.h"
#include "ViewPrivate.h"
// During the short O rename window, old and prepared new names are both
// candidates. Always verify the opened identity before any write: a reused
// old name or the destination being replaced must never receive B's bytes.
NTSTATUS
EncViewOpenContextOriginal(
    _In_ PFLT_INSTANCE Instance,
    _In_ PENC_STREAM_CONTEXT Context,
    _In_ ACCESS_MASK DesiredAccess,
    _Out_ PHANDLE Handle,
    _Out_ PFILE_OBJECT *FileObject)
{
    NTSTATUS status = STATUS_OBJECT_NAME_NOT_FOUND;
    ULONG attempt;
    PCUNICODE_STRING path;
    *Handle = NULL;
    *FileObject = NULL;
    if (Context == NULL || Context->ShadowFileId == 0) return STATUS_INVALID_DEVICE_STATE;
    for (attempt = 0; attempt < 3; attempt++) {
        ULONGLONG fileId = 0;
        path = attempt == 1 ? EncContextPendingOriginalPath(Context)
                            : EncContextOriginalPath(Context);
        if (path == NULL || path->Length == 0) continue;
        status = EncFileOpenPath(Instance, path, DesiredAccess | FILE_READ_ATTRIBUTES,
            FILE_OPEN, FILE_NON_DIRECTORY_FILE, IO_IGNORE_SHARE_ACCESS_CHECK,
            FILE_ATTRIBUTE_NORMAL, Handle, FileObject);
        if (NT_SUCCESS(status)) {
            status = EncFileQueryFileId(Instance, *FileObject, &fileId);
            if (NT_SUCCESS(status) && fileId != Context->ShadowFileId) {
                status = STATUS_FILE_INVALID;
            }
            if (NT_SUCCESS(status)) return status;
            EncViewCloseHandle(FileObject, Handle);
        }
        if (status != STATUS_OBJECT_NAME_NOT_FOUND && status != STATUS_OBJECT_PATH_NOT_FOUND &&
            status != STATUS_FILE_INVALID) return status;
    }
    return status;
}

//
// Local helpers defined in this file.
//

static NTSTATUS
EncViewOpenOriginalWritable(
    _In_ PFLT_INSTANCE Instance,
    _In_ PENC_STREAM_CONTEXT Context,
    _Out_ PHANDLE Handle,
    _Out_ PFILE_OBJECT *FileObject
    );
static NTSTATUS
EncViewPurgeOriginalCache(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT FileObject
    );
static NTSTATUS
EncViewReadOriginalStamp(
    _In_ PFLT_INSTANCE Instance,
    _In_ PENC_STREAM_CONTEXT Context,
    _Out_ PENC_SHADOW_STAMP Stamp
    );


//
// ---------------------------------------------------------------------------
// Multi-image stage 2: S -> O write-back
// ---------------------------------------------------------------------------
//

static NTSTATUS
EncViewOpenOriginalWritable(
    _In_ PFLT_INSTANCE Instance,
    _In_ PENC_STREAM_CONTEXT Context,
    _Out_ PHANDLE Handle,
    _Out_ PFILE_OBJECT *FileObject
    )
/*++

Routine Description:

    Opens O for the write-back. The caller is the driver: every share mode plus
    IO_IGNORE_SHARE_ACCESS_CHECK, because the application's handle on the shadow
    (and possibly raw readers of O) are open at the same time.

--*/
{
    return EncViewOpenContextOriginal(Instance, Context,
        FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        Handle, FileObject);
}


static NTSTATUS
EncViewPurgeOriginalCache(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT FileObject
    )
/*++

Routine Description:

    Flushes and purges O's cache through the write-back handle. The raw A image
    must not keep serving ciphertext pages that no longer match the new blocks,
    and a page-locked result (a mapped view still exists) means the purge failed
    and the write-back must be reported as a failure, not silently accepted.

--*/
{
    NTSTATUS status;

    status = FltFlushBuffers2(Instance,
                              FileObject,
                              FLT_FLUSH_TYPE_FLUSH_AND_PURGE,
                              NULL);

    if (status == STATUS_CACHE_PAGE_LOCKED) {
        status = STATUS_SHARING_VIOLATION;
    }

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("EncViewPurgeOriginalCache", status);
    }

    return status;
}


NTSTATUS
EncViewWriteBackCipherRecords(
    _In_ PFLT_INSTANCE Instance,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_ ULONG FirstBlock,
    _In_ ULONG Blocks,
    _In_reads_bytes_(Blocks * ENC_BLOCK_STRIDE) const VOID *Cipher
    )
/*++

Routine Description:

    Mirrors the ciphertext records just written to S into O. Same layout, same
    DEK, per-block nonces travel with the records, so a byte copy keeps O and S
    identical. O's cache is purged afterwards so the raw A view sees the new
    ciphertext instead of stale pages.

    Fails closed: any failure leaves the caller to mark the context stale.

--*/
{
    NTSTATUS status;
    HANDLE handle = NULL;
    PFILE_OBJECT fileObject = NULL;

    if (Context == NULL || EncContextOriginalPath(Context)->Buffer == NULL) {
        return STATUS_INVALID_DEVICE_STATE;
    }

    status = EncViewOpenOriginalWritable(Instance,
                                         Context,
                                         &handle,
                                         &fileObject);

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("EncViewWriteBack:open", status);
        return status;
    }

    status = EncWriteCipherRecordsNonCached(Instance,
                                            fileObject,
                                            Context,
                                            FirstBlock,
                                            Blocks,
                                            Cipher);

    if (NT_SUCCESS(status)) {
        status = EncViewPurgeOriginalCache(Instance, fileObject);
    } else {
        ENC_TRACE_ERROR("EncViewWriteBack:write", status);
    }

    EncViewCloseHandle(&fileObject, &handle);

    return status;
}


NTSTATUS
EncViewSyncOriginalHeader(
    _In_ PFLT_INSTANCE Instance,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_ ULONG NewPlainSize
    )
/*++

Routine Description:

    Publishes the new PlainSize into O's header and purges O's cache, so the
    A image's physical EOF and raw pages agree with the blocks that were just
    written back. A shadow header rewritten by EncWriteFileHeader does not carry
    the ESTM stamp (Reserved stays zero), so the next trusted open classifies S
    as stale and rebuilds it from the now-current O - safe, just not free yet.

--*/
{
    NTSTATUS status;
    PENC_FILE_HEADER header = NULL;
    HANDLE handle = NULL;
    PFILE_OBJECT fileObject = NULL;
    LARGE_INTEGER offset;
    ULONG written = 0;

    if (Context == NULL || EncContextOriginalPath(Context)->Buffer == NULL) {
        return STATUS_INVALID_DEVICE_STATE;
    }

    header = FltAllocatePoolAlignedWithTag(Instance,
                                          NonPagedPoolNx,
                                          ENC_HEADER_SIZE,
                                          ENC_POOL_TAG);

    if (header == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    EncBuildFileHeader(Context, NewPlainSize, header);

    status = EncViewOpenOriginalWritable(Instance,
                                         Context,
                                         &handle,
                                         &fileObject);

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("EncViewSyncOriginalHeader:open", status);
        FltFreePoolAlignedWithTag(Instance, header, ENC_POOL_TAG);
        return status;
    }

    offset.QuadPart = 0;

    status = FltWriteFile(Instance,
                          fileObject,
                          &offset,
                          ENC_HEADER_SIZE,
                          header,
                          FLTFL_IO_OPERATION_NON_CACHED |
                              FLTFL_IO_OPERATION_DO_NOT_UPDATE_BYTE_OFFSET,
                          &written,
                          NULL,
                          NULL);

    if (NT_SUCCESS(status) && written != ENC_HEADER_SIZE) {
        status = STATUS_DATA_ERROR;
    }

    if (NT_SUCCESS(status)) {
        status = EncViewPurgeOriginalCache(Instance, fileObject);
    } else {
        ENC_TRACE_ERROR("EncViewSyncOriginalHeader:write", status);
    }

    EncViewCloseHandle(&fileObject, &handle);
    FltFreePoolAlignedWithTag(Instance, header, ENC_POOL_TAG);

    return status;
}


static NTSTATUS
EncViewReadOriginalStamp(
    _In_ PFLT_INSTANCE Instance,
    _In_ PENC_STREAM_CONTEXT Context,
    _Out_ PENC_SHADOW_STAMP Stamp
    )
/*++

Routine Description:

    Queries the three values the ESTM stamp mirrors: O's file id, physical
    end-of-file and change time. Opens O writable only because that is the
    shared open helper the write-back uses; the queries themselves need
    attributes access only.

--*/
{
    NTSTATUS status;
    HANDLE handle = NULL;
    PFILE_OBJECT fileObject = NULL;
    ULONGLONG fileId = 0;
    FILE_STANDARD_INFORMATION standardInfo;
    FILE_BASIC_INFORMATION basicInfo;

    RtlZeroMemory(Stamp, sizeof(*Stamp));
    RtlZeroMemory(&standardInfo, sizeof(standardInfo));
    RtlZeroMemory(&basicInfo, sizeof(basicInfo));

    //
    // Read-only: a writable open/close can itself publish a new O ChangeTime
    // after the query, which makes the stamp one tick behind forever. The
    // stamp query only needs attributes, so do not perturb O here.
    //
    status = EncViewOpenContextOriginal(Instance,
                                        Context,
                                        FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                                        &handle,
                                        &fileObject);

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("EncViewReadOriginalStamp:open", status);
        return status;
    }

    status = EncFileQueryFileId(Instance, fileObject, &fileId);

    if (NT_SUCCESS(status)) {
        status = FltQueryInformationFile(Instance,
                                         fileObject,
                                         &standardInfo,
                                         sizeof(standardInfo),
                                         FileStandardInformation,
                                         NULL);
    }

    if (NT_SUCCESS(status)) {
        status = FltQueryInformationFile(Instance,
                                         fileObject,
                                         &basicInfo,
                                         sizeof(basicInfo),
                                         FileBasicInformation,
                                         NULL);
    }

    EncViewCloseHandle(&fileObject, &handle);

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("EncViewReadOriginalStamp:query", status);
        return status;
    }

    EncViewInitializeStamp(Stamp,
                           fileId,
                           (ULONGLONG)standardInfo.EndOfFile.QuadPart,
                           basicInfo.ChangeTime.QuadPart);

    return STATUS_SUCCESS;
}


NTSTATUS
EncViewWriteStampedShadowHeader(
    _In_ PFLT_INSTANCE Instance,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_ PFILE_OBJECT ShadowDataFileObject,
    _Inout_ PENC_FILE_HEADER Header
    )
/*++

Routine Description:

    Fills the ESTM stamp into the built header and writes the 4 KB header
    through the caller's shadow data handle. Keeping the stamp current is what
    lets the next trusted open take EncViewEnsureShadow's fast path instead of
    rebuilding the whole shadow after every save.

--*/
{
    NTSTATUS status;
    ENC_SHADOW_STAMP stamp;
    PENC_SHADOW_STAMP stampSlot;
    LARGE_INTEGER offset;
    ULONG written = 0;

    if (Context == NULL ||
        EncContextOriginalPath(Context)->Buffer == NULL ||
        ShadowDataFileObject == NULL ||
        Header == NULL) {

        return STATUS_INVALID_PARAMETER;
    }

    //
    // The O ChangeTime can still move while the writable O handle used for the
    // query is being closed (the cache manager publishes the final metadata
    // just after the query). A single read/stamp write then leaves S one tick
    // behind O and the next open rebuilds S underneath a live WPP mapping.
    // Re-read after the write and restamp until O is stable (bounded).
    //
    for (ULONG attempt = 0; attempt < 3; attempt++) {

        ENC_SHADOW_STAMP verify;

        status = EncViewReadOriginalStamp(Instance, Context, &stamp);

        if (!NT_SUCCESS(status)) {
            return status;
        }

        stampSlot = (PENC_SHADOW_STAMP)((PUCHAR)Header +
                                        FIELD_OFFSET(ENC_FILE_HEADER, Reserved));
        RtlCopyMemory(stampSlot, &stamp, sizeof(stamp));

        offset.QuadPart = 0;
        written = 0;

        status = FltWriteFile(Instance,
                              ShadowDataFileObject,
                              &offset,
                              ENC_HEADER_SIZE,
                              Header,
                              FLTFL_IO_OPERATION_NON_CACHED |
                                  FLTFL_IO_OPERATION_DO_NOT_UPDATE_BYTE_OFFSET,
                              &written,
                              NULL,
                              NULL);

        if (NT_SUCCESS(status) && written != ENC_HEADER_SIZE) {
            status = STATUS_DATA_ERROR;
        }

        if (!NT_SUCCESS(status) || attempt == 2) {
            break;
        }

        //
        // O's final ChangeTime is published asynchronously after the cache
        // manager closes the writeback handle. Reading immediately sees the
        // pre-close tick; give the metadata update a moment, then re-read.
        //
        if (KeGetCurrentIrql() == PASSIVE_LEVEL) {
            LARGE_INTEGER delay;
            delay.QuadPart = -10000LL * 50; // 50 ms
            KeDelayExecutionThread(KernelMode, FALSE, &delay);
        }

        RtlZeroMemory(&verify, sizeof(verify));
        status = EncViewReadOriginalStamp(Instance, Context, &verify);

        if (!NT_SUCCESS(status)) {
            break;
        }

        {
            BOOLEAN match =
                (verify.SourceFileId == stamp.SourceFileId &&
                 verify.SourceEndOfFile == stamp.SourceEndOfFile &&
                 verify.SourceChangeTime == stamp.SourceChangeTime);

            TraceLoggingWrite(g_hEncVaultTraceProvider,
                              "EncShadowStamp",
                              TraceLoggingLevel(TRACE_LEVEL_INFORMATION),
                              TraceLoggingUInt32(attempt, "Attempt"),
                              TraceLoggingUInt64(stamp.SourceFileId,
                                                 "SourceFileId"),
                              TraceLoggingUInt64(stamp.SourceEndOfFile,
                                                 "SourceEndOfFile"),
                              TraceLoggingUInt64((ULONGLONG)stamp.SourceChangeTime,
                                                 "StampChangeTime"),
                              TraceLoggingUInt64((ULONGLONG)verify.SourceChangeTime,
                                                 "ReadChangeTime"),
                              TraceLoggingUInt32(match ? 1u : 0u, "Stable"));

            if (match) {
                break;
            }
        }

        stamp = verify;
    }

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("EncViewWriteStampedShadowHeader", status);
    }

    return status;
}


NTSTATUS
EncViewRefreshShadowStamp(
    _In_ PFLT_INSTANCE Instance,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_ PFILE_OBJECT ShadowDataFileObject
    )
/*++

Routine Description:

    Rebuilds S's header from the context's current PlainSize, stamps it with
    O's post-truncation generation and writes it. Needed after
    EncViewApplyOriginalEndOfFile changed O's size/change time, which happens
    after EncWriteFileHeader already wrote an unstamped-relative-to-the-new-O
    header.

--*/
{
    NTSTATUS status;
    PENC_FILE_HEADER header;

    if (Context == NULL || ShadowDataFileObject == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    header = FltAllocatePoolAlignedWithTag(Instance,
                                          NonPagedPoolNx,
                                          ENC_HEADER_SIZE,
                                          ENC_POOL_TAG);

    if (header == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    EncBuildFileHeader(Context, (ULONG)Context->PlainSize, header);

    status = EncViewWriteStampedShadowHeader(Instance,
                                             Context,
                                             ShadowDataFileObject,
                                             header);

    FltFreePoolAlignedWithTag(Instance, header, ENC_POOL_TAG);

    return status;
}


NTSTATUS
EncViewApplyOriginalEndOfFile(
    _In_ PFLT_INSTANCE Instance,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_ ULONG NewPlainSize
    )
/*++

Routine Description:

    Mirrors a plaintext end-of-file change into O. S already applied it (its
    blocks and header are in place); O needs the exact physical EOF and the new
    header, and its cache must be purged so the raw A view sees the result.

    A growth's new blocks were already written to O by the record mirror; the
    explicit EOF set only trims the sector-rounded tail that the non-cached
    span writes leave behind. A shrink simply truncates O.

--*/
{
    NTSTATUS status;
    HANDLE handle = NULL;
    PFILE_OBJECT fileObject = NULL;
    PENC_FILE_HEADER header = NULL;
    FILE_END_OF_FILE_INFORMATION eof;
    LARGE_INTEGER offset;
    ULONG written = 0;
    ULONGLONG physicalSize;

    if (Context == NULL || EncContextOriginalPath(Context)->Buffer == NULL) {
        return STATUS_INVALID_DEVICE_STATE;
    }

    header = FltAllocatePoolAlignedWithTag(Instance,
                                          NonPagedPoolNx,
                                          ENC_HEADER_SIZE,
                                          ENC_POOL_TAG);

    if (header == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    EncBuildFileHeader(Context, NewPlainSize, header);

    status = EncViewOpenOriginalWritable(Instance,
                                         Context,
                                         &handle,
                                         &fileObject);

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("EncViewApplyOriginalEndOfFile:open", status);
        FltFreePoolAlignedWithTag(Instance, header, ENC_POOL_TAG);
        return status;
    }

    physicalSize = EncPhysicalSizeForPlainSize(NewPlainSize);

    if (physicalSize > (ULONGLONG)MAXLONGLONG) {
        status = STATUS_FILE_TOO_LARGE;
        ENC_TRACE_ERROR("EncViewApplyOriginalEndOfFile:too-large", status);
    } else {
        eof.EndOfFile.QuadPart = (LONGLONG)physicalSize;

        status = FltSetInformationFile(Instance,
                                       fileObject,
                                       &eof,
                                       sizeof(eof),
                                       FileEndOfFileInformation);
    }

    if (NT_SUCCESS(status)) {

        offset.QuadPart = 0;

        status = FltWriteFile(Instance,
                              fileObject,
                              &offset,
                              ENC_HEADER_SIZE,
                              header,
                              FLTFL_IO_OPERATION_NON_CACHED |
                                  FLTFL_IO_OPERATION_DO_NOT_UPDATE_BYTE_OFFSET,
                              &written,
                              NULL,
                              NULL);

        if (NT_SUCCESS(status) && written != ENC_HEADER_SIZE) {
            status = STATUS_DATA_ERROR;
        }
    }

    if (NT_SUCCESS(status)) {
        status = EncViewPurgeOriginalCache(Instance, fileObject);
    } else {
        ENC_TRACE_ERROR("EncViewApplyOriginalEndOfFile", status);
    }

    EncViewCloseHandle(&fileObject, &handle);
    FltFreePoolAlignedWithTag(Instance, header, ENC_POOL_TAG);

    return status;
}


NTSTATUS
EncViewSetOriginalBasicInformation(
    _In_ PFLT_INSTANCE Instance,
    _In_ PENC_STREAM_CONTEXT Context,
    _In_reads_bytes_(Length) const VOID *Buffer,
    _In_ ULONG Length
    )
{
    NTSTATUS status;
    HANDLE handle = NULL;
    PFILE_OBJECT fileObject = NULL;

    if (Context == NULL || Buffer == NULL ||
        Length < sizeof(FILE_BASIC_INFORMATION)) {
        return STATUS_INVALID_PARAMETER;
    }

    status = EncViewOpenContextOriginal(Instance,
                                           Context,
                                           FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE,
                                           &handle,
                                           &fileObject);

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("EncViewSetOriginalBasicInformation:open", status);
        return status;
    }

    status = FltSetInformationFile(Instance,
                                   fileObject,
                                   (PVOID)Buffer,
                                   Length,
                                   FileBasicInformation);

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("EncViewSetOriginalBasicInformation:set", status);
    }

    EncViewCloseHandle(&fileObject, &handle);
    return status;
}


NTSTATUS
EncViewSyncShadowMetadata(
    _In_ PFLT_INSTANCE Instance,
    _Inout_ PENC_STREAM_CONTEXT Context
    )
{
    NTSTATUS status;
    HANDLE originalHandle = NULL;
    PFILE_OBJECT originalFileObject = NULL;
    HANDLE shadowHandle = NULL;
    PFILE_OBJECT shadowFileObject = NULL;
    FILE_BASIC_INFORMATION basicInfo;

    if (Context == NULL ||
        EncContextOriginalPath(Context)->Buffer == NULL ||
        EncContextShadowPath(Context)->Buffer == NULL) {
        return STATUS_INVALID_DEVICE_STATE;
    }

    status = EncViewOpenContextOriginal(Instance,
                                           Context,
                                           FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                                           &originalHandle,
                                           &originalFileObject);

    if (!NT_SUCCESS(status)) {
        return status;
    }

    RtlZeroMemory(&basicInfo, sizeof(basicInfo));

    status = FltQueryInformationFile(Instance,
                                     originalFileObject,
                                     &basicInfo,
                                     sizeof(basicInfo),
                                     FileBasicInformation,
                                     NULL);

    if (NT_SUCCESS(status)) {
        status = EncViewOpenShadowAttributes(Instance,
                                             EncContextShadowPath(Context),
                                             &shadowHandle,
                                             &shadowFileObject);

        if (NT_SUCCESS(status)) {
            status = FltSetInformationFile(Instance,
                                           shadowFileObject,
                                           &basicInfo,
                                           sizeof(basicInfo),
                                           FileBasicInformation);
            EncViewCloseHandle(&shadowFileObject, &shadowHandle);
        }
    }

    EncViewCloseHandle(&originalFileObject, &originalHandle);
    return status;
}
