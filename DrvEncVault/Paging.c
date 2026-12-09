/*++

Module Name:

    Paging.c

Abstract:

 Paging-read support for the production mmap design.

    A memory-mapped view of an encrypted file is a view of the stream's cache
    pages (the section, one per stream). The pages are filled by paging reads;
    this module decrypts into them. The data path keeps plaintext out of the
    disk: the physical block for cache page p is read non-cached from the
    driver's own handle, decrypted, and copied into the read's MDL.

    Two rules are worth spelling out because the whole design leans on them:

      * page p of the cache corresponds to plaintext block p, whose 4124-byte
        record lives at physical offset 4096 + p*4124 - NOT at physical
        offset p*4096. The disk header at [0, 4096) is never part of the
        mapping; it is read and written only through non-cached header I/O.
      * the 4124-byte stride is not a multiple of any sector size, so every
        non-cached access is rounded outward to a sector and, for writes,
        read-modify-written. FltAllocatePoolAlignedWithTag provides the
        device-aligned buffer non-cached I/O requires.

    Paging reads are pended to a system worker (FltQueueDeferredIoWorkItem is
    documented to refuse paging I/O) and serialized per stream by a small
    queue in the stream context. A paging read holds the stream context
    reference taken by the pre-operation callback until its work item is
    done, so the context - and the DEK - cannot be torn down underneath it.

    IRQL: all of the real work runs at PASSIVE_LEVEL in the worker.

Environment:

    Kernel mode (file system minifilter)

--*/

#include "Driver.h"
#include "ViewRecovery.h"
#include "CallbacksPrivate.h"

//
typedef struct _ENC_PAGING_EOF_RESULT {
    KEVENT Event;
    NTSTATUS Status;
} ENC_PAGING_EOF_RESULT, *PENC_PAGING_EOF_RESULT;

// One queued paging read, deferred write, or user EOF. The Context reference
// for a paging operation is the one FltGetStreamContext
// took in the pre-operation callback; the Instance and FileObject references
// keep the target alive while the operation waits for (and runs on) a system
// worker thread.
//
typedef struct _ENC_PAGING_ITEM {

    LIST_ENTRY Entry;
    PFLT_CALLBACK_DATA Data;
    PFLT_CALLBACK_DATA Flush;
    PENC_STREAM_CONTEXT Context;
    PFLT_INSTANCE Instance;
    PFILE_OBJECT FileObject;
    BOOLEAN Write;              // FALSE = paging read, TRUE = paging write
    ENC_FILE_ACCESS WriteReservation;
    ULONG_PTR DiagnosticRequest; // correlation value only; never dereference
    ULONG DiagnosticRequestorPid;

    // Non-NULL only for user EOF. The synchronous caller keeps these borrowed
    // objects alive until EofResult->Event is signalled. Neither pointer may
    // be used after signalling, even if the worker is still draining items.
    PENC_PAGING_EOF_RESULT EofResult;
    PFILE_OBJECT EofDataFileObject;
    ULONG NewPlainSize;

    //
    // Paging writes are deferred (Data == NULL): the pre-op copies the dirty
    // pages into DeferredBuffer and completes the paging IRP immediately, so
    // the flusher's paging resource is released before this worker issues its
    // own I/O. Issuing that I/O under the flusher's held resource deadlocks
    // (VM 2026-10-18: MiIssueSynchronousFlush waits for the paging write, the
    // worker's non-cached read wants the paging resource exclusively).
    //
    PUCHAR DeferredBuffer;
    ULONG DeferredLength;
    ULONGLONG DeferredOffset;

    //
    // The driver's own data handle opened for this operation. It is closed only
    // after the pended operation has been completed (and, for reads, after the
    // whole queue is drained), never before: closing a handle runs NTFS
    // cleanup, which acquires the paging resource exclusively. A concurrent
    // truncation (VM 2026-10-21: the shadow rebuild's FileEndOfFileInformation
    // in EncViewRebuildShadow) can hold that resource while waiting for this
    // very paging read - closing first deadlocked a second Notepad open.
    //
    PFILE_OBJECT DataFileObject;
    HANDLE DataHandle;

} ENC_PAGING_ITEM, *PENC_PAGING_ITEM;

static
VOID
EncPagingProcessRead(
    _Inout_ PENC_PAGING_ITEM Item
    );

static
NTSTATUS
EncPagingProcessWrite(
    _Inout_ PENC_PAGING_ITEM Item
    );

static
NTSTATUS
EncPagingSectorSize(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT FileObject,
    _Inout_ PENC_STREAM_CONTEXT Context
    )
/*++

Routine Description:

    Returns (and caches in the stream context) the volume's sector size - the
    alignment non-cached I/O requires. Queried once per stream; a value that
    is not a power of two of at least 512 is refused rather than used to
    round offsets.

Return Value:

    The alignment to round physical spans to: the volume's sector size when
    the query works, 4096 otherwise (valid on 512-byte and 4Kn volumes
    alike - it is only a performance choice, never a correctness one).

--*/
{
    ULONG sector;

    sector = Context->BytesPerSector;

    if (sector != 0) {
        return sector;
    }

    //
    // Same query and 4096 fallback as every other consumer; EncFileSectorSize
    // owns the rule, this function only caches the per-stream answer.
    //
    sector = EncFileSectorSize(Instance, FileObject);

    Context->BytesPerSector = sector;

    //
    // The per-stream cache is what makes this cheap; log the value at TRACE
    // level so a 4Kn-vs-512 alignment question stays diagnosable.
    //
    ENC_DBG_LVL(DPFLTR_TRACE_LEVEL, "paging: volume sector size is %u\n", sector);

    return sector;
}

static
VOID
EncPagingFreeItem(
    _In_ PENC_PAGING_ITEM Item
    )
{
    PFLT_INSTANCE instance = Item->Instance;
    PENC_STREAM_CONTEXT context = Item->Context;

    EncLeaveFileAccess(&Item->WriteReservation);
    if (Item->FileObject != NULL) {
        ObDereferenceObject(Item->FileObject);
    }

    if (Item->DeferredBuffer != NULL) {
        FltFreePoolAlignedWithTag(instance, Item->DeferredBuffer, ENC_POOL_TAG);
    }

    //
    // The pool free needs the instance, so it happens before the instance
    // reference is dropped.
    //
    FltFreePoolAlignedWithTag(instance, Item, ENC_POOL_TAG);

    if (instance != NULL) {
        FltObjectDereference(instance);
    }

    //
    // May be the reference that lets the stream context go away; dropped
    // last, after nothing above can touch it.
    //
    if (context != NULL) {
        FltReleaseContext(context);
    }
}

static
VOID
EncPagingProcessRead(
    _Inout_ PENC_PAGING_ITEM Item
    )
/*++

Routine Description:

    Serves one paging read at PASSIVE_LEVEL: the cache pages the read covers
    are filled with decrypted plaintext, zeroes past PlainSize, and the
    operation's IoStatus is set for the caller to complete.

    The MDL describes the cache pages; it is mapped in the system address
    space and written through. A paging read that cannot be served fails -
    it is never completed successfully with stale or ciphertext bytes.

--*/
{
    NTSTATUS status = STATUS_SUCCESS;
    PFLT_CALLBACK_DATA data = Item->Data;
    PENC_STREAM_CONTEXT context = Item->Context;
    PFLT_INSTANCE instance = Item->Instance;
    PFILE_OBJECT streamFileObject = Item->FileObject;
    PFILE_OBJECT dataFileObject = NULL;
    HANDLE dataHandle = NULL;
    PMDL mdl;
    PUCHAR cache;
    ULONGLONG offset;
    ULONG length;
    ULONGLONG end;
    ULONGLONG plainBlocks;
    ULONG firstBlock;
    ULONG lastBlock;
    ULONG block;

    data->IoStatus.Status = STATUS_SUCCESS;
    data->IoStatus.Information = 0;

    //
    // Multi-B coherence (multi-image stage 3): a paging read must not serve
    // plaintext from a B image whose O has been rewritten by another B image.
    //
    if (context->ViewKind == EncViewKindShadow &&
        (!EncViewShadowContextCurrent(context) || context->WriteBackStale)) {
        ENC_TRACE_WARNING("paging-read:shadow-stale", STATUS_ACCESS_DENIED);
        data->IoStatus.Status = STATUS_ACCESS_DENIED;
        data->IoStatus.Information = 0;
        return;
    }

    offset = (ULONGLONG)data->Iopb->Parameters.Read.ByteOffset.QuadPart;
    length = data->Iopb->Parameters.Read.Length;

    if (length == 0) {
        return;
    }

    mdl = data->Iopb->Parameters.Read.MdlAddress;

    if (mdl == NULL) {
        //
        // A paging read always carries the cache pages in an MDL; without one
        // there is nowhere to put plaintext.
        //
        ENC_TRACE_ERROR("EncPagingRead:no-mdL", STATUS_INVALID_PARAMETER);
        data->IoStatus.Status = STATUS_INVALID_PARAMETER;
        return;
    }

    cache = MmGetSystemAddressForMdlSafe(mdl, NormalPagePriority | MdlMappingNoExecute);

    if (cache == NULL) {
        ENC_TRACE_ERROR("EncPagingRead:MmGetSystemAddressForMdlSafe",
                        STATUS_INSUFFICIENT_RESOURCES);
        data->IoStatus.Status = STATUS_INSUFFICIENT_RESOURCES;
        return;
    }

    status = EncEnsureDekLoaded(context);

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("EncEnsureDekLoaded", status);
        data->IoStatus.Status = status;
        return;
    }

    status = EncOpenDataFilePaging(instance, streamFileObject, context,
                                    &dataFileObject, &dataHandle);

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("EncOpenDataFile", status);
        data->IoStatus.Status = status;
        return;
    }

    //
    // A truncating create destroyed the on-disk header; settle it before any
    // block is read against a stale PlainSize (same rule as the v1 read path).
    //
    if (context->NeedsReset) {
        status = EncApplyPendingReset(instance, streamFileObject, context, dataFileObject);

        if (!NT_SUCCESS(status)) {
            ENC_TRACE_ERROR("EncApplyPendingReset", status);
            data->IoStatus.Status = status;
            Item->DataFileObject = dataFileObject;
            Item->DataHandle = dataHandle;
            return;
        }
    }

    end = offset + length;
    plainBlocks = ((ULONGLONG)context->PlainSize + ENC_DATA_BLOCK_SIZE - 1) /
                  ENC_DATA_BLOCK_SIZE;
    firstBlock = (ULONG)(offset / ENC_DATA_BLOCK_SIZE);
    lastBlock = (ULONG)((end - 1) / ENC_DATA_BLOCK_SIZE);

    //
    // Zero the whole request first: everything past PlainSize (the tail of
    // the last block is already zero-padded on disk, but pages beyond the
    // last block are not backed by any record) and any gap stay zero.
    //
    RtlZeroMemory(cache, length);

    if ((ULONGLONG)firstBlock < plainBlocks) {

        ULONG scanLast = lastBlock;

        if ((ULONGLONG)scanLast >= plainBlocks) {
            scanLast = (ULONG)(plainBlocks - 1);
        }

        block = firstBlock;

        while (block <= scanLast) {

            ULONG group = min(ENC_MAX_CHUNK_BLOCKS, scanLast - block + 1);
            ULONG recordsLength = group * ENC_BLOCK_STRIDE;
            PUCHAR records;
            ULONG i;

            records = FltAllocatePoolAlignedWithTag(instance,
                                                   NonPagedPoolNx,
                                                   recordsLength,
                                                   ENC_POOL_TAG);

            if (records == NULL) {
                status = STATUS_INSUFFICIENT_RESOURCES;
                break;
            }

            status = EncReadCipherRecordsNonCached(instance,
                                                   dataFileObject,
                                                   context,
                                                   block,
                                                   group,
                                                   records);

            if (!NT_SUCCESS(status)) {
                FltFreePoolAlignedWithTag(instance, records, ENC_POOL_TAG);
                break;
            }

            for (i = 0; i < group; i++) {

                PUCHAR record = records + (SIZE_T)i * ENC_BLOCK_STRIDE;
                ULONG recordBlock = block + i;
                ULONGLONG blockStart = (ULONGLONG)recordBlock * ENC_DATA_BLOCK_SIZE;
                ULONGLONG blockEnd = blockStart + ENC_DATA_BLOCK_SIZE;
                ULONGLONG copyStart = max(blockStart, offset);
                ULONGLONG copyEnd = min(blockEnd, end);

                status = EncCryptoDecryptBlock(context->DekKey,
                                               record + ENC_DATA_BLOCK_SIZE,
                                               record,
                                               record + ENC_DATA_BLOCK_SIZE +
                                                   ENC_GCM_NONCE_SIZE,
                                               record);

                if (!NT_SUCCESS(status)) {
                    if (status == STATUS_AUTH_TAG_MISMATCH) {
                        ENC_TRACE_ERROR("BlockAuthTagMismatch", status);
                    }
                    break;
                }

                if (copyStart < copyEnd) {
                    RtlCopyMemory(cache + (SIZE_T)(copyStart - offset),
                                  record + (SIZE_T)(copyStart - blockStart),
                                  (SIZE_T)(copyEnd - copyStart));
                }
            }

            FltFreePoolAlignedWithTag(instance, records, ENC_POOL_TAG);

            if (!NT_SUCCESS(status)) {
                break;
            }

            block += group;
        }
    }

    //
    // Hand the handle to the worker, which completes the pended read first and
    // closes it only after the queue is drained (see the item field comment).
    //
    Item->DataFileObject = dataFileObject;
    Item->DataHandle = dataHandle;

    if (NT_SUCCESS(status)) {
        data->IoStatus.Information = length;

        ENC_DBG_LVL(DPFLTR_TRACE_LEVEL,
                    "paging read: offset=%I64u length=%u blocks=%u..%u plainBlocks=%I64u -> ok\n",
                    offset,
                    length,
                    firstBlock,
                    lastBlock,
                    plainBlocks);
    } else {
        ENC_TRACE_ERROR("EncPagingRead", status);
        data->IoStatus.Status = status;
        data->IoStatus.Information = 0;
    }
}

static
NTSTATUS
EncPagingProcessWrite(
    _Inout_ PENC_PAGING_ITEM Item
    )
/*++

Routine Description:

    Serves one paging write at PASSIVE_LEVEL: the dirty cache pages - which
    hold *plaintext* in this design - are encrypted, one fresh-nonce record
    per block, and written through the driver's own non-cached handle with
    the usual sector-rounded read-modify-write.

 Cache page p is plaintext block p. Pages at or past
    PlainSize are discarded, and a mapping never grows the file: their bytes
    stay in the cache but are not written anywhere.

    The last plaintext block's tail past PlainSize is zeroed before
    encryption, so bytes the application never wrote cannot survive in the
    padding.

    A failure leaves the pages dirty for Cc to retry; it is never reported
    as success with plaintext on the way to disk.

--*/
{
    NTSTATUS status = STATUS_SUCCESS;
    PENC_STREAM_CONTEXT context = Item->Context;
    PFLT_INSTANCE instance = Item->Instance;
    PFILE_OBJECT streamFileObject = Item->FileObject;
    PFILE_OBJECT dataFileObject = NULL;
    HANDLE dataHandle = NULL;
    PUCHAR cache = Item->DeferredBuffer;
    ULONGLONG offset = Item->DeferredOffset;
    ULONG length = Item->DeferredLength;
    ULONGLONG end;
    ULONGLONG plainBlocks;
    ULONG firstPage;
    ULONG lastPage;

    if (length == 0 || cache == NULL) {
        return STATUS_SUCCESS;
    }

    //
    // Multi-B coherence (multi-image stage 3): a paging write must not push
    // plaintext from a B image whose O has been rewritten by another B image.
    //
    if (context->ViewKind == EncViewKindShadow &&
        (!EncViewShadowContextCurrent(context) || context->WriteBackStale)) {
        ENC_TRACE_WARNING("paging-write:shadow-stale", STATUS_ACCESS_DENIED);
        return STATUS_ACCESS_DENIED;
    }

    EncTraceDataStage(context, streamFileObject, "paging-write-key-begin",
                      STATUS_PENDING, offset, length);
    status = EncEnsureDekLoaded(context);
    EncTraceDataStage(context, streamFileObject, "paging-write-key-end",
                      status, offset, length);

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("EncEnsureDekLoaded", status);
        return status;
    }

    EncTraceDataStage(context, streamFileObject, "paging-write-open-begin",
                      STATUS_PENDING, offset, length);
    status = EncOpenDataFilePaging(instance, streamFileObject, context,
                                    &dataFileObject, &dataHandle);
    EncTraceDataStage(context, streamFileObject, "paging-write-open-end",
                      status, offset, length);

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("EncOpenDataFile", status);
        return status;
    }

    if (context->NeedsReset) {
        EncTraceDataStage(context, streamFileObject, "paging-write-reset-begin",
                          STATUS_PENDING, offset, length);
        status = EncApplyPendingReset(instance, streamFileObject, context, dataFileObject);
        EncTraceDataStage(context, streamFileObject, "paging-write-reset-end",
                          status, offset, length);

        if (!NT_SUCCESS(status)) {
            ENC_TRACE_ERROR("EncApplyPendingReset", status);
            Item->DataFileObject = dataFileObject;
            Item->DataHandle = dataHandle;
            return status;
        }
    }

    end = offset + length;
    plainBlocks = ((ULONGLONG)context->PlainSize + ENC_DATA_BLOCK_SIZE - 1) /
                  ENC_DATA_BLOCK_SIZE;
    firstPage = (ULONG)(offset / ENC_DATA_BLOCK_SIZE);
    lastPage = (ULONG)((end - 1) / ENC_DATA_BLOCK_SIZE);

    if ((ULONGLONG)firstPage < plainBlocks) {

        ULONG scanLast = lastPage;
        ULONG page;

        if ((ULONGLONG)scanLast >= plainBlocks) {
            scanLast = (ULONG)(plainBlocks - 1);
        }

        page = firstPage;

        while (page <= scanLast) {

            ULONG group = min(ENC_MAX_CHUNK_BLOCKS, scanLast - page + 1);
            ULONG recordsLength = group * ENC_BLOCK_STRIDE;
            PUCHAR records;
            ULONG i;

            records = FltAllocatePoolAlignedWithTag(instance,
                                                    NonPagedPoolNx,
                                                    recordsLength,
                                                    ENC_POOL_TAG);

            if (records == NULL) {
                status = STATUS_INSUFFICIENT_RESOURCES;
                break;
            }

            for (i = 0; i < group; i++) {

                ULONG block = page + i;
                PUCHAR record = records + (SIZE_T)i * ENC_BLOCK_STRIDE;
                ULONGLONG blockStart = (ULONGLONG)block * ENC_DATA_BLOCK_SIZE;
                ULONGLONG blockEnd = blockStart + ENC_DATA_BLOCK_SIZE;
                ULONGLONG copyStart = max(blockStart, offset);
                ULONGLONG copyEnd = min(blockEnd, end);

                RtlZeroMemory(record, ENC_DATA_BLOCK_SIZE);

                if (copyStart < copyEnd) {
                    RtlCopyMemory(record + (SIZE_T)(copyStart - blockStart),
                                  cache + (SIZE_T)(copyStart - offset),
                                  (SIZE_T)(copyEnd - copyStart));
                }

                //
                // The padding past PlainSize in the final block must not
                // carry stale application bytes onto the disk.
                //
                if ((ULONGLONG)block == plainBlocks - 1) {
                    ULONG tail = (ULONG)(context->PlainSize % ENC_DATA_BLOCK_SIZE);

                    if (tail != 0) {
                        RtlZeroMemory(record + tail, ENC_DATA_BLOCK_SIZE - tail);
                    }
                }

                status = EncCryptoEncryptBlock(context->DekKey,
                                               record,
                                               record,
                                               record + ENC_DATA_BLOCK_SIZE,
                                               record + ENC_DATA_BLOCK_SIZE +
                                                   ENC_GCM_NONCE_SIZE);

                if (!NT_SUCCESS(status)) {
                    break;
                }
            }

            if (NT_SUCCESS(status)) {
                status = EncWriteCipherRecordsNonCached(instance,
                                                        dataFileObject,
                                                        context,
                                                        page,
                                                        group,
                                                        records);
            }

            if (NT_SUCCESS(status) &&
                context->ViewKind == EncViewKindShadow &&
                EncContextOriginalPath(context)->Buffer != NULL &&
                !context->WriteBackStale) {

                //
                // Multi-image stage 2: a writable mapping's dirty pages are
                // mirrored into O with the same records (same DEK, the nonces
                // travel with them). The helper also purges O's cache, so the
                // raw A view changes while the file is being edited.
                //
                status = EncViewWriteBackCipherRecords(instance,
                                                       context,
                                                       page,
                                                       group,
                                                       records);

                if (!NT_SUCCESS(status)) {
                    context->WriteBackStale = TRUE;
                    ENC_TRACE_ERROR("EncViewWriteBackCipherRecords", status);
                } else if (context->ViewKind == EncViewKindShadow &&
                           context->ShadowFileId != 0 &&
                           context->ShadowImageId != 0) {
                    //
                    // Multi-B coherence: announce the new O generation so the
                    // other B images of this file fail closed.
                    //
                    context->ViewGeneration =
                        EncViewBumpFileGenerationForImage(context->ShadowFileId,
                                                          context->ShadowImageId);

                    //
                    // The paging path wrote O directly, so O's ChangeTime has
                    // moved. Stamp S with the new generation now; otherwise the
                    // next WPP open sees a stale stamp and rebuilds S underneath
                    // the application's live mapping (the PPT save failure).
                    // A stamp failure is not an I/O failure: the next open will
                    // rebuild safely, so only log it.
                    //
                    {
                        NTSTATUS stampStatus =
                            EncViewRefreshShadowStamp(instance,
                                                      context,
                                                      dataFileObject);

                        if (!NT_SUCCESS(stampStatus)) {
                            ENC_TRACE_WARNING("paging-write:stamp", stampStatus);
                        }
                    }
                }
            }

            FltFreePoolAlignedWithTag(instance, records, ENC_POOL_TAG);

            if (!NT_SUCCESS(status)) {
                break;
            }

            page += group;
        }
    }

    //
    // Hand the handle to the worker (see the item field comment): closing it
    // here could deadlock against a concurrent truncation that holds NTFS's
    // paging resource and waits for this write's deferred completion.
    //
    Item->DataFileObject = dataFileObject;
    Item->DataHandle = dataHandle;

    if (NT_SUCCESS(status)) {
        ENC_DBG_LVL(DPFLTR_TRACE_LEVEL,
                    "paging write: offset=%I64u length=%u pages=%u..%u plainBlocks=%I64u -> ok\n",
                    offset,
                    length,
                    firstPage,
                    lastPage,
                    plainBlocks);
    } else {
        //
        // The paging IRP was completed before this write started, so a
        // failure here cannot be reported to the flusher. It is loud in the
        // log; the page is already marked clean by Cc, which is the known
        // price of not deadlocking on the flusher's paging resource.
        //
        ENC_TRACE_ERROR("EncPagingWrite", status);
    }
    return status;
}

static
VOID
EncTraceDeferredWrite(
    _In_ PENC_PAGING_ITEM Item,
    _In_ PCSTR Stage,
    _In_ NTSTATUS Status
    )
{
    PENC_STREAM_CONTEXT context = Item->Context;
    PCUNICODE_STRING original = EncContextOriginalPath(context);
    TraceLoggingWrite(g_hEncVaultTraceProvider, "EncDeferredWriteDiagnostic",
        TraceLoggingLevel(TRACE_LEVEL_INFORMATION),
        TraceLoggingString(Stage, "Stage"),
        TraceLoggingUInt64((ULONGLONG)Item->DiagnosticRequest, "RequestValue"),
        TraceLoggingPointer(Item, "WorkItem"),
        TraceLoggingPointer(Item->FileObject, "FileObject"),
        TraceLoggingPointer(context, "Context"),
        TraceLoggingUInt32(Item->DiagnosticRequestorPid, "RequestorPid"),
        TraceLoggingUInt32((ULONG)Status, "Status"),
        TraceLoggingUInt64(Item->DeferredOffset, "Offset"),
        TraceLoggingUInt32(Item->DeferredLength, "Length"),
        TraceLoggingUInt64(context->PlainSize, "PlainSize"),
        TraceLoggingUInt64(context->ViewGeneration, "Generation"),
        TraceLoggingBoolean(context->WriteBackStale, "WriteBackStale"),
        TraceLoggingCountedWideString(original->Buffer != NULL
            ? original->Buffer : L"",
            original->Length / sizeof(WCHAR), "OriginalPath"));
}

static
NTSTATUS
EncPagingInvalidateShadowStamp(
    _In_ PENC_PAGING_ITEM Item
    )
{
    PENC_FILE_HEADER header;
    LARGE_INTEGER offset;
    ULONG written = 0;
    NTSTATUS status;

    header = FltAllocatePoolAlignedWithTag(Item->Instance, NonPagedPoolNx,
                                           ENC_HEADER_SIZE, ENC_POOL_TAG);
    if (header == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    // Keep the old committed length/key material but clear the shadow stamp.
    // If truncation fails after changing its tail, a later open must rebuild
    // S from O even if the in-memory WriteBackStale context has gone away.
    EncBuildFileHeader(Item->Context, (ULONG)Item->Context->PlainSize, header);
    offset.QuadPart = 0;
    EncTraceDataStage(Item->Context, Item->EofDataFileObject, "eof-invalidate-begin",
                      STATUS_PENDING, Item->NewPlainSize, 0);
    status = FltWriteFile(Item->Instance, Item->EofDataFileObject, &offset,
                          ENC_HEADER_SIZE, header,
                          FLTFL_IO_OPERATION_NON_CACHED |
                              FLTFL_IO_OPERATION_DO_NOT_UPDATE_BYTE_OFFSET,
                          &written, NULL, NULL);
    if (NT_SUCCESS(status) && written != ENC_HEADER_SIZE) {
        status = STATUS_DATA_ERROR;
    }
    EncTraceDataStage(Item->Context, Item->EofDataFileObject, "eof-invalidate-end",
                      status, Item->NewPlainSize, 0);
    FltFreePoolAlignedWithTag(Item->Instance, header, ENC_POOL_TAG);
    return status;
}

static
VOID
EncPagingWorker(
    _In_ PFLT_GENERIC_WORKITEM FltWorkItem,
    _In_ PVOID FltObject,
    _In_opt_ PVOID Context
    )
/*++

Routine Description:

    Drains one stream's paging queue at PASSIVE_LEVEL. The queue is serialized
    per stream: exactly one worker runs at a time, which also serializes the
    sector read-modify-write spans used by paging writes (they can overlap in
    the rounded head/tail sectors).

--*/
{
    PENC_STREAM_CONTEXT context = (PENC_STREAM_CONTEXT)Context;
    LIST_ENTRY deferredItems;

    UNREFERENCED_PARAMETER(FltObject);

    //
    // Data handles are closed only after the queue is drained: closing one runs
    // NTFS cleanup under the paging resource exclusively, and a concurrent
    // truncation can hold that resource while waiting for a paging operation
    // this worker still has to complete (VM 2026-10-21, deadlocked second
    // Notepad open). Completing the pended I/O first and draining the queue
    // before the close removes that cycle.
    //
    InitializeListHead(&deferredItems);

    for (;;) {

        LIST_ENTRY *entry;
        PENC_PAGING_ITEM item;
        KIRQL oldIrql;

        KeAcquireSpinLock(&context->PagingQueueLock, &oldIrql);

        if (IsListEmpty(&context->PagingQueue)) {
            context->PagingWorkerScheduled = FALSE;
            KeReleaseSpinLock(&context->PagingQueueLock, oldIrql);
            break;
        }

        entry = RemoveHeadList(&context->PagingQueue);
        KeReleaseSpinLock(&context->PagingQueueLock, oldIrql);

        item = CONTAINING_RECORD(entry, ENC_PAGING_ITEM, Entry);

        if (item->Flush != NULL) {
            PFLT_CALLBACK_DATA flush = item->Flush;
            NTSTATUS status = InterlockedCompareExchange(&context->DeferredWriteStatus, 0, 0);
            if (NT_SUCCESS(status) && context->WriteBackStale) status = STATUS_FILE_INVALID;
            EncTraceDataStage(context, item->FileObject, "paging-flush-complete", status,
                              (ULONG_PTR)flush, 0);
            if (!NT_SUCCESS(status)) {
                flush->IoStatus.Status = status;
                flush->IoStatus.Information = 0;
            }
            FltCompletePendedPostOperation(flush);
            EncPagingFreeItem(item);
            continue;
        }
        if (item->EofResult != NULL) {
            PENC_PAGING_EOF_RESULT result = item->EofResult;
            NTSTATUS eofStatus;
            ENC_FILE_ACCESS access = {0};
            BOOLEAN shrink;

            EncTraceDataStage(context, item->FileObject, "paging-eof-begin",
                              STATUS_PENDING, item->NewPlainSize, 0);
            eofStatus = EncEnterContextAccess(&access, item->Instance, context, TRUE);
            if (!NT_SUCCESS(eofStatus)) goto EofComplete;
            shrink = (ULONGLONG)item->NewPlainSize < (ULONGLONG)context->PlainSize;
            if (!EncViewShadowContextCurrent(context) || context->WriteBackStale) {
                eofStatus = STATUS_ACCESS_DENIED;
            } else {
                LARGE_INTEGER logicalEnd;

                // B's section exposes plaintext offsets. Reject a known
                // mapped-file conflict BEFORE invalidating S or rewriting
                // its tail; waiting for NTFS's physical truncate is too late
                // (VM 20261124-105611). That late rejection poisoned the view,
                // and the retried set-info then hid USER_MAPPED_FILE behind
                // ACCESS_DENIED. No queue spin lock is held at this point.
                logicalEnd.QuadPart = item->NewPlainSize;
                eofStatus = STATUS_SUCCESS;
                if (shrink && item->FileObject->SectionObjectPointer != NULL) {
                    EncTraceDataStage(context, item->FileObject, "eof-mapped-check-begin",
                                      STATUS_PENDING, item->NewPlainSize, 0);
                    if (!MmCanFileBeTruncated(item->FileObject->SectionObjectPointer,
                                               &logicalEnd)) {
                        eofStatus = STATUS_USER_MAPPED_FILE;
                    }
                    EncTraceDataStage(context, item->FileObject, "eof-mapped-check-end",
                                      eofStatus, item->NewPlainSize, 0);
                }
                if (!NT_SUCCESS(eofStatus)) {
                    // We have changed neither data nor stamp: keep this
                    // context usable so unmap/close/reopen/retry can succeed.
                    goto EofComplete;
                }

                // This preflight does not reserve the section against new
                // mappings. Keep the filesystem's truncate check and the
                // stale-on-partial-failure path below for later races/errors.
                eofStatus = shrink ? EncPagingInvalidateShadowStamp(item) : STATUS_SUCCESS;
                // NTFS truncation reads its physical tail page while owning
                // PagingIoResource exclusively (VM 20261123-202310). That
                // page lies wholly beyond the NEW logical block range. It
                // must complete inline, not wait behind this EOF work item.
                // Earlier deferred writes have finished before reaching here.
                if (shrink && NT_SUCCESS(eofStatus)) {
                    InterlockedExchange64(&context->PagingTruncateLimit,
                                           (LONG64)item->NewPlainSize + 1);
                }
                if (NT_SUCCESS(eofStatus)) {
                    eofStatus = EncApplySetEndOfFileHeld(item->Instance,
                                                 item->FileObject,
                                                 context,
                                                 item->EofDataFileObject,
                                                 item->NewPlainSize);
                }
                if (!NT_SUCCESS(eofStatus)) {
                    // Tail bytes or the physical size may already have
                    // changed. Do not expose old PlainSize/cache contents as
                    // a valid view after a failed partial EOF operation.
                    context->WriteBackStale = TRUE;
                }
                if (shrink) {
                    InterlockedExchange64(&context->PagingTruncateLimit, 0);
                }
            }
EofComplete:
            EncLeaveFileAccess(&access);
            EncTraceDataStage(context, item->FileObject, "paging-eof-end",
                              eofStatus, item->NewPlainSize, 0);
            result->Status = eofStatus;
            EncPagingFreeItem(item);
            KeSetEvent(&result->Event, IO_NO_INCREMENT, FALSE);
            continue;
        } else if (item->Write) {
            NTSTATUS writeStatus;
            NTSTATUS lockStatus;
            EncTraceDeferredWrite(item, "writeback-begin", STATUS_PENDING);

            //
            // Serialize the dirty-page writeback (B records + O records +
            // stamp) against EncViewEnsureShadow's re-classify/rebuild. Without
            // this an opener can reclassify while the writer is between the O
            // write and the stamp refresh, then rebuild S under the writer's
            // live mapping (WPP 0x80004005).
            //
            lockStatus = EncViewShadowBuildLockAcquire();

            if (NT_SUCCESS(lockStatus)) {
                writeStatus = EncPagingProcessWrite(item);
            } else {
                writeStatus = lockStatus;
            }

            if (!NT_SUCCESS(writeStatus) && context->ViewKind == EncViewKindShadow) {
                // A subsequent EOF must not report success after an earlier
                // already-acknowledged paging write failed to reach disk.
                InterlockedCompareExchange(&context->DeferredWriteStatus, writeStatus, STATUS_SUCCESS);
                context->WriteBackStale = TRUE;
            }
            EncLeaveFileAccess(&item->WriteReservation);

            if (NT_SUCCESS(lockStatus)) {
                EncViewShadowBuildLockRelease();
            }

            EncTraceDeferredWrite(item, "writeback-finished", writeStatus);
        } else {
            EncTraceDataStage(context, item->FileObject, "paging-read-begin",
                              STATUS_PENDING,
                              (ULONGLONG)item->Data->Iopb->Parameters.Read.ByteOffset.QuadPart,
                              item->Data->Iopb->Parameters.Read.Length);
            EncPagingProcessRead(item);
            EncTraceDataStage(context, item->FileObject, "paging-read-end",
                              item->Data->IoStatus.Status,
                              (ULONGLONG)item->Data->Iopb->Parameters.Read.ByteOffset.QuadPart,
                              item->Data->Iopb->Parameters.Read.Length);
        }

        //
        // A deferred paging write has no pending callback data - its IRP was
        // completed before it was queued. Only a pended read is completed
        // here, and the Data pointer must not be touched afterwards:
        // completing a pended pre-operation can release the callback data.
        //
        if (item->Data != NULL) {
            EncTraceIo(item->Data, item->Context, "paging-read-complete", "worker-result",
                       item->Data->IoStatus.Status, item->Data->IoStatus.Information,
                       FLT_PREOP_COMPLETE, TRUE);
            FltCompletePendedPreOperation(item->Data, FLT_PREOP_COMPLETE, NULL);
        }

        //
        // Keep the item (and its data handle) until the drain finishes when a
        // handle still has to be closed; otherwise free it immediately.
        //
        if (item->DataFileObject != NULL) {
            InsertTailList(&deferredItems, &item->Entry);
        } else {
            EncPagingFreeItem(item);
        }
    }

    //
    // Drain finished: close every deferred data handle, then release the items
    // (their references and context reference). This is the first point where
    // closing cannot block a paging operation this worker still owes.
    //
    while (!IsListEmpty(&deferredItems)) {
        LIST_ENTRY *entry = RemoveHeadList(&deferredItems);
        PENC_PAGING_ITEM item = CONTAINING_RECORD(entry, ENC_PAGING_ITEM, Entry);

        EncTraceDataStage(item->Context, item->DataFileObject, "paging-close-begin",
                          STATUS_PENDING, 0, 0);
        EncCloseDataFile(item->Context, item->DataFileObject, item->DataHandle);
        // FileObject is only an opaque correlation value after close.
        EncTraceDataStage(item->Context, item->DataFileObject, "paging-close-end",
                          STATUS_SUCCESS, 0, 0);
        item->DataFileObject = NULL;
        item->DataHandle = NULL;

        EncPagingFreeItem(item);
    }

    FltFreeGenericWorkItem(FltWorkItem);

    //
    // The worker's own reference (taken when it was queued).
    //
    FltReleaseContext(context);
}

static
VOID
EncPagingDrainAfterScheduleFailure(
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_ PENC_PAGING_ITEM OwnItem
    )
/*++

Routine Description:

    A work item could not be allocated or queued. The queue is drained with
    every operation failed - fail closed, a paging read is never completed
    with bytes nobody produced - and the scheduled flag is cleared so the
    next insertion retries.

    Operations already in the queue (other than OwnItem) have returned
    FLT_PREOP_PENDING and are completed here; OwnItem has not, and its caller
    completes it directly.

--*/
{
    LIST_ENTRY failed;
    KIRQL oldIrql;

    InitializeListHead(&failed);

    KeAcquireSpinLock(&Context->PagingQueueLock, &oldIrql);

    Context->PagingWorkerScheduled = FALSE;

    if (OwnItem != NULL) {
        RemoveEntryList(&OwnItem->Entry);
    }

    while (!IsListEmpty(&Context->PagingQueue)) {
        LIST_ENTRY *entry = RemoveHeadList(&Context->PagingQueue);
        InsertTailList(&failed, entry);
    }

    KeReleaseSpinLock(&Context->PagingQueueLock, oldIrql);

    while (!IsListEmpty(&failed)) {
        LIST_ENTRY *entry = RemoveHeadList(&failed);
        PENC_PAGING_ITEM item = CONTAINING_RECORD(entry, ENC_PAGING_ITEM, Entry);

        if (item->Flush != NULL) {
            item->Flush->IoStatus.Status = STATUS_INSUFFICIENT_RESOURCES;
            item->Flush->IoStatus.Information = 0;
            EncTraceDataStage(item->Context, item->FileObject, "paging-flush-complete",
                              item->Flush->IoStatus.Status, (ULONG_PTR)item->Flush, 0);
            FltCompletePendedPostOperation(item->Flush);
            EncPagingFreeItem(item);
            continue;
        }
        if (item->EofResult != NULL) {
            PENC_PAGING_EOF_RESULT result = item->EofResult;
            result->Status = STATUS_INSUFFICIENT_RESOURCES;
            EncPagingFreeItem(item);
            KeSetEvent(&result->Event, IO_NO_INCREMENT, FALSE);
            continue;
        }

        if (item->Data != NULL) {
            item->Data->IoStatus.Status = STATUS_INSUFFICIENT_RESOURCES;
            item->Data->IoStatus.Information = 0;
            EncTraceIo(item->Data, item->Context, "paging-read-complete", "queue-failed",
                       STATUS_INSUFFICIENT_RESOURCES, 0, FLT_PREOP_COMPLETE, TRUE);

            FltCompletePendedPreOperation(item->Data, FLT_PREOP_COMPLETE, NULL);
        }

        if (item->Write) {
            if (Context->ViewKind == EncViewKindShadow) {
                InterlockedCompareExchange(&Context->DeferredWriteStatus,
                                           STATUS_INSUFFICIENT_RESOURCES, STATUS_SUCCESS);
                Context->WriteBackStale = TRUE;
            }
            EncTraceDeferredWrite(item, "queue-discarded", STATUS_INSUFFICIENT_RESOURCES);
        }
        EncPagingFreeItem(item);
    }
}

// On success the worker owns Item. On failure OwnItem has been detached,
// other queued requests have been failed, and the caller must free Item.
static
NTSTATUS
EncPagingEnqueue(
    _Inout_ PENC_PAGING_ITEM Item
    )
{
    PENC_STREAM_CONTEXT context = Item->Context;
    BOOLEAN schedule = FALSE;
    KIRQL oldIrql;
    NTSTATUS status;
    PFLT_GENERIC_WORKITEM workItem;

    KeAcquireSpinLock(&context->PagingQueueLock, &oldIrql);
    InsertTailList(&context->PagingQueue, &Item->Entry);
    if (!context->PagingWorkerScheduled) {
        context->PagingWorkerScheduled = TRUE;
        schedule = TRUE;
    }
    KeReleaseSpinLock(&context->PagingQueueLock, oldIrql);

    if (!schedule) {
        return STATUS_SUCCESS;
    }

    workItem = FltAllocateGenericWorkItem();
    if (workItem == NULL) {
        EncPagingDrainAfterScheduleFailure(context, Item);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    FltReferenceContext(context);
    status = FltQueueGenericWorkItem(workItem, g_EncFilter, EncPagingWorker,
                                     DelayedWorkQueue, context);
    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("FltQueueGenericWorkItem", status);
        FltFreeGenericWorkItem(workItem);
        EncPagingDrainAfterScheduleFailure(context, Item);
        FltReleaseContext(context);
    }
    return status;
}

// NTFS must get the original flush first, so that its dirty-page writes are
// already in this stream's FIFO when the flush completion is inserted. The
// issuing thread returns to Filter Manager without waiting under an FS lock.
FLT_PREOP_CALLBACK_STATUS
EncPreFlushBuffers(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext)
{
    PENC_STREAM_CONTEXT context = NULL;
    PENC_PAGING_ITEM item;
    NTSTATUS status;
    *CompletionContext = NULL;
    if (Data->RequestorMode != UserMode || !FLT_IS_IRP_OPERATION(Data) ||
        FltObjects->FileObject == NULL) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    status = FltGetStreamContext(FltObjects->Instance, FltObjects->FileObject, &context);
    if (!NT_SUCCESS(status)) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (!context->IsEncrypted ||
        (context->ViewKind != EncViewKindShadow &&
         context->ViewKind != EncViewKindSandbox) ||
        EncIsOwnDataFile(context, FltObjects->FileObject)) {
        FltReleaseContext(context);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    item = FltAllocatePoolAlignedWithTag(FltObjects->Instance, NonPagedPoolNx,
                                         sizeof(*item), ENC_POOL_TAG);
    if (item == NULL) {
        FltReleaseContext(context);
        EncCompleteRequest(Data, STATUS_INSUFFICIENT_RESOURCES, 0);
        return FLT_PREOP_COMPLETE;
    }
    RtlZeroMemory(item, sizeof(*item));
    item->Context = context;
    item->Instance = FltObjects->Instance;
    status = FltObjectReference(item->Instance);
    if (!NT_SUCCESS(status)) {
        FltFreePoolAlignedWithTag(item->Instance, item, ENC_POOL_TAG);
        FltReleaseContext(context);
        EncCompleteRequest(Data, status, 0);
        return FLT_PREOP_COMPLETE;
    }
    item->FileObject = FltObjects->FileObject;
    ObReferenceObject(item->FileObject);
    *CompletionContext = item;
    return FLT_PREOP_SUCCESS_WITH_CALLBACK;
}

FLT_POSTOP_CALLBACK_STATUS
EncPostFlushBuffers(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID CompletionContext,
    _In_ FLT_POST_OPERATION_FLAGS Flags)
{
    PENC_PAGING_ITEM item = CompletionContext;
    NTSTATUS status;
    UNREFERENCED_PARAMETER(FltObjects);
    if (item == NULL) return FLT_POSTOP_FINISHED_PROCESSING;
    if (FlagOn(Flags, FLTFL_POST_OPERATION_DRAINING) || !NT_SUCCESS(Data->IoStatus.Status)) {
        EncPagingFreeItem(item);
        return FLT_POSTOP_FINISHED_PROCESSING;
    }
    item->Flush = Data;
    EncTraceDataStage(item->Context, item->FileObject, "paging-flush-queue",
                      STATUS_PENDING, (ULONG_PTR)Data, 0);
    status = EncPagingEnqueue(item);
    if (!NT_SUCCESS(status)) {
        Data->IoStatus.Status = status;
        Data->IoStatus.Information = 0;
        EncTraceDataStage(item->Context, item->FileObject, "paging-flush-complete",
                          status, (ULONG_PTR)Data, 0);
        EncPagingFreeItem(item);
        return FLT_POSTOP_FINISHED_PROCESSING;
    }
    return FLT_POSTOP_MORE_PROCESSING_REQUIRED;
}

NTSTATUS
EncPagingSetEndOfFile(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT StreamFileObject,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_ PFILE_OBJECT DataFileObject,
    _In_ ULONG NewPlainSize
    )
{
    ENC_PAGING_EOF_RESULT result;
    PENC_PAGING_ITEM item;
    NTSTATUS status;

    if (KeGetCurrentIrql() != PASSIVE_LEVEL ||
        (Context->ViewKind != EncViewKindShadow &&
         Context->ViewKind != EncViewKindSandbox)) {
        return STATUS_INVALID_DEVICE_STATE;
    }

    item = FltAllocatePoolAlignedWithTag(Instance, NonPagedPoolNx,
                                        sizeof(*item), ENC_POOL_TAG);
    if (item == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlZeroMemory(item, sizeof(*item));
    KeInitializeEvent(&result.Event, NotificationEvent, FALSE);
    result.Status = STATUS_PENDING;
    item->Context = Context;
    item->Instance = Instance;
    item->FileObject = StreamFileObject;
    item->EofResult = &result;
    item->EofDataFileObject = DataFileObject;
    item->NewPlainSize = NewPlainSize;
    FltReferenceContext(Context);
    FltObjectReference(Instance);
    ObReferenceObject(StreamFileObject);

    EncTraceDataStage(Context, StreamFileObject, "paging-eof-wait-begin",
                      STATUS_PENDING, NewPlainSize, 0);
    status = EncPagingEnqueue(item);
    if (NT_SUCCESS(status)) {
        // The worker may already have freed Item. Wait non-alertably: its
        // result and borrowed data file must stay alive until completion.
        KeWaitForSingleObject(&result.Event, Executive, KernelMode, FALSE, NULL);
        status = result.Status;
    } else {
        EncPagingFreeItem(item);
    }
    EncTraceDataStage(Context, StreamFileObject, "paging-eof-wait-end",
                      status, NewPlainSize, 0);
    return status;
}

static
FLT_PREOP_CALLBACK_STATUS
EncPagingQueueOp(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PENC_STREAM_CONTEXT Context,
    _In_ BOOLEAN Write
    )
{
    NTSTATUS status;
    PENC_PAGING_ITEM item;

    //
    // Probe P1 breadcrumb: one line per paging operation, at TRACE level. The
    // IRQL, MDL and flags are the data the design's first VM probes exist to
    // collect; keep the line - it is cheap relative to the I/O it describes.
    //
    ENC_DBG_LVL(DPFLTR_TRACE_LEVEL,
                "paging %s in: irql=%u flags=0x%08X offset=%I64d length=%u mdL=%u mode=%u\n",
                Write ? "write" : "read",
                KeGetCurrentIrql(),
                Data->Iopb->IrpFlags,
                Write ? Data->Iopb->Parameters.Write.ByteOffset.QuadPart
                      : Data->Iopb->Parameters.Read.ByteOffset.QuadPart,
                Write ? Data->Iopb->Parameters.Write.Length
                      : Data->Iopb->Parameters.Read.Length,
                (Write ? Data->Iopb->Parameters.Write.MdlAddress
                       : Data->Iopb->Parameters.Read.MdlAddress) != NULL,
                (ULONG)Data->RequestorMode);

    //
    // ETW breadcrumb for the paging path: offset/length per operation, so a
    // trace answers "did the mapped view fault at all, and where?" without a
    // kernel debugger. Paging I/O is page-granular, so this stays low-volume
    // for the small-file cases it is used on.
    //
    TraceLoggingWrite(g_hEncVaultTraceProvider,
                      "EncPagingOp",
                      TraceLoggingLevel(TRACE_LEVEL_INFORMATION),
                      TraceLoggingUInt32(Write ? 1 : 0, "Write"),
                      TraceLoggingUInt64(
                          (ULONGLONG)(Write
                              ? Data->Iopb->Parameters.Write.ByteOffset.QuadPart
                              : Data->Iopb->Parameters.Read.ByteOffset.QuadPart),
                          "Offset"),
                      TraceLoggingUInt32(
                          Write ? Data->Iopb->Parameters.Write.Length
                                : Data->Iopb->Parameters.Read.Length,
                          "Length"));

    item = FltAllocatePoolAlignedWithTag(FltObjects->Instance,
                                        NonPagedPoolNx,
                                        sizeof(ENC_PAGING_ITEM),
                                        ENC_POOL_TAG);

    if (item == NULL) {
        ENC_TRACE_ERROR("EncPagingRead:item", STATUS_INSUFFICIENT_RESOURCES);
        Data->IoStatus.Status = STATUS_INSUFFICIENT_RESOURCES;
        Data->IoStatus.Information = 0;
        FltReleaseContext(Context);
        return FLT_PREOP_COMPLETE;
    }

    RtlZeroMemory(item, sizeof(ENC_PAGING_ITEM));

    item->Data = Data;
    item->Context = Context;          // reference transferred
    item->Instance = FltObjects->Instance;
    item->FileObject = FltObjects->FileObject;
    item->Write = Write;

    FltObjectReference(item->Instance);
    ObReferenceObject(item->FileObject);

    EncTraceDataStage(Context, item->FileObject, "paging-read-queued",
                      STATUS_PENDING,
                      (ULONGLONG)Data->Iopb->Parameters.Read.ByteOffset.QuadPart,
                      Data->Iopb->Parameters.Read.Length);
    status = EncPagingEnqueue(item);
    if (!NT_SUCCESS(status)) {
        EncPagingFreeItem(item);
        Data->IoStatus.Status = status;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }

    //
    // The reference in item->Context now belongs to the worker; this callback
    // must not release it.
    //
    return FLT_PREOP_PENDING;
}

FLT_PREOP_CALLBACK_STATUS
EncPagingReadPreOp(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PENC_STREAM_CONTEXT Context
    )
{
    LONGLONG offset = Data->Iopb->Parameters.Read.ByteOffset.QuadPart;
    ULONG length = Data->Iopb->Parameters.Read.Length;
    PMDL mdl = Data->Iopb->Parameters.Read.MdlAddress;
    LONGLONG plainLimit = Context->PlainSize;
    LONG64 truncateLimit = InterlockedCompareExchange64(&Context->PagingTruncateLimit, 0, 0);

    // The EOF worker has drained older writes and is discarding this range.
    // NTFS faults its physical tail under PagingIoResource; queueing that
    // fault behind the EOF worker would deadlock even with no pending write.
    // Keep the committed PlainSize unchanged and never bypass authentication
    // for any part of a retained block. A failed EOF poisons the shadow before
    // clearing this temporary bound, so zeroed cache pages cannot be exposed
    // under an apparently valid old length after failure.
    if (truncateLimit > 0 && truncateLimit - 1 < plainLimit) {
        plainLimit = truncateLimit - 1;
    }

    // An entire read beyond the last logical block has no ciphertext to
    // fetch. Do not put it behind deferred writes: their noncached I/O can
    // hold/wait for NTFS resources while NTFS faults this very zero page.
    // VM 230959: offset=49152, PlainSize=49152 during final PPT truncation.
    // Keep the existing policy/coherence gates and require an already loaded
    // key and settled header; this path never fetches a key or opens a file.
    // A partial last block still goes through authenticated decryption.
    if (KeGetCurrentIrql() <= APC_LEVEL &&
        Context->IsEncrypted && Context->ViewKind == EncViewKindShadow &&
        Context->InBox && !Context->NeedsReset && Context->DekLoaded &&
        Context->DekKey != NULL && EncPolicyIsActive() && EncServiceIsAvailable() &&
        EncViewShadowContextCurrent(Context) && !Context->WriteBackStale &&
        plainLimit >= 0 && plainLimit <= MAXULONG &&
        offset >= 0 && length != 0 && offset <= MAXLONGLONG - length &&
        (ULONGLONG)offset >=
            (((ULONGLONG)plainLimit + ENC_DATA_BLOCK_SIZE - 1) /
             ENC_DATA_BLOCK_SIZE) * ENC_DATA_BLOCK_SIZE) {
        NTSTATUS status = STATUS_INVALID_PARAMETER;
        PUCHAR cache = NULL;

        if (mdl != NULL && length <= MmGetMdlByteCount(mdl)) {
            cache = MmGetSystemAddressForMdlSafe(mdl,
                        NormalPagePriority | MdlMappingNoExecute);
            status = cache != NULL ? STATUS_SUCCESS : STATUS_INSUFFICIENT_RESOURCES;
        }
        if (NT_SUCCESS(status)) {
            RtlZeroMemory(cache, length);
        }
        EncCompleteRequest(Data, status, NT_SUCCESS(status) ? length : 0);
        EncTraceIo(Data, Context, "paging-read-zero-complete",
                   truncateLimit > 0 ? "beyond-pending-truncate" : "beyond-logical-blocks",
                   status, Data->IoStatus.Information, FLT_PREOP_COMPLETE, TRUE);
        FltReleaseContext(Context);
        return FLT_PREOP_COMPLETE;
    }
    return EncPagingQueueOp(Data, FltObjects, Context, FALSE);
}

FLT_PREOP_CALLBACK_STATUS
EncPagingWritePreOp(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PENC_STREAM_CONTEXT Context
    )
/*++

Routine Description:

    Paging writes are deferred: the dirty pages are copied into a driver
    buffer, the paging IRP is completed immediately, and only then does the
    worker encrypt and write them.

    Why the completion comes first: a flush holds the file system's paging
    resource and waits for this very write. If the worker then issues its own
    non-cached read (the sector-aligned read-modify-write), that read wants the
    paging resource exclusively and waits on the flusher - a deadlock. VM
    2026-10-18, Driver Verifier's deadlock detection:

        MiFlushSection -> MiIssueSynchronousFlush -> KeWaitForSingleObject
        (holds the paging resource shared, waiting for the flush I/O)
        NtfsCommonRead -> NtfsAcquirePagingResourceExclusive (our worker)

    Completing here releases the flusher, so the worker's I/O runs uncontended.
    The price: flush durability is reduced to "the data is in the driver's
    buffer", and a write failure after completion cannot be reported to the
    flusher. Both are logged; the layout-level fix (sector-aligned records so
    no read-modify-write is needed) is the follow-up.

--*/
{
    NTSTATUS status;
    PENC_PAGING_ITEM item;
    PMDL mdl;
    PUCHAR cache;
    PUCHAR buffer = NULL;
    ULONG length;
    ULONGLONG offset;
    NTSTATUS finalStatus = STATUS_SUCCESS;
    ULONG_PTR finalInformation = 0;
    BOOLEAN bufferOwned = TRUE;
    BOOLEAN releaseContext = TRUE;

    offset = (ULONGLONG)Data->Iopb->Parameters.Write.ByteOffset.QuadPart;
    length = Data->Iopb->Parameters.Write.Length;

    if (length == 0) {
        goto Exit;
    }

    mdl = Data->Iopb->Parameters.Write.MdlAddress;

    if (mdl == NULL) {
        ENC_TRACE_ERROR("EncPagingWrite:no-mdl", STATUS_INVALID_PARAMETER);
        finalStatus = STATUS_INVALID_PARAMETER;
        goto Exit;
    }

    cache = MmGetSystemAddressForMdlSafe(mdl, NormalPagePriority | MdlMappingNoExecute);

    if (cache == NULL) {
        ENC_TRACE_ERROR("EncPagingWrite:MmGetSystemAddressForMdlSafe",
                        STATUS_INSUFFICIENT_RESOURCES);
        finalStatus = STATUS_INSUFFICIENT_RESOURCES;
        goto Exit;
    }

    buffer = FltAllocatePoolAlignedWithTag(FltObjects->Instance,
                                          NonPagedPoolNx,
                                          length,
                                          ENC_POOL_TAG);

    if (buffer == NULL) {
        finalStatus = STATUS_INSUFFICIENT_RESOURCES;
        goto Exit;
    }

    //
    // Copy before completing: the cache pages stop being ours the moment the
    // flusher is released.
    //
    RtlCopyMemory(buffer, cache, length);

    item = FltAllocatePoolAlignedWithTag(FltObjects->Instance,
                                        NonPagedPoolNx,
                                        sizeof(ENC_PAGING_ITEM),
                                        ENC_POOL_TAG);

    if (item == NULL) {
        finalStatus = STATUS_INSUFFICIENT_RESOURCES;
        goto Exit;
    }

    RtlZeroMemory(item, sizeof(ENC_PAGING_ITEM));

    item->Data = NULL;                // deferred: the IRP completes below
    item->Context = Context;          // reference transferred
    item->Instance = FltObjects->Instance;
    item->FileObject = FltObjects->FileObject;
    item->Write = TRUE;
    item->DiagnosticRequest = (ULONG_PTR)Data;
    item->DiagnosticRequestorPid = FltGetRequestorProcessId(Data);
    item->DeferredBuffer = buffer;
    item->DeferredLength = length;
    item->DeferredOffset = offset;
    EncTraceDeferredWrite(item, "buffered", STATUS_PENDING);

    //
    // The item owns the buffer and the context reference from here on; the
    // Exit below must not free or release either of them.
    //
    bufferOwned = FALSE;
    releaseContext = FALSE;

    FltObjectReference(item->Instance);
    ObReferenceObject(item->FileObject);

    TraceLoggingWrite(g_hEncVaultTraceProvider,
                      "EncPagingOp",
                      TraceLoggingLevel(TRACE_LEVEL_INFORMATION),
                      TraceLoggingUInt32(1, "Write"),
                      TraceLoggingUInt64(offset, "Offset"),
                      TraceLoggingUInt32(length, "Length"));

    // The worker owes this write as soon as the IRP returns success. Reserve
    // its original identity before that point, carry admission in the item,
    // and release at writeback (or in FreeItem on queue/schedule failure).
    status = EncEnterContextAccess(&item->WriteReservation, item->Instance, Context, FALSE);
    if (NT_SUCCESS(status)) status = EncPagingEnqueue(item);
    if (!NT_SUCCESS(status)) {
        EncTraceDeferredWrite(item, "queue-discarded", status);
        EncPagingFreeItem(item);
        finalStatus = status;
        goto Exit;
    }

    //
    // The dirty pages are safe in the deferred buffer; release the flusher.
    // The Context reference now belongs to the item.
    //
    finalInformation = length;

Exit:
    Data->IoStatus.Status = finalStatus;
    Data->IoStatus.Information = finalInformation;

    if (bufferOwned && buffer != NULL) {
        FltFreePoolAlignedWithTag(FltObjects->Instance, buffer, ENC_POOL_TAG);
    }

    if (releaseContext) {
        FltReleaseContext(Context);
    }

    return FLT_PREOP_COMPLETE;
}

//
// Block-addressed wrappers. The records are contiguous on disk
// (Layout.h), so one span covers a whole group.
//
NTSTATUS
EncReadCipherRecordsNonCached(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT DataFileObject,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_ ULONG FirstBlock,
    _In_ ULONG Blocks,
    _Out_writes_bytes_(Blocks * ENC_BLOCK_STRIDE) PVOID Buffer
    )
{
    return EncReadPhysicalSpanNonCached(Instance,
                                        DataFileObject,
                                        Context,
                                        EncBlockDataOffset(FirstBlock),
                                        Blocks * ENC_BLOCK_STRIDE,
                                        Buffer);
}

NTSTATUS
EncWriteCipherRecordsNonCached(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT DataFileObject,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_ ULONG FirstBlock,
    _In_ ULONG Blocks,
    _In_reads_bytes_(Blocks * ENC_BLOCK_STRIDE) const VOID *Buffer
    )
{
    return EncWritePhysicalSpanNonCached(Instance,
                                         DataFileObject,
                                         Context,
                                         EncBlockDataOffset(FirstBlock),
                                         Blocks * ENC_BLOCK_STRIDE,
                                         Buffer);
}

NTSTATUS
EncReadPhysicalSpanNonCached(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT DataFileObject,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_ ULONGLONG Offset,
    _In_ ULONG Length,
    _Out_writes_bytes_(Length) PVOID Buffer
    )
{
    NTSTATUS status;
    ULONG sector;
    ULONGLONG alignedStart;
    ULONG head;
    ULONG alignedLength;
    ULONG bytesRead = 0;
    LARGE_INTEGER offset;
    PUCHAR temp;

    if (Length == 0) {
        return STATUS_SUCCESS;
    }

    sector = EncPagingSectorSize(Instance, DataFileObject, Context);

    if (sector == 0) {
        return STATUS_DEVICE_NOT_READY;
    }

    alignedStart = Offset & ~((ULONGLONG)sector - 1);
    head = (ULONG)(Offset - alignedStart);

    if (Length > MAXULONG - head - sector) {
        return STATUS_INVALID_PARAMETER;
    }

    alignedLength = (ULONG)(((ULONGLONG)head + Length + sector - 1) &
                            ~((ULONGLONG)sector - 1));

    temp = FltAllocatePoolAlignedWithTag(Instance,
                                         NonPagedPoolNx,
                                         alignedLength,
                                         ENC_POOL_TAG);

    if (temp == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    //
    // Zero first: a short read (the span crosses end-of-file) must not leave
    // uninitialized pool bytes looking like ciphertext.
    //
    RtlZeroMemory(temp, alignedLength);

    offset.QuadPart = (LONGLONG)alignedStart;

    status = FltReadFile(Instance,
                         DataFileObject,
                         &offset,
                         alignedLength,
                         temp,
                         FLTFL_IO_OPERATION_NON_CACHED |
                             FLTFL_IO_OPERATION_DO_NOT_UPDATE_BYTE_OFFSET,
                         &bytesRead,
                         NULL,
                         NULL);

    //
    // A read that runs past end-of-file comes back short (and may carry
    // STATUS_END_OF_FILE). That is fine as long as the bytes the caller asked
    // for are all there; fewer than those means the file was truncated
    // underneath the layout.
    //
    if (NT_SUCCESS(status) || status == STATUS_END_OF_FILE) {

        if (bytesRead < head + Length) {
            status = STATUS_FILE_CORRUPT_ERROR;
            ENC_TRACE_ERROR("EncReadPhysicalSpan:short", status);
        } else {
            RtlCopyMemory(Buffer, temp + head, Length);
            status = STATUS_SUCCESS;
        }
    }

    FltFreePoolAlignedWithTag(Instance, temp, ENC_POOL_TAG);

    return status;
}

NTSTATUS
EncWritePhysicalSpanNonCached(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT DataFileObject,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_ ULONGLONG Offset,
    _In_ ULONG Length,
    _In_reads_bytes_(Length) const UCHAR *Buffer
    )
{
    NTSTATUS status = STATUS_SUCCESS;
    ULONG sector;
    ULONGLONG alignedStart;
    ULONGLONG alignedEnd;
    ULONG head;
    ULONG alignedLength;
    ULONG bytesRead = 0;
    ULONG bytesWritten = 0;
    LARGE_INTEGER offset;
    ULONG knownEnd;
    PUCHAR temp = NULL;

    if (Length == 0) {
        goto Exit;
    }

    sector = EncPagingSectorSize(Instance, DataFileObject, Context);

    if (sector == 0) {
        status = STATUS_DEVICE_NOT_READY;
        goto Exit;
    }

    alignedStart = Offset & ~((ULONGLONG)sector - 1);
    head = (ULONG)(Offset - alignedStart);

    if (Length > MAXULONG - head - sector) {
        status = STATUS_INVALID_PARAMETER;
        goto Exit;
    }

    alignedLength = (ULONG)(((ULONGLONG)head + Length + sector - 1) &
                            ~((ULONGLONG)sector - 1));

    temp = FltAllocatePoolAlignedWithTag(Instance,
                                         NonPagedPoolNx,
                                         alignedLength,
                                         ENC_POOL_TAG);

    if (temp == NULL) {
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto Exit;
    }

    RtlZeroMemory(temp, alignedLength);

    //
    // A non-cached read of the rounded span is the read half of the
    // read-modify-write, so the bytes before and after the window survive.
    // It must not cross end-of-file (that either fails or comes back short,
    // and a zero base would wipe the preceding block's tag when written
    // back), so the file is extended to the rounded end first. Every
    // physical size this driver leaves is therefore sector-aligned.
    //
    //
    // This runs on the paging write worker. A nested NTFS metadata request
    // here needs the file's paging resource, which the outer paging write
    // already holds: FltQueryInformationFile blocks forever in
    // NtfsAcquirePagingShared (VM 2026-11-23 stack). The size therefore comes
    // from the published header, and the read below is always attempted - the
    // kernel's byte count, not an estimate, decides where the file ends.
    //
    //
    // Recomputed on every call, never sticky: a truncating rewrite resets
    // PlainSize to zero while the physical file still holds the old blocks
    // until the new header is published, and a remembered value then reads the
    // legitimate end-of-file as "somebody truncated it under us"
    // (VM 2026-11-23: Notepad++ save failed with STATUS_FILE_CORRUPT_ERROR).
    //
    Context->PhysicalEndOfFile =
        (ULONGLONG)ENC_HEADER_SIZE +
        (((ULONGLONG)Context->PlainSize + ENC_DATA_BLOCK_SIZE - 1) /
         ENC_DATA_BLOCK_SIZE) * ENC_BLOCK_STRIDE;

    if (Context->PhysicalEndOfFile < alignedStart + alignedLength &&
        Context->PhysicalEndOfFile > 0) {
        //
        // A span past the published end is normal: the write extends the file.
        // Nothing to do here, the read below simply reports end-of-file.
        //
    }

    knownEnd = (ULONG)((Context->PhysicalEndOfFile > MAXULONG)
                           ? MAXULONG
                           : Context->PhysicalEndOfFile);

    UNREFERENCED_PARAMETER(knownEnd);

    alignedEnd = alignedStart + alignedLength;

    //
    // No explicit FileEndOfFileInformation: the span write below extends the
    // file and NTFS zero-fills the gap; an extension request from this worker
    // is the same nested metadata call that deadlocks.
    //

    offset.QuadPart = (LONGLONG)alignedStart;

    if (alignedStart >= Context->PhysicalEndOfFile) {
        //
        // The rounded span starts at or past the published end. A non-cached
        // read there can return STATUS_FILE_INVALID (not the short read the
        // old code expected), especially for a file that only carries the
        // 4 KB header. There is nothing to preserve: temp[] is already zero,
        // and the write below extends the file.
        //
        status = STATUS_SUCCESS;
        bytesRead = 0;
    } else {
        EncTraceDataStage(Context, DataFileObject, "span-read-begin",
                          STATUS_PENDING, alignedStart, alignedLength);
        status = FltReadFile(Instance,
                             DataFileObject,
                             &offset,
                             alignedLength,
                             temp,
                             FLTFL_IO_OPERATION_NON_CACHED |
                                 FLTFL_IO_OPERATION_DO_NOT_UPDATE_BYTE_OFFSET,
                             &bytesRead,
                             NULL,
                             NULL);
        EncTraceDataStage(Context, DataFileObject, "span-read-end",
                          status, alignedStart, alignedLength);
    }

    if (NT_SUCCESS(status) || status == STATUS_END_OF_FILE) {

        if (bytesRead < alignedLength &&
            (ULONGLONG)alignedStart + bytesRead < Context->PhysicalEndOfFile) {
            //
            // The read stopped well inside the file: somebody truncated it
            // underneath us. Refuse - zeroing that tail would corrupt the
            // neighbouring block. A read that reaches the last known byte
            // simply ran past end-of-file, and temp[] is already zero there.
            //
            status = STATUS_FILE_CORRUPT_ERROR;
            ENC_TRACE_ERROR("EncWritePhysicalSpan:short", status);
            goto Exit;
        }

        status = STATUS_SUCCESS;
    }

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("EncWritePhysicalSpan:read", status);
        goto Exit;
    }

    RtlCopyMemory(temp + head, Buffer, Length);

    offset.QuadPart = (LONGLONG)alignedStart;

    EncTraceDataStage(Context, DataFileObject, "span-write-begin",
                      STATUS_PENDING, alignedStart, alignedLength);
    status = FltWriteFile(Instance,
                          DataFileObject,
                          &offset,
                          alignedLength,
                          temp,
                          FLTFL_IO_OPERATION_NON_CACHED |
                              FLTFL_IO_OPERATION_DO_NOT_UPDATE_BYTE_OFFSET,
                          &bytesWritten,
                          NULL,
                          NULL);
    EncTraceDataStage(Context, DataFileObject, "span-write-end",
                      status, alignedStart, alignedLength);

    if (NT_SUCCESS(status) && bytesWritten != alignedLength) {
        status = STATUS_DATA_ERROR;
    }

    if (NT_SUCCESS(status) && alignedEnd > Context->PhysicalEndOfFile) {
        Context->PhysicalEndOfFile = alignedEnd;
    }

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("EncWritePhysicalSpan:write", status);
    }

Exit:
    if (temp != NULL) {
        FltFreePoolAlignedWithTag(Instance, temp, ENC_POOL_TAG);
    }

    return status;
}

NTSTATUS
EncPagingPurgeStreamCache(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT StreamFileObject,
    _In_ PENC_STREAM_CONTEXT Context
    )
/*++

Routine Description:

    Flush + purge of the stream's cached pages, through the driver's own
    read-write handle (the application's handle may be read-only, and a
    flush needs write access).

    v1 filled this cache with ciphertext via buffered data I/O. A newly
    created section maps these pages by *plaintext* offset, so they must be
    gone before the section exists - otherwise a mapped read could be served
    stale ciphertext from the cache without ever producing a paging read.
    (On an upgrade without a reboot the same cache is also the v1 migration
 problem described above.)

--*/
{
    NTSTATUS status;
    PFILE_OBJECT dataFileObject = NULL;
    HANDLE dataHandle = NULL;

    status = EncOpenDataFile(Instance,
                             StreamFileObject,
                             Context,
                             &dataFileObject,
                             &dataHandle);

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("EncPagingPurgeStreamCache:open", status);
        return status;
    }

    status = FltFlushBuffers2(Instance,
                              dataFileObject,
                              FLT_FLUSH_TYPE_FLUSH_AND_PURGE,
                              NULL);

    if (status == STATUS_CACHE_PAGE_LOCKED) {
        //
        // Success severity, but page invalidation failed (see
        // CcCoherencyFlushAndPurgeCache): the mapped pages may still serve
        // plaintext. Callers depend on a clean cache - section creation and
        // the rename-out pre-op must fail closed, not read this as success.
        //
        ENC_TRACE_ERROR("FltFlushBuffers2:page-locked", status);
        status = STATUS_SHARING_VIOLATION;
    } else if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("FltFlushBuffers2", status);
    } else {
        ENC_DBG_LVL(DPFLTR_TRACE_LEVEL,
                    "paging: stream cache flushed and purged before section\n");
    }

    EncCloseDataFile(Context, dataFileObject, dataHandle);

    return status;
}
