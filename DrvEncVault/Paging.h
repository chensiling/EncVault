/*++

Module Name:

    Paging.h

Abstract:

 Paging-I/O support for the production mmap design.

    v1 completed every application read and write itself, so the system cache
    never held this stream's data. The production design makes the cache hold
    *plaintext* and lets Cc serve ordinary I/O: an application's memory-mapped
    view is then a view of cache pages, and the pages are filled by paging
    reads. Those reads arrive at IRP_MJ_READ with IRP_PAGING_IO set and a
    cache-page MDL, and this module serves them: read the physical ciphertext
    block(s), decrypt, copy the plaintext into the cache pages.

    Because the cache now holds plaintext, the driver's own ciphertext I/O
    (its header writes today, its data-block reads and writes and the paging
    reads) must bypass the cache - otherwise ciphertext would land in the
    same pages a mapped view exposes. Every physical access here is therefore
    non-cached (FLTFL_IO_OPERATION_NON_CACHED) and rounded outward to the
    volume's sector size, because the 4124-byte block stride is not
    sector-aligned and non-cached I/O demands aligned offsets, lengths and
    buffers. FltAllocatePoolAlignedWithTag supplies the device-aligned buffer
    the I/O manager requires.

    IRQL: every routine here runs at PASSIVE_LEVEL, which is why paging reads
    are pended to a system worker thread (FltQueueDeferredIoWorkItem is
    documented not to accept paging I/O) instead of being served inline.

Environment:

    Kernel mode (file system minifilter)

--*/

#ifndef _ENC_PAGING_H_
#define _ENC_PAGING_H_

#include <fltKernel.h>
#include "Context.h"

//
// Serves one paging read on an encrypted stream whose plaintext view is
// allowed: the plaintext blocks covering the requested cache pages are read
// from disk, decrypted and copied into the read's MDL; pages past the
// file's PlainSize are zero-filled.
//
// The callback always consumes the Context reference it is given - on
// FLT_PREOP_PENDING the reference is transferred to the queued work item, on
// FLT_PREOP_COMPLETE this routine releases it.
//
// Returns FLT_PREOP_PENDING on success, or FLT_PREOP_COMPLETE with
// Data->IoStatus set (fail closed - a paging read is never handed ciphertext).
//
FLT_PREOP_CALLBACK_STATUS
EncPagingReadPreOp(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PENC_STREAM_CONTEXT Context
    );

//
// Serves one paging write: the dirty cache pages (plaintext) are encrypted
// with a fresh nonce per block and written non-cached through the driver's
// own handle, sector-rounded. Pages at or past PlainSize are discarded (a
// mapping does not grow the file). Same reference contract as
// the read side.
//
FLT_PREOP_CALLBACK_STATUS
EncPagingWritePreOp(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PENC_STREAM_CONTEXT Context
    );

// Queue a user-mode B-view EOF operation behind earlier deferred writes and
// wait for its result. Requires PASSIVE_LEVEL, before entering NTFS set-info.
// Never use from MM section growth or a paging callback (they may hold NTFS
// resources). All parameters are borrowed until return; context references
// already held by the caller are not consumed.
NTSTATUS
EncPagingSetEndOfFile(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT StreamFileObject,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_ PFILE_OBJECT DataFileObject,
    _In_ ULONG NewPlainSize
    );

//
// Flushes and purges the stream's cached pages through the driver's own
// handle. Used before a section is created: v1 filled the cache with
// ciphertext through its buffered data I/O, and a mapped view must never be
// served those pages. Requires PASSIVE_LEVEL.
//
NTSTATUS
EncPagingPurgeStreamCache(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT StreamFileObject,
    _In_ PENC_STREAM_CONTEXT Context
    );

//
// Reads [Offset, Offset+Length) of the *physical* file through non-cached I/O,
// rounding the range outward to the volume sector size and copying only the
// requested window to Buffer. A short read that does not cover the window is
// STATUS_FILE_CORRUPT_ERROR (truncation defence), never padding.
//
NTSTATUS
EncReadPhysicalSpanNonCached(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT DataFileObject,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_ ULONGLONG Offset,
    _In_ ULONG Length,
    _Out_writes_bytes_(Length) PVOID Buffer
    );

//
// Writes [Offset, Offset+Length) of the physical file through non-cached I/O.
// The containing sector-aligned span is read first (read-modify-write), so
// neighbouring bytes - the previous block's nonce/tag, for one - survive.
// The file is extended to the rounded end when the span crosses the current
// end-of-file, which keeps every physical size this driver leaves a multiple
// of the sector size.
//
NTSTATUS
EncWritePhysicalSpanNonCached(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT DataFileObject,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_ ULONGLONG Offset,
    _In_ ULONG Length,
    _In_reads_bytes_(Length) const UCHAR *Buffer
    );

//
// Block-addressed wrappers over the two routines above: one contiguous record
// per block, [ciphertext 4 KB][nonce 12][tag 16] (Layout.h).
//
NTSTATUS
EncReadCipherRecordsNonCached(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT DataFileObject,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_ ULONG FirstBlock,
    _In_ ULONG Blocks,
    _Out_writes_bytes_(Blocks * ENC_BLOCK_STRIDE) PVOID Buffer
    );

NTSTATUS
EncWriteCipherRecordsNonCached(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT DataFileObject,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_ ULONG FirstBlock,
    _In_ ULONG Blocks,
    _In_reads_bytes_(Blocks * ENC_BLOCK_STRIDE) const VOID *Buffer
    );

#endif // _ENC_PAGING_H_
