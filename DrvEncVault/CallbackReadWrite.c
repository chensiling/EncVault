/*++

Module Name:

    CallbackReadWrite.c

Abstract:

    Ordinary read and write: the driver serves both with its own ciphertext I/O
    and completes the IRP itself.

    Part of the Callbacks.c split (2026-11-01): one IRP family or one coherent
    piece of the data path per file. Cross-file helpers are declared in
    CallbacksPrivate.h; the public entry points of the original translation
    unit are unchanged and still declared in Driver.h / Service.h.

Environment:

    Kernel mode (file system minifilter)

--*/

#include "Driver.h"
#include "ViewRecovery.h"
#include "CallbacksPrivate.h"
#include "FilePermissions.h"

//
// EncPreRead's decisions and its data-copy stages, extracted so the read path
// reads as the gate list it is (2026-11-02 function split). Behaviour, trace
// strings/events and the context-release rule are unchanged.
//

typedef enum _ENC_READ_DECISION {
    EncReadContinue = 0,
    EncReadPassThrough,
    EncReadDisallowFastIo,
    EncReadDeny
} ENC_READ_DECISION;

static
BOOLEAN
EncWriteResolveSourceBuffer(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ ULONG PlainLength,
    _Out_ PVOID *AppBuffer,
    _Out_ PNTSTATUS Status
    );


static
ENC_READ_DECISION
EncReadAccessGates(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_opt_ PCUNICODE_STRING FileOpPath
    )
/*++

Routine Description:

    The pre-data gates of EncPreRead: fast-I/O disallow, own-I/O pass-through,
    policy-off denial, and stale-shadow recovery/denial.
    Every terminal branch releases the context; EncReadContinue leaves it held
    for the caller.

--*/
{
    BOOLEAN failedWriteBack;
    ENC_READ_DECISION decision = EncReadContinue;
    NTSTATUS denyStatus = STATUS_SUCCESS;

    if (FlagOn(Data->Iopb->OperationFlags, FLTFL_CALLBACK_DATA_FAST_IO_OPERATION)) {
        //
        // Force the IRP path: the decryption lives in this callback, and a
        // fast path that never gets here would hand the application ciphertext.
        //
        decision = EncReadDisallowFastIo;
        goto Exit;
    }

    //
    // The driver's own ciphertext I/O must never be decrypted a second time.
    // Own handles are recognized by the OpenDataFiles slots EncOpenDataFile
    // registers them in.
    //
    if (EncIsOwnDataFile(Context, FltObjects->FileObject)) {
        ENC_DBG_LVL(DPFLTR_TRACE_LEVEL,
                    "read: our own ciphertext I/O re-entered the filter, passing it through\n");
        decision = EncReadPassThrough;
        goto Exit;
    }


    //
    // No policy roots: encrypted streams are denied outright - not served
    // raw, and not decrypted. A stream whose handle predates the policy
    // change lands here too, so clearing the policy takes effect on the next
    // read without closing the handle.
    //
    if (Context->IsEncrypted &&
        !EncPolicyIsActive() &&
        Context->ViewKind != EncViewKindSandbox) {
        ENC_TRACE_WARNING("read:policy-off", STATUS_ACCESS_DENIED);
        EncRecordFileOp(ENC_FILE_OP_READ,
                        ENC_FILE_OP_DENY,
                        ENC_FILE_OP_ENCRYPTED,
                        STATUS_ACCESS_DENIED,
                        Data,
                        FltObjects,
                        FileOpPath,
                        NULL,
                        FALSE);
        denyStatus = STATUS_ACCESS_DENIED;
        decision = EncReadDeny;
        goto Exit;
    }

    //
    // B2b-1: an already-open B context validates O at a low frequency. A source
    // change outside the generation table must recover through B4 or deny.
    //
    if (Context->ViewKind == EncViewKindShadow &&
        !FlagOn(Data->Iopb->IrpFlags, IRP_PAGING_IO) &&
        !EncB2bValidateOpenShadowSource(FltObjects->Instance,
                                        FltObjects->FileObject,
                                        Context,
                                        FALSE)) {
        denyStatus = STATUS_ACCESS_DENIED;
        decision = EncReadDeny;
        goto Exit;
    }

    //
    // Multi-image stage 2: a stale shadow (a failed write-back) may differ from
    // O, so neither its cache pages nor its ordinary reads may be served. B4:
    // a plain generation mismatch (not a failed write-back) may be recovered
    // transparently for an ordinary read; paging I/O and failed write-backs
    // stay fail-closed.
    //
    if (Context->ViewKind == EncViewKindShadow) {

        failedWriteBack = Context->WriteBackStale;

        if (!EncViewShadowContextCurrent(Context) || Context->WriteBackStale) {

            if (!failedWriteBack &&
                !FlagOn(Data->Iopb->IrpFlags, IRP_PAGING_IO) &&
                EncRecoverShadowView(FltObjects->Instance,
                                     FltObjects->FileObject,
                                     Context,
                                     FALSE)) {

                //
                // S was rebuilt and the context refreshed; continue the read
                // below exactly once.
                //
                ENC_DBG_LVL(DPFLTR_TRACE_LEVEL,
                            "read: stale B recovered transparently\n");

            } else {

                ENC_TRACE_WARNING("read:shadow-stale", STATUS_ACCESS_DENIED);
                EncServiceRecordEvent(ENC_EVENT_SHADOW_STALE,
                                      STATUS_ACCESS_DENIED,
                                      NULL);
                denyStatus = STATUS_ACCESS_DENIED;
                decision = EncReadDeny;
                goto Exit;
            }
        }
    }

    EncRecordFileOp(ENC_FILE_OP_READ,
                    ENC_FILE_OP_ALLOW,
                    Context->IsEncrypted ? ENC_FILE_OP_ENCRYPTED
                                         : ENC_FILE_OP_PLAINTEXT,
                    STATUS_SUCCESS,
                    Data,
                    FltObjects,
                    FileOpPath,
                    NULL,
                    TRUE);

Exit:
    //
    // Every terminal path releases the context here and nowhere else; a deny
    // additionally completes the request with the status the branch chose.
    //
    if (decision != EncReadContinue) {
        if (decision == EncReadDeny) {
            EncCompleteRequest(Data, denyStatus, 0);
        }

        FltReleaseContext(Context);
    }

    return decision;
}


static
FLT_PREOP_CALLBACK_STATUS
EncReadPagingBranch(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Inout_ PENC_STREAM_CONTEXT Context
    )
/*++

Routine Description:

    Paging I/O: the *stream's image kind* decides, never the current thread.
    The A image's cache is the on-disk physical layout by construction (the
    file system fills it directly); the B image's cache pages hold plaintext
    and Paging.c decrypts them into the read's MDL. An unknown kind (or a
    shadow that left the box) must not have its page space filled with the
    physical layout: fail closed.

--*/
{
    if (Context->ViewKind == EncViewKindOriginal) {
        ENC_DBG_LVL(DPFLTR_TRACE_LEVEL,
                    "read: paging read of the A image, raw fill allowed\n");
        FltReleaseContext(Context);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    if ((Context->ViewKind == EncViewKindShadow && Context->InBox) ||
        Context->ViewKind == EncViewKindSandbox) {
        return EncPagingReadPreOp(Data, FltObjects, Context);
    }

    ENC_TRACE_WARNING("EncPreRead:paging-view", STATUS_ACCESS_DENIED);
    EncCompleteRequest(Data, STATUS_ACCESS_DENIED, 0);
    FltReleaseContext(Context);
    return FLT_PREOP_COMPLETE;
}


static
ENC_READ_DECISION
EncReadPlaintextGates(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _Inout_ PENC_STREAM_CONTEXT Context
    )
/*++

Routine Description:

    The remaining gates before the driver decrypts: the plaintext-view
    predicate (raw pass-through for the A image, fail-closed for the B image),
    PASSIVE_LEVEL, and B2's "the assisted object must be the B image" check
    (management images keep their raw A view). Terminal branches release the
    context; EncReadContinue leaves it held.

--*/
{
    ENC_READ_DECISION decision = EncReadContinue;
    NTSTATUS denyStatus = STATUS_SUCCESS;

    if (!EncPlaintextViewAllowed(Context)) {
        //
        // No plaintext view for this operation. On the A image that is the raw
        // (ciphertext) view, served exactly as if there were no context at
        // all. On a B image the fallback must NOT be the file system's view:
        // the shadow's cache holds plaintext by design, so a raw pass-through
        // would hand plaintext to a caller that just failed the trust gate.
        //
        if (Context->ViewKind == EncViewKindShadow) {
            ENC_TRACE_WARNING("read:shadow-untrusted", STATUS_ACCESS_DENIED);
            denyStatus = STATUS_ACCESS_DENIED;
            decision = EncReadDeny;
            goto Exit;
        }

        decision = EncReadPassThrough;
        goto Exit;
    }

    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        ENC_TRACE_WARNING("EncPreRead:unexpected-irql", STATUS_INVALID_DEVICE_STATE);
        denyStatus = STATUS_DEVICE_NOT_READY;
        decision = EncReadDeny;
        goto Exit;
    }

    //
    // B2 (defense in depth): the decryption gate is the plaintext-view
    // predicate *plus* the assisted object being the B image.
    //
    if (Context->ViewKind != EncViewKindShadow &&
        Context->ViewKind != EncViewKindSandbox) {
        //
        // Management images (EncService/Agent) are served the raw A image on a
        // read-only open so they can inspect the EDLP header without creating
        // a B shadow (see EncPreCreate). They must keep that raw view.
        //
        if (EncPolicyIsCallerManagementImage()) {
            ENC_DBG_LVL(DPFLTR_TRACE_LEVEL,
                        "read: management image raw A image, passing through\n");
            decision = EncReadPassThrough;
            goto Exit;
        }

        ENC_TRACE_WARNING("read:original-plaintext", STATUS_ACCESS_DENIED);
        denyStatus = STATUS_ACCESS_DENIED;
        decision = EncReadDeny;
        goto Exit;
    }

Exit:
    //
    // Every terminal path releases the context here and nowhere else; a deny
    // additionally completes the request with the status the branch chose.
    //
    if (decision != EncReadContinue) {
        if (decision == EncReadDeny) {
            EncCompleteRequest(Data, denyStatus, 0);
        }

        FltReleaseContext(Context);
    }

    return decision;
}


static
PVOID
EncReadResolveAppBuffer(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ ULONG PlainAvailable,
    _Out_ PNTSTATUS Status
    )
/*++

Routine Description:

    Resolves the application's read destination. Three shapes arrive here: an
    MDL (direct I/O), a system buffer (kernel/buffered I/O) and a plain user
    address (ordinary buffered read, probed). FltLockUserBuffer is deliberately
    not used: resolving by shape keeps this read off
    MmProbeAndLockProcessPages.

--*/
{
    PVOID appBuffer;

    *Status = STATUS_SUCCESS;

    if (Data->Iopb->Parameters.Read.MdlAddress != NULL) {

        appBuffer = MmGetSystemAddressForMdlSafe(Data->Iopb->Parameters.Read.MdlAddress,
                                                 NormalPagePriority | MdlMappingNoExecute);

        if (appBuffer == NULL) {
            *Status = STATUS_INSUFFICIENT_RESOURCES;
            return NULL;
        }

    } else if (FlagOn(Data->Iopb->OperationFlags, FLTFL_CALLBACK_DATA_SYSTEM_BUFFER) ||
               Data->RequestorMode != UserMode) {
        //
        // A non-UserMode requestor's buffer is kernel memory even without an
        // MDL or the system-buffer flag (IopQueueCopyWrite re-issues a user's
        // operation in KernelMode over a plain kernel buffer). Probing it as a
        // user address is wrong by construction.
        //
        appBuffer = Data->Iopb->Parameters.Read.ReadBuffer;

        if (appBuffer == NULL) {
            *Status = STATUS_INVALID_USER_BUFFER;
            return NULL;
        }

    } else {

        appBuffer = Data->Iopb->Parameters.Read.ReadBuffer;

        if (appBuffer == NULL) {
            *Status = STATUS_INVALID_USER_BUFFER;
            return NULL;
        }

        try {
            ProbeForWrite(appBuffer, PlainAvailable, sizeof(UCHAR));
        } except (EXCEPTION_EXECUTE_HANDLER) {
            *Status = GetExceptionCode();
            return NULL;
        }
    }

    return appBuffer;
}


static
NTSTATUS
EncReadCopyChunks(
    _In_ PFLT_INSTANCE Instance,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_ PFILE_OBJECT DataFileObject,
    _Inout_ PVOID AppBuffer,
    _In_ ULONGLONG PlainOffset,
    _In_ ULONG PlainAvailable,
    _Out_ PULONG Copied
    )
/*++

Routine Description:

    Copies the requested plaintext range into the application's buffer, one
    chunk at a time (one iteration per group touched: inside a group the
    covered blocks are contiguous, so a request that spans a 1 MiB boundary
    simply takes two). The chunk allocation is bounded by
    ENC_MAX_CHUNK_BLOCKS. Returns the failure; the caller owns completing the
    request and closing the handles.

--*/
{
    NTSTATUS status;
    ULONG copied = 0;

    while (copied < PlainAvailable) {
        ULONGLONG offset = PlainOffset + copied;
        ULONG firstByteInChunk = (ULONG)(offset % ENC_DATA_BLOCK_SIZE);
        ULONG remaining = PlainAvailable - copied;
        ULONG chunkOut = 0;
        ULONG usable;
        ULONG chunkBlocks = EncBlocksForRange(offset, remaining);
        ULONG chunkCapacity;
        ULONG chunkPlain;
        PUCHAR chunk;

        //
        // Bound the per-iteration allocation (see ENC_MAX_CHUNK_BLOCKS), then
        // describe the chunk in *plaintext* length so the helper derives the
        // same block count back.
        //
        if (chunkBlocks > ENC_MAX_CHUNK_BLOCKS) {
            chunkBlocks = ENC_MAX_CHUNK_BLOCKS;
        }

        chunkCapacity = chunkBlocks * ENC_BLOCK_STRIDE;
        chunkPlain = (ULONG)((ULONGLONG)chunkBlocks * ENC_DATA_BLOCK_SIZE -
                             (offset % ENC_DATA_BLOCK_SIZE));

        chunk = FltAllocatePoolAlignedWithTag(Instance,
                                              NonPagedPoolNx,
                                              chunkCapacity,
                                              ENC_POOL_TAG);

        if (chunk == NULL) {
            return STATUS_INSUFFICIENT_RESOURCES;
        }

        status = EncReadAndDecryptChunk(Instance,
                                        Context,
                                        DataFileObject,
                                        offset,
                                        chunkPlain,
                                        chunk,
                                        chunkCapacity,
                                        &chunkOut);

        if (!NT_SUCCESS(status)) {
            FltFreePoolAlignedWithTag(Instance, chunk, ENC_POOL_TAG);
            return status;
        }

        usable = chunkOut - firstByteInChunk;

        if (usable > remaining) {
            usable = remaining;
        }

        RtlCopyMemory((PUCHAR)AppBuffer + copied,
                      chunk + firstByteInChunk,
                      usable);

        copied += usable;

        FltFreePoolAlignedWithTag(Instance, chunk, ENC_POOL_TAG);
    }

    *Copied = copied;

    return STATUS_SUCCESS;
}


FLT_PREOP_CALLBACK_STATUS
EncPreRead(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
    )
/*++

Routine Description:

    Serves reads of encrypted files: maps the plaintext range into the physical
    layout, reads and decrypts the covering blocks itself, copies the result
    into the application's buffer, and completes the IRP.

    Doing the I/O here, rather than rewriting the range and decrypting in a
    post-operation callback, is what keeps plaintext out of the system cache
the application's buffer is the only place decrypted bytes ever
    go, while the reads themselves pull ciphertext into this driver's own
    buffers. It also means the range the filter hands to the file system never
    has to satisfy the alignment the application's request does not.

    Fail-closed rules applied here: no key -> the read fails; a block that does
    not authenticate -> the read fails; a file shorter than its header claims
    -> the read fails. None of these may degenerate into handing out
    ciphertext.

--*/
{
    NTSTATUS status;
    PENC_STREAM_CONTEXT context = NULL;
    PFILE_OBJECT dataFileObject = NULL;
    HANDLE dataHandle = NULL;
    PVOID appBuffer;
    ULONGLONG plainOffset;
    ULONG plainLength;
    ULONG plainAvailable;
    ULONG copied = 0;
    PCUNICODE_STRING fileOpPath = NULL;
    ENC_READ_DECISION decision;

    *CompletionContext = NULL;

    status = FltGetStreamContext(FltObjects->Instance,
                                 FltObjects->FileObject,
                                 &context);

    if (!NT_SUCCESS(status) || context == NULL) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    if (context->ViewKind == EncViewKindShadow &&
        EncContextOriginalPath(context)->Buffer != NULL &&
        EncContextOriginalPath(context)->Length != 0) {
        fileOpPath = EncContextOriginalPath(context);
    }

    decision = EncReadAccessGates(Data, FltObjects, context, fileOpPath);

    if (decision == EncReadDisallowFastIo) {
        return FLT_PREOP_DISALLOW_FASTIO;
    }
    if (decision == EncReadPassThrough) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (decision == EncReadDeny) {
        return FLT_PREOP_COMPLETE;
    }

    if (FlagOn(Data->Iopb->IrpFlags, IRP_PAGING_IO) && context->IsEncrypted) {
        return EncReadPagingBranch(Data, FltObjects, context);
    }

    if (!EncFilePermissionCheck(Data, FltObjects, ENC_PERM_READ)) {
        return EncFinishRequest(Data, STATUS_ACCESS_DENIED, 0, context, NULL, NULL);
    }

    decision = EncReadPlaintextGates(Data, context);

    if (decision == EncReadPassThrough) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (decision == EncReadDeny) {
        return FLT_PREOP_COMPLETE;
    }

    status = EncEnsureDekLoaded(context);

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("EncEnsureDekLoaded", status);
        return EncFinishRequest(Data, status, 0, context, dataFileObject, dataHandle);
    }

    //
    // The ciphertext reads go through a handle the driver opens for this one
    // operation, never the application's, and it is closed again at every
    // exit from here on.
    //
    status = EncOpenDataFile(FltObjects->Instance,
                             FltObjects->FileObject,
                             context,
                             &dataFileObject,
                             &dataHandle);

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("EncOpenDataFile", status);
        return EncFinishRequest(Data, status, 0, context, dataFileObject, dataHandle);
    }

    //
    // A truncating create left the on-disk header destroyed (the file system
    // zeroed the file); settle it before data can be misread against a stale
    // PlainSize.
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

    plainOffset = (ULONGLONG)Data->Iopb->Parameters.Read.ByteOffset.QuadPart;
    plainLength = Data->Iopb->Parameters.Read.Length;

    ENC_DBG_LVL(DPFLTR_TRACE_LEVEL,
                "read: offset=%I64u length=%u plainSize=%I64d irql=%u\n",
                plainOffset, plainLength, context->PlainSize, KeGetCurrentIrql());

    //
    // Reads at or past the end of the *plaintext* are end-of-file, and the
    // padding the last block carries must not be handed out. PlainSize is
 // authoritative. To a user-mode caller EOF is "STATUS_SUCCESS
    // with zero bytes", not STATUS_END_OF_FILE (nothing converts the latter
    // for a completion made here, and an application would retry it).
    //
    if (plainOffset >= (ULONGLONG)context->PlainSize) {
        return EncFinishRequest(Data, STATUS_SUCCESS, 0, context, dataFileObject, dataHandle);
    }

    plainAvailable = (ULONG)min((ULONGLONG)plainLength,
                                (ULONGLONG)context->PlainSize - plainOffset);

    appBuffer = EncReadResolveAppBuffer(Data, plainAvailable, &status);

    if (appBuffer == NULL) {
        return EncFinishRequest(Data, status, 0, context, dataFileObject, dataHandle);
    }

    status = EncReadCopyChunks(FltObjects->Instance,
                               context,
                               dataFileObject,
                               appBuffer,
                               plainOffset,
                               plainAvailable,
                               &copied);

    if (!NT_SUCCESS(status)) {
        return EncFinishRequest(Data, status, 0, context, dataFileObject, dataHandle);
    }

    //
    // Advance the file object's byte offset, which is what the file system
    // would have done had the IRP reached it. A synchronous handle's reads
    // carry no explicit offset; without this every read lands on the same
    // offset and an application reading to EOF gets the same bytes forever.
    //
    if (FlagOn(FltObjects->FileObject->Flags, FO_SYNCHRONOUS_IO)) {
        FltObjects->FileObject->CurrentByteOffset.QuadPart += copied;
    }

    ENC_DBG_LVL(DPFLTR_TRACE_LEVEL, "read: completing with %u of %u bytes\n",
                copied, plainLength);

    return EncFinishRequest(Data, STATUS_SUCCESS, copied, context, dataFileObject, dataHandle);
}


//
// EncPreWrite's decisions and data-path stages, extracted so the write path
// reads as the gate list it is (2026-11-02 function split). Behaviour, trace
// strings/events and the context-release rule are unchanged.
//

typedef enum _ENC_WRITE_DECISION {
    EncWriteContinue = 0,
    EncWritePassThrough,
    EncWriteDisallowFastIo,
    EncWriteDeny
} ENC_WRITE_DECISION;


static
BOOLEAN
EncWriteExportGuard(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects
    )
/*++

Routine Description:

    B21 write protection, checked before any stream context is consulted:
    while this process holds a protected in-box file open for reading, it must
    not write its in-memory plaintext anywhere - including a "Save As"
    destination outside the box. Returns TRUE when the write was denied and
    completed here.

--*/
{
    BOOLEAN outOfBox = TRUE;
    BOOLEAN scratch = FALSE;
    BOOLEAN sandbox = FALSE;
    BOOLEAN shadow = FALSE;

    if (Data->RequestorMode != UserMode ||
        !EncPolicyIsActive() ||
        EncPolicyIsCallerManagementImage() ||
        !EncExportGuardProcessHasProtectedRead()) {
        return FALSE;
    }

    //
    // Scratch files are the trusted save temp area outside the box; the app
    // writes them after reading the document, so they must not be treated as
    // an export. The sandbox overlay is the same kind of exemption: the write
    // lands in the sandbox's private copy, never at the path the application
    // named.
    //
    EncExportGuardClassify(Data, &outOfBox, &scratch, &sandbox, &shadow);

    if (!outOfBox || scratch || sandbox || shadow) {
        return FALSE;
    }

    ENC_TRACE_WARNING("write:protected-read-export", STATUS_ACCESS_DENIED);
    EncServiceRecordEvent(ENC_EVENT_OPEN_DENIED,
                          STATUS_ACCESS_DENIED,
                          NULL);
    EncCompleteRequest(Data, STATUS_ACCESS_DENIED, 0);
    EncRecordFileOp(ENC_FILE_OP_WRITE,
                    ENC_FILE_OP_DENY,
                    ENC_FILE_OP_PLAINTEXT,
                    STATUS_ACCESS_DENIED,
                    Data,
                    FltObjects,
                    NULL,
                    NULL,
                    FALSE);
    return TRUE;
}


static
ENC_WRITE_DECISION
EncWriteAccessGates(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_opt_ PCUNICODE_STRING FileOpPath
    )
/*++

Routine Description:

    The gates before the write reaches the encryption path: own-I/O
    pass-through, policy-off denial, B14 locked box, the A-image "only the
    creator may write untrusted" rule, and the B-image
    guards (stale shadow recovery/denial, untrusted writer, missing original
    path). Every terminal branch releases the context; EncWriteContinue leaves
    it held.

--*/
{
    ENC_WRITE_DECISION decision = EncWriteContinue;
    NTSTATUS denyStatus = STATUS_SUCCESS;

    if (EncIsOwnDataFile(Context, FltObjects->FileObject)) {
        ENC_DBG_LVL(DPFLTR_TRACE_LEVEL,
                    "write: our own ciphertext I/O re-entered the filter, passing it through\n");
        decision = EncWritePassThrough;
        goto Exit;
    }


    //
    // No policy roots: encrypted streams are denied - including paging
    // writes, so a stream opened while the policy was active cannot write
    // through after it is cleared. Plaintext/adopt-pending streams are not
    // affected (IsEncrypted is FALSE).
    //
    if (Context->IsEncrypted &&
        !EncPolicyIsActive() &&
        Context->ViewKind != EncViewKindSandbox) {
        ENC_TRACE_WARNING("write:policy-off", STATUS_ACCESS_DENIED);
        denyStatus = STATUS_ACCESS_DENIED;
        decision = EncWriteDeny;
        goto Exit;
    }

    //
    // B14 control plane: a locked box refuses ordinary writes. Paging writes
    // must still drain pages that were made dirty before the lock.
    //
    if (Context->IsEncrypted &&
        !EncServiceBoxIsActive() &&
        !FlagOn(Data->Iopb->IrpFlags, IRP_PAGING_IO)) {

        ENC_TRACE_WARNING("write:box-locked", STATUS_ACCESS_DENIED);
        denyStatus = STATUS_ACCESS_DENIED;
        decision = EncWriteDeny;
        goto Exit;
    }

    //
    // The A image's only legitimate untrusted writer is the process that
    // created/adopted the file: its bytes must still be encrypted on the way
    // in. The creator is recorded as CreatorStartKey when the adoption context
    // is allocated; a context without one never admits an untrusted write.
    //
    if (Context->IsEncrypted &&
        Data->RequestorMode == UserMode &&
        Context->ViewKind == EncViewKindOriginal &&
        !EncPolicyIsCallerTrusted()) {

        ULONGLONG startKey =
            (ULONGLONG)PsGetProcessStartKey(PsGetCurrentProcess());

        if (Context->CreatorStartKey == 0 ||
            Context->CreatorStartKey != startKey) {

            ENC_TRACE_WARNING("write:a-image-not-creator", STATUS_ACCESS_DENIED);
            denyStatus = STATUS_ACCESS_DENIED;
            decision = EncWriteDeny;
            goto Exit;
        }
    }

    //
    // B2b-1: validate an already-open B context against O before writing.
    //
    if (Context->IsEncrypted &&
        Context->ViewKind == EncViewKindShadow &&
        !FlagOn(Data->Iopb->IrpFlags, IRP_PAGING_IO) &&
        !EncB2bValidateOpenShadowSource(FltObjects->Instance,
                                        FltObjects->FileObject,
                                        Context,
                                        FALSE)) {
        denyStatus = STATUS_ACCESS_DENIED;
        decision = EncWriteDeny;
        goto Exit;
    }

    //
    // Multi-image stage 2: writes through the B image are served - every
    // ciphertext record is mirrored to O. Two guards remain: a stale shadow
    // (a previous write-back failed) may differ from O, and only a trusted
    // process may write the B image.
    //
    if (Context->IsEncrypted &&
        Context->ViewKind == EncViewKindShadow) {

        BOOLEAN failedWriteBack = Context->WriteBackStale;

        if (!EncViewShadowContextCurrent(Context) || Context->WriteBackStale) {

            if (!failedWriteBack &&
                !FlagOn(Data->Iopb->IrpFlags, IRP_PAGING_IO) &&
                EncRecoverShadowView(FltObjects->Instance,
                                     FltObjects->FileObject,
                                     Context,
                                     FALSE)) {

                ENC_DBG_LVL(DPFLTR_TRACE_LEVEL,
                            "write: stale B recovered transparently\n");

            } else {

                ENC_TRACE_WARNING("write:shadow-stale", STATUS_ACCESS_DENIED);
                EncServiceRecordEvent(ENC_EVENT_SHADOW_STALE,
                                      STATUS_ACCESS_DENIED,
                                      NULL);
                denyStatus = STATUS_ACCESS_DENIED;
                decision = EncWriteDeny;
                goto Exit;
            }
        }

        if (Data->RequestorMode == UserMode && !EncPolicyIsCallerTrusted()) {
            ENC_TRACE_WARNING("write:shadow-untrusted", STATUS_ACCESS_DENIED);
            denyStatus = STATUS_ACCESS_DENIED;
            decision = EncWriteDeny;
            goto Exit;
        }

        //
        // A shadow context without the recorded O path cannot mirror its
        // writes back; serving the write would silently diverge the two
        // images.
        //
        if (EncContextOriginalPath(Context)->Buffer == NULL) {
            ENC_TRACE_WARNING("write:shadow-no-original", STATUS_INVALID_DEVICE_STATE);
            denyStatus = STATUS_INVALID_DEVICE_STATE;
            decision = EncWriteDeny;
            goto Exit;
        }
    }

    EncRecordFileOp(ENC_FILE_OP_WRITE,
                    ENC_FILE_OP_ALLOW,
                    Context->IsEncrypted ? ENC_FILE_OP_ENCRYPTED
                                         : ENC_FILE_OP_PLAINTEXT,
                    STATUS_SUCCESS,
                    Data,
                    FltObjects,
                    FileOpPath,
                    NULL,
                    TRUE);

Exit:
    //
    // Every terminal path releases the context here and nowhere else; a deny
    // additionally completes the request with the status the branch chose.
    //
    if (decision != EncWriteContinue) {
        if (decision == EncWriteDeny) {
            EncCompleteRequest(Data, denyStatus, 0);
        }

        FltReleaseContext(Context);
    }

    return decision;
}


static
FLT_PREOP_CALLBACK_STATUS
EncWritePagingBranch(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Inout_ PENC_STREAM_CONTEXT Context
    )
/*++

Routine Description:

    Paging writes: the stream's image kind decides, never the current thread.
    The A image's cache holds the on-disk physical layout, so its writeback is
    ciphertext and must reach the disk untouched; the B image's cache pages
    hold plaintext and Paging.c encrypts them first. An adopt-pending stream
    is not encrypted at all and passes through.

--*/
{
    if (Context->AdoptPending || Context->EdlpPassthrough) {
        TraceLoggingWrite(g_hEncVaultTraceProvider,
                          "EncWritePaging",
                          TraceLoggingLevel(TRACE_LEVEL_INFORMATION),
                          TraceLoggingUInt64((ULONGLONG)Data->Iopb->Parameters.Write.ByteOffset.QuadPart,
                                             "Offset"),
                          TraceLoggingUInt32(Data->Iopb->Parameters.Write.Length,
                                             "Length"),
                          TraceLoggingUInt32((ULONG)Data->RequestorMode,
                                             "RequestorMode"),
                          TraceLoggingUInt32(Data->Iopb->IrpFlags,
                                             "IrpFlags"),
                          TraceLoggingUInt32(FlagOn(Data->Iopb->IrpFlags,
                                                    IRP_PAGING_IO) ? 1 : 0,
                                             "PagingIo"),
                          TraceLoggingUInt32(Context->AdoptPending,
                                             "AdoptPending"),
                          TraceLoggingUInt32(Context->EdlpPassthrough,
                                             "Passthrough"));
    }

    if (!Context->IsEncrypted ||
        Context->ViewKind == EncViewKindOriginal) {
        FltReleaseContext(Context);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    return EncPagingWritePreOp(Data, FltObjects, Context);
}


//
// B26c: verify the complete block records inside a raw EDLP passthrough
// write. A record is only checked when this write carries all 4124 bytes of
// it; partial records are left to the next write (and the B26b sweep). Any
// failed tag denies the write before it reaches the disk.
//
static
BOOLEAN
EncVerifyPassthroughWrite(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PENC_STREAM_CONTEXT Context
    )
{
    LONGLONG offset = Data->Iopb->Parameters.Write.ByteOffset.QuadPart;
    ULONG length = Data->Iopb->Parameters.Write.Length;
    PVOID appBuffer = NULL;
    PUCHAR plain = NULL;
    NTSTATUS status;
    ULONGLONG start;
    ULONGLONG end;
    ULONGLONG physical;
    ULONGLONG block;
    ULONGLONG blocks;
    BOOLEAN valid = TRUE;

    if (length == 0) {
        return TRUE;
    }

    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        return FALSE;
    }

    physical = EncPhysicalSizeForPlainSize(Context->PlainSize) +
               ENC_PHYSICAL_PAD_MAX;

    //
    // A copy writes explicit offsets inside the physical layout; append, a
    // header-region write, or an extension past the last record cannot be
    // validated as passthrough ciphertext.
    //
    if (offset < 0 ||
        offset == -1 ||
        (ULONGLONG)offset < ENC_HEADER_SIZE ||
        (ULONGLONG)offset >= physical ||
        (ULONGLONG)offset + length > physical) {
        return FALSE;
    }

    if (!EncWriteResolveSourceBuffer(Data, length, &appBuffer, &status)) {
        return FALSE;
    }

    status = EncEnsureDekLoaded(Context);

    if (!NT_SUCCESS(status) || Context->DekKey == NULL) {
        ENC_TRACE_WARNING("write:passthrough-key", status);
        return FALSE;
    }

    plain = FltAllocatePoolAlignedWithTag(FltObjects->Instance,
                                          NonPagedPoolNx,
                                          ENC_DATA_BLOCK_SIZE,
                                          ENC_POOL_TAG);

    if (plain == NULL) {
        return FALSE;
    }

    start = (ULONGLONG)offset;
    end = start + length;
    blocks = ((ULONGLONG)Context->PlainSize + ENC_DATA_BLOCK_SIZE - 1) /
             ENC_DATA_BLOCK_SIZE;

    //
    // First record whose start is at or after the write offset. A record that
    // starts before the write is partial at the front and skipped.
    //
    block = ((start - ENC_HEADER_SIZE) + ENC_BLOCK_STRIDE - 1) /
            ENC_BLOCK_STRIDE;

    for (;;) {

        ULONGLONG recordOffset =
            (ULONGLONG)ENC_HEADER_SIZE + block * ENC_BLOCK_STRIDE;
        PUCHAR record;

        if (recordOffset + ENC_BLOCK_STRIDE > end || block >= blocks) {
            break;
        }

        record = (PUCHAR)appBuffer + (ULONG)(recordOffset - start);

        status = EncCryptoDecryptBlock(
                     Context->DekKey,
                     record + ENC_DATA_BLOCK_SIZE,
                     record,
                     record + ENC_DATA_BLOCK_SIZE + ENC_GCM_NONCE_SIZE,
                     plain);

        if (!NT_SUCCESS(status)) {
            ULONGLONG cipherHead = 0;
            ULONGLONG nonceHead = 0;
            ULONGLONG tagHead = 0;
            ULONGLONG bufferHead = 0;

            RtlCopyMemory(&cipherHead, record, sizeof(cipherHead));
            RtlCopyMemory(&nonceHead, record + ENC_DATA_BLOCK_SIZE,
                          sizeof(nonceHead));
            RtlCopyMemory(&tagHead,
                          record + ENC_DATA_BLOCK_SIZE + ENC_GCM_NONCE_SIZE,
                          sizeof(tagHead));
            RtlCopyMemory(&bufferHead, appBuffer, sizeof(bufferHead));

            TraceLoggingWrite(g_hEncVaultTraceProvider,
                              "EncPassthroughWrite",
                              TraceLoggingLevel(TRACE_LEVEL_WARNING),
                              TraceLoggingUInt64(start, "Offset"),
                              TraceLoggingUInt32(length, "Length"),
                              TraceLoggingUInt64(recordOffset, "RecordOffset"),
                              TraceLoggingUInt64(block, "Block"),
                              TraceLoggingUInt32((ULONG)status, "Status"),
                              TraceLoggingUInt64(cipherHead, "CipherHead"),
                              TraceLoggingUInt64(nonceHead, "NonceHead"),
                              TraceLoggingUInt64(tagHead, "TagHead"),
                              TraceLoggingUInt64(bufferHead, "BufferHead"));
            ENC_TRACE_WARNING("write:passthrough-tag", status);
            valid = FALSE;
            break;
        }

        block++;
    }

    RtlSecureZeroMemory(plain, ENC_DATA_BLOCK_SIZE);
    FltFreePoolAlignedWithTag(FltObjects->Instance, plain, ENC_POOL_TAG);

    return valid;
}


static
ENC_WRITE_DECISION
EncWriteDataPathBegin(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _Out_ PFILE_OBJECT *DataFileObject,
    _Out_ PHANDLE DataHandle
    )
/*++

Routine Description:

    Opens the per-operation data handle and settles a truncating create, plus
    the "this stream is not ours to encrypt" fast exits (plaintext/out-of-box/
    adopt-pending pass-through, fast-I/O disallow, wrong IRQL), the adoption
    mint on a first write, and the DEK load. Terminal branches release the
    context and close anything they opened.

--*/
{
    NTSTATUS status;
    ENC_WRITE_DECISION decision = EncWriteContinue;
    NTSTATUS denyStatus = STATUS_SUCCESS;

    *DataFileObject = NULL;
    *DataHandle = NULL;

    if (Context->AdoptPending || Context->EdlpPassthrough) {
        TraceLoggingWrite(g_hEncVaultTraceProvider,
                          "EncWritePath",
                          TraceLoggingLevel(TRACE_LEVEL_INFORMATION),
                          TraceLoggingUInt64((ULONGLONG)Data->Iopb->Parameters.Write.ByteOffset.QuadPart,
                                             "Offset"),
                          TraceLoggingUInt32(Data->Iopb->Parameters.Write.Length,
                                             "Length"),
                          TraceLoggingUInt32((ULONG)Data->RequestorMode,
                                             "RequestorMode"),
                          TraceLoggingUInt32(Data->Iopb->IrpFlags,
                                             "IrpFlags"),
                          TraceLoggingUInt32(FlagOn(Data->Iopb->IrpFlags,
                                                    IRP_PAGING_IO) ? 1 : 0,
                                             "PagingIo"),
                          TraceLoggingUInt32(FlagOn(Data->Iopb->OperationFlags,
                                                    FLTFL_CALLBACK_DATA_FAST_IO_OPERATION) ? 1 : 0,
                                             "FastIo"),
                          TraceLoggingUInt32(Context->AdoptPending,
                                             "AdoptPending"),
                          TraceLoggingUInt32(Context->EdlpPassthrough,
                                             "Passthrough"));
    }

    //
    // B26c: a stream that was verified as a genuine EDLP copy stays raw, but
    // every complete block record in this write must authenticate first. A
    // forged tail is denied before any byte reaches the disk; a genuine chunk
    // of a large copy passes through and is not encrypted a second time.
    //
    if (Context->EdlpPassthrough) {

        if (!EncVerifyPassthroughWrite(FltObjects, Data, Context)) {
            ENC_TRACE_WARNING("write:passthrough-deny", STATUS_ACCESS_DENIED);
            denyStatus = STATUS_ACCESS_DENIED;
            decision = EncWriteDeny;
        } else {
            decision = EncWritePassThrough;
        }

        goto Exit;
    }

    if (!Context->AdoptPending &&
        !(Context->IsEncrypted &&
          (EncPolicyIsActive() || Context->ViewKind == EncViewKindSandbox) &&
          (Context->InBox || Context->ViewKind == EncViewKindSandbox))) {
        //
        // Ordinary writes on an in-box/sandbox encrypted stream always run
        // the encryption path. Out-of-box A streams and the policy-off case
        // keep the raw view. An adopt-pending context is let through to the
        // minting block below.
        //
        decision = EncWritePassThrough;
        goto Exit;
    }

    if (FlagOn(Data->Iopb->OperationFlags, FLTFL_CALLBACK_DATA_FAST_IO_OPERATION)) {
        //
        // Same reason as the read path: the encryption lives in this
        // callback, and a fast path that never gets here would write
        // plaintext through.
        //
        decision = EncWriteDisallowFastIo;
        goto Exit;
    }

    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        ENC_TRACE_WARNING("EncPreWrite:unexpected-irql", STATUS_INVALID_DEVICE_STATE);
        denyStatus = STATUS_INVALID_DEVICE_STATE;
        decision = EncWriteDeny;
        goto Exit;
    }

    //
    // Phase 5 adoption: a freshly (re)created in-box file gets its header
    // minted on the first write - here, before EncEnsureDekLoaded and before
    // any ciphertext I/O. Either the write is adopted and the flow continues,
    // or the file is MZ-exempted and this write is served raw.
    //
    if (Context->AdoptPending) {
        BOOLEAN adopted = FALSE;

        //
        // A copy engine may issue the first few writes at the same time
        // (observed: 0/256 KB/512 KB in parallel). Only one writer may run
        // the adoption decision; the others wait, then follow whatever mode
        // it produced. Without this, each writer raced a fresh header/key
        // into the same stream and the target ended up with a 768 KB
        // PlainSize header and raw source bytes after it.
        //
        ExAcquireResourceExclusiveLite(&Context->AdoptLock, TRUE);

        if (Context->AdoptPending) {
            status = EncAdoptOnFirstWrite(FltObjects, Context, Data, &adopted);

            if (!NT_SUCCESS(status)) {
                ExReleaseResourceLite(&Context->AdoptLock);
                ENC_TRACE_ERROR("EncAdoptOnFirstWrite", status);
                denyStatus = status;
                decision = EncWriteDeny;
                goto Exit;
            }

            if (!adopted) {
                ExReleaseResourceLite(&Context->AdoptLock);
                decision = EncWritePassThrough;
                goto Exit;
            }
        }

        ExReleaseResourceLite(&Context->AdoptLock);

        //
        // This writer waited for another writer's adoption. Re-check the
        // resulting mode; the top-of-function check ran before the wait.
        //
        if (Context->EdlpPassthrough) {

            if (!EncVerifyPassthroughWrite(FltObjects, Data, Context)) {
                ENC_TRACE_WARNING("write:passthrough-deny", STATUS_ACCESS_DENIED);
                denyStatus = STATUS_ACCESS_DENIED;
                decision = EncWriteDeny;
            } else {
                decision = EncWritePassThrough;
            }

            goto Exit;
        }
    }

    if (!Context->AdoptPending &&
        !(Context->IsEncrypted &&
          (EncPolicyIsActive() || Context->ViewKind == EncViewKindSandbox) &&
          (Context->InBox || Context->ViewKind == EncViewKindSandbox))) {
        //
        // A writer that waited for another writer's adoption may now be on a
        // PE-exempt (plaintext) stream; the pre-wait check above ran too early.
        //
        decision = EncWritePassThrough;
        goto Exit;
    }

    if (Context->ViewKind == EncViewKindOriginal && Context->IsEncrypted) {
        EncResolveOriginalFileId(FltObjects->Instance,
                                 FltObjects->FileObject,
                                 Context);
    }

    status = EncEnsureDekLoaded(Context);

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("EncEnsureDekLoaded", status);
        denyStatus = status;
        decision = EncWriteDeny;
        goto Exit;
    }

    status = EncOpenDataFile(FltObjects->Instance,
                             FltObjects->FileObject,
                             Context,
                             DataFileObject,
                             DataHandle);

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("EncOpenDataFile", status);
        denyStatus = status;
        decision = EncWriteDeny;
        goto Exit;
    }

    //
    // A truncating create (FILE_OVERWRITE_IF et al.) took the header with it;
    // settle the file back to "empty" before writing into it.
    //
    if (Context->NeedsReset) {
        status = EncApplyPendingReset(FltObjects->Instance,
                                      FltObjects->FileObject,
                                      Context,
                                      *DataFileObject);

        if (!NT_SUCCESS(status)) {
            ENC_TRACE_ERROR("EncApplyPendingReset", status);
            denyStatus = status;
            decision = EncWriteDeny;
            goto Exit;
        }
    }

Exit:
    //
    // Every terminal path releases the context here and nowhere else. A deny
    // completes the request, and also closes the data handle when the failure
    // happened after EncOpenDataFile.
    //
    if (decision != EncWriteContinue) {
        if (decision == EncWriteDeny) {
            EncCompleteRequest(Data, denyStatus, 0);

            if (*DataFileObject != NULL) {
                EncCloseDataFile(Context, *DataFileObject, *DataHandle);
            }
        }

        FltReleaseContext(Context);
    }

    return decision;
}


static
BOOLEAN
EncWriteResolveSourceBuffer(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ ULONG PlainLength,
    _Out_ PVOID *AppBuffer,
    _Out_ PNTSTATUS Status
    )
/*++

Routine Description:

    Resolves the application's write source. The same three shapes the read
    path resolves, except this direction is read from, so it is probed for
    read access (an MDL handed to a write may be read-only).

--*/
{
    PVOID appBuffer;

    *Status = STATUS_SUCCESS;

    if (Data->Iopb->Parameters.Write.MdlAddress != NULL) {

        appBuffer = MmGetSystemAddressForMdlSafe(Data->Iopb->Parameters.Write.MdlAddress,
                                                 NormalPagePriority | MdlMappingNoExecute);

        if (appBuffer == NULL) {
            *Status = STATUS_INSUFFICIENT_RESOURCES;
            return FALSE;
        }

    } else if (FlagOn(Data->Iopb->OperationFlags, FLTFL_CALLBACK_DATA_SYSTEM_BUFFER) ||
               Data->RequestorMode != UserMode) {
        //
        // A KernelMode requestor's buffer is kernel memory even without an MDL
        // or the system-buffer flag - the copy-write machinery re-issues
        // writes exactly that way.
        //
        appBuffer = Data->Iopb->Parameters.Write.WriteBuffer;

        if (appBuffer == NULL) {
            *Status = STATUS_INVALID_USER_BUFFER;
            return FALSE;
        }

    } else {

        appBuffer = Data->Iopb->Parameters.Write.WriteBuffer;

        if (appBuffer == NULL) {
            *Status = STATUS_INVALID_USER_BUFFER;
            return FALSE;
        }

        try {
            ProbeForRead(appBuffer, PlainLength, sizeof(UCHAR));
        } except (EXCEPTION_EXECUTE_HANDLER) {
            *Status = GetExceptionCode();
            return FALSE;
        }
    }

    *AppBuffer = appBuffer;

    return TRUE;
}


static
NTSTATUS
EncWriteChunkLoop(
    _In_ PFLT_INSTANCE Instance,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_ PFILE_OBJECT DataFileObject,
    _In_ PVOID AppBuffer,
    _In_ ULONGLONG PlainOffset,
    _In_ ULONG PlainLength,
    _In_ ULONG FirstBlock,
    _In_ ULONG TotalBlocks
    )
/*++

Routine Description:

    Encrypts and writes the blocks in bounded chunks (the same
    ENC_MAX_CHUNK_BLOCKS limit as the read path). Returns the failure; the
    caller owns completing the request and closing the handles.

--*/
{
    NTSTATUS status;
    ULONG doneBlocks = 0;

    while (doneBlocks < TotalBlocks) {
        ULONG chunkBlocks = min(ENC_MAX_CHUNK_BLOCKS, TotalBlocks - doneBlocks);

        status = EncEncryptAndWriteChunk(Instance,
                                         Context,
                                         DataFileObject,
                                         PlainOffset,
                                         PlainLength,
                                         AppBuffer,
                                         FirstBlock + doneBlocks,
                                         chunkBlocks);

        if (!NT_SUCCESS(status)) {
            ENC_TRACE_ERROR("EncEncryptAndWriteChunk", status);
            return status;
        }

        doneBlocks += chunkBlocks;
    }

    return STATUS_SUCCESS;
}


FLT_PREOP_CALLBACK_STATUS
EncPreWrite(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
    )
/*++

Routine Description:

    Serves writes to encrypted files: maps the plaintext range onto the block
    layout, encrypts it, writes the ciphertext through the driver's own
    handle, and completes the IRP itself.

 One uniform per-block rule covers the three write shapes:

      * a block the write covers completely takes its bytes straight from the
        application's buffer - whatever was on disk is overwritten wholesale;
      * a block the write covers only in part is a read-modify-write: the
        existing block is decrypted, patched with the covered bytes, and
        re-encrypted under a fresh nonce;
      * a block beyond the old PlainSize (an extension, or the zero gap a
        write past the end creates) starts from zeros - which is also the
        padding the final partial block needs; the stretch between the old
        end and a write past it is written out as encrypted zero blocks, so a
        later read never lands on a block that was never written.

    Fail-closed rules: no key -> the write fails; a partially-covered block
    that does not authenticate -> the write fails; ciphertext that cannot
    reach the disk -> the write fails. Plaintext is never handed down, and a
    failure is never turned into a pass-through.

    One deliberate pass-through: paging writes of the A image. Its cache only
    ever holds the on-disk physical layout (this driver wrote it there), so
    writeback of the stream's dirty pages carries ciphertext and must reach the
    disk - refusing it would strand the data in cache. Paging writes of the B
    image (the shadow, whose cache holds plaintext) are encrypted by Paging.c
    before they are written.

--*/
{
    NTSTATUS status;
    PENC_STREAM_CONTEXT context = NULL;
    PFILE_OBJECT dataFileObject = NULL;
    HANDLE dataHandle = NULL;
    PVOID appBuffer;
    ULONGLONG plainOffset;
    ULONG plainLength;
    ULONGLONG newEnd;
    ULONG firstBlock;
    ULONG totalBlocks;
    PCUNICODE_STRING fileOpPath = NULL;
    ENC_FILE_ACCESS access = {0};
    ENC_WRITE_DECISION decision;

    *CompletionContext = NULL;

    if (EncWriteExportGuard(Data, FltObjects)) {
        return FLT_PREOP_COMPLETE;
    }

    //
    // Sandbox (Doc/10): a member of a sandbox group may write only inside the
    // box (the A/B paths own those) or inside its overlay tree. A write to a
    // real out-of-box file would change data the sandbox promised to leave
    // untouched, so it is refused here - before the no-context pass-through
    // below, which is exactly what an overlay file would otherwise take.
    //
    if (EncSandboxWriteGate(Data, FltObjects)) {
        return FLT_PREOP_COMPLETE;
    }

    status = FltGetStreamContext(FltObjects->Instance,
                                 FltObjects->FileObject,
                                 &context);

    if (!NT_SUCCESS(status) || context == NULL) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    if (context->ViewKind == EncViewKindShadow &&
        EncContextOriginalPath(context)->Buffer != NULL &&
        EncContextOriginalPath(context)->Length != 0) {
        fileOpPath = EncContextOriginalPath(context);
    }

    decision = EncWriteAccessGates(Data, FltObjects, context, fileOpPath);

    if (decision == EncWritePassThrough) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (decision == EncWriteDeny) {
        return FLT_PREOP_COMPLETE;
    }

    if (FlagOn(Data->Iopb->IrpFlags, IRP_PAGING_IO)) {
        return EncWritePagingBranch(Data, FltObjects, context);
    }

    if (!EncFilePermissionCheck(Data, FltObjects, ENC_PERM_WRITE)) {
        return EncFinishRequest(Data, STATUS_ACCESS_DENIED, 0, context, NULL, NULL);
    }

    // Cover both the ordinary write's record RMW and its eventual header
    // publication. Admission is by O identity, shared across all B images.
    if (context->ViewKind == EncViewKindOriginal && context->IsEncrypted &&
        context->OriginalFileId == 0 && KeGetCurrentIrql() == PASSIVE_LEVEL) {
        EncResolveOriginalFileId(FltObjects->Instance, FltObjects->FileObject, context);
    }
    status = EncEnterContextAccess(&access, FltObjects->Instance, context, FALSE);
    if (!NT_SUCCESS(status)) return EncFinishRequest(Data, status, 0, context, NULL, NULL);
    try {
        decision = EncWriteDataPathBegin(Data,
                                         FltObjects,
                                         context,
                                         &dataFileObject,
                                         &dataHandle);

        if (decision == EncWritePassThrough) {
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }
        if (decision == EncWriteDisallowFastIo) {
            return FLT_PREOP_DISALLOW_FASTIO;
        }
        if (decision == EncWriteDeny) {
            return FLT_PREOP_COMPLETE;
        }

        if (Data->Iopb->Parameters.Write.ByteOffset.QuadPart == -1) {
            //
            // An append-mode handle (FILE_APPEND_DATA) carries no offset: the I/O
            // manager passes -1 and the file system would position the write at
            // its end. This filter completes the write itself, so "the end" has
            // to mean the *plaintext* end here.
            //
            plainOffset = (ULONGLONG)context->PlainSize;
        } else if (Data->Iopb->Parameters.Write.ByteOffset.QuadPart < 0) {
            return EncFinishRequest(Data, STATUS_INVALID_PARAMETER, 0, context, dataFileObject, dataHandle);
        } else {
            plainOffset = (ULONGLONG)Data->Iopb->Parameters.Write.ByteOffset.QuadPart;
        }
        plainLength = Data->Iopb->Parameters.Write.Length;

        if (plainLength == 0) {
            return EncFinishRequest(Data, STATUS_SUCCESS, 0, context, dataFileObject, dataHandle);
        }

        newEnd = plainOffset + plainLength;

        //
        // PlainSize is a ULONG in the header; the file cannot grow past what the
     // format can describe.
        //
        if (newEnd > (ULONGLONG)MAXULONG) {
            return EncFinishRequest(Data, STATUS_FILE_TOO_LARGE, 0, context, dataFileObject, dataHandle);
        }

        if (!EncWriteResolveSourceBuffer(Data, plainLength, &appBuffer, &status)) {
            return EncFinishRequest(Data, status, 0, context, dataFileObject, dataHandle);
        }

        firstBlock = EncBlockIndexForOffset(plainOffset);
        totalBlocks = EncBlocksForRange(plainOffset, plainLength);

        //
        // A write that starts past the old end leaves the stretch between them
        // unspecified, and the file system's answer to that is zeros. Extend the
        // processing range backwards over the hole so those blocks get written as
        // properly encrypted zero blocks - a read must never land on a block that
        // was never written.
        //
        if (plainOffset > (ULONGLONG)context->PlainSize) {
            ULONG holeStartBlock = EncBlockIndexForOffset((ULONGLONG)context->PlainSize);

            if (holeStartBlock < firstBlock) {
                totalBlocks += firstBlock - holeStartBlock;
                firstBlock = holeStartBlock;
            }
        }

        ENC_DBG_LVL(DPFLTR_TRACE_LEVEL,
                    "write: offset=%I64u length=%u plainSize=%I64d blocks=%u\n",
                    plainOffset, plainLength, context->PlainSize, totalBlocks);

        status = EncWriteChunkLoop(FltObjects->Instance,
                                   context,
                                   dataFileObject,
                                   appBuffer,
                                   plainOffset,
                                   plainLength,
                                   firstBlock,
                                   totalBlocks);

        if (!NT_SUCCESS(status)) {
            return EncFinishRequest(Data, status, 0, context, dataFileObject, dataHandle);
        }

        //
        // Publish the new length only after the blocks are on disk, so the header
        // never advertises bytes that are not there yet. An overwrite inside the
        // existing length changes no header field at all.
        //
        if (newEnd > (ULONGLONG)context->PlainSize) {
            status = EncWriteFileHeader(FltObjects->Instance,
                                        FltObjects->FileObject,
                                        context,
                                        (ULONG)newEnd,
                                        dataFileObject);

            if (!NT_SUCCESS(status)) {
                ENC_TRACE_ERROR("EncWriteFileHeader", status);
                return EncFinishRequest(Data, status, 0, context, dataFileObject, dataHandle);
            }
        }

        //
        // B1: an Original write just changed O. Bump the per-file generation so
        // any already-open B image notices its mirror is stale on the next
        // operation.
        //
        if (context->ViewKind == EncViewKindOriginal) {
            EncNoteOriginalWritten(context);
        }

        //
        // The write direction needs exactly what the read direction was missing:
        // a synchronous handle carries no explicit offset per request, and the
        // file system is what advances CurrentByteOffset while serving a write.
        // This completion never reaches the file system, so advance it here.
        //
        if (FlagOn(FltObjects->FileObject->Flags, FO_SYNCHRONOUS_IO)) {
            FltObjects->FileObject->CurrentByteOffset.QuadPart += plainLength;
        }

        //
        // Stage 4.3: keep S's timestamps/attributes in step with O after the
        // write-back. A metadata sync failure is logged instead of turning a
        // successful data write into an error the application would retry.
        //
        if (context->ViewKind == EncViewKindShadow &&
            KeGetCurrentIrql() == PASSIVE_LEVEL) {

            status = EncViewSyncShadowMetadata(FltObjects->Instance, context);

            if (!NT_SUCCESS(status)) {
                ENC_TRACE_WARNING("write:shadow-metadata", status);
            }
        }

        ENC_DBG_LVL(DPFLTR_TRACE_LEVEL, "write: completing with %u bytes\n", plainLength);

        return EncFinishRequest(Data, STATUS_SUCCESS, plainLength, context, dataFileObject, dataHandle);
    } finally {
        EncLeaveFileAccess(&access);
    }
}
