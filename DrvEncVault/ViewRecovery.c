#include "Driver.h"
#include "ViewPrivate.h"
#include "ViewRecovery.h"
#include "FaultInjection.h"
#include "CallbacksPrivate.h"

// Entries live on operation stacks. Admission never waits for a thread
// holding NTFS or section resources, and the spin lock never covers I/O.
static KSPIN_LOCK g_AccessLock;
static ENC_FILE_ACCESS *g_Active[64];
typedef struct _ENC_INTERRUPTED_TAIL {
    struct _ENC_INTERRUPTED_TAIL *Next;
    PFLT_INSTANCE Instance;
    ULONGLONG FileId;
    UCHAR Operation[16];
    ULONG Decision;
} ENC_INTERRUPTED_TAIL;
static ENC_INTERRUPTED_TAIL *g_Interrupted;

VOID EncRecoveryInitialize(VOID)
{
    KeInitializeSpinLock(&g_AccessLock);
}

VOID EncRecoveryUninitialize(VOID)
{
    // Called after FltUnregisterFilter has drained callbacks. Persistent
    // obligations are still carried by the protected EA and dirty header.
    while (g_Interrupted != NULL) {
        ENC_INTERRUPTED_TAIL *entry = g_Interrupted;
        g_Interrupted = entry->Next;
        ExFreePoolWithTag(entry, ENC_POOL_TAG);
    }
}

static VOID EncTrackInterrupted(ENC_INTERRUPTED_TAIL *entry)
{
    KIRQL irql;
    // A pending volume has its durable obligation in the file. The list is
    // scoped to the attached instance and torn down with that instance.
    KeAcquireSpinLock(&g_AccessLock, &irql);
    entry->Next = g_Interrupted;
    g_Interrupted = entry;
    KeReleaseSpinLock(&g_AccessLock, irql);
}

VOID EncRecoveryDetach(_In_ PCFLT_RELATED_OBJECTS objects, _In_ FLT_INSTANCE_TEARDOWN_FLAGS flags)
{
    KIRQL irql;
    ENC_INTERRUPTED_TAIL **slot;
    UNREFERENCED_PARAMETER(flags);
    KeAcquireSpinLock(&g_AccessLock, &irql);
    slot = &g_Interrupted;
    while (*slot) {
        ENC_INTERRUPTED_TAIL *entry = *slot;
        if (entry->Instance == objects->Instance) {
            *slot = entry->Next;
            ExFreePoolWithTag(entry, ENC_POOL_TAG);
        } else {
            slot = &entry->Next;
        }
    }
    KeReleaseSpinLock(&g_AccessLock, irql);
}

static BOOLEAN EncFindInterrupted(PFLT_INSTANCE instance, ULONGLONG id, ENC_INTERRUPTED_TAIL *copy)
{
    KIRQL irql;
    ENC_INTERRUPTED_TAIL *entry;
    KeAcquireSpinLock(&g_AccessLock, &irql);
    for (entry = g_Interrupted; entry; entry = entry->Next) {
        if (entry->Instance == instance && entry->FileId == id) {
            if (copy) *copy = *entry;
            break;
        }
    }
    KeReleaseSpinLock(&g_AccessLock, irql);
    return entry != NULL;
}

static VOID EncClearInterrupted(PFLT_INSTANCE instance, ULONGLONG id)
{
    KIRQL irql;
    ENC_INTERRUPTED_TAIL *removed = NULL;
    ENC_INTERRUPTED_TAIL **slot = &g_Interrupted;
    KeAcquireSpinLock(&g_AccessLock, &irql);
    while (*slot) {
        if ((*slot)->Instance == instance && (*slot)->FileId == id) {
            removed = *slot;
            *slot = removed->Next;
            break;
        }
        slot = &(*slot)->Next;
    }
    KeReleaseSpinLock(&g_AccessLock, irql);
    if (removed) {
        ExFreePoolWithTag(removed, ENC_POOL_TAG);
    }
}

static ULONG EncAccessBucket(ULONGLONG id)
{
    return (ULONG)(id ^ (id >> 32)) & (RTL_NUMBER_OF(g_Active) - 1);
}

NTSTATUS EncEnterFileAccess(ENC_FILE_ACCESS *access, PFLT_INSTANCE instance,
                            ULONGLONG id, BOOLEAN exclusive)
{
    ENC_FILE_ACCESS *entry;
    KIRQL irql;
    ULONG bucket = EncAccessBucket(id);
    RtlZeroMemory(access, sizeof(*access));
    if (id == 0) return STATUS_INVALID_DEVICE_STATE;
    KeAcquireSpinLock(&g_AccessLock, &irql);
    for (entry = g_Active[bucket]; entry; entry = entry->Next) {
        if (entry->Instance == instance && entry->FileId == id &&
            (entry->Exclusive || exclusive)) {
            KeReleaseSpinLock(&g_AccessLock, irql);
            return STATUS_RETRY;
        }
    }
    access->FileId = id;
    access->Instance = instance;
    access->Exclusive = exclusive;
    access->Next = g_Active[bucket];
    g_Active[bucket] = access;
    KeReleaseSpinLock(&g_AccessLock, irql);
    return STATUS_SUCCESS;
}

BOOLEAN EncFileAccessActive(PFLT_INSTANCE instance, ULONGLONG id)
{
    ENC_FILE_ACCESS *entry;
    KIRQL irql;
    BOOLEAN active = FALSE;
    ULONG bucket;

    if (id == 0) {
        return FALSE;
    }

    bucket = EncAccessBucket(id);
    KeAcquireSpinLock(&g_AccessLock, &irql);

    for (entry = g_Active[bucket]; entry; entry = entry->Next) {
        if (entry->Instance == instance && entry->FileId == id) {
            active = TRUE;
            break;
        }
    }

    KeReleaseSpinLock(&g_AccessLock, irql);
    return active;
}


VOID EncLeaveFileAccess(ENC_FILE_ACCESS *access)
{
    KIRQL irql;
    ENC_FILE_ACCESS **slot;
    if (!access->FileId) return;
    KeAcquireSpinLock(&g_AccessLock, &irql);
    slot = &g_Active[EncAccessBucket(access->FileId)];
    while (*slot != access) {
        NT_ASSERT(*slot != NULL);
        slot = &(*slot)->Next;
    }
    *slot = access->Next;
    access->FileId = 0;
    KeReleaseSpinLock(&g_AccessLock, irql);
}

NTSTATUS EncEnterContextAccess(ENC_FILE_ACCESS *access, PFLT_INSTANCE instance,
                               PENC_STREAM_CONTEXT context, BOOLEAN exclusive)
{
    NTSTATUS status;
    ULONGLONG id = context->ViewKind == EncViewKindShadow ?
        context->ShadowFileId : context->OriginalFileId;
    if (!id && context->ViewKind != EncViewKindShadow) {
        RtlZeroMemory(access, sizeof(*access));
        return STATUS_SUCCESS;
    }
    status = EncEnterFileAccess(access, instance, id, exclusive);
    if (NT_SUCCESS(status) && EncFindInterrupted(instance, id, NULL)) {
        EncLeaveFileAccess(access);
        return STATUS_FILE_INVALID;
    }
    if (NT_SUCCESS(status) && !EncViewShadowContextCurrent(context)) {
        EncLeaveFileAccess(access);
        return STATUS_ACCESS_DENIED;
    }
    return status;
}

BOOLEAN EncTailNeedsRecovery(PFLT_INSTANCE instance, ULONGLONG id, const ENC_FILE_HEADER *header)
{
    return (header->Magic == ENC_HEADER_MAGIC && header->Version == ENC_HEADER_VERSION &&
            ENC_RECOVERY_FLAGS_PENDING(header->Flags)) ||
           (ReadPointerNoFence((PVOID const volatile *)&g_Interrupted) != NULL &&
            EncFindInterrupted(instance, id, NULL));
}

// NTFS protects $Kernel. EAs against user-mode writes and deletes. Tying
// the operation's random nonce and the exact old header to the marked O
// prevents replay after a rename, overwrite, key change or later operation.
#define ENC_TAIL_EA "$Kernel.EncVault.Shrink"
#define ENC_TAIL_EA_OFFSET (FIELD_OFFSET(FILE_FULL_EA_INFORMATION, EaName) + sizeof(ENC_TAIL_EA))
#define ENC_TAIL_ACCESS (FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | FILE_READ_EA | FILE_WRITE_EA | SYNCHRONIZE)

#pragma pack(push, 1)
typedef struct _ENC_TAIL_LOG {
    ULONG Version;
    ULONGLONG FileId;
    ULONGLONG OldEof;
    ULONG NewSize;
    UCHAR Operation[16];
    ENC_FILE_HEADER OldHeader;
    UCHAR OldRecord[ENC_BLOCK_STRIDE];
} ENC_TAIL_LOG;
#pragma pack(pop)

typedef struct _ENC_TAIL_WORK {
    // The stamped shadow write takes this aligned buffer directly.
    ENC_FILE_HEADER Header;
    union {
        ULONG Alignment;
        UCHAR Bytes[ENC_TAIL_EA_OFFSET + sizeof(ENC_TAIL_LOG)];
    } Ea;
    UCHAR Scratch[ENC_BLOCK_STRIDE];
} ENC_TAIL_WORK;

static ENC_TAIL_LOG *EncTailLog(ENC_TAIL_WORK *work)
{
    return (ENC_TAIL_LOG *)(work->Ea.Bytes + ENC_TAIL_EA_OFFSET);
}

static NTSTATUS EncTailEa(PFLT_INSTANCE instance, PFILE_OBJECT file,
                          ENC_TAIL_WORK *work, BOOLEAN read, BOOLEAN remove)
{
    PFILE_FULL_EA_INFORMATION ea = (PFILE_FULL_EA_INFORMATION)work->Ea.Bytes;
    NTSTATUS status;
    ULONG received;
    if (read) {
        union {
            ULONG Alignment;
            UCHAR Bytes[FIELD_OFFSET(FILE_GET_EA_INFORMATION, EaName) + sizeof(ENC_TAIL_EA)];
        } name = {0};
        PFILE_GET_EA_INFORMATION filter = (PFILE_GET_EA_INFORMATION)name.Bytes;
        filter->EaNameLength = sizeof(ENC_TAIL_EA) - 1;
        RtlCopyMemory(filter->EaName, ENC_TAIL_EA, sizeof(ENC_TAIL_EA));
        status = FltQueryEaFile(instance, file, ea, sizeof(work->Ea.Bytes), TRUE,
                                filter, sizeof(name.Bytes), NULL, TRUE, &received);
        if (!NT_SUCCESS(status)) return status;
        if (received < sizeof(work->Ea.Bytes) || ea->NextEntryOffset != 0 ||
            ea->EaNameLength != sizeof(ENC_TAIL_EA) - 1 ||
            ea->EaValueLength != sizeof(ENC_TAIL_LOG)) return STATUS_FILE_CORRUPT_ERROR;
        return STATUS_SUCCESS;
    }
    ea->NextEntryOffset = 0;
    ea->Flags = 0;
    ea->EaNameLength = sizeof(ENC_TAIL_EA) - 1;
    ea->EaValueLength = remove ? 0 : sizeof(ENC_TAIL_LOG);
    RtlCopyMemory(ea->EaName, ENC_TAIL_EA, sizeof(ENC_TAIL_EA));
    return FltSetEaFile(instance, file, ea, ENC_TAIL_EA_OFFSET + ea->EaValueLength);
}

static VOID EncTailHeader(ENC_TAIL_WORK *work, ULONG flag)
{
    ENC_TAIL_LOG *log = EncTailLog(work);
    work->Header = log->OldHeader;
    work->Header.Flags = flag;
    if (flag == ENC_RECOVERY_FLAG_REDO) work->Header.PlainSize = log->NewSize;
    RtlCopyMemory(work->Header.Reserved, log->Operation, sizeof(log->Operation));
}

static NTSTATUS EncWriteTailHeader(PFLT_INSTANCE instance, PFILE_OBJECT file,
                                   ENC_TAIL_WORK *work)
{
    NTSTATUS status = EncViewWriteHeader(instance, file, EncViewSectorSize(instance, file),
                                         (const UCHAR *)&work->Header);
    if (NT_SUCCESS(status)) status = FltFlushBuffers(instance, file);
    return status;
}

static NTSTATUS EncReadTailHeader(PFLT_INSTANCE instance, PFILE_OBJECT file, PENC_FILE_HEADER header)
{
    ULONG bytes;
    NTSTATUS status = EncViewReadHeader(instance, file, EncViewSectorSize(instance, file),
                                       (PUCHAR)header, &bytes);
    if (NT_SUCCESS(status) && bytes != ENC_HEADER_SIZE) return STATUS_FILE_CORRUPT_ERROR;
    return status;
}

static NTSTATUS EncTailPurge(PFLT_INSTANCE instance, PFILE_OBJECT file)
{
    NTSTATUS status = FltFlushBuffers2(instance, file, FLT_FLUSH_TYPE_FLUSH_AND_PURGE, NULL);
    return status == STATUS_CACHE_PAGE_LOCKED ? STATUS_SHARING_VIOLATION : status;
}

// Undo replays the exact authenticated ciphertext. Redo begins only after
// the mirrored new tail has flushed and authenticated; it never resurrects
// discarded records. A clean header is published last in both directions.
static NTSTATUS EncSettleTail(PFLT_INSTANCE instance, PFILE_OBJECT file, PENC_STREAM_CONTEXT context,
                              ENC_TAIL_WORK *work, BOOLEAN undo)
{
    ENC_TAIL_LOG *log = EncTailLog(work);
    ULONG block = log->NewSize / ENC_DATA_BLOCK_SIZE;
    FILE_END_OF_FILE_INFORMATION eof;
    NTSTATUS status;
    if (undo) {
        RtlCopyMemory(work->Scratch, log->OldRecord, ENC_BLOCK_STRIDE);
    } else {
        status = EncReadCipherRecordsNonCached(instance, file, context, block, 1, work->Scratch);
        if (!NT_SUCCESS(status)) return status;
    }
    status = EncCryptoDecryptBlock(context->DekKey, work->Scratch + ENC_DATA_BLOCK_SIZE,
                                   work->Scratch, work->Scratch + ENC_DATA_BLOCK_SIZE + ENC_GCM_NONCE_SIZE,
                                   work->Scratch);
    if (!NT_SUCCESS(status)) return status;
    if (undo) {
        status = EncWriteCipherRecordsNonCached(instance, file, context, block, 1, log->OldRecord);
        if (!NT_SUCCESS(status)) return status;
    } else {
        ULONG tail = log->NewSize % ENC_DATA_BLOCK_SIZE;
        for (; tail < ENC_DATA_BLOCK_SIZE; tail++) {
            if (work->Scratch[tail] != 0) return STATUS_FILE_CORRUPT_ERROR;
        }
    }
    eof.EndOfFile.QuadPart = undo ? (LONGLONG)log->OldEof :
        (LONGLONG)EncPhysicalSizeForPlainSize(log->NewSize);
    status = FltSetInformationFile(instance, file, &eof, sizeof(eof), FileEndOfFileInformation);
    if (NT_SUCCESS(status)) status = EncTailPurge(instance, file);
    if (!NT_SUCCESS(status)) return status;
    work->Header = log->OldHeader;
    if (!undo) work->Header.PlainSize = log->NewSize;
    status = EncWriteTailHeader(instance, file, work);
    if (NT_SUCCESS(status)) status = EncTailPurge(instance, file);
    if (NT_SUCCESS(status)) {
        NTSTATUS cleanup = EncTailEa(instance, file, work, FALSE, TRUE);
        // At this point both the clean header and the complete chosen data
        // were flushed. A leftover protected EA is inert; a later shrink
        // replaces it only after checking this O's clean header and tail.
        if (!NT_SUCCESS(cleanup)) ENC_TRACE_WARNING("shrink:retire-ea", cleanup);
    }
    return status;
}

static VOID EncTraceTailRecovery(PCUNICODE_STRING path, NTSTATUS status, BOOLEAN undo)
{
    TraceLoggingWrite(g_hEncVaultTraceProvider, "EncSaveTailRecovery",
        TraceLoggingUnicodeString(path, "Target"), TraceLoggingNTStatus(status, "Status"),
        TraceLoggingBoolean(undo && NT_SUCCESS(status), "RestoredTail"));
}

NTSTATUS EncCommitShrinkTail(PFLT_INSTANCE instance, PENC_STREAM_CONTEXT context, PFILE_OBJECT shadow,
                             ULONG newSize, const UCHAR *oldRecord, const UCHAR *newRecord)
{
    NTSTATUS status, repair;
    ENC_TAIL_WORK *work;
    ENC_TAIL_LOG *log;
    HANDLE handle = NULL;
    PFILE_OBJECT file = NULL;
    FILE_STANDARD_INFORMATION info;
    ULONG block = newSize / ENC_DATA_BLOCK_SIZE;
    BOOLEAN marked = FALSE;
    BOOLEAN redoPublished = FALSE;
    ENC_INTERRUPTED_TAIL *interrupted = NULL;
    PCUNICODE_STRING path = EncContextOriginalPath(context);

    work = FltAllocatePoolAlignedWithTag(instance, NonPagedPoolNx, sizeof(*work), ENC_POOL_TAG);
    if (!work) return STATUS_INSUFFICIENT_RESOURCES;
    RtlZeroMemory(work, sizeof(*work));
    log = EncTailLog(work);
    status = EncViewOpenContextOriginal(instance, context, ENC_TAIL_ACCESS, &handle, &file);
    if (!NT_SUCCESS(status)) goto Exit;
    status = EncReadTailHeader(instance, file, &log->OldHeader);
    if (!NT_SUCCESS(status)) goto Exit;
    EncBuildFileHeader(context, (ULONG)context->PlainSize, &work->Header);
    if (RtlCompareMemory(&work->Header, &log->OldHeader, FIELD_OFFSET(ENC_FILE_HEADER, Reserved)) !=
        FIELD_OFFSET(ENC_FILE_HEADER, Reserved)) { status = STATUS_FILE_INVALID; goto Exit; }
    status = FltQueryInformationFile(instance, file, &info, sizeof(info), FileStandardInformation, NULL);
    if (!NT_SUCCESS(status)) goto Exit;
    if (info.EndOfFile.QuadPart < (LONGLONG)EncPhysicalSizeForPlainSize(log->OldHeader.PlainSize)) {
        status = STATUS_FILE_CORRUPT_ERROR; goto Exit;
    }
    log->OldEof = info.EndOfFile.QuadPart;
    log->FileId = context->ShadowFileId;
    log->Version = 1;
    log->NewSize = newSize;
    status = EncReadCipherRecordsNonCached(instance, file, context, block, 1, log->OldRecord);
    if (!NT_SUCCESS(status)) goto Exit;
    // The caller decrypted and authenticated S's old record before replacing
    // it. A different record in O means this shadow cannot supply this update.
    if (RtlCompareMemory(log->OldRecord, oldRecord, ENC_BLOCK_STRIDE) != ENC_BLOCK_STRIDE) {
        status = STATUS_FILE_INVALID; goto Exit;
    }
    status = EncCryptoRandomBytes(log->Operation, sizeof(log->Operation));
    if (!NT_SUCCESS(status)) goto Exit;
    // Reserve before the first change. A secondary rollback error must not
    // let already-open A/B writers destroy the recovery marker under ENOMEM.
    interrupted = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*interrupted), ENC_POOL_TAG);
    if (!interrupted) { status = STATUS_INSUFFICIENT_RESOURCES; goto Exit; }
    interrupted->Instance = instance;
    interrupted->FileId = context->ShadowFileId;
    RtlCopyMemory(interrupted->Operation, log->Operation, sizeof(interrupted->Operation));
    status = EncTailEa(instance, file, work, FALSE, FALSE);
    if (NT_SUCCESS(status)) status = FltFlushBuffers(instance, file);
    if (!NT_SUCCESS(status)) goto Exit;
    EncTailHeader(work, ENC_RECOVERY_FLAG_UNDO);
    marked = TRUE;
    status = EncWriteTailHeader(instance, file, work);
    if (!NT_SUCCESS(status)) goto Exit;

    EncTraceDataStage(context, shadow, "eof-tail-mirror-begin", STATUS_PENDING, newSize, 0);
    status = EncWriteCipherRecordsNonCached(instance, file, context, block, 1, newRecord);
    if (NT_SUCCESS(status)) status = EncTailPurge(instance, file);
    EncTraceDataStage(context, shadow, "eof-tail-mirror-end", status, newSize, 0);
    if (!NT_SUCCESS(status)) goto Exit;
    EncNoteOriginalWritten(context);
    if (EncFaultEofAfterOriginalTailMirror(context, newSize)) {
        status = STATUS_DISK_FULL;
        EncTraceDataStage(context, shadow, "eof-injected-failure", status, newSize, 0);
        goto Exit;
    }

    EncTailHeader(work, ENC_RECOVERY_FLAG_REDO);
    status = EncWriteTailHeader(instance, file, work);
    if (!NT_SUCCESS(status)) goto Exit;
    redoPublished = TRUE;
    status = EncSettleTail(instance, file, context, work, FALSE);
    if (!NT_SUCCESS(status)) goto Exit;
    marked = FALSE;
    // S's stamp must reflect the final O, including EA deletion. Publish
    // the new context length only once both storage images have succeeded.
    EncBuildFileHeader(context, newSize, &work->Header);
    status = EncViewWriteStampedShadowHeader(instance, context, shadow, &work->Header);
    if (NT_SUCCESS(status)) {
        context->PlainSize = newSize;
        context->NeedsReset = FALSE;
        EncDirCacheStore(path, newSize, TRUE);
    }
Exit:
    if (marked) {
        BOOLEAN undo = !redoPublished;
        // No old records have been trimmed before the redo decision has
        // flushed. A partial/uncertain redo-header write is therefore still
        // reversible. Re-publish the chosen, fully bound marker BEFORE
        // modifying any data, even after a previous clean-header write failed.
        interrupted->Decision = undo ? ENC_RECOVERY_FLAG_UNDO : ENC_RECOVERY_FLAG_REDO;
        EncTailHeader(work, interrupted->Decision);
        repair = EncWriteTailHeader(instance, file, work);
        if (NT_SUCCESS(repair)) repair = EncSettleTail(instance, file, context, work, undo);
        EncTraceTailRecovery(path, repair, undo);
        if (!NT_SUCCESS(repair)) {
            EncTrackInterrupted(interrupted);
            interrupted = NULL;
        }
        (void)EncViewBumpFileGenerationForImage(context->ShadowFileId,
                                                 context->ShadowImageId);
    }
    if (interrupted) ExFreePoolWithTag(interrupted, ENC_POOL_TAG);
    EncViewCloseHandle(&file, &handle);
    RtlSecureZeroMemory(work, sizeof(*work));
    FltFreePoolAlignedWithTag(instance, work, ENC_POOL_TAG);
    return status;
}

NTSTATUS EncRecoverMarkedHeader(PFLT_INSTANCE instance, PCUNICODE_STRING path, PFILE_OBJECT observed,
                                PENC_FILE_HEADER header)
{
    ENC_FILE_ACCESS access = {0};
    ENC_TAIL_WORK *work = NULL;
    ENC_TAIL_LOG *log;
    PENC_STREAM_CONTEXT context = NULL;
    HANDLE handle = NULL;
    PFILE_OBJECT file = NULL;
    ULONGLONG id, openedId;
    ULONG flag;
    BOOLEAN undo = FALSE;
    BOOLEAN known;
    ENC_INTERRUPTED_TAIL interrupted;
    NTSTATUS status;
    if ((header->Magic != ENC_HEADER_MAGIC || header->Version != ENC_HEADER_VERSION ||
         !ENC_RECOVERY_FLAGS_PENDING(header->Flags)) &&
        ReadPointerNoFence((PVOID const volatile *)&g_Interrupted) == NULL) {
        return STATUS_SUCCESS;
    }
    status = EncFileQueryFileId(instance, observed, &id);
    if (!NT_SUCCESS(status)) return status;
    if (!EncTailNeedsRecovery(instance, id, header)) {
        return STATUS_SUCCESS;
    }
    status = EncEnterFileAccess(&access, instance, id, TRUE);
    if (!NT_SUCCESS(status)) return status;
    status = EncFileOpenPath(instance, path, ENC_TAIL_ACCESS, FILE_OPEN, FILE_NON_DIRECTORY_FILE,
                             IO_IGNORE_SHARE_ACCESS_CHECK, FILE_ATTRIBUTE_NORMAL, &handle, &file);
    if (!NT_SUCCESS(status)) goto Exit;
    status = EncFileQueryFileId(instance, file, &openedId);
    if (!NT_SUCCESS(status)) goto Exit;
    if (openedId != id) { status = STATUS_FILE_INVALID; goto Exit; }
    status = EncReadTailHeader(instance, file, header);
    if (!NT_SUCCESS(status)) goto Exit;
    known = EncFindInterrupted(instance, id, &interrupted);
    if (!known && !ENC_RECOVERY_FLAGS_PENDING(header->Flags)) goto Exit;
    flag = known ? interrupted.Decision : header->Flags;
    undo = flag == ENC_RECOVERY_FLAG_UNDO;
    work = FltAllocatePoolAlignedWithTag(instance, NonPagedPoolNx, sizeof(*work), ENC_POOL_TAG);
    if (!work) { status = STATUS_INSUFFICIENT_RESOURCES; goto Exit; }
    status = EncTailEa(instance, file, work, TRUE, FALSE);
    if (!NT_SUCCESS(status)) goto Exit;
    log = EncTailLog(work);
    if (log->Version != 1 || log->FileId != id ||
        !NT_SUCCESS(EncValidateFileHeaderBuffer(&log->OldHeader)) ||
        log->OldHeader.Algorithm != ENC_ALGORITHM_GCM ||
        log->NewSize >= log->OldHeader.PlainSize || !(log->NewSize % ENC_DATA_BLOCK_SIZE) ||
        log->OldEof > MAXLONGLONG ||
        log->OldEof < EncPhysicalSizeForPlainSize(log->OldHeader.PlainSize)) {
        status = STATUS_FILE_CORRUPT_ERROR; goto Exit;
    }
    EncTailHeader(work, flag);
    if (known) {
        // The forced direction belongs to this exact unfinished operation,
        // not to some other EA restored on an object at the same path.
        if (RtlCompareMemory(log->Operation, interrupted.Operation, sizeof(log->Operation)) != sizeof(log->Operation) ||
            RtlCompareMemory(header, &log->OldHeader, FIELD_OFFSET(ENC_FILE_HEADER, PlainSize)) != FIELD_OFFSET(ENC_FILE_HEADER, PlainSize) ||
            header->Algorithm != log->OldHeader.Algorithm ||
            RtlCompareMemory(header->WrappedDek, log->OldHeader.WrappedDek, sizeof(header->WrappedDek)) != sizeof(header->WrappedDek)) {
            status = STATUS_FILE_CORRUPT_ERROR; goto Exit;
        }
        status = EncWriteTailHeader(instance, file, work);
        if (!NT_SUCCESS(status)) goto Exit;
    } else if (RtlCompareMemory(&work->Header, header, ENC_HEADER_SIZE) != ENC_HEADER_SIZE) {
        status = STATUS_FILE_CORRUPT_ERROR; goto Exit;
    }
    status = EncAllocateStreamContext(&log->OldHeader, EncViewKindOriginal, &context);
    if (NT_SUCCESS(status)) status = EncEnsureDekLoaded(context);
    if (NT_SUCCESS(status)) status = EncSettleTail(instance, file, context, work, undo);
    if (NT_SUCCESS(status)) {
        *header = work->Header;
        EncDirCacheStore(path, header->PlainSize, TRUE);
        (void)EncViewBumpFileGeneration(id);
        EncClearInterrupted(instance, id);
    }
Exit:
    EncTraceTailRecovery(path, status, undo);
    if (context) FltReleaseContext(context);
    if (work) {
        RtlSecureZeroMemory(work, sizeof(*work));
        FltFreePoolAlignedWithTag(instance, work, ENC_POOL_TAG);
    }
    EncViewCloseHandle(&file, &handle);
    EncLeaveFileAccess(&access);
    return status;
}
