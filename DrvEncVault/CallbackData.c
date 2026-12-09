/*++

Module Name:

    CallbackData.c

Abstract:

    The data-path primitives: header publication/reset, ciphertext chunk crypto,
    zero-fill/EOF handling, adoption (first write mints the key material) and the
    in-place plaintext-to-EDLP conversion.

    Part of the Callbacks.c split (2026-11-01): one IRP family or one coherent
    piece of the data path per file. Cross-file helpers are declared in
    CallbacksPrivate.h; the public entry points of the original translation
    unit are unchanged and still declared in Driver.h / Service.h.

Environment:

    Kernel mode (file system minifilter)

--*/

#include "Driver.h"
#include "CallbacksPrivate.h"
#include "FaultInjection.h"
#include "ViewRecovery.h"
//
// Local helpers defined in this file.
//

static
BOOLEAN
EncCopyWriteRange(
    _In_ PFLT_CALLBACK_DATA Data,
    _In_ ULONG RangeOffset,
    _Out_writes_bytes_(Length) PVOID Buffer,
    _In_ ULONG Length
    );
static
BOOLEAN
EncWriteLooksLikeEdlp(
    _In_ PFLT_CALLBACK_DATA Data
    );
static
BOOLEAN
EncEdlpWriteIsGenuine(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_ PFLT_CALLBACK_DATA Data
    );
static
BOOLEAN
EncWriteLooksLikePe(
    _In_ PFLT_CALLBACK_DATA Data
    );
static
NTSTATUS
EncGenerateFreshKeyMaterial(
    _Inout_ PENC_STREAM_CONTEXT Context
    );
static
VOID
EncRollbackFreshKeyMaterial(
    _Inout_ PENC_STREAM_CONTEXT Context
    );
static
BOOLEAN
EncDataFileLooksLikePe(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT FileObject
    );
static
NTSTATUS
EncWriteZeroBlocks(
    _In_ PFLT_INSTANCE Instance,
    _In_ PENC_STREAM_CONTEXT Context,
    _In_ PFILE_OBJECT DataFileObject,
    _In_ ULONG FirstBlock,
    _In_ ULONG Blocks
    );


//
// Publishes the stream's header: rebuilds the 4 KB ENC_FILE_HEADER from the
// context - every field the format carries lives there - with NewPlainSize,
// and writes it non-cached so the next create's probe (which reads the
// header non-cached, Header.c) sees the new length instead of a stale cached
// page. The caller invokes this only after the blocks are on disk, so the
// header never advertises bytes that are not there yet.
//
// InBoxImage clears ENC_HEADER_FLAG_OVERLAY in the published image. It is the
// one field that distinguishes a sandbox overlay container from an in-box one
// (the per-block GCM records carry no AAD, so no data has to move), and it is
// what a sandbox commit uses to turn its overlay file into a box file.
//
static
NTSTATUS
EncWriteFileHeaderImage(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT StreamFileObject,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_ ULONG NewPlainSize,
    _In_ BOOLEAN InBoxImage,
    _In_ PFILE_OBJECT DataFileObject
    )
{
    NTSTATUS status;
    PENC_FILE_HEADER header;
    LARGE_INTEGER offset;
    ULONG written = 0;

    header = FltAllocatePoolAlignedWithTag(Instance,
                                          NonPagedPoolNx,
                                          ENC_HEADER_SIZE,
                                          ENC_POOL_TAG);

    if (header == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    EncBuildFileHeader(Context, NewPlainSize, header);

    if (InBoxImage) {
        header->Flags &= ~ENC_HEADER_FLAG_OVERLAY;
    }

    offset.QuadPart = 0;

    status = FltWriteFile(Instance,
                          DataFileObject,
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
        NTSTATUS nameStatus = STATUS_NOT_FOUND;
        PFLT_FILE_NAME_INFORMATION nameInfo = NULL;

        Context->PlainSize = (LONGLONG)NewPlainSize;
        Context->NeedsReset = FALSE;

        //
        // This is the one moment a known file's PlainSize changes, so the
        // directory-listing verdict for it is refreshed here (Header.h
        // explains the cache). The name query is best-effort: a failure only
        // leaves a stale listing size for this file.
        //
        // A known main path needs no name query. This also avoids querying
        // the filesystem while an MM section-extension caller holds locks.
        if (EncContextOriginalPath(Context)->Buffer == NULL ||
            EncContextOriginalPath(Context)->Length == 0) {
            nameStatus = FltGetFileNameInformationUnsafe(StreamFileObject,
                                                     Instance,
                                                     FLT_FILE_NAME_NORMALIZED |
                                                         FLT_FILE_NAME_QUERY_DEFAULT,
                                                     &nameInfo);
        }

        //
        // A B-image context writes through a shadow file object, so the name
        // above is usually the shadow path - not what a directory listing of
        // the main namespace looks up. Refresh the main path the context
        // records, otherwise the listing keeps the previous PlainSize until
        // the next probe. (A/adoption contexts have no OriginalPath and keep
        // using the queried name.)
        //
        if (EncContextOriginalPath(Context)->Buffer != NULL &&
            EncContextOriginalPath(Context)->Length != 0) {
            EncDirCacheStore(EncContextOriginalPath(Context), NewPlainSize, TRUE);
        } else if (NT_SUCCESS(nameStatus)) {
            EncDirCacheStore(&nameInfo->Name, NewPlainSize, TRUE);
        }

        if (NT_SUCCESS(nameStatus)) {
            ENC_RELEASE_NAME_INFO(nameInfo);
        }

        //
        // Multi-image stage 2: publish the same length into O and invalidate
        // O's cache. The caller's write already landed in S; if the write-back
        // fails the two images may differ, so the context goes stale and the
        // B view fails closed until the shadow is rebuilt from O.
        //
        if (Context->ViewKind == EncViewKindShadow &&
            EncContextOriginalPath(Context)->Buffer != NULL) {

            status = EncViewSyncOriginalHeader(Instance, Context, NewPlainSize);

            if (!NT_SUCCESS(status)) {
                Context->WriteBackStale = TRUE;
                ENC_TRACE_ERROR("EncViewSyncOriginalHeader", status);
            } else {
                EncNoteOriginalWritten(Context);
            }
        }

        //
        // O's write above changed its change time; stamp S against that final
        // state (the first header write had no stamp) so the next trusted open
        // finds the shadow current instead of rebuilding it.
        //
        if (NT_SUCCESS(status) &&
            Context->ViewKind == EncViewKindShadow &&
            EncContextOriginalPath(Context)->Buffer != NULL) {

            status = EncViewWriteStampedShadowHeader(Instance,
                                                     Context,
                                                     DataFileObject,
                                                     header);

            if (!NT_SUCCESS(status)) {
                Context->WriteBackStale = TRUE;
                ENC_TRACE_ERROR("EncViewWriteStampedShadowHeader", status);
            }
        }
    }

    FltFreePoolAlignedWithTag(Instance, header, ENC_POOL_TAG);

    return status;
}

NTSTATUS
EncWriteFileHeader(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT StreamFileObject,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_ ULONG NewPlainSize,
    _In_ PFILE_OBJECT DataFileObject
    )
{
    return EncWriteFileHeaderImage(Instance, StreamFileObject, Context,
                                   NewPlainSize, FALSE, DataFileObject);
}

NTSTATUS
EncSandboxWriteInBoxHeader(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT StreamFileObject,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_ PFILE_OBJECT DataFileObject
    )
{
    //
    // A truncating create zeroes the physical file but leaves the header at
    // the old length until the first data operation settles it; a commit that
    // carried that stale header would publish a document whose tail is
    // missing. Publish the same "empty" header the data path would.
    //
    return EncWriteFileHeaderImage(Instance, StreamFileObject, Context,
                                   Context->NeedsReset ? 0
                                                       : (ULONG)Context->PlainSize,
                                   TRUE, DataFileObject);
}


//
// Settles a truncating create: the file system already zeroed the physical
// file, so the header is rewritten as an empty file's - same key material
// (the file keeps its DEK), PlainSize = 0.
//
NTSTATUS
EncApplyPendingReset(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT StreamFileObject,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_ PFILE_OBJECT DataFileObject
    )
{
    NTSTATUS status;

    status = EncWriteFileHeader(Instance, StreamFileObject, Context, 0, DataFileObject);

    if (NT_SUCCESS(status)) {

        //
        // Multi-image stage 2: a truncating create zeroed S, so O must be
        // truncated and re-headered as well. The header sync inside
        // EncWriteFileHeader wrote O's header; this shrinks O's physical file
        // to the empty layout and purges its cache.
        //
        if (Context->ViewKind == EncViewKindShadow &&
            EncContextOriginalPath(Context)->Buffer != NULL) {

            status = EncViewApplyOriginalEndOfFile(Instance, Context, 0);

            if (!NT_SUCCESS(status)) {
                Context->WriteBackStale = TRUE;
                ENC_TRACE_ERROR("EncViewApplyOriginalEndOfFile", status);
            } else {
                EncNoteOriginalWritten(Context);
            }

            if (NT_SUCCESS(status)) {
                status = EncViewRefreshShadowStamp(Instance, Context, DataFileObject);

                if (!NT_SUCCESS(status)) {
                    Context->WriteBackStale = TRUE;
                    ENC_TRACE_ERROR("EncViewRefreshShadowStamp", status);
                }
            }
        }
    }

    if (NT_SUCCESS(status)) {
        ENC_DBG_LVL(DPFLTR_TRACE_LEVEL,
                    "truncating create settled: header rewritten with PlainSize=0\n");
    }

    return status;
}


//
// Reads a range from the application's write buffer in whichever shape the
// operation carries it (MDL, system buffer, or user pointer). The adoption PE
// check needs more than the first two bytes; this keeps the three buffer rules
// in one place.
//
static
BOOLEAN
EncCopyWriteRange(
    _In_ PFLT_CALLBACK_DATA Data,
    _In_ ULONG RangeOffset,
    _Out_writes_bytes_(Length) PVOID Buffer,
    _In_ ULONG Length
    )
{
    ULONG total = Data->Iopb->Parameters.Write.Length;

    if (RangeOffset > total || Length > total - RangeOffset) {
        return FALSE;
    }

    if (Data->Iopb->Parameters.Write.MdlAddress != NULL) {
        PMDL mdl = Data->Iopb->Parameters.Write.MdlAddress;
        ULONG mdlBytes = MmGetMdlByteCount(mdl);
        PVOID source;

        if (RangeOffset > mdlBytes || Length > mdlBytes - RangeOffset) {
            return FALSE;
        }

        source = MmGetSystemAddressForMdlSafe(mdl,
                                              NormalPagePriority |
                                                  MdlMappingNoExecute);

        if (source == NULL) {
            return FALSE;
        }

        RtlCopyMemory(Buffer, (PUCHAR)source + RangeOffset, Length);
        return TRUE;
    }

    if (FlagOn(Data->Flags, FLTFL_CALLBACK_DATA_SYSTEM_BUFFER) ||
        Data->RequestorMode != UserMode) {
        //
        // Same rule as the write path's buffer resolution: a KernelMode
        // requestor's buffer is kernel memory (the copy-write machinery
        // re-issues writes that way), no probing.
        //
        if (Data->Iopb->Parameters.Write.WriteBuffer == NULL) {
            return FALSE;
        }

        RtlCopyMemory(Buffer,
                      (PUCHAR)Data->Iopb->Parameters.Write.WriteBuffer +
                          RangeOffset,
                      Length);
        return TRUE;
    }

    try {
        ProbeForRead((PUCHAR)Data->Iopb->Parameters.Write.WriteBuffer +
                         RangeOffset,
                     Length,
                     sizeof(UCHAR));
        RtlCopyMemory(Buffer,
                      (PUCHAR)Data->Iopb->Parameters.Write.WriteBuffer +
                          RangeOffset,
                      Length);
    } except (EXCEPTION_EXECUTE_HANDLER) {
        return FALSE;
    }

    return TRUE;
}


//
// B22 copy-in fix: detect a first write that already carries an EDLP header.
// This happens when an untrusted process copies an encrypted file inside the
// box: the source bytes are raw EDLP ciphertext and the new target must not be
// encrypted a second time. The caller leaves the target on the raw path; the
// next open probes the same bytes as a normal encrypted file.
//
static
BOOLEAN
EncWriteLooksLikeEdlp(
    _In_ PFLT_CALLBACK_DATA Data
    )
{
    UCHAR header[64];
    ULONG magic;
    USHORT version;
    USHORT headerSize;
    ULONG blockSize;
    ULONG algorithm;
    ULONG flags;
    LONGLONG offset = Data->Iopb->Parameters.Write.ByteOffset.QuadPart;

    if ((offset != 0 && offset != -1) ||
        Data->Iopb->Parameters.Write.Length < sizeof(header)) {
        return FALSE;
    }

    if (!EncCopyWriteRange(Data, 0, header, sizeof(header))) {
        return FALSE;
    }

    RtlCopyMemory(&magic, header, sizeof(magic));
    RtlCopyMemory(&version, header + 4, sizeof(version));
    RtlCopyMemory(&headerSize, header + 6, sizeof(headerSize));
    RtlCopyMemory(&blockSize, header + 40, sizeof(blockSize));
    RtlCopyMemory(&algorithm, header + 48, sizeof(algorithm));
    RtlCopyMemory(&flags, header + 52, sizeof(flags));

    return magic == ENC_HEADER_MAGIC &&
           version == ENC_HEADER_VERSION &&
           headerSize == ENC_HEADER_SIZE &&
           blockSize == ENC_DATA_BLOCK_SIZE &&
           algorithm == ENC_ALGORITHM_GCM &&
           flags == 0;
}


//
// B21 hardening (2026-11-10): a first write that carries an EDLP header may
// only skip adoption when the header is structurally valid AND the first data
// block authenticates under the DEK the header names. The 64-byte sniff above
// is only a cheap pre-filter; it proves nothing about the bytes behind it.
//
// This is what keeps "copy an encrypted file into the box" working (the target
// must not be encrypted a second time) without also letting a process write a
// forged header followed by plaintext and have the driver call it encrypted.
//
// Empty containers (PlainSize == 0, exactly one 4 KB header) carry no
// plaintext. For those the context is switched to the encrypted stream's
// identity here, so any later write on the same handle goes through the normal
// encryption path instead of passing through raw; the caller still serves this
// first header-only write raw.
//
// PASSIVE_LEVEL only (the service round trip and CNG). Every failure returns
// FALSE, which makes the caller mint a fresh header and encrypt the write -
// the fail-safe direction.
//
static
BOOLEAN
EncEdlpWriteIsGenuine(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_ PFLT_CALLBACK_DATA Data
    )
{
    LONGLONG offset = Data->Iopb->Parameters.Write.ByteOffset.QuadPart;
    ULONG length = Data->Iopb->Parameters.Write.Length;
    PENC_FILE_HEADER header = NULL;
    PUCHAR record = NULL;
    PUCHAR plain = NULL;
    UCHAR dek[ENC_DEK_SIZE];
    BCRYPT_KEY_HANDLE key = NULL;
    ULONGLONG physical;
    NTSTATUS status;
    BOOLEAN genuine = FALSE;

    RtlZeroMemory(dek, sizeof(dek));

    ENC_DBG_LVL(DPFLTR_TRACE_LEVEL,
                "adopt: EDLP candidate view=%u offset=%I64d length=%u\n",
                (ULONG)Context->ViewKind,
                offset,
                length);

    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        ENC_TRACE_WARNING("adopt:edlp-irql", STATUS_INVALID_DEVICE_STATE);
        return FALSE;
    }

    //
    // The adopt-pending file is empty, so an explicit offset 0 and an
    // append-mode -1 both land at the start.
    //
    if ((offset != 0 && offset != -1) || length < ENC_HEADER_SIZE) {
        return FALSE;
    }

    header = FltAllocatePoolAlignedWithTag(FltObjects->Instance,
                                           NonPagedPoolNx,
                                           ENC_HEADER_SIZE,
                                           ENC_POOL_TAG);

    if (header == NULL) {
        return FALSE;
    }

    if (!EncCopyWriteRange(Data, 0, header, ENC_HEADER_SIZE)) {
        goto Exit;
    }

    status = EncValidateFileHeaderBuffer(header);

    if (!NT_SUCCESS(status)) {
        ENC_DBG("adopt: EDLP header rejected (status=0x%08X)\n", status);
        goto Exit;
    }

    //
    // The shared validator accepts XTS for format compatibility; this path can
    // only authenticate what it can actually decrypt, which is GCM today.
    //
    if (header->Algorithm != ENC_ALGORITHM_GCM) {
        goto Exit;
    }

    if (header->PlainSize == 0) {

        //
        // An empty encrypted file is exactly one header. Anything after it is
        // not part of a valid empty container, so the caller must encrypt the
        // write instead (and will, because this returns FALSE).
        //
        if (length != ENC_HEADER_SIZE) {
            goto Exit;
        }

        Context->PlainSize = 0;
        Context->BlockSize = header->BlockSize;
        Context->Algorithm = header->Algorithm;
        Context->HeaderSize = header->HeaderSize;
        RtlCopyMemory(Context->FileNonce,
                      header->FileNonce,
                      ENC_FILE_NONCE_SIZE);
        RtlCopyMemory(Context->KeyId,
                      header->KeyId,
                      ENC_KEY_ID_SIZE);
        RtlCopyMemory(Context->WrappedDek,
                      header->WrappedDek,
                      ENC_WRAPPED_DEK_SIZE);
        Context->IsEncrypted = TRUE;
        Context->DekLoaded = FALSE;
        Context->DekKey = NULL;
        Context->CachePurged = TRUE;
        Context->EdlpPassthrough = FALSE;

        genuine = TRUE;
        goto Exit;
    }

    physical = EncPhysicalSizeForPlainSize(header->PlainSize);

    if ((ULONGLONG)length > physical + ENC_PHYSICAL_PAD_MAX) {
        goto Exit;
    }

    //
    // The first write must carry the complete block 0 record. A copy tool that
    // writes the header and the first block separately is treated as plaintext
    // (double encryption is the accepted, documented edge), never as a
    // verified EDLP stream.
    //
    if (length < ENC_HEADER_SIZE + ENC_BLOCK_STRIDE) {
        goto Exit;
    }

    record = FltAllocatePoolAlignedWithTag(FltObjects->Instance,
                                           NonPagedPoolNx,
                                           ENC_BLOCK_STRIDE,
                                           ENC_POOL_TAG);

    if (record == NULL) {
        goto Exit;
    }

    if (!EncCopyWriteRange(Data, ENC_HEADER_SIZE, record, ENC_BLOCK_STRIDE)) {
        goto Exit;
    }

    status = EncServiceUnwrapDek(header->KeyId, header->WrappedDek, dek);

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_WARNING("adopt:edlp-unwrap", status);
        goto Exit;
    }

    status = EncCryptoOpenKey(dek, &key);

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_WARNING("adopt:edlp-key", status);
        goto Exit;
    }

    plain = FltAllocatePoolAlignedWithTag(FltObjects->Instance,
                                          NonPagedPoolNx,
                                          ENC_DATA_BLOCK_SIZE,
                                          ENC_POOL_TAG);

    if (plain == NULL) {
        goto Exit;
    }

    status = EncCryptoDecryptBlock(key,
                                   record + ENC_DATA_BLOCK_SIZE,
                                   record,
                                   record + ENC_DATA_BLOCK_SIZE +
                                       ENC_GCM_NONCE_SIZE,
                                   plain);

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_WARNING("adopt:edlp-tag", status);
        goto Exit;
    }

    //
    // B26c: the first write may carry more than block 0. A genuine block 0
    // followed by plaintext is the single-buffer tail attack; verify every
    // COMPLETE record that lies inside this write before accepting the raw
    // passthrough. A partial trailing record is left for the next write (and
    // B26b's full-block sweep).
    //
    {
        ULONGLONG blockCount =
            ((ULONGLONG)header->PlainSize + ENC_DATA_BLOCK_SIZE - 1) /
            ENC_DATA_BLOCK_SIZE;

        for (ULONGLONG i = 1; i < blockCount; i++) {

            ULONGLONG recordOffset =
                (ULONGLONG)ENC_HEADER_SIZE + i * ENC_BLOCK_STRIDE;

            if (recordOffset + ENC_BLOCK_STRIDE > (ULONGLONG)length) {
                break;
            }

            if (!EncCopyWriteRange(Data,
                                   (ULONG)recordOffset,
                                   record,
                                   ENC_BLOCK_STRIDE)) {
                goto Exit;
            }

            status = EncCryptoDecryptBlock(
                         key,
                         record + ENC_DATA_BLOCK_SIZE,
                         record,
                         record + ENC_DATA_BLOCK_SIZE + ENC_GCM_NONCE_SIZE,
                         plain);

            if (!NT_SUCCESS(status)) {
                ULONGLONG cipherHead = 0;
                ULONGLONG nonceHead = 0;
                ULONGLONG tagHead = 0;

                RtlCopyMemory(&cipherHead, record, sizeof(cipherHead));
                RtlCopyMemory(&nonceHead, record + ENC_DATA_BLOCK_SIZE,
                              sizeof(nonceHead));
                RtlCopyMemory(&tagHead,
                              record + ENC_DATA_BLOCK_SIZE + ENC_GCM_NONCE_SIZE,
                              sizeof(tagHead));

                TraceLoggingWrite(g_hEncVaultTraceProvider,
                                  "EncAdoptTail",
                                  TraceLoggingLevel(TRACE_LEVEL_WARNING),
                                  TraceLoggingUInt32(length, "Length"),
                                  TraceLoggingUInt64(recordOffset, "RecordOffset"),
                                  TraceLoggingUInt64(i, "Block"),
                                  TraceLoggingUInt32((ULONG)status, "Status"),
                                  TraceLoggingUInt64(cipherHead, "CipherHead"),
                                  TraceLoggingUInt64(nonceHead, "NonceHead"),
                                  TraceLoggingUInt64(tagHead, "TagHead"));
                ENC_TRACE_WARNING("adopt:edlp-tail-tag", status);
                goto Exit;
            }
        }
    }

    Context->PlainSize = (LONGLONG)header->PlainSize;
    Context->BlockSize = header->BlockSize;
    Context->Algorithm = header->Algorithm;
    Context->HeaderSize = header->HeaderSize;
    RtlCopyMemory(Context->FileNonce, header->FileNonce, ENC_FILE_NONCE_SIZE);
    RtlCopyMemory(Context->KeyId, header->KeyId, ENC_KEY_ID_SIZE);
    RtlCopyMemory(Context->WrappedDek, header->WrappedDek, ENC_WRAPPED_DEK_SIZE);
    Context->IsEncrypted = TRUE;
    Context->DekLoaded = FALSE;
    Context->DekKey = NULL;
    Context->CachePurged = FALSE;
    Context->NeedsReset = FALSE;
    Context->EdlpPassthrough = TRUE;

    //
    // Keep the key that just authenticated block 0 and the complete records in
    // this first write. The passthrough path's per-write verification then uses
    // the exact same DEK instead of re-unwrapping it through the service on the
    // next write (and can never disagree with what adoption verified).
    //
    Context->DekKey = key;
    Context->DekLoaded = TRUE;
    key = NULL;

    genuine = TRUE;

Exit:
    if (key != NULL) {
        EncCryptoDestroyKey(key);
    }

    if (plain != NULL) {
        RtlSecureZeroMemory(plain, ENC_DATA_BLOCK_SIZE);
        FltFreePoolAlignedWithTag(FltObjects->Instance, plain, ENC_POOL_TAG);
    }

    RtlSecureZeroMemory(dek, sizeof(dek));

    if (record != NULL) {
        FltFreePoolAlignedWithTag(FltObjects->Instance, record, ENC_POOL_TAG);
    }

    if (header != NULL) {
        FltFreePoolAlignedWithTag(FltObjects->Instance, header, ENC_POOL_TAG);
    }

    return genuine;
}


//
// Full content-side PE test for an adoption write. Only a full DOS header,
// e_lfanew and PE\0\0 signature earns the exemption; a text file starting with
// "MZ" stays on the normal encryption path. A first write shorter than the DOS
// header cannot prove PE, so it is encrypted (the safe choice).
//
static
BOOLEAN
EncWriteLooksLikePe(
    _In_ PFLT_CALLBACK_DATA Data
    )
{
    LONGLONG offset = Data->Iopb->Parameters.Write.ByteOffset.QuadPart;
    ULONG length = Data->Iopb->Parameters.Write.Length;
    UCHAR dos[64];
    UCHAR signature[4];
    LONG peOffset;

    //
    // The adopt-pending file is empty (PlainSize 0), so an explicit offset 0
    // and an append-mode -1 both land at the start.
    //
    if ((offset != 0 && offset != -1) || length < sizeof(dos)) {
        return FALSE;
    }

    if (!EncCopyWriteRange(Data, 0, dos, sizeof(dos)) ||
        dos[0] != 'M' || dos[1] != 'Z') {
        return FALSE;
    }

    RtlCopyMemory(&peOffset, dos + 0x3C, sizeof(peOffset));

    if (peOffset < (LONG)sizeof(dos) ||
        (ULONGLONG)peOffset + sizeof(signature) > length) {
        return FALSE;
    }

    if (!EncCopyWriteRange(Data,
                           (ULONG)peOffset,
                           signature,
                           sizeof(signature))) {
        return FALSE;
    }

    return signature[0] == 'P' && signature[1] == 'E' &&
           signature[2] == 0 && signature[3] == 0;
}


//
// Generates and installs fresh key material into a context that is about to
// become an encrypted file's: a random DEK (wrapped by the key service, which
// also says which KEK it used - that KeyId is what a later open hands back to
// it), a fresh random FileNonce, and the open CNG key object. Publishes
// NOTHING - the caller calls EncWriteFileHeader, and the ordering is not
// cosmetic: the in-place rename conversion must write the header LAST, or it
// would clobber the not-yet-read plaintext at offset 0.
//
// A wrap that cannot be obtained (no service connected, service wedged) fails
// the mint, and the caller fails the write: a file must never be created
// half-encrypted or with key material this driver made up.
//
static
NTSTATUS
EncGenerateFreshKeyMaterial(
    _Inout_ PENC_STREAM_CONTEXT Context
    )
{
    NTSTATUS status;
    UCHAR dek[ENC_DEK_SIZE];

    status = EncCryptoRandomBytes(dek, ENC_DEK_SIZE);

    if (NT_SUCCESS(status)) {
        status = EncCryptoRandomBytes(Context->FileNonce, ENC_FILE_NONCE_SIZE);
    }

    if (NT_SUCCESS(status)) {
        status = EncServiceWrapDek(dek,
                                   Context->KeyId,
                                   Context->WrappedDek);
    }

    if (NT_SUCCESS(status)) {
        status = EncCryptoOpenKey(dek, &Context->DekKey);

        if (NT_SUCCESS(status)) {
            Context->DekLoaded = TRUE;
        }
    }

    if (NT_SUCCESS(status)) {
        RtlCopyMemory(Context->Dek, dek, ENC_DEK_SIZE);
        Context->BlockSize = ENC_DATA_BLOCK_SIZE;
        Context->Algorithm = ENC_ALGORITHM_GCM;
        Context->HeaderSize = ENC_HEADER_SIZE;
        Context->IsEncrypted = TRUE;
    }

    RtlSecureZeroMemory(dek, ENC_DEK_SIZE);

    return status;
}


//
// The rollback for a failed mint: no header was published, so the context
// must not claim to be encrypted.
//
static
VOID
EncRollbackFreshKeyMaterial(
    _Inout_ PENC_STREAM_CONTEXT Context
    )
{
    if (Context->DekKey != NULL) {
        EncCryptoDestroyKey(Context->DekKey);
        Context->DekKey = NULL;
    }

    Context->DekLoaded = FALSE;
    Context->IsEncrypted = FALSE;
}


NTSTATUS
EncAdoptEmptyInBox(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Inout_ PENC_STREAM_CONTEXT Context
    )
/*++

Routine Description:

    Adopt a just-created empty in-box file before the application can map it.
    WPP creates its save temp, writes some bytes, then acquires a writable
    section. The section gate refuses an adopt-pending stream, and WPP gives
    up instead of retrying after the later adoption. Minting the empty header
    here keeps the stream encrypted before the section exists.

--*/
{
    NTSTATUS status;
    PFILE_OBJECT dataFileObject = NULL;
    HANDLE dataHandle = NULL;

    if (Context == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    if (Context->IsEncrypted) {
        Context->AdoptPending = FALSE;
        return STATUS_SUCCESS;
    }

    status = EncGenerateFreshKeyMaterial(Context);

    if (NT_SUCCESS(status)) {
        status = EncOpenDataFile(FltObjects->Instance,
                                 FltObjects->FileObject,
                                 Context,
                                 &dataFileObject,
                                 &dataHandle);

        if (NT_SUCCESS(status)) {
            status = EncWriteFileHeader(FltObjects->Instance,
                                        FltObjects->FileObject,
                                        Context,
                                        0,
                                        dataFileObject);
            EncCloseDataFile(Context, dataFileObject, dataHandle);
        }
    }

    if (!NT_SUCCESS(status)) {
        EncRollbackFreshKeyMaterial(Context);
        return status;
    }

    Context->AdoptPending = FALSE;
    Context->CachePurged = TRUE;

    ENC_DBG("adopted empty in-box file before section (temp create)\n");
    return STATUS_SUCCESS;
}


//
// Mints the header for a freshly (re)created in-box file on its first write -
// phase 5's adoption itself. Runs
// before any of the normal encrypted-write machinery, because there is no
// DEK and no header yet.
//
// Two outcomes: Adopted == TRUE (header published, context flipped to
// IsEncrypted, the caller continues into the normal encrypted write), or
// Adopted == FALSE (the write starts with "MZ" - the file is exempted and
// stays plaintext, and this write is served raw). Every failure is
// fail-closed: the caller completes the write with the error rather than
// letting it fall through as plaintext.
//
NTSTATUS
EncAdoptOnFirstWrite(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_ PFLT_CALLBACK_DATA Data,
    _Out_ PBOOLEAN Adopted
    )
{
    NTSTATUS status;
    PFILE_OBJECT dataFileObject = NULL;
    HANDLE dataHandle = NULL;

    *Adopted = FALSE;

    //
    // Untrusted copy/paste inside the box writes the source's raw EDLP bytes
    // into a brand-new target. That target is already encrypted; adopting it
    // here would encrypt the ciphertext a second time. The 64-byte sniff is
    // only a cheap pre-filter, not proof: EncEdlpWriteIsGenuine requires the
    // full header and a block-0 GCM tag, so a forged header followed by
    // plaintext is encrypted as plaintext instead of being waved through.
    //
    if (!EncPolicyIsCallerTrusted() &&
        EncWriteLooksLikeEdlp(Data) &&
        EncEdlpWriteIsGenuine(FltObjects, Context, Data)) {

        Context->AdoptPending = FALSE;

        ENC_DBG("adoption skipped: verified EDLP header%s\n",
                Context->IsEncrypted ? " (empty container)" : "");
        return STATUS_SUCCESS;
    }

    //
    // The PE exemption is for controlled processes only: an untrusted process
 // may add files to the box and their bytes must become
    // ciphertext on the way in, so a file it creates can never stay plaintext
    // just because its content starts with "MZ". A trusted process keeps the
    // exemption (its in-box images must stay loadable by the in-box tools),
    // but only for a real PE: full DOS/e_lfanew/PE signature, not two bytes.
    //
    if (Context->ViewKind != EncViewKindSandbox &&
        EncPolicyIsCallerTrusted() && EncWriteLooksLikePe(Data)) {
        //
        // PE exemption: an adopted image would be encrypted, and the kernel's
        // image loader maps it as a section - the driver denies section
 // creation, so the image could not load. The exemption
        // sticks for the stream's life; a later create that truncates the
        // file marks it adopt-pending again (EncPostCreate), and a fresh FCB
        // starts over.
        //
        Context->AdoptPending = FALSE;

        ENC_DBG("adoption skipped: the write starts with MZ (PE exemption)\n");

        return STATUS_SUCCESS;
    }

    //
    // Fresh key material: a random DEK the key service wraps (and a fresh
    // random FileNonce) - the same shape the test corpus files carry, so
    // make-encrypted-file.ps1 -Verify reads driver-minted files too. A
    // service that cannot be reached fails the mint, which fails this write
    // closed rather than creating a file nobody could decrypt.
    //
    status = EncGenerateFreshKeyMaterial(Context);

    if (NT_SUCCESS(status)) {

        //
        // Publish the empty header through the driver's own handle - the
        // same helper the truncating-create reset uses. It sets PlainSize 0
        // and refreshes the directory verdict for this path.
        //
        status = EncOpenDataFile(FltObjects->Instance,
                                 FltObjects->FileObject,
                                 Context,
                                 &dataFileObject,
                                 &dataHandle);

        if (NT_SUCCESS(status)) {
            status = EncWriteFileHeader(FltObjects->Instance,
                                        FltObjects->FileObject,
                                        Context,
                                        0,
                                        dataFileObject);
            EncCloseDataFile(Context, dataFileObject, dataHandle);
        }

        if (!NT_SUCCESS(status)) {
            //
            // Roll the context back: no header was published, so the stream
            // must not claim to be encrypted. Keys are destroyed; the caller
            // fails the write (fail closed - never a plaintext fallback).
            //
            EncRollbackFreshKeyMaterial(Context);
        } else {
            Context->AdoptPending = FALSE;
            *Adopted = TRUE;

            //
            // The file was just (re)created by the file system - which
            // invalidated any section it had - and every byte this driver
            // puts on disk is written non-cached, so there is no stale
            // ciphertext page to purge before the file may be mapped.
            //
            Context->CachePurged = TRUE;

            ENC_DBG("adopted: header minted for a newly created in-box file\n");
        }
    }

    return status;
}


//
// Phase 5d, the mv-in conversion: a plaintext file that just
// moved inside the box is turned into an encrypted file in place, so no
// plaintext ever sits in the box behind a rename. Runs from the rename
// post-op - and a post-op cannot fail the (already completed) rename, so
// every error is reported and the file is left as it is. A failure
// mid-conversion leaves a half-encrypted file; that crash window is the
// accepted price of not shadow-copying the data (the design accepts a
// one-off conversion cost for large move-ins, correctness first).
//
// Shape, in claim order:
//   * probe first - a file that is already ours (mv within the box, mv back
//     into it) needs nothing;
//   * MZ sniff - a PE image is exempt, the same rule as create adoption (a
//     dragged-in program must stay loadable);
//   * blocks are converted BACK TO FRONT and the header is published LAST.
//     Both orders are forced by the layout: a converted block's target
//     (4096 + i*4124) always lies above its own source (i*4096), and the
//     +28-byte drift per block means a forward pass' write front overtakes
//     not-yet-read sources after ~146 blocks - only a back-to-front pass
//     never reads what an earlier write clobbered. The header at [0,4096)
//     covers block 0's plaintext, which the back-to-front pass reads last.
//
static
BOOLEAN
EncDataFileLooksLikePe(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT FileObject
    )
/*++

Routine Description:

    Full content-side PE check for a file the driver opened itself. The old
    exemption tested only the first two bytes, so a text file beginning with
    "MZ" was left plaintext forever. The box invariant now needs the real DOS
    header + e_lfanew + PE\0\0 signature before a file earns the PE exception.

--*/
{
    UCHAR dos[64];
    UCHAR signature[4];
    LARGE_INTEGER offset;
    ULONG read = 0;
    LONG peOffset;

    offset.QuadPart = 0;

    if (!NT_SUCCESS(FltReadFile(Instance,
                                FileObject,
                                &offset,
                                sizeof(dos),
                                dos,
                                FLTFL_IO_OPERATION_DO_NOT_UPDATE_BYTE_OFFSET,
                                &read,
                                NULL,
                                NULL)) ||
        read != sizeof(dos)) {
        return FALSE;
    }

    if (dos[0] != 'M' || dos[1] != 'Z') {
        return FALSE;
    }

    RtlCopyMemory(&peOffset, dos + 0x3C, sizeof(peOffset));

    if (peOffset < (LONG)sizeof(dos)) {
        return FALSE;
    }

    offset.QuadPart = peOffset;
    read = 0;

    if (!NT_SUCCESS(FltReadFile(Instance,
                                FileObject,
                                &offset,
                                sizeof(signature),
                                signature,
                                FLTFL_IO_OPERATION_DO_NOT_UPDATE_BYTE_OFFSET,
                                &read,
                                NULL,
                                NULL)) ||
        read != sizeof(signature)) {
        return FALSE;
    }

    return signature[0] == 'P' && signature[1] == 'E' &&
           signature[2] == 0 && signature[3] == 0;
}


static
NTSTATUS
EncConvertFileInPlaceEx(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PCUNICODE_STRING FullPath,
    _In_ BOOLEAN Force,
    _In_ ENC_VIEW_KIND ViewKind,
    _In_ BOOLEAN InBox
    )
{
    NTSTATUS status;
    PENC_STREAM_CONTEXT context = NULL;
    PFILE_OBJECT dataFileObject = NULL;
    HANDLE dataHandle = NULL;
    FILE_STANDARD_INFORMATION standardInfo;
    ULONGLONG plainSize;
    ULONG totalBlocks;
    ULONG doneBlocks;
    PUCHAR buffer = NULL;
    BOOLEAN encrypted = FALSE;
    ULONG sizeFromProbe = 0;

    //
    // B26/v10: Force means the caller's authentication check already failed -
    // the file may carry a forged EDLP header followed by plaintext. Do not
    // probe and do not take the "already encrypted" fast path; the conversion
    // below treats every current byte (including the fake 4 KB header) as
    // plaintext and publishes a fresh header last.
    //
    if (!Force) {

        status = EncProbeFileByPath(FltObjects, FullPath, &sizeFromProbe, &encrypted);

        if (!NT_SUCCESS(status)) {
            return status;
        }

        if (encrypted) {
            return STATUS_SUCCESS;
        }
    }

    //
    // The carrier context is never attached: its OpenDataFiles slots guard
    // the driver's own handle for this operation, and EncCleanupContext
    // wipes the temporary DEK once the work is done. The lasting copy of the
    // key material lands in the file's header, from where every later open
    // rebuilds its own context.
    //
    status = EncAllocateAdoptionContext(ViewKind, InBox, &context);

    if (!NT_SUCCESS(status)) {
        return status;
    }

    context->AdoptPending = FALSE;

    //
    // The file was plaintext outside the box; its cache may hold plaintext
    // pages (any reader that ran before the rename). Those pages must be
    // gone before the file becomes ciphertext - a later write-back would
 // otherwise put plaintext straight over the converted data. Failing here
    // leaves the file plaintext in the box, which is
    // reported loudly; converting over a dirty cache is worse.
    //
    status = EncPagingPurgeStreamCache(FltObjects->Instance,
                                       FltObjects->FileObject,
                                       context);

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("EncConvertFileInPlace:purge", status);
        goto Done;
    }

    status = EncOpenDataFile(FltObjects->Instance,
                             FltObjects->FileObject,
                             context,
                             &dataFileObject,
                             &dataHandle);

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("EncConvertFileInPlace:open", status);
        goto Done;
    }

    //
    //
    // Full PE check on the file itself - the write-time sniff cannot see a
    // rename, and the old "MZ only" test would exempt a text file starting
    // with MZ. The PE exemption is for controlled processes only (an
    // untrusted rename must still bring ciphertext into the box).
    //
    if (ViewKind != EncViewKindSandbox &&
        EncPolicyIsCallerTrusted() &&
        EncDataFileLooksLikePe(FltObjects->Instance, dataFileObject)) {

        ENC_DBG("conversion skipped: real PE image (PE exemption)\n");
        status = STATUS_SUCCESS;
        goto Done;
    }

    status = FltQueryInformationFile(FltObjects->Instance,
                                     dataFileObject,
                                     &standardInfo,
                                     sizeof(standardInfo),
                                     FileStandardInformation,
                                     NULL);

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("EncConvertFileInPlace:query", status);
        goto Done;
    }

    plainSize = (ULONGLONG)standardInfo.EndOfFile.QuadPart;

    if (plainSize > (ULONGLONG)MAXULONG) {
        //
 // PlainSize is a ULONG in the format - a file this large
        // cannot be represented, so it stays plaintext and loud.
        //
        status = STATUS_FILE_TOO_LARGE;
        goto Done;
    }

    status = EncGenerateFreshKeyMaterial(context);

    if (!NT_SUCCESS(status)) {
        EncRollbackFreshKeyMaterial(context);
        goto Done;
    }

    totalBlocks = (ULONG)((plainSize + ENC_DATA_BLOCK_SIZE - 1) / ENC_DATA_BLOCK_SIZE);
    doneBlocks = totalBlocks;

    if (totalBlocks > 0) {

        buffer = FltAllocatePoolAlignedWithTag(FltObjects->Instance,
                                              NonPagedPoolNx,
                                              (SIZE_T)ENC_MAX_CHUNK_BLOCKS *
                                                  ENC_DATA_BLOCK_SIZE,
                                              ENC_POOL_TAG);

        if (buffer == NULL) {
            status = STATUS_INSUFFICIENT_RESOURCES;
            goto Done;
        }

        while (doneBlocks > 0) {
            ULONG chunkBlocks = min(ENC_MAX_CHUNK_BLOCKS, doneBlocks);
            ULONG firstBlock = doneBlocks - chunkBlocks;
            ULONGLONG chunkOffset = (ULONGLONG)firstBlock * ENC_DATA_BLOCK_SIZE;
            ULONGLONG chunkEnd = min(plainSize,
                                     chunkOffset +
                                         (ULONGLONG)chunkBlocks * ENC_DATA_BLOCK_SIZE);
            ULONG chunkLength = (ULONG)(chunkEnd - chunkOffset);

            //
            // Non-cached plaintext read: the stream cache must not be seeded
            // with bytes that are about to become stale ciphertext-input
 //            //
            status = EncReadPhysicalSpanNonCached(FltObjects->Instance,
                                                  dataFileObject,
                                                  context,
                                                  chunkOffset,
                                                  chunkLength,
                                                  buffer);

            if (!NT_SUCCESS(status)) {
                ENC_TRACE_ERROR("EncConvertFileInPlace:read", status);
                goto Done;
            }

            //
            // Context->PlainSize deliberately stays 0 throughout: every
            // block is either fully covered (straight overwrite) or the
            // final partial one (zero-padded as an "extension"), never a
            // read-modify-write against the plaintext bytes still on disk.
            //
            status = EncEncryptAndWriteChunk(FltObjects->Instance,
                                             context,
                                             dataFileObject,
                                             chunkOffset,
                                             chunkLength,
                                             buffer,
                                             firstBlock,
                                             chunkBlocks);

            if (!NT_SUCCESS(status)) {
                ENC_TRACE_ERROR("EncConvertFileInPlace:write", status);
                goto Done;
            }

            doneBlocks -= chunkBlocks;
        }
    }

    //
    // The header last: it clobbers block 0's plaintext source (see above),
    // and it is what makes the file a valid EDLP document. It also refreshes
    // the directory verdict for this path.
    //
    status = EncWriteFileHeader(FltObjects->Instance,
                                FltObjects->FileObject,
                                context,
                                (ULONG)plainSize,
                                dataFileObject);

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("EncConvertFileInPlace:header", status);
        EncRollbackFreshKeyMaterial(context);
        goto Done;
    }

    ENC_DBG("converted: plaintext moved into the box is now encrypted (%I64u bytes, %u block(s))\n",
            plainSize,
            totalBlocks);

Done:
    if (buffer != NULL) {
        FltFreePoolAlignedWithTag(FltObjects->Instance, buffer, ENC_POOL_TAG);
    }

    EncCloseDataFile(context, dataFileObject, dataHandle);
    FltReleaseContext(context);

    return status;
}

NTSTATUS
EncConvertFileInPlace(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PCUNICODE_STRING FullPath,
    _In_ BOOLEAN Force
    )
{
    return EncConvertFileInPlaceEx(FltObjects, FullPath, Force,
                                   EncViewKindOriginal, TRUE);
}

NTSTATUS
EncConvertSandboxFileInPlace(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PCUNICODE_STRING FullPath
    )
{
    return EncConvertFileInPlaceEx(FltObjects, FullPath, FALSE,
                                   EncViewKindSandbox, FALSE);
}


//
// Path-based variant for the sandbox create path. The caller's file object is
// the application's create FO, whose remaining name is root-relative
// ("\\Users\\...") - FltGetFileNameInformationUnsafe(NORMALIZED) on it returns
// STATUS_FLT_INVALID_NAME_REQUEST, which used to surface as
// create:sandbox-namespace on the second write open of a copied-up profile
// file (Edge's Local State/LOCK/LOG/cache.db). Open the backing by its full
// path and hand the converter that file object instead.
//
NTSTATUS
EncConvertSandboxFileByPath(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING FullPath
    )
{
    NTSTATUS status;
    HANDLE handle = NULL;
    PFILE_OBJECT fileObject = NULL;

    PAGED_CODE();

    if (Instance == NULL || FullPath == NULL || FullPath->Buffer == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    status = EncFileOpenPath(Instance,
                             (PCUNICODE_STRING)FullPath,
                             FILE_READ_DATA | FILE_WRITE_DATA |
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

    {
        FLT_RELATED_OBJECTS fltObjects = {
            sizeof(FLT_RELATED_OBJECTS),
            0,
            g_EncFilter,
            NULL,
            Instance,
            fileObject,
            NULL
        };

        status = EncConvertFileInPlaceEx(&fltObjects, FullPath, FALSE,
                                         EncViewKindSandbox, FALSE);
    }

    EncFileCloseHandle(&fileObject, &handle);

    return status;
}


//
// Convert one plaintext file by full path. The existing EncConvertFileInPlace
// was written for the rename post-op and expects an already-open file object;
// this wrapper opens its own handle and supplies the synthetic
// FLT_RELATED_OBJECTS the converter consumes.
//
// RequireInBox = TRUE keeps the B14 control-plane rule (in-box only).
// RequireInBox = FALSE is the scratch commit's path: a trusted save temp lives
// outside every policy root, and its conversion writes EDLP through the
// driver's own kernel handles, so the policy does not re-encrypt the output.
//
NTSTATUS
EncConvertFileByPathEx(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING FullPath,
    _In_ BOOLEAN Force,
    _In_ BOOLEAN RequireInBox
    )
{
    NTSTATUS status;
    HANDLE handle = NULL;
    PFILE_OBJECT fileObject = NULL;

    PAGED_CODE();

    if (Instance == NULL || FullPath == NULL || FullPath->Buffer == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    if (RequireInBox && !EncPolicyPathIsInBox(FullPath)) {
        return STATUS_ACCESS_DENIED;
    }

    status = EncFileOpenPath(Instance,
                             (PCUNICODE_STRING)FullPath,
                             FILE_READ_DATA | FILE_WRITE_DATA |
                                 FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                             FILE_OPEN,
                             FILE_NON_DIRECTORY_FILE,
                             IO_IGNORE_SHARE_ACCESS_CHECK,
                             FILE_ATTRIBUTE_NORMAL,
                             &handle,
                             &fileObject);

    if (!NT_SUCCESS(status)) {
        if (status == STATUS_OBJECT_NAME_NOT_FOUND ||
            status == STATUS_OBJECT_PATH_NOT_FOUND) {
            return STATUS_OBJECT_NAME_NOT_FOUND;
        }
        return status;
    }

    {
        FLT_RELATED_OBJECTS fltObjects = {
            sizeof(FLT_RELATED_OBJECTS),
            0,
            g_EncFilter,
            NULL,
            Instance,
            fileObject,
            NULL
        };

        status = EncConvertFileInPlace(&fltObjects, FullPath, Force);
    }

    EncFileCloseHandle(&fileObject, &handle);

    return status;
}


NTSTATUS
EncConvertFileByPath(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING FullPath,
    _In_ BOOLEAN Force
    )
{
    return EncConvertFileByPathEx(Instance, FullPath, Force, TRUE);
}


//
// Reads and decrypts the blocks covering [PlainOffset, PlainOffset+PlainLength)
// and returns them from the first byte of the *block* containing PlainOffset,
// so the caller can slice out what the application asked for.
//
// The physical range is contiguous: a block's nonce and tag sit right behind
// it and the next block right behind those, so one read of
// (blocks * ENC_BLOCK_STRIDE) bytes brings in every ciphertext with its nonce
// and tag (Layout.h). Decryption is in place - a block's 4 KB output lands on
// its own ciphertext - which is why a single buffer is enough.
//
NTSTATUS
EncReadAndDecryptChunk(
    _In_ PFLT_INSTANCE Instance,
    _In_ PENC_STREAM_CONTEXT Context,
    _In_ PFILE_OBJECT DataFileObject,
    _In_ ULONGLONG PlainOffset,
    _In_ ULONG PlainLength,
    _Out_writes_bytes_(OutCapacity) PVOID OutBuffer,
    _In_ ULONG OutCapacity,
    _Out_ PULONG OutLength
    )
{
    NTSTATUS status;
    ULONG blocks;
    ULONG firstBlock;
    ULONG physicalBytes;
    ULONG i;
    PUCHAR data = NULL;

    *OutLength = 0;

    firstBlock = EncBlockIndexForOffset(PlainOffset);
    blocks = EncBlocksForRange(PlainOffset, PlainLength);
    physicalBytes = blocks * ENC_BLOCK_STRIDE;

    if (OutCapacity < physicalBytes) {
        return STATUS_INVALID_PARAMETER;
    }

    //
    // Non-paged: BCrypt writes the plaintext over it, and a later phase that
    // switches these reads to non-cached needs it that way anyway. The read is
    // buffered for now - what must never reach the system cache is *plaintext*,
    // and plaintext only ever lands in the application's buffer.
    //
    data = FltAllocatePoolAlignedWithTag(Instance,
                                        NonPagedPoolNx,
                                        physicalBytes,
                                        ENC_POOL_TAG);

    if (data == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    ENC_DBG_LVL(DPFLTR_TRACE_LEVEL, "chunk: reading %u bytes at %I64u (blocks %u..%u)\n",
                physicalBytes, (ULONGLONG)EncBlockDataOffset(firstBlock), firstBlock,
                firstBlock + blocks - 1);

    //
    // Non-cached: with the production mmap design the stream cache holds
 // plaintext, and ciphertext must not enter it. The helper also
    // enforces the truncation defence: a short read is STATUS_FILE_CORRUPT_ERROR,
    // deliberately *not* STATUS_END_OF_FILE - that one means "no more data"
    // to the layers above and can be mistaken for a clean EOF.
    //
    status = EncReadCipherRecordsNonCached(Instance,
                                           DataFileObject,
                                           Context,
                                           firstBlock,
                                           blocks,
                                           data);

    ENC_DBG_LVL(DPFLTR_TRACE_LEVEL, "chunk: read returned 0x%08X\n", status);

    if (!NT_SUCCESS(status)) {
        goto Done;
    }

    for (i = 0; i < blocks; i++) {
        PUCHAR block = data + (ULONG_PTR)i * ENC_BLOCK_STRIDE;

        status = EncCryptoDecryptBlock(Context->DekKey,
                                       block + ENC_DATA_BLOCK_SIZE,
                                       block,
                                       block + ENC_DATA_BLOCK_SIZE + ENC_GCM_NONCE_SIZE,
                                       block);

        if (!NT_SUCCESS(status)) {
            //
            // A tag mismatch here means the ciphertext changed under us or the
            // file is not what its header claims - the one security event the
            // block format exists to raise.
            //
            if (status == STATUS_AUTH_TAG_MISMATCH) {
                ENC_TRACE_ERROR("BlockAuthTagMismatch", status);
            }
            goto Done;
        }
    }

    ENC_DBG_LVL(DPFLTR_TRACE_LEVEL, "chunk: decrypted %u blocks\n", blocks);

    //
    // Compact the blocks before handing them out. Each block currently sits
    // in the buffer followed by its nonce and tag (the on-disk stride), but
    // the caller copies a plaintext window out of the result - with more than
    // one block in the chunk it would otherwise hand the application a
    // block's nonce and tag where its data should be. (Latent for the whole
    // read half: every read exercised until 2026-10-11 asked for exactly
    // 4 KB per IRP, so only the first block's data prefix was ever copied; a
    // single 4097-byte read exposed a nonce byte at offset 4096.)
    //
    for (i = 0; i < blocks; i++) {
        RtlMoveMemory(data + (SIZE_T)i * ENC_DATA_BLOCK_SIZE,
                      data + (SIZE_T)i * ENC_BLOCK_STRIDE,
                      ENC_DATA_BLOCK_SIZE);
    }

    RtlCopyMemory(OutBuffer, data, (SIZE_T)blocks * ENC_DATA_BLOCK_SIZE);
    *OutLength = blocks * ENC_DATA_BLOCK_SIZE;

Done:
    FltFreePoolAlignedWithTag(Instance, data, ENC_POOL_TAG);

    return status;
}


//
// Encrypts one chunk worth of blocks and writes the whole physical range in
// one operation. The per-block rule - wholesale overwrite, read-modify-write,
// or zero-based extension - is described on EncPreWrite; the shape mirrors
// EncReadAndDecryptChunk, including the ENC_MAX_CHUNK_BLOCKS bound, which the
// caller applies.
//
NTSTATUS
EncEncryptAndWriteChunk(
    _In_ PFLT_INSTANCE Instance,
    _In_ PENC_STREAM_CONTEXT Context,
    _In_ PFILE_OBJECT DataFileObject,
    _In_ ULONGLONG PlainOffset,
    _In_ ULONG PlainLength,
    _In_reads_bytes_(PlainLength) const UCHAR *PlainBuffer,
    _In_ ULONG FirstBlock,
    _In_ ULONG Blocks
    )
{
    NTSTATUS status = STATUS_SUCCESS;
    PUCHAR chunk;
    ULONGLONG newEnd = PlainOffset + PlainLength;
    ULONGLONG oldBlocks = ((ULONGLONG)Context->PlainSize + ENC_DATA_BLOCK_SIZE - 1) /
                          ENC_DATA_BLOCK_SIZE;
    ULONG physicalBytes = Blocks * ENC_BLOCK_STRIDE;
    ULONG i;

    chunk = FltAllocatePoolAlignedWithTag(Instance,
                                         NonPagedPoolNx,
                                         physicalBytes,
                                         ENC_POOL_TAG);

    if (chunk == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    for (i = 0; i < Blocks; i++) {
        ULONG block = FirstBlock + i;
        PUCHAR slot = chunk + (SIZE_T)i * ENC_BLOCK_STRIDE;
        ULONGLONG blockStart = (ULONGLONG)block * ENC_DATA_BLOCK_SIZE;
        ULONGLONG blockEnd = blockStart + ENC_DATA_BLOCK_SIZE;
        ULONGLONG coverStart = max(blockStart, PlainOffset);
        ULONGLONG coverEnd = min(blockEnd, newEnd);
        BOOLEAN full = (coverStart == blockStart) && (coverEnd == blockEnd);

        if (full) {
            //
            // Wholesale overwrite: no read, and no authenticity check on what
            // was there - overwriting a damaged block repairs it.
            //
            RtlCopyMemory(slot,
                          PlainBuffer + (SIZE_T)(blockStart - PlainOffset),
                          ENC_DATA_BLOCK_SIZE);

        } else {

            if ((ULONGLONG)block < oldBlocks) {
                //
                // Read-modify-write of a block that exists on disk. The read
                // is non-cached: the cache holds plaintext for mapped views
 //and ciphertext must never enter it.
                //
                status = EncReadCipherRecordsNonCached(Instance,
                                                       DataFileObject,
                                                       Context,
                                                       block,
                                                       1,
                                                       slot);

                if (!NT_SUCCESS(status)) {
                    goto Done;
                }

                status = EncCryptoDecryptBlock(Context->DekKey,
                                               slot + ENC_DATA_BLOCK_SIZE,
                                               slot,
                                               slot + ENC_DATA_BLOCK_SIZE + ENC_GCM_NONCE_SIZE,
                                               slot);

                if (!NT_SUCCESS(status)) {
                    if (status == STATUS_AUTH_TAG_MISMATCH) {
                        ENC_TRACE_ERROR("BlockAuthTagMismatch", status);
                    }
                    goto Done;
                }

            } else {
                //
                // Extension: no old bytes, and everything the write does not
                // cover is zero - which is exactly the padding a partial final
                // block needs, and the zero gap NTFS would leave for a write
                // past the end.
                //
                RtlZeroMemory(slot, ENC_DATA_BLOCK_SIZE);
            }

            if (coverStart < coverEnd) {
                RtlCopyMemory(slot + (SIZE_T)(coverStart - blockStart),
                              PlainBuffer + (SIZE_T)(coverStart - PlainOffset),
                              (SIZE_T)(coverEnd - coverStart));
            }
        }

        //
        // Fresh random nonce for every block written, so re-encrypting a
        // block never reuses the (key, nonce) pair it carried before
        // (Crypto.c).
        //
        status = EncCryptoEncryptBlock(Context->DekKey,
                                       slot,
                                       slot,
                                       slot + ENC_DATA_BLOCK_SIZE,
                                       slot + ENC_DATA_BLOCK_SIZE + ENC_GCM_NONCE_SIZE);

        if (!NT_SUCCESS(status)) {
            goto Done;
        }
    }

    ENC_DBG_LVL(DPFLTR_TRACE_LEVEL,
                "write chunk: %u bytes at %I64u (blocks %u..%u)\n",
                physicalBytes,
                (ULONGLONG)EncBlockDataOffset(FirstBlock),
                FirstBlock,
                FirstBlock + Blocks - 1);

    //
    // Non-cached, sector-rounded, read-modify-written: the write must not
    // leave ciphertext in the cache pages a mapped view exposes, and the
    // 4124-byte stride is not sector-aligned.
    //
    status = EncWriteCipherRecordsNonCached(Instance,
                                            DataFileObject,
                                            Context,
                                            FirstBlock,
                                            Blocks,
                                            chunk);

    if (NT_SUCCESS(status) &&
        Context->ViewKind == EncViewKindShadow &&
        EncContextOriginalPath(Context)->Buffer != NULL &&
        !Context->WriteBackStale) {

        //
        // Multi-image stage 2: the same ciphertext records go to O. The chunk
        // buffer is still alive here, which is why the mirror lives inside this
        // routine instead of at the caller.
        //
        status = EncViewWriteBackCipherRecords(Instance,
                                               Context,
                                               FirstBlock,
                                               Blocks,
                                               chunk);

        if (!NT_SUCCESS(status)) {
            Context->WriteBackStale = TRUE;
            ENC_TRACE_ERROR("EncViewWriteBackCipherRecords", status);
        } else {
            EncNoteOriginalWritten(Context);
        }
    }

Done:
    FltFreePoolAlignedWithTag(Instance, chunk, ENC_POOL_TAG);

    return status;
}


//
// Writes Blocks encrypted zero blocks starting at FirstBlock through the
// driver's own handle. This is what grows a file: the bytes the file system
// would create as zeros must exist on disk as valid encrypted blocks, or a
// later read would trip the auth check on a block that was never written.
//
static
NTSTATUS
EncWriteZeroBlocks(
    _In_ PFLT_INSTANCE Instance,
    _In_ PENC_STREAM_CONTEXT Context,
    _In_ PFILE_OBJECT DataFileObject,
    _In_ ULONG FirstBlock,
    _In_ ULONG Blocks
    )
{
    NTSTATUS status = STATUS_SUCCESS;
    ULONG done = 0;

    while (done < Blocks) {
        ULONG chunkBlocks = min(ENC_MAX_CHUNK_BLOCKS, Blocks - done);
        ULONG physicalBytes = chunkBlocks * ENC_BLOCK_STRIDE;
        ULONG i;
        PUCHAR chunk = FltAllocatePoolAlignedWithTag(Instance,
                                                    NonPagedPoolNx,
                                                    physicalBytes,
                                                    ENC_POOL_TAG);

        if (chunk == NULL) {
            return STATUS_INSUFFICIENT_RESOURCES;
        }

        for (i = 0; i < chunkBlocks; i++) {
            PUCHAR slot = chunk + (SIZE_T)i * ENC_BLOCK_STRIDE;

            RtlZeroMemory(slot, ENC_DATA_BLOCK_SIZE);

            status = EncCryptoEncryptBlock(Context->DekKey,
                                           slot,
                                           slot,
                                           slot + ENC_DATA_BLOCK_SIZE,
                                           slot + ENC_DATA_BLOCK_SIZE + ENC_GCM_NONCE_SIZE);

            if (!NT_SUCCESS(status)) {
                FltFreePoolAlignedWithTag(Instance, chunk, ENC_POOL_TAG);
                return status;
            }
        }

        status = EncWriteCipherRecordsNonCached(Instance,
                                                DataFileObject,
                                                Context,
                                                FirstBlock + done,
                                                chunkBlocks,
                                                chunk);

        if (NT_SUCCESS(status) &&
            Context->ViewKind == EncViewKindShadow &&
            EncContextOriginalPath(Context)->Buffer != NULL &&
            !Context->WriteBackStale) {

            //
            // Multi-image stage 2: the grown part of O gets the same encrypted
            // zero records. Keep the buffer alive until the mirror is done.
            //
            status = EncViewWriteBackCipherRecords(Instance,
                                                   Context,
                                                   FirstBlock + done,
                                                   chunkBlocks,
                                                   chunk);

            if (!NT_SUCCESS(status)) {
                Context->WriteBackStale = TRUE;
                ENC_TRACE_ERROR("EncViewWriteBackCipherRecords", status);
            } else {
                EncNoteOriginalWritten(Context);
            }
        }

        FltFreePoolAlignedWithTag(Instance, chunk, ENC_POOL_TAG);

        if (!NT_SUCCESS(status)) {
            return status;
        }

        done += chunkBlocks;
    }

    ENC_DBG_LVL(DPFLTR_TRACE_LEVEL,
                "set-eof: wrote %u encrypted zero block(s) from block %u\n",
                Blocks, FirstBlock);

    return STATUS_SUCCESS;
}


//
// Carries out a FileEndOfFileInformation request that the application made in
// plaintext terms: truncate -> zero the tail of the block the new end falls
// into and shrink the physical file; grow -> write encrypted zero blocks for
// the blocks that did not exist yet; then publish the new PlainSize. The
// caller completes the application's IRP - the plaintext length never reaches
// the file system.
//
NTSTATUS
EncApplySetEndOfFile(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT StreamFileObject,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_ PFILE_OBJECT DataFileObject,
    _In_ ULONG NewPlainSize
    )
{
    ENC_FILE_ACCESS access;
    NTSTATUS status;
    if (Context->ViewKind == EncViewKindOriginal && Context->IsEncrypted &&
        Context->OriginalFileId == 0) {
        EncResolveOriginalFileId(Instance, StreamFileObject, Context);
        if (Context->OriginalFileId == 0) return STATUS_FILE_INVALID;
    }
    status = EncEnterContextAccess(&access, Instance, Context, TRUE);
    if (NT_SUCCESS(status)) {
        status = EncApplySetEndOfFileHeld(Instance, StreamFileObject, Context,
                                         DataFileObject, NewPlainSize);
        EncLeaveFileAccess(&access);
    }
    return status;
}

NTSTATUS
EncApplySetEndOfFileHeld(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT StreamFileObject,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_ PFILE_OBJECT DataFileObject,
    _In_ ULONG NewPlainSize
    )
{
    NTSTATUS status;
    PUCHAR tailRecord = NULL;
    PUCHAR oldRecord = NULL;
    BOOLEAN shadowTail = Context->ViewKind == EncViewKindShadow &&
                         NewPlainSize < (ULONG)Context->PlainSize &&
                         NewPlainSize % ENC_DATA_BLOCK_SIZE != 0;
    ULONGLONG oldBlocks = ((ULONGLONG)Context->PlainSize + ENC_DATA_BLOCK_SIZE - 1) /
                          ENC_DATA_BLOCK_SIZE;
    ULONGLONG newBlocks = ((ULONGLONG)NewPlainSize + ENC_DATA_BLOCK_SIZE - 1) /
                          ENC_DATA_BLOCK_SIZE;

    if (NewPlainSize == (ULONG)Context->PlainSize) {
        return STATUS_SUCCESS;
    }

    if (NewPlainSize > (ULONG)Context->PlainSize) {
        //
        // Growth. Everything the file gains is zeros (that is what the file
        // system would grow with), so the new blocks are written as encrypted
        // zero blocks. A partially filled last old block already carries its
        // zero padding from when it was written, so it needs no patching.
        //
        if (newBlocks > oldBlocks) {
            status = EncWriteZeroBlocks(Instance,
                                        Context,
                                        DataFileObject,
                                        (ULONG)oldBlocks,
                                        (ULONG)(newBlocks - oldBlocks));

            if (!NT_SUCCESS(status)) {
                goto Exit;
            }
        }

    } else {
        //
        // Shrink. If the new end falls inside a block, that block is
        // decrypted, its tail zeroed and re-encrypted under a fresh nonce -
        // the bytes past the new plaintext end must not survive.
        //
        if (NewPlainSize % ENC_DATA_BLOCK_SIZE != 0) {
            ULONG tail = NewPlainSize % ENC_DATA_BLOCK_SIZE;
            PUCHAR slot = FltAllocatePoolAlignedWithTag(Instance,
                                                       NonPagedPoolNx,
                                                       shadowTail ? 2 * ENC_BLOCK_STRIDE : ENC_BLOCK_STRIDE,
                                                       ENC_POOL_TAG);

            if (slot == NULL) {
                status = STATUS_INSUFFICIENT_RESOURCES;
                goto Exit;
            }

            tailRecord = slot;
            EncTraceDataStage(Context, DataFileObject, "eof-tail-read-begin",
                              STATUS_PENDING, NewPlainSize, 0);
            status = EncReadCipherRecordsNonCached(Instance,
                                                   DataFileObject,
                                                   Context,
                                                   (ULONG)newBlocks - 1,
                                                   1,
                                                   slot);
            EncTraceDataStage(Context, DataFileObject, "eof-tail-read-end",
                              status, NewPlainSize, 0);

            if (!NT_SUCCESS(status)) {
                goto Exit;
            }

            if (shadowTail) {
                oldRecord = slot + ENC_BLOCK_STRIDE;
                RtlCopyMemory(oldRecord, slot, ENC_BLOCK_STRIDE);
            }
            status = EncCryptoDecryptBlock(Context->DekKey,
                                           slot + ENC_DATA_BLOCK_SIZE,
                                           slot,
                                           slot + ENC_DATA_BLOCK_SIZE + ENC_GCM_NONCE_SIZE,
                                           slot);

            if (NT_SUCCESS(status)) {
                RtlZeroMemory(slot + tail, ENC_DATA_BLOCK_SIZE - tail);

                status = EncCryptoEncryptBlock(Context->DekKey,
                                               slot,
                                               slot,
                                               slot + ENC_DATA_BLOCK_SIZE,
                                               slot + ENC_DATA_BLOCK_SIZE + ENC_GCM_NONCE_SIZE);
            }

            if (NT_SUCCESS(status)) {
                EncTraceDataStage(Context, DataFileObject, "eof-tail-write-begin",
                                  STATUS_PENDING, NewPlainSize, 0);
                status = EncWriteCipherRecordsNonCached(Instance,
                                                        DataFileObject,
                                                        Context,
                                                        (ULONG)newBlocks - 1,
                                                        1,
                                                        slot);
                EncTraceDataStage(Context, DataFileObject, "eof-tail-write-end",
                                  status, NewPlainSize, 0);
            }

            if (!NT_SUCCESS(status)) {
                goto Exit;
            }
        }

        //
        // Shrink the physical file to the layout's size for the new plaintext
        // length, through the driver's own handle - the file system must
        // never see the plaintext number.
        //
        {
            FILE_END_OF_FILE_INFORMATION eof;

            eof.EndOfFile.QuadPart = (LONGLONG)EncPhysicalSizeForPlainSize(NewPlainSize);

            EncTraceDataStage(Context, DataFileObject, "eof-truncate-begin",
                              STATUS_PENDING, NewPlainSize, 0);
            status = FltSetInformationFile(Instance,
                                           DataFileObject,
                                           &eof,
                                           sizeof(eof),
                                           FileEndOfFileInformation);
            EncTraceDataStage(Context, DataFileObject, "eof-truncate-end",
                              status, NewPlainSize, 0);

            if (!NT_SUCCESS(status)) {
                goto Exit;
            }
        }
    }

    // Diagnostic point after a successful S truncate, before any O mutation.
    // The gate only accepts the block-aligned 32768 -> 16384 shadow case.
    // Return through the real EOF worker's stale/error propagation path.
    if (EncFaultEofAfterShadowTruncate(Context, NewPlainSize)) {
        status = STATUS_DISK_FULL;
        EncTraceDataStage(Context, DataFileObject, "eof-injected-failure",
                          status, NewPlainSize, 0);
        goto Exit;
    }

    // S's final partial block was re-encrypted with a zero tail. Mirror that
    // exact record into O too, after S's physical truncate succeeds and before
    // publishing the new length. Otherwise a later grow/rebuild can resurrect
    // bytes beyond the truncated EOF even though every GCM tag is valid.
    if (tailRecord != NULL && Context->ViewKind == EncViewKindShadow &&
        EncContextOriginalPath(Context)->Buffer != NULL) {
        status = EncCommitShrinkTail(Instance, Context, DataFileObject, NewPlainSize,
                                     oldRecord, tailRecord);
        goto Exit;
    }

    //
    // Publish the new length; this rewrites the 4 KB header (and clears any
    // pending reset) so the next create's probe reads the new PlainSize.
    //
    EncTraceDataStage(Context, DataFileObject, "eof-header-begin",
                      STATUS_PENDING, NewPlainSize, 0);
    status = EncWriteFileHeader(Instance, StreamFileObject, Context, NewPlainSize, DataFileObject);
    EncTraceDataStage(Context, DataFileObject, "eof-header-end",
                      status, NewPlainSize, 0);

    if (NT_SUCCESS(status) &&
        Context->ViewKind == EncViewKindShadow &&
        EncContextOriginalPath(Context)->Buffer != NULL) {

        //
        // Multi-image stage 2: O gets the same end-of-file. The header sync
        // inside EncWriteFileHeader already published the new PlainSize there;
        // this sets the exact physical EOF and purges O's cache.
        //
        EncTraceDataStage(Context, DataFileObject, "eof-original-begin",
                          STATUS_PENDING, NewPlainSize, 0);
        status = EncViewApplyOriginalEndOfFile(Instance, Context, NewPlainSize);
        EncTraceDataStage(Context, DataFileObject, "eof-original-end",
                          status, NewPlainSize, 0);

        if (!NT_SUCCESS(status)) {
            Context->WriteBackStale = TRUE;
            ENC_TRACE_ERROR("EncViewApplyOriginalEndOfFile", status);
        } else {
            EncNoteOriginalWritten(Context);
        }

        //
        // O's size and change time just changed: re-stamp S against the final
        // state so the next trusted open takes the current-shadow fast path.
        //
        if (NT_SUCCESS(status)) {
            status = EncViewRefreshShadowStamp(Instance, Context, DataFileObject);

            if (!NT_SUCCESS(status)) {
                Context->WriteBackStale = TRUE;
                ENC_TRACE_ERROR("EncViewRefreshShadowStamp", status);
            }
        }
    }

    if (NT_SUCCESS(status)) {
        ENC_DBG_LVL(DPFLTR_TRACE_LEVEL,
                    "set-eof: PlainSize is now %u\n", NewPlainSize);
    }

Exit:
    if (tailRecord != NULL) {
        RtlSecureZeroMemory(tailRecord, shadowTail ? 2 * ENC_BLOCK_STRIDE : ENC_BLOCK_STRIDE);
        FltFreePoolAlignedWithTag(Instance, tailRecord, ENC_POOL_TAG);
    }
    return status;
}


//
// Multi-B coherence (multi-image stage 3): a successful write-back into O bumps
// the file's generation, so every other open B image of the same file learns
// that its S is no longer the newest mirror and fails closed. The writer also
// adopts the new generation so its own context stays current.
//
VOID
EncNoteOriginalWritten(
    _Inout_ PENC_STREAM_CONTEXT Context
    )
{
    if (Context->ViewKind == EncViewKindShadow &&
        Context->ShadowFileId != 0 &&
        Context->ShadowImageId != 0 &&
        !Context->WriteBackStale) {

        Context->ViewGeneration =
            EncViewBumpFileGenerationForImage(Context->ShadowFileId,
                                              Context->ShadowImageId);
    } else if (Context->ViewKind == EncViewKindOriginal &&
               Context->OriginalFileId != 0 &&
               Context->IsEncrypted) {

        //
        // B1: an untrusted/adoption creator (or any other Original writer)
        // has just changed O. Bump the same per-file generation a B image
        // observed at create time; the B context then fails closed on its next
        // operation instead of serving plaintext that no longer mirrors O.
        // The Original context itself never compares this generation.
        //
        (void)EncViewBumpFileGenerationForImage(Context->OriginalFileId, 0);
    }
}


//
// B1: resolve and cache the Original stream's file id on its first write. The
// application file object is already open here, so this is cheaper and less
// failure-prone than opening the path again; FileInternalInformation is the
// same id the B-image path encodes and EncViewQueryFileIdByPath returns.
//
VOID
EncResolveOriginalFileId(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT FileObject,
    _Inout_ PENC_STREAM_CONTEXT Context
    )
{
    if (Context->ViewKind != EncViewKindOriginal ||
        Context->OriginalFileId != 0) {
        return;
    }

    if (!NT_SUCCESS(EncFileQueryFileId(Instance, FileObject, &Context->OriginalFileId))) {
        ENC_TRACE_WARNING("original:file-id", STATUS_INVALID_PARAMETER);
    }
}
