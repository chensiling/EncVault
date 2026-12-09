/*++

Module Name:

    Header.c

Abstract:

    Reading and validating the 4 KB header of an encrypted file, on the create
 path.

    The probe opens the target of the create with its own file object and reads
    the header with FltReadFile. That is safe to do here for two documented
    reasons:

      * The create and the read are issued against this filter's own instance,
        and the filter manager sends minifilter-initiated I/O only to the
        instances *below* the initiating one - so this driver never sees its
 own probe, and no internal-I/O marker is needed (that pitfall is about
        legacy filters and I/O issued above the instance).
      * Pre-create callbacks run at PASSIVE_LEVEL, which FltCreateFileEx2 and
        FltReadFile require.

    The one context this must not run in is a non-NULL top-level IRP, where
    both the name query and the create are documented to risk deadlock.

Environment:

    Kernel mode (file system minifilter)

--*/

#include "Driver.h"
#include "ViewRecovery.h"

//
// Prototypes
//

static BOOLEAN
EncCreateNeedsProbe(
    _In_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects
    );

static NTSTATUS
EncOpenAndReadHeader(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PCUNICODE_STRING FullPath,
    _Out_writes_bytes_(ENC_HEADER_SIZE) PVOID Buffer,
    _Out_ PULONG BytesRead
    );

static NTSTATUS
EncParseFileHeader(
    _In_reads_bytes_(BytesRead) PVOID Buffer,
    _In_ ULONG BytesRead,
    _Out_ PENC_FILE_HEADER Header,
    _Out_ PBOOLEAN IsEncrypted
    );

static BOOLEAN
EncCreateNeedsProbe(
    _In_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects
    )
/*++

Routine Description:

    Cheap pre-filters that keep the probe off the creates that cannot involve
    an encrypted file. Getting this wrong is not a correctness problem - the
    probe simply fails - but it would put a 4 KB read on every open in the
    system, including the metadata-only ones Explorer uses to fill a folder
    view.

Return Value:

    TRUE if the target file should be probed for a header.

--*/
{
    ULONG options;
    ULONG disposition;
    ACCESS_MASK desiredAccess;

    options = Data->Iopb->Parameters.Create.Options;

    //
    // Volume opens have no name and no parent, so there is no file to read.
    //
    if (FltObjects->FileObject->FileName.Length == 0 &&
        FltObjects->FileObject->RelatedFileObject == NULL) {
        return FALSE;
    }

    //
    // Directory opens and the I/O manager's target-directory lookups have no
    // data stream of their own.
    //
    if ((options & FILE_DIRECTORY_FILE) != 0 ||
        (Data->Iopb->OperationFlags & SL_OPEN_TARGET_DIRECTORY) != 0) {
        return FALSE;
    }

    //
    // Opening the reparse point itself, not its target: probing would read a
    // different file than the create is for.
    //
    if ((options & FILE_OPEN_REPARSE_POINT) != 0) {
        return FALSE;
    }

    //
    // High 8 bits of Options carry the disposition. FILE_CREATE is guaranteed
    // to fail if the file exists, so there is nothing to detect - phase 3 will
    // pick this case up as "new file, will need encryption".
    //
    disposition = (options >> 24) & 0xFF;

    if (disposition == FILE_CREATE) {
        return FALSE;
    }

    //
    // Kernel-initiated creates can arrive without a security context, and then
    // there is no access mask to judge. Skip them.
    //
    if (Data->Iopb->Parameters.Create.SecurityContext == NULL) {
        return FALSE;
    }

    desiredAccess = Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess;

    //
    // Only opens that ask for file data matter. Attribute-only opens (and
    // directory traversals) get nothing from us.
    //
    // The generic bits have to be included: an application open may carry
    // GENERIC_READ / GENERIC_WRITE / GENERIC_ALL / GENERIC_EXECUTE and the
    // bit-to-bit mapping only happens during the access check, so a filter
    // looking at the *requested* mask sees the generic bit, not FILE_READ_DATA.
    // .NET's File.ReadAllBytes is exactly such an open (GENERIC_READ), and a
    // skipped probe would make the multi-image router treat a real data open
    // as unclassifiable (it fails closed then, which is what the first VM
    // round's "access denied on C:\testbox\hello.enc" was).
    //
    if (BooleanFlagOn(desiredAccess,
                      MAXIMUM_ALLOWED | GENERIC_READ | GENERIC_WRITE |
                          GENERIC_ALL | GENERIC_EXECUTE)) {
        return TRUE;
    }

    if ((desiredAccess & (FILE_READ_DATA | FILE_WRITE_DATA |
                          FILE_APPEND_DATA | FILE_EXECUTE)) == 0) {
        return FALSE;
    }

    return TRUE;
}

static NTSTATUS
EncOpenAndReadHeader(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PCUNICODE_STRING FullPath,
    _Out_writes_bytes_(ENC_HEADER_SIZE) PVOID Buffer,
    _Out_ PULONG BytesRead
    )
/*++
Routine Description:

    Opens the file by the given path and reads its first ENC_HEADER_SIZE
    bytes.

    The read goes out non-cached: the header is metadata, not file data, and
    there is nothing to gain from seeding it into the cache. Compressed and
    EFS files refuse non-cached I/O, so the read falls back to the cached
    path - a header that is only reachable that way is still worth
    inspecting.

    A private file object is opened rather than reusing the application's,
    because the application may be opening with an access mask that does not
    include read access at all (write-only opens are a real case, and phase 5
    must not miss them).

Return Value:

    STATUS_SUCCESS, or the status of the open/read. STATUS_OBJECT_NAME_NOT_FOUND,
    STATUS_FILE_IS_A_DIRECTORY and STATUS_END_OF_FILE are normal outcomes for
    files that cannot be encrypted.

--*/
{
    NTSTATUS status;
    LARGE_INTEGER byteOffset;
    HANDLE handle = NULL;
    PFILE_OBJECT fileObject = NULL;
    ULONG bytesRead = 0;

    *BytesRead = 0;

    //
    // Share everything: the application's own create is still in flight and
    // must not collide with the probe - and ignore share checks outright,
    // because this is a kernel-side peek at 4 KB of metadata. Without it, a
    // file held by another process without sharing would make the probe fail,
    // and on a policy box the phase-5 fail-closed path would then deny an
    // otherwise ordinary open. IO_IGNORE_SHARE_ACCESS_CHECK keeps "could not
    // run" rare - denied, not impossible.
    //
    status = EncFileOpenPath(FltObjects->Instance,
                             (PCUNICODE_STRING)FullPath,
                             FILE_READ_DATA | SYNCHRONIZE,
                             FILE_OPEN,
                             FILE_NON_DIRECTORY_FILE,
                             IO_IGNORE_SHARE_ACCESS_CHECK,
                             FILE_ATTRIBUTE_NORMAL,
                             &handle,
                             &fileObject);

    if (!NT_SUCCESS(status)) {
        return status;
    }

    byteOffset.QuadPart = 0;

    status = FltReadFile(FltObjects->Instance,
                         fileObject,
                         &byteOffset,
                         ENC_HEADER_SIZE,
                         Buffer,
                         FLTFL_IO_OPERATION_NON_CACHED |
                             FLTFL_IO_OPERATION_DO_NOT_UPDATE_BYTE_OFFSET,
                         &bytesRead,
                         NULL,
                         NULL);

    if (status == STATUS_INVALID_PARAMETER || status == STATUS_NOT_SUPPORTED) {
        //
        // Non-cached I/O is refused by compressed and EFS files; retry through
        // the cache.
        //
        status = FltReadFile(FltObjects->Instance,
                             fileObject,
                             &byteOffset,
                             ENC_HEADER_SIZE,
                             Buffer,
                             FLTFL_IO_OPERATION_DO_NOT_UPDATE_BYTE_OFFSET,
                             &bytesRead,
                             NULL,
                             NULL);
    }

    if (NT_SUCCESS(status)) {
        *BytesRead = bytesRead;
        if (bytesRead == ENC_HEADER_SIZE) {
            status = EncRecoverMarkedHeader(FltObjects->Instance, FullPath, fileObject, Buffer);
        }
    }

    EncFileCloseHandle(&fileObject, &handle);

    return status;
}

NTSTATUS
EncValidateFileHeaderBuffer(
    _In_reads_bytes_(ENC_HEADER_SIZE) const ENC_FILE_HEADER *Header
    )
/*++

Routine Description:

    Validates the structural fields of an already-read 4 KB header. The
    create-path probe and the adoption path both need this rule; keeping it in
    one place means a header accepted from a write buffer cannot be more
    permissive than one read from disk.

    This deliberately accepts ENC_ALGORITHM_XTS for format compatibility: the
    file is one of ours, and a later version may implement XTS. The adoption
    fast path additionally requires GCM because that is the only algorithm this
    driver can actually verify today (CallbackData.c).

Return Value:

    STATUS_SUCCESS, or the first structural field that does not match.

--*/
{
    if (Header == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    if (Header->Magic != ENC_HEADER_MAGIC) {
        return STATUS_INVALID_PARAMETER;
    }

    if (Header->Version != ENC_HEADER_VERSION) {
        return STATUS_REVISION_MISMATCH;
    }

    if (Header->HeaderSize != ENC_HEADER_SIZE ||
        Header->BlockSize != ENC_DATA_BLOCK_SIZE) {
        return STATUS_INVALID_PARAMETER;
    }

    if (Header->Algorithm != ENC_ALGORITHM_XTS &&
        Header->Algorithm != ENC_ALGORITHM_GCM) {
        return STATUS_INVALID_PARAMETER;
    }

    //
    // Flags distinguishes the driver-owned sandbox overlay from an in-box
    // EDLP file. Other bits remain reserved.
    //
    if ((Header->Flags & ~ENC_HEADER_FLAG_OVERLAY) != 0) {
        return STATUS_INVALID_PARAMETER;
    }

    return STATUS_SUCCESS;
}


static NTSTATUS
EncParseFileHeader(
    _In_reads_bytes_(BytesRead) PVOID Buffer,
    _In_ ULONG BytesRead,
    _Out_ PENC_FILE_HEADER Header,
    _Out_ PBOOLEAN IsEncrypted
    )
/*++

Routine Description:

    Decides whether the bytes that were read are one of our headers, and
    validates the fields the rest of the design depends on.

    Anything that is not exactly enforceable is a failure rather than a
    best-effort parse: a file whose magic matches but whose version, sizes or
    algorithm do not is a corrupt or foreign file, and silently using it would
    hand wrong offsets to the read path in phase 3.

 Not validated here (phase 3's job): that the physical file
    size matches header + blocks + tags, which is what defends against
    truncation attacks.

Return Value:

    STATUS_SUCCESS - *IsEncrypted tells whether the header is ours.
    STATUS_REVISION_MISMATCH / STATUS_INVALID_PARAMETER - the file claims to be
    ours but is not usable.

--*/
{
    PENC_FILE_HEADER header = (PENC_FILE_HEADER)Buffer;
    NTSTATUS status;

    *IsEncrypted = FALSE;

    //
    // A file smaller than one header cannot contain one. This is the common
    // case for plaintext files and for files being filled in for the first
    // time.
    //
    if (BytesRead < ENC_HEADER_SIZE) {
        return STATUS_SUCCESS;
    }

    if (header->Magic != ENC_HEADER_MAGIC) {
        return STATUS_SUCCESS;
    }

    status = EncValidateFileHeaderBuffer(header);

    if (!NT_SUCCESS(status)) {
        return status;
    }

    //
    // (The caller may pass the same buffer it read into - the directory
    // translation's probe does - in which case there is nothing to copy.)
    //
    if (Header != header) {
        RtlCopyMemory(Header, header, sizeof(ENC_FILE_HEADER));
    }
    *IsEncrypted = TRUE;

    return STATUS_SUCCESS;
}

NTSTATUS
EncProbeTargetCreate(
    _In_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Out_writes_bytes_(sizeof(ENC_FILE_HEADER)) PENC_FILE_HEADER Header,
    _Out_ PENC_PROBE_RESULT Result
    )
/*++

Routine Description:

    The multi-image create-path probe: the same private
    open + non-cached 4 KB read the phase-2 detection uses, but the outcome is
    the full set the A/B view decision needs - missing, plaintext, ours,
    corrupt, skipped or "could not run" - instead of just a boolean.

    This is the only probe: the kernel-issued/policy-off caller implements its
    own fail-open by mapping a probe failure to a pass-through, so the older
    boolean lookup was removed.

Return Value:

    STATUS_SUCCESS for every outcome except EncProbeFailed/EncProbeCorrupt,
    where the status is the probe's own failure.

--*/
{
    NTSTATUS status;
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    PVOID buffer = NULL;
    ULONG bytesRead = 0;
    BOOLEAN isEncrypted = FALSE;

    *Result = EncProbeSkipped;

    if (!EncCreateNeedsProbe(Data, FltObjects)) {
        return STATUS_SUCCESS;
    }

    //
    // A non-NULL top-level IRP means the file system is in the middle of an
    // operation; opening or reading from here is documented to risk a
    // deadlock. That is the "cannot decide" case, and the caller treats it as
    // skipped (pre-multi-image behavior), not as a probe failure.
    //
    if (IoGetTopLevelIrp() != NULL) {
        ENC_DBG_LVL(DPFLTR_TRACE_LEVEL, "probe skipped: top level IRP is set\n");
        return STATUS_SUCCESS;
    }

    status = FltGetFileNameInformation(Data,
                                       FLT_FILE_NAME_OPENED |
                                           FLT_FILE_NAME_QUERY_DEFAULT,
                                       &nameInfo);

    if (status == STATUS_FLT_INVALID_NAME_REQUEST) {
        ENC_DBG_LVL(DPFLTR_TRACE_LEVEL, "probe skipped: name not queryable\n");
        return STATUS_SUCCESS;
    }

    if (!NT_SUCCESS(status)) {
        *Result = EncProbeFailed;
        return status;
    }

    buffer = FltAllocatePoolAlignedWithTag(FltObjects->Instance,
                                          NonPagedPoolNx,
                                          ENC_HEADER_SIZE,
                                          ENC_POOL_TAG);

    if (buffer == NULL) {
        ENC_RELEASE_NAME_INFO(nameInfo);
        *Result = EncProbeFailed;
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    status = EncOpenAndReadHeader(FltObjects, &nameInfo->Name, buffer, &bytesRead);

    if (NT_SUCCESS(status)) {

        status = EncParseFileHeader(buffer, bytesRead, Header, &isEncrypted);

        if (!NT_SUCCESS(status)) {
            //
            // Magic matched but the header does not validate. The caller
            // fails the open closed: a writer must not be handed the raw
            // bytes of a file this design may have written.
            //
            *Result = EncProbeCorrupt;
            ENC_TRACE_ERROR("EncParseFileHeader", status);
        } else {
            *Result = isEncrypted ? EncProbeEncrypted : EncProbePlaintext;
        }

    } else if (status == STATUS_OBJECT_NAME_NOT_FOUND ||
               status == STATUS_OBJECT_PATH_NOT_FOUND) {

        *Result = EncProbeMissing;
        status = STATUS_SUCCESS;

    } else if (status == STATUS_FILE_IS_A_DIRECTORY) {
        //
        // A folder opened without FILE_DIRECTORY_FILE (Explorer's
        // FILE_FLAG_BACKUP_SEMANTICS shape): not a data stream and not an
        // in-box plaintext file. The caller keeps the ordinary create
        // behavior for these.
        //
        *Result = EncProbeDirectory;
        status = STATUS_SUCCESS;

    } else if (status == STATUS_END_OF_FILE) {
        //
        // An empty file: no header to parse, but nothing encrypted to protect
        // either. The caller keeps the ordinary create behavior.
        //
        *Result = EncProbePlaintext;
        status = STATUS_SUCCESS;

    } else {
        //
        // A sharing violation, an access denial, a delete-pending file, ... -
        // the probe could not determine anything. The caller decides; inside
        // the box that must be a fail-closed denial, never a raw handover.
        //
        *Result = EncProbeFailed;
        ENC_TRACE_WARNING("EncOpenAndReadHeader", status);
    }

    FltFreePoolAlignedWithTag(FltObjects->Instance, buffer, ENC_POOL_TAG);
    ENC_RELEASE_NAME_INFO(nameInfo);

    return status;
}

NTSTATUS
EncProbeFileByPath(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PCUNICODE_STRING FullPath,
    _Out_ PULONG PlainSize,
    _Out_ PBOOLEAN IsEncrypted
    )
/*++

Routine Description:

    The per-entry verdict behind the directory-enumeration translation: read
    one file's header by path, with the same rules the create path uses.
    "Not ours" is the answer for every expected miss (gone between the
    listing and the probe, a directory, smaller than a header, no magic, a
    magic that does not validate, held without sharing); a failure means the
    probe could not run at all, and the caller leaves that entry alone.

    Must be called at PASSIVE_LEVEL - it opens and reads.

--*/
{
    NTSTATUS status;
    PENC_FILE_HEADER header;
    ULONG bytesRead = 0;

    *PlainSize = 0;
    *IsEncrypted = FALSE;

    header = FltAllocatePoolAlignedWithTag(FltObjects->Instance,
                                          NonPagedPoolNx,
                                          ENC_HEADER_SIZE,
                                          ENC_POOL_TAG);

    if (header == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    status = EncOpenAndReadHeader(FltObjects, FullPath, header, &bytesRead);

    if (NT_SUCCESS(status)) {

        status = EncParseFileHeader(header, bytesRead, header, IsEncrypted);

        if (!NT_SUCCESS(status)) {
            //
            // Magic matched but the format does not validate. The create path
            // raises an EncFailure event for this; a directory listing is not
            // the place to repeat it, so the file is simply not ours here.
            //
            status = STATUS_SUCCESS;
            *IsEncrypted = FALSE;
        }
        else if (*IsEncrypted) {
            *PlainSize = header->PlainSize;
        }

    } else if (status == STATUS_OBJECT_NAME_NOT_FOUND ||
               status == STATUS_OBJECT_PATH_NOT_FOUND ||
               status == STATUS_FILE_IS_A_DIRECTORY ||
               status == STATUS_END_OF_FILE ||
               status == STATUS_SHARING_VIOLATION ||
               status == STATUS_ACCESS_DENIED) {
        //
        // Expected misses for a directory entry - the probe simply cannot
        // answer for this one.
        //
        status = STATUS_SUCCESS;
    }

    FltFreePoolAlignedWithTag(FltObjects->Instance, header, ENC_POOL_TAG);

    return status;
}

//
// B14 control plane: path-based file-state query. This is deliberately a
// separate open from EncOpenAndReadHeader: the caller must distinguish
// "missing" from "plaintext", and it needs the physical size for the reply.
//
NTSTATUS
EncQueryFileStateByPath(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING FullPath,
    _Out_ PULONG State,
    _Out_ PULONG PhysicalSize,
    _Out_ PULONG PlainSize
    )
{
    NTSTATUS status;
    LARGE_INTEGER byteOffset;
    FILE_STANDARD_INFORMATION standardInfo;
    HANDLE handle = NULL;
    PFILE_OBJECT fileObject = NULL;
    UCHAR *buffer = NULL;
    ULONG bytesRead = 0;
    BOOLEAN encrypted = FALSE;

    *State = ENC_FILE_STATE_MISSING;
    *PhysicalSize = 0;
    *PlainSize = 0;

    if (Instance == NULL || FullPath == NULL || FullPath->Buffer == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    status = EncFileOpenPath(Instance,
                             (PCUNICODE_STRING)FullPath,
                             FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                             FILE_OPEN,
                             FILE_NON_DIRECTORY_FILE,
                             IO_IGNORE_SHARE_ACCESS_CHECK,
                             FILE_ATTRIBUTE_NORMAL,
                             &handle,
                             &fileObject);

    if (status == STATUS_OBJECT_NAME_NOT_FOUND ||
        status == STATUS_OBJECT_PATH_NOT_FOUND ||
        status == STATUS_FILE_IS_A_DIRECTORY) {
        return STATUS_SUCCESS;
    }

    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = FltQueryInformationFile(Instance,
                                     fileObject,
                                     &standardInfo,
                                     sizeof(standardInfo),
                                     FileStandardInformation,
                                     NULL);

    if (!NT_SUCCESS(status)) {
        EncFileCloseHandle(&fileObject, &handle);
        return status;
    }

    *PhysicalSize = standardInfo.EndOfFile.QuadPart > (LONGLONG)MAXULONG
                    ? MAXULONG
                    : (ULONG)standardInfo.EndOfFile.QuadPart;

    buffer = FltAllocatePoolAlignedWithTag(Instance,
                                           NonPagedPoolNx,
                                           ENC_HEADER_SIZE,
                                           ENC_POOL_TAG);

    if (buffer == NULL) {
        EncFileCloseHandle(&fileObject, &handle);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    byteOffset.QuadPart = 0;
    status = FltReadFile(Instance,
                         fileObject,
                         &byteOffset,
                         ENC_HEADER_SIZE,
                         buffer,
                         0,
                         &bytesRead,
                         NULL,
                         NULL);

    if (status == STATUS_END_OF_FILE) {
        status = STATUS_SUCCESS;
        bytesRead = 0;
    }

    if (NT_SUCCESS(status)) {
        if (bytesRead == 0) {
            *State = ENC_FILE_STATE_PLAINTEXT;
        } else {
            status = EncParseFileHeader(buffer,
                                        bytesRead,
                                        (PENC_FILE_HEADER)buffer,
                                        &encrypted);

            if (!NT_SUCCESS(status)) {
                //
                // Magic matches but the fields do not validate: the file is
                // ours-looking but unusable. Report corrupt, not plaintext.
                //
                *State = ENC_FILE_STATE_CORRUPT;
                status = STATUS_SUCCESS;
            } else if (encrypted) {
                *State = ENC_FILE_STATE_ENCRYPTED;
                *PlainSize = ((PENC_FILE_HEADER)buffer)->PlainSize;
            } else {
                *State = ENC_FILE_STATE_PLAINTEXT;
            }
        }
    }

    FltFreePoolAlignedWithTag(Instance, buffer, ENC_POOL_TAG);
    EncFileCloseHandle(&fileObject, &handle);

    return status;
}

//
// The verdict cache (see Header.h). Fixed-size, keyed by a case-folded hash
// of the full path plus the name's byte length (a collision would have to
// match both). Hash == 0 marks an empty slot, so the hash never returns 0.
//
#define ENC_DIR_CACHE_SIZE 512

typedef struct _ENC_DIR_CACHE_ENTRY {
    ULONG   Hash;
    ULONG   NameLength;
    ULONG   PlainSize;
    BOOLEAN IsEncrypted;
} ENC_DIR_CACHE_ENTRY, *PENC_DIR_CACHE_ENTRY;

static ENC_DIR_CACHE_ENTRY g_EncDirCache[ENC_DIR_CACHE_SIZE];
static KSPIN_LOCK g_EncDirCacheLock;

static
ULONG
EncDirCacheHash(
    _In_ PCUNICODE_STRING Path
    )
{
    ULONG hash = 2166136261u;           // FNV-1a
    USHORT i;

    for (i = 0; i < Path->Length / sizeof(WCHAR); i++) {
        WCHAR c = RtlUpcaseUnicodeChar(Path->Buffer[i]);

        hash ^= (ULONG)(c & 0xFF);
        hash *= 16777619u;
        hash ^= (ULONG)(c >> 8);
        hash *= 16777619u;
    }

    hash ^= Path->Length;
    hash *= 16777619u;

    return (hash == 0) ? 1u : hash;
}

VOID
EncDirCacheInitialize(
    VOID
    )
{
    KeInitializeSpinLock(&g_EncDirCacheLock);
}

VOID
EncDirCacheStore(
    _In_ PCUNICODE_STRING FullPath,
    _In_ ULONG PlainSize,
    _In_ BOOLEAN IsEncrypted
    )
{
    ULONG hash = EncDirCacheHash(FullPath);
    //
    // Read the length BEFORE taking the lock. FullPath points into the filter
    // manager's file-name buffer, which can be paged memory, and a spin lock
    // raises IRQL to DISPATCH_LEVEL - touching paged memory there is a 0xD1.
    // Found in the VM (2026-10-17) under Driver Verifier, whose force-IRQL
    // check made it deterministic: fault inside this function, Arg2 == 2.
    //
    USHORT nameLength = FullPath->Length;
    KIRQL oldIrql;
    PENC_DIR_CACHE_ENTRY entry;

    KeAcquireSpinLock(&g_EncDirCacheLock, &oldIrql);

    entry = &g_EncDirCache[hash % ENC_DIR_CACHE_SIZE];
    entry->Hash = hash;
    entry->NameLength = nameLength;
    entry->PlainSize = PlainSize;
    entry->IsEncrypted = IsEncrypted;

    KeReleaseSpinLock(&g_EncDirCacheLock, oldIrql);
}

BOOLEAN
EncDirCacheLookup(
    _In_ PCUNICODE_STRING FullPath,
    _Out_ PBOOLEAN IsEncrypted,
    _Out_ PULONG PlainSize
    )
{
    ULONG hash = EncDirCacheHash(FullPath);
    //
    // Read the length BEFORE taking the lock. FullPath points into the filter
    // manager's file-name buffer, which can be paged memory, and a spin lock
    // raises IRQL to DISPATCH_LEVEL - touching paged memory there is a 0xD1.
    // Found in the VM (2026-10-17) under Driver Verifier, whose force-IRQL
    // check made it deterministic: fault inside this function, Arg2 == 2.
    //
    USHORT nameLength = FullPath->Length;
    KIRQL oldIrql;
    PENC_DIR_CACHE_ENTRY entry;
    BOOLEAN found = FALSE;

    *IsEncrypted = FALSE;
    *PlainSize = 0;

    KeAcquireSpinLock(&g_EncDirCacheLock, &oldIrql);

    entry = &g_EncDirCache[hash % ENC_DIR_CACHE_SIZE];

    if (entry->Hash == hash && entry->NameLength == nameLength) {
        *IsEncrypted = entry->IsEncrypted;
        *PlainSize = entry->PlainSize;
        found = TRUE;
    }

    KeReleaseSpinLock(&g_EncDirCacheLock, oldIrql);

    return found;
}

VOID
EncDirCacheFlush(
    VOID
    )
{
    KIRQL oldIrql;

    KeAcquireSpinLock(&g_EncDirCacheLock, &oldIrql);
    RtlZeroMemory(g_EncDirCache, sizeof(g_EncDirCache));
    KeReleaseSpinLock(&g_EncDirCacheLock, oldIrql);
}
