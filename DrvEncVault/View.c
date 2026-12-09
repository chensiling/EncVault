/*++

Module Name:

    View.c

Abstract:

    Low-level shadow I/O helpers (sector/header/handle), the per-file generation table
    used for multi-B coherence, and the shared path-buffer helpers.

    Part of the View.c split (2026-11-01). The public contract, the shadow
    model and the path layout stay in View.h; helpers shared across the split
    files and the path-layout constants are declared in ViewPrivate.h.

Environment:

    Kernel mode (file system minifilter)

--*/

#include "Driver.h"
#include "ViewPrivate.h"

//
// Multi-B coherence (multi-image stage 3). Every successful write-back of a
// B image into O bumps a per-file generation; a shadow context remembers the
// generation it last saw and treats a mismatch as "another B wrote after me"
// -> fail closed (WriteBackStale) until the shadow is rebuilt from O. The table
// is a lock-protected, insert-only hash: one slot per file ever opened through
// the multi-B layout in this boot (0 = statically zero-initialized unlocked
// lock). 1024 slots cover ordinary working sets; if the table ever fills up,
// Get/Bump return 1 without tracking, which only weakens cross-image
// invalidation for the excess files (never leaks plaintext: stale detection by
// the ESTM stamp still rebuilds on the next open). FileId is an NTFS file id,
// unique per volume; the key does not include the volume, so a cross-volume id
// collision would alias two files (fail-closed direction, and improbable).
//
#define ENC_VIEW_GENERATION_SLOTS 1024u

typedef struct _ENC_VIEW_GENERATION_ENTRY {
    ULONGLONG FileId;
    ULONGLONG Generation;
    ULONGLONG LastWriterImageId;
    BOOLEAN Used;
} ENC_VIEW_GENERATION_ENTRY;

static ENC_VIEW_GENERATION_ENTRY g_EncViewGenerations[ENC_VIEW_GENERATION_SLOTS];
static KSPIN_LOCK g_EncViewGenerationLock;
//
// Local helpers defined in this file.
//

static
ULONG
EncViewGenerationIndex(
    _In_ ULONGLONG FileId
    );

ULONG
EncViewSectorSize(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT FileObject
    )
/*++

Routine Description:

    Returns the volume's sector size - the alignment non-cached I/O requires.
    EncFileSectorSize owns the query and the 4096 fallback (the same rule
    Paging.c uses); this thin view-side entry point keeps the existing callers
    unchanged.

Return Value:

    The alignment to round offsets, lengths and buffers to.

--*/
{
    return EncFileSectorSize(Instance, FileObject);
}


VOID
EncViewCloseHandle(
    _Inout_ PFILE_OBJECT *FileObject,
    _Inout_ HANDLE *Handle
    )
/*++

Routine Description:

    Closes a file object and its handle opened by FltCreateFileEx2 and clears
    both variables, so the error paths can call this unconditionally. The
    implementation lives in EncFileOps.c (EncFileCloseHandle) so every module
    closes handles in the same object-before-handle order; this entry point is
    kept for the existing view call sites.

--*/
{
    EncFileCloseHandle(FileObject, Handle);
}


NTSTATUS
EncViewReadHeader(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT FileObject,
    _In_ ULONG Sector,
    _Out_writes_bytes_(ENC_HEADER_SIZE) PUCHAR Header,
    _Out_ PULONG BytesRead
    )
/*++

Routine Description:

    Reads the first 4 KB of a file through non-cached, sector-aligned I/O.
    A sector larger than the header is read whole and the header taken from its
    front, so the read stays aligned on a hypothetical large-sector volume.

    A short read is not an error here: a file smaller than a header simply has
    no header, and the caller decides what that means (an existing shadow is
    then invalid; O is then not an encrypted file). The bytes past end-of-file
    are zero-filled by construction.

Return Value:

    STATUS_SUCCESS with *BytesRead telling how much of the header is real, or
    the read's failure.

--*/
{
    NTSTATUS status;
    ULONG span;
    ULONG bytesRead = 0;
    LARGE_INTEGER byteOffset;
    PUCHAR buffer;

    *BytesRead = 0;
    RtlZeroMemory(Header, ENC_HEADER_SIZE);

    span = (Sector > ENC_HEADER_SIZE) ? Sector : ENC_HEADER_SIZE;

    buffer = FltAllocatePoolAlignedWithTag(Instance,
                                          NonPagedPoolNx,
                                          span,
                                          ENC_POOL_TAG);

    if (buffer == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    RtlZeroMemory(buffer, span);
    byteOffset.QuadPart = 0;

    status = FltReadFile(Instance,
                         FileObject,
                         &byteOffset,
                         span,
                         buffer,
                         FLTFL_IO_OPERATION_NON_CACHED |
                             FLTFL_IO_OPERATION_DO_NOT_UPDATE_BYTE_OFFSET,
                         &bytesRead,
                         NULL,
                         NULL);

    if (NT_SUCCESS(status) || status == STATUS_END_OF_FILE) {

        if (bytesRead > ENC_HEADER_SIZE) {
            bytesRead = ENC_HEADER_SIZE;
        }

        RtlCopyMemory(Header, buffer, bytesRead);
        *BytesRead = bytesRead;
        status = STATUS_SUCCESS;
    }

    FltFreePoolAlignedWithTag(Instance, buffer, ENC_POOL_TAG);

    return status;
}


NTSTATUS
EncViewWriteHeader(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT FileObject,
    _In_ ULONG Sector,
    _In_reads_bytes_(ENC_HEADER_SIZE) const UCHAR *Header
    )
/*++

Routine Description:

    Writes the 4 KB EDLP header at offset 0 through non-cached, sector-aligned
    I/O. The write is the commit point of a shadow rebuild, which is why the
    caller runs it after every data byte is on disk.

    When the volume's sector is larger than the header, the containing sector
    is read first and only its front is replaced (read-modify-write), so the
    bytes of the first data block that share that sector survive.

--*/
{
    NTSTATUS status;
    ULONG span;
    ULONG bytesRead = 0;
    ULONG bytesWritten = 0;
    LARGE_INTEGER byteOffset;
    PUCHAR buffer;

    span = (Sector > ENC_HEADER_SIZE) ? Sector : ENC_HEADER_SIZE;

    buffer = FltAllocatePoolAlignedWithTag(Instance,
                                          NonPagedPoolNx,
                                          span,
                                          ENC_POOL_TAG);

    if (buffer == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    RtlZeroMemory(buffer, span);
    RtlCopyMemory(buffer, Header, ENC_HEADER_SIZE);

    if (span > ENC_HEADER_SIZE) {

        byteOffset.QuadPart = 0;

        status = FltReadFile(Instance,
                             FileObject,
                             &byteOffset,
                             span,
                             buffer,
                             FLTFL_IO_OPERATION_NON_CACHED |
                                 FLTFL_IO_OPERATION_DO_NOT_UPDATE_BYTE_OFFSET,
                             &bytesRead,
                             NULL,
                             NULL);

        if (!NT_SUCCESS(status) && status != STATUS_END_OF_FILE) {
            FltFreePoolAlignedWithTag(Instance, buffer, ENC_POOL_TAG);
            return status;
        }

        //
        // The read brought in the data block bytes sharing the first sector;
        // overlay the header again after it.
        //
        RtlCopyMemory(buffer, Header, ENC_HEADER_SIZE);
    }

    byteOffset.QuadPart = 0;

    status = FltWriteFile(Instance,
                          FileObject,
                          &byteOffset,
                          span,
                          buffer,
                          FLTFL_IO_OPERATION_NON_CACHED |
                              FLTFL_IO_OPERATION_DO_NOT_UPDATE_BYTE_OFFSET,
                          &bytesWritten,
                          NULL,
                          NULL);

    if (NT_SUCCESS(status) && bytesWritten != span) {
        status = STATUS_DATA_ERROR;
    }

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("EncViewWriteHeader:write", status);
    }

    FltFreePoolAlignedWithTag(Instance, buffer, ENC_POOL_TAG);

    return status;
}


BOOLEAN
EncViewHeaderLooksOurs(
    _In_reads_bytes_(ENC_HEADER_SIZE) const UCHAR *Header
    )
/*++

Routine Description:

    Structural validation of an EDLP header - the same rules Header.c's
    EncParseFileHeader applies (Magic, Version, HeaderSize, BlockSize,
    Algorithm, Flags). It answers "could this be one of our files", not "is
    this shadow current"; EncViewClassifyShadow does the latter.

--*/
{
    const ENC_FILE_HEADER *header = (const ENC_FILE_HEADER *)Header;

    if (header->Magic != ENC_HEADER_MAGIC) {
        return FALSE;
    }

    if (header->Version != ENC_HEADER_VERSION) {
        return FALSE;
    }

    if (header->HeaderSize != ENC_HEADER_SIZE ||
        header->BlockSize != ENC_DATA_BLOCK_SIZE) {
        return FALSE;
    }

    if (header->Algorithm != ENC_ALGORITHM_XTS &&
        header->Algorithm != ENC_ALGORITHM_GCM) {
        return FALSE;
    }

    if (header->Flags != 0) {
        return FALSE;
    }

    return TRUE;
}


VOID
EncViewFormatFileId(
    _Out_writes_(ENC_SHADOW_ID_CHARS) PWCHAR Buffer,
    _In_ ULONGLONG FileId
    )
/*++

Routine Description:

    Formats a file id as the 16 upper-case hex digits of the shadow path's
    per-file directory component. Hand-rolled instead of a formatted string so
    that the format cannot drift with a locale or a printf implementation.

--*/
{
    static const WCHAR hexDigits[] = L"0123456789ABCDEF";
    ULONG i;

    for (i = 0; i < ENC_SHADOW_ID_CHARS; i++) {
        Buffer[ENC_SHADOW_ID_CHARS - 1 - i] =
            hexDigits[(ULONG)(FileId & 0xFu)];
        FileId >>= 4;
    }
}


VOID
EncViewInitializeStamp(
    _Out_ PENC_SHADOW_STAMP Stamp,
    _In_ ULONGLONG SourceFileId,
    _In_ ULONGLONG SourceEndOfFile,
    _In_ LONGLONG SourceChangeTime
    )
/*++

Routine Description:

    Fills a fresh stamp from the metadata of O read just before the copy.

--*/
{
    RtlZeroMemory(Stamp, sizeof(*Stamp));

    Stamp->Magic = ENC_SHADOW_STAMP_MAGIC;
    Stamp->Version = ENC_SHADOW_STAMP_VERSION;
    Stamp->SourceFileId = SourceFileId;
    Stamp->SourceEndOfFile = SourceEndOfFile;
    Stamp->SourceChangeTime = SourceChangeTime;
    Stamp->Reserved = 0;
}


BOOLEAN
EncViewStampLooksValid(
    _In_ const ENC_SHADOW_STAMP *Stamp
    )
/*++

Routine Description:

    TRUE when a header's Reserved area carries a stamp this module wrote and
    knows how to read. Says nothing about whether it describes the current O.

--*/
{
    return Stamp->Magic == ENC_SHADOW_STAMP_MAGIC &&
           Stamp->Version == ENC_SHADOW_STAMP_VERSION;
}


BOOLEAN
EncViewIsHexDigit(
    _In_ WCHAR Character
    )
{
    return (Character >= L'0' && Character <= L'9') ||
           (Character >= L'A' && Character <= L'F') ||
           (Character >= L'a' && Character <= L'f');
}


NTSTATUS
EncViewCreateShadowDirectories(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING ShadowPath
    )
/*++

Routine Description:

    Creates the directory part of the shadow path:
    <root>\__@BFiles, then <root>\__@BFiles\<FileId>, then one directory for
    every intermediate component of the relative path. The full shadow path is
    already laid out in one buffer (EncViewBuildShadowPath); each directory is
    that same buffer with a shorter Length, so no second allocation is needed.

--*/
{
    NTSTATUS status;
    UNICODE_STRING directory;
    ULONG shadowChars;
    ULONG relativeChars;
    ULONG baseChars;
    ULONG idChars;
    ULONG imageChars;
    ULONG i;

    //
    // The layout parser knows both the legacy <box>\__@BFiles tree and the
    // phase-1b <work>\views\<rootHash> tree. Deriving the offsets from the
    // finished path keeps this helper independent of which root was used.
    //
    status = EncViewGetShadowLayout(ShadowPath,
                                    &baseChars,
                                    &idChars,
                                    &imageChars);

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("EncViewCreateShadowDirectories:layout", status);
        return status;
    }

    shadowChars = ShadowPath->Length / sizeof(WCHAR);

    if (imageChars > shadowChars) {
        return STATUS_INVALID_PARAMETER;
    }

    relativeChars = shadowChars - imageChars;

    //
    // The three boundaries plus the relative tail must cover the path exactly;
    // otherwise a malformed name would create a wrong directory tree.
    //
    if ((imageChars + relativeChars) * sizeof(WCHAR) != ShadowPath->Length) {
        ENC_TRACE_ERROR("EncViewCreateShadowDirectories:layout",
                        STATUS_INVALID_PARAMETER);
        return STATUS_INVALID_PARAMETER;
    }

    directory.Buffer = ShadowPath->Buffer;
    directory.MaximumLength = ShadowPath->MaximumLength;

    //
    // <root>\__@BFiles
    //
    directory.Length = (USHORT)(baseChars * sizeof(WCHAR));

    status = EncFileCreateHiddenDirectory(Instance, &directory);

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("EncViewEnsureShadow:mkdir-shadow-root", status);
        return status;
    }

    //
    // <root>\__@BFiles\<FileId>
    //
    directory.Length = (USHORT)(idChars * sizeof(WCHAR));

    status = EncFileCreateHiddenDirectory(Instance, &directory);

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("EncViewEnsureShadow:mkdir-shadow-id", status);
        return status;
    }

    //
    // <root>\__@BFiles\<FileId>\IMG-<ImageId> (multi-B)
    //
    directory.Length = (USHORT)(imageChars * sizeof(WCHAR));

    status = EncFileCreateHiddenDirectory(Instance, &directory);

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("EncViewEnsureShadow:mkdir-shadow-image", status);
        return status;
    }

    //
    // Intermediate directories of the relative path. The relative part starts
    // with the backslash that separates it from the ImageId, so every further
    // backslash ends one directory component.
    //
    for (i = 1; i < relativeChars; i++) {

        if (ShadowPath->Buffer[imageChars + i] == L'\\') {

            directory.Length = (USHORT)((imageChars + i) * sizeof(WCHAR));

            status = EncFileCreateHiddenDirectory(Instance, &directory);

            if (!NT_SUCCESS(status)) {
                ENC_TRACE_ERROR("EncViewEnsureShadow:mkdir-relative", status);
                return status;
            }
        }
    }

    return STATUS_SUCCESS;
}


VOID
EncViewFreePath(
    _Inout_opt_ PUNICODE_STRING Path
    )
/*++

Routine Description:

    Frees a path buffer returned by EncViewEnsureShadow or
    EncViewShadowToMainPath (allocated from non-paged pool with ENC_POOL_TAG)
    and zeroes the structure. Tolerates a NULL pointer and an empty structure,
    so failure paths can call it unconditionally.

--*/
{
    if (Path == NULL) {
        return;
    }

    if (Path->Buffer != NULL) {
        ExFreePoolWithTag(Path->Buffer, ENC_POOL_TAG);
    }

    RtlZeroMemory(Path, sizeof(*Path));
}


//
// Multi-B coherence table (multi-image stage 3)
//

static
ULONG
EncViewGenerationIndex(
    _In_ ULONGLONG FileId
    )
{
    return (ULONG)((FileId * 0x9E3779B97F4A7C15ULL) >> 57) &
           (ENC_VIEW_GENERATION_SLOTS - 1u);
}


ULONGLONG
EncViewGetFileGeneration(
    _In_ ULONGLONG FileId
    )
/*++

Routine Description:

    Returns the current per-file generation for the multi-B coherence check,
    inserting a fresh entry (generation 1) the first time the file is seen.
    FileId 0 (a context without a parsed identity) has no generation.

--*/
{
    ULONG i;
    ULONG index;
    ULONGLONG generation = 1;
    KIRQL oldIrql;

    if (FileId == 0) {
        return 0;
    }

    index = EncViewGenerationIndex(FileId);

    KeAcquireSpinLock(&g_EncViewGenerationLock, &oldIrql);

    for (i = 0; i < ENC_VIEW_GENERATION_SLOTS; i++) {

        ENC_VIEW_GENERATION_ENTRY *entry =
            &g_EncViewGenerations[(index + i) & (ENC_VIEW_GENERATION_SLOTS - 1u)];

        if (!entry->Used) {
            entry->Used = TRUE;
            entry->FileId = FileId;
            entry->Generation = 1;
            generation = 1;
            break;
        }

        if (entry->FileId == FileId) {
            generation = entry->Generation;
            break;
        }
    }

    KeReleaseSpinLock(&g_EncViewGenerationLock, oldIrql);

    return generation;
}


ULONGLONG
EncViewGetFileLastWriterImage(
    _In_ ULONGLONG FileId
    )
{
    ULONG i;
    ULONG index;
    ULONGLONG imageId = 0;
    KIRQL oldIrql;

    if (FileId == 0) {
        return 0;
    }

    index = EncViewGenerationIndex(FileId);
    KeAcquireSpinLock(&g_EncViewGenerationLock, &oldIrql);

    for (i = 0; i < ENC_VIEW_GENERATION_SLOTS; i++) {
        ENC_VIEW_GENERATION_ENTRY *entry =
            &g_EncViewGenerations[(index + i) & (ENC_VIEW_GENERATION_SLOTS - 1u)];

        if (!entry->Used) {
            break;
        }

        if (entry->FileId == FileId) {
            imageId = entry->LastWriterImageId;
            break;
        }
    }

    KeReleaseSpinLock(&g_EncViewGenerationLock, oldIrql);
    return imageId;
}


ULONGLONG
EncViewBumpFileGenerationForImage(
    _In_ ULONGLONG FileId,
    _In_ ULONGLONG ImageId
    )
/*++

Routine Description:

    Advances the per-file generation after a successful write-back into O
    (data records, header/PlainSize or EOF). Every other B image of the same
    file now observes a stale generation and fails closed.

--*/
{
    ULONG i;
    ULONG index;
    ULONGLONG generation = 1;
    KIRQL oldIrql;

    if (FileId == 0) {
        return 0;
    }

    index = EncViewGenerationIndex(FileId);

    KeAcquireSpinLock(&g_EncViewGenerationLock, &oldIrql);

    for (i = 0; i < ENC_VIEW_GENERATION_SLOTS; i++) {

        ENC_VIEW_GENERATION_ENTRY *entry =
            &g_EncViewGenerations[(index + i) & (ENC_VIEW_GENERATION_SLOTS - 1u)];

        if (!entry->Used) {
            entry->Used = TRUE;
            entry->FileId = FileId;
            entry->Generation = 1;
            entry->LastWriterImageId = ImageId;
            generation = 1;
            break;
        }

        if (entry->FileId == FileId) {
            entry->Generation++;
            entry->LastWriterImageId = ImageId;

            if (entry->Generation == 0) {
                entry->Generation = 2;
            }

            generation = entry->Generation;
            break;
        }
    }

    KeReleaseSpinLock(&g_EncViewGenerationLock, oldIrql);

    return generation;
}


ULONGLONG
EncViewBumpFileGeneration(
    _In_ ULONGLONG FileId
    )
{
    return EncViewBumpFileGenerationForImage(FileId, 0);
}


BOOLEAN
EncViewShadowContextCurrent(
    _Inout_ PENC_STREAM_CONTEXT Context
    )
/*++

Routine Description:

    Multi-B coherence gate: TRUE when Context may still serve its B image.
    An A-image or identity-less context is always current. A shadow context
    without an image identity is the retired stage 1/2 shape and fails closed;
    a multi-B shadow whose observed generation is behind the current one has
    had O rewritten by another B image in between, so it is marked
    WriteBackStale and must fail closed until rebuilt from O.

--*/
{
    ULONGLONG current;

    if (Context == NULL || Context->ViewKind != EncViewKindShadow) {
        return TRUE;
    }

    if (Context->ShadowFileId == 0) {
        return TRUE;
    }

    if (Context->ShadowImageId == 0) {
        Context->WriteBackStale = TRUE;
        return FALSE;
    }

    current = EncViewGetFileGeneration(Context->ShadowFileId);

    if (Context->ViewGeneration != current) {
        ULONGLONG writer = EncViewGetFileLastWriterImage(Context->ShadowFileId);

        //
        // Helper processes of the same application image share the same B
        // file. A write from a sibling context bumps the generation, but it is
        // not another B image: refreshing the observed generation keeps the
        // shared B usable. A different image still fails closed and rebuilds
        // (acceptance step 13's two-image case).
        //
        if (writer != 0 && writer == Context->ShadowImageId) {
            Context->ViewGeneration = current;
            Context->WriteBackStale = FALSE;
            return TRUE;
        }

        Context->WriteBackStale = TRUE;
        return FALSE;
    }

    return TRUE;
}
