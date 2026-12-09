/*++

Module Name:

    CallbackDirectory.c

Abstract:

    IRP_MJ_DIRECTORY_CONTROL translation of per-entry sizes and hiding of the
    the internal __@BFiles directory.

    Part of the Callbacks.c split (2026-11-01): one IRP family or one coherent
    piece of the data path per file. Cross-file helpers are declared in
    CallbacksPrivate.h; the public entry points of the original translation
    unit are unchanged and still declared in Driver.h / Service.h.

Environment:

    Kernel mode (file system minifilter)

--*/

#include "Driver.h"
#include "CallbacksPrivate.h"
#include "Sandbox.h"
//
#define ENC_DIR_MAX_ENTRY_PATH (255 * sizeof(WCHAR))

typedef struct _ENC_DIR_LAYOUT {
    ULONG EndOfFileOffset;
    ULONG AttributesOffset;
    ULONG FileNameLengthOffset;
    ULONG FileNameOffset;
    BOOLEAN HasEndOfFile;
    BOOLEAN HasAttributes;
} ENC_DIR_LAYOUT, *PENC_DIR_LAYOUT;

// Local helpers defined in this file.
//

static
BOOLEAN
EncDirEntryLayout(
    _In_ FILE_INFORMATION_CLASS InfoClass,
    _Out_ PENC_DIR_LAYOUT Layout
    );


//
// Where a queried directory entry keeps its EndOfFile, its attributes, its
// name length and its name, per information class. The FILE_*_DIR_INFORMATION
// family shares one prefix, but every offset is computed by FIELD_OFFSET on
// that class's own structure, so a header change cannot silently move one.
//
// The name *length* gets its own offset rather than being assumed to sit just
// before the name. In FILE_BOTH_/FILE_ID_BOTH_DIR_INFORMATION the two are
// separated by EaSize, ShortNameLength, ShortName[12] and (for the ID classes)
// FileId; reading the length at the name's offset reads the first two
// characters of the name instead. That is what the first VM round of the
// directory translation hit: "hello.enc" reads as 0x0065_0068, blows past the
// 510-byte cap and ends the walk at the first real entry - every listing, no
// error, no trace. (Even in FILE_DIRECTORY/FILE_FULL_DIR_INFORMATION, where
// FileNameLength does immediately precede FileName, the two offsets still
// differ by the length field itself.)
//
// Names-only classes (FileNamesInformation) still expose the name fields so the
// internal-namespace hiding walk can remove entries; they have no size to
// translate.
//

static
BOOLEAN
EncDirEntryLayout(
    _In_ FILE_INFORMATION_CLASS InfoClass,
    _Out_ PENC_DIR_LAYOUT Layout
    )
{
    RtlZeroMemory(Layout, sizeof(*Layout));

    switch (InfoClass) {

    case FileDirectoryInformation:
        Layout->EndOfFileOffset = FIELD_OFFSET(FILE_DIRECTORY_INFORMATION, EndOfFile);
        Layout->AttributesOffset = FIELD_OFFSET(FILE_DIRECTORY_INFORMATION, FileAttributes);
        Layout->FileNameLengthOffset = FIELD_OFFSET(FILE_DIRECTORY_INFORMATION, FileNameLength);
        Layout->FileNameOffset = FIELD_OFFSET(FILE_DIRECTORY_INFORMATION, FileName);
        Layout->HasEndOfFile = TRUE;
        Layout->HasAttributes = TRUE;
        return TRUE;

    case FileFullDirectoryInformation:
        Layout->EndOfFileOffset = FIELD_OFFSET(FILE_FULL_DIR_INFORMATION, EndOfFile);
        Layout->AttributesOffset = FIELD_OFFSET(FILE_FULL_DIR_INFORMATION, FileAttributes);
        Layout->FileNameLengthOffset = FIELD_OFFSET(FILE_FULL_DIR_INFORMATION, FileNameLength);
        Layout->FileNameOffset = FIELD_OFFSET(FILE_FULL_DIR_INFORMATION, FileName);
        Layout->HasEndOfFile = TRUE;
        Layout->HasAttributes = TRUE;
        return TRUE;

    case FileBothDirectoryInformation:
        Layout->EndOfFileOffset = FIELD_OFFSET(FILE_BOTH_DIR_INFORMATION, EndOfFile);
        Layout->AttributesOffset = FIELD_OFFSET(FILE_BOTH_DIR_INFORMATION, FileAttributes);
        Layout->FileNameLengthOffset = FIELD_OFFSET(FILE_BOTH_DIR_INFORMATION, FileNameLength);
        Layout->FileNameOffset = FIELD_OFFSET(FILE_BOTH_DIR_INFORMATION, FileName);
        Layout->HasEndOfFile = TRUE;
        Layout->HasAttributes = TRUE;
        return TRUE;

    case FileIdFullDirectoryInformation:
        Layout->EndOfFileOffset = FIELD_OFFSET(FILE_ID_FULL_DIR_INFORMATION, EndOfFile);
        Layout->AttributesOffset = FIELD_OFFSET(FILE_ID_FULL_DIR_INFORMATION, FileAttributes);
        Layout->FileNameLengthOffset = FIELD_OFFSET(FILE_ID_FULL_DIR_INFORMATION, FileNameLength);
        Layout->FileNameOffset = FIELD_OFFSET(FILE_ID_FULL_DIR_INFORMATION, FileName);
        Layout->HasEndOfFile = TRUE;
        Layout->HasAttributes = TRUE;
        return TRUE;

    case FileIdBothDirectoryInformation:
        Layout->EndOfFileOffset = FIELD_OFFSET(FILE_ID_BOTH_DIR_INFORMATION, EndOfFile);
        Layout->AttributesOffset = FIELD_OFFSET(FILE_ID_BOTH_DIR_INFORMATION, FileAttributes);
        Layout->FileNameLengthOffset = FIELD_OFFSET(FILE_ID_BOTH_DIR_INFORMATION, FileNameLength);
        Layout->FileNameOffset = FIELD_OFFSET(FILE_ID_BOTH_DIR_INFORMATION, FileName);
        Layout->HasEndOfFile = TRUE;
        Layout->HasAttributes = TRUE;
        return TRUE;

    case FileIdExtdDirectoryInformation:
        Layout->EndOfFileOffset = FIELD_OFFSET(FILE_ID_EXTD_DIR_INFORMATION, EndOfFile);
        Layout->AttributesOffset = FIELD_OFFSET(FILE_ID_EXTD_DIR_INFORMATION, FileAttributes);
        Layout->FileNameLengthOffset = FIELD_OFFSET(FILE_ID_EXTD_DIR_INFORMATION, FileNameLength);
        Layout->FileNameOffset = FIELD_OFFSET(FILE_ID_EXTD_DIR_INFORMATION, FileName);
        Layout->HasEndOfFile = TRUE;
        Layout->HasAttributes = TRUE;
        return TRUE;

    //
    // Names-only class: enough information to hide an internal-namespace
    // directory entry, but no EndOfFile/attributes to translate.
    //
    case FileNamesInformation:
        Layout->FileNameLengthOffset = FIELD_OFFSET(FILE_NAMES_INFORMATION, FileNameLength);
        Layout->FileNameOffset = FIELD_OFFSET(FILE_NAMES_INFORMATION, FileName);
        return TRUE;

    default:
        return FALSE;
    }
}


FLT_PREOP_CALLBACK_STATUS
EncPreDirectoryControl(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
    )
/*++

Routine Description:

    Synchronizes the directory queries whose reply EncPostDirectoryControl
    rewrites, so that the post-op is allowed to touch that reply.

    A post-operation callback is documented to run "in an arbitrary thread
    context" (PFLT_POST_OPERATION_CALLBACK), while the reply buffer the file
    system just filled - DirectoryControl.QueryDirectory.DirectoryBuffer - is
    a user-mode address of whoever asked and, per "FLT_PARAMETERS for
    IRP_MJ_DIRECTORY_CONTROL", "is valid when it is a user mode address being
    accessed within the context of the calling process". The same page
    suggests going through the MDL - but the VM showed (2026-10-13, the
    breadcrumb build) that every user-mode query arrives with
    QueryDirectory.MdlAddress == NULL, which the docs allow ("can be NULL if
    a buffer is provided in DirectoryBuffer"), so there is nothing to go
    through.

    Returning FLT_PREOP_SYNCHRONIZE supplies the missing guarantee: "the
    corresponding post-operation callback ... is guaranteed to be called at
    IRQL <= APC_LEVEL, in the same thread context as the pre-operation
    callback" - and for a directory query the pre-op runs in the enumerating
    thread, which is exactly the context the user-mode buffer is valid in.

    Notify-change operations cannot be synchronized (documented) and the
    post-op has nothing to rewrite for them, so they pass through without a
    callback. A query that somehow arrives above APC_LEVEL cannot be
    synchronized either and passes through untranslated, same as before.

--*/
{
    UNREFERENCED_PARAMETER(CompletionContext);

    if ((Data->Iopb->MinorFunction == IRP_MN_NOTIFY_CHANGE_DIRECTORY ||
         Data->Iopb->MinorFunction == IRP_MN_NOTIFY_CHANGE_DIRECTORY_EX) &&
        EncSandboxNotifyPrepare(Data, FltObjects)) {
        return FLT_PREOP_PENDING;
    }

    if ((Data->Iopb->MinorFunction == IRP_MN_NOTIFY_CHANGE_DIRECTORY ||
         Data->Iopb->MinorFunction == IRP_MN_NOTIFY_CHANGE_DIRECTORY_EX) &&
        EncSandboxQueryDirectory(Data, FltObjects)) {
        return FLT_PREOP_COMPLETE;
    }
    if (Data->Iopb->MinorFunction == IRP_MN_QUERY_DIRECTORY &&
        KeGetCurrentIrql() <= APC_LEVEL) {
        if (EncSandboxQueryDirectory(Data, FltObjects)) {
            return FLT_PREOP_COMPLETE;
        }
        return FLT_PREOP_SYNCHRONIZE;
    }

    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}


//
// EncPostDirectoryControl's stages, extracted so the post-op orchestrator stays
// readable (2026-11-02 function split). Behaviour, trace strings and the
// never-fail-the-operation rule are unchanged.
//

typedef enum _ENC_DIR_ENTRY_REMOVAL {
    EncDirEntryNotInternal = 0,
    EncDirEntryRemoved,       // entry shifted away; walk continues at same spot
    EncDirEntryRemovedLast    // last entry removed; walk stops
} ENC_DIR_ENTRY_REMOVAL;


static
BOOLEAN
EncDirPostQueryProceed(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ FLT_POST_OPERATION_FLAGS Flags,
    _Out_ PENC_DIR_LAYOUT Layout,
    _Out_ PCSTR *BufferKind,
    _Out_ PUCHAR *Entry,
    _Out_ PULONG Length,
    _Out_ PBOOLEAN Trusted
    )
/*++

Routine Description:

    The "should this post-op run at all" half: draining, minor/status/layout,
    IRQL, requestor and reply-buffer resolution. Returns FALSE when the reply
    must be left exactly as the file system produced it.

--*/
{
    PUCHAR entry;
    ULONG length;

    if (FlagOn(Flags, FLTFL_POST_OPERATION_DRAINING)) {
        return FALSE;
    }

    //
    // TRACE-level breadcrumb: one line per query, so "the translation never
    // ran" and "the translation ran and had nothing to do" are distinguishable
    // from the log alone.
    //
    if (Data->Iopb->MinorFunction == IRP_MN_QUERY_DIRECTORY &&
        KeGetCurrentIrql() == PASSIVE_LEVEL) {
        ENC_DBG_LVL(DPFLTR_TRACE_LEVEL,
                    "dir: query status=0x%08X info=%I64u class=%u\n",
                    Data->IoStatus.Status,
                    (ULONGLONG)Data->IoStatus.Information,
                    (ULONG)Data->Iopb->Parameters.DirectoryControl.QueryDirectory.FileInformationClass);
    }

    //
    // Only a query that produced entries has anything to translate.
    // STATUS_BUFFER_OVERFLOW is a *successful* partial walk of a short
    // buffer - the entries it did return are real.
    //
    if (Data->Iopb->MinorFunction != IRP_MN_QUERY_DIRECTORY ||
        (!NT_SUCCESS(Data->IoStatus.Status) &&
         Data->IoStatus.Status != STATUS_BUFFER_OVERFLOW)) {
        return FALSE;
    }

    if (!EncDirEntryLayout(
            Data->Iopb->Parameters.DirectoryControl.QueryDirectory.FileInformationClass,
            Layout)) {
        return FALSE;
    }

    //
    // Answering an unknown entry means opening and reading a file - that is
    // PASSIVE_LEVEL work. A synchronized query completes at APC_LEVEL when it
    // had to be marshaled back to the enumerating thread (a pended
    // completion); logging the case keeps it distinguishable from "the walk
    // translated nothing".
    //
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        ENC_DBG_LVL(DPFLTR_TRACE_LEVEL,
                    "dir: query completed at IRQL %u, entries left physical\n",
                    KeGetCurrentIrql());
        return FALSE;
    }

    //
 // Multi-image: only an application's listing is rewritten,
    // and only a trusted process's - a non-controlled process gets the A view,
    // i.e. the physical sizes of the original files. The private image
    // directories are removed from every user-mode listing below, trusted or
    // not.
    //
    if (Data->RequestorMode != UserMode) {
        return FALSE;
    }

    *Trusted = EncPolicyIsCallerTrusted();

    //
    // Resolve the reply buffer. The MDL is preferred whenever the file system
    // left one attached; the VM showed it never is, so the DirectoryBuffer
    // path is the normal one and is safe because the pre-op synchronized the
    // query (same thread context, see the orchestrator's comment).
    //
    if (Data->Iopb->Parameters.DirectoryControl.QueryDirectory.MdlAddress != NULL) {

        *BufferKind = "MDL";

        entry = MmGetSystemAddressForMdlSafe(
                    Data->Iopb->Parameters.DirectoryControl.QueryDirectory.MdlAddress,
                    NormalPagePriority);

    } else {

        *BufferKind = "DirectoryBuffer";

        entry = Data->Iopb->Parameters.DirectoryControl.QueryDirectory.DirectoryBuffer;
    }

    if (entry == NULL) {
        return FALSE;
    }

    //
    // IoStatus.Information is how many bytes the file system actually
    // produced; the Length parameter is only the caller's buffer capacity.
    //
    length = (ULONG)Data->IoStatus.Information;

    if (length > Data->Iopb->Parameters.DirectoryControl.QueryDirectory.Length) {
        length = Data->Iopb->Parameters.DirectoryControl.QueryDirectory.Length;
    }

    *Entry = entry;
    *Length = length;

    return TRUE;
}


static
BOOLEAN
EncDirResolveListingInfo(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Out_ PFLT_FILE_NAME_INFORMATION *DirInfo,
    _Out_ PBOOLEAN AtBoxRoot,
    _Out_ PUCHAR *PathBuffer
    )
/*++

Routine Description:

    The directory's own normalized path (the other half of every probe path),
    whether this listing is of a policy root, and the scratch buffer for
    building "<dir>\<entry>".

--*/
{
    NTSTATUS status;
    PFLT_FILE_NAME_INFORMATION dirInfo = NULL;
    UNICODE_STRING root;
    UNICODE_STRING relative;

    status = FltGetFileNameInformationUnsafe(FltObjects->FileObject,
                                             FltObjects->Instance,
                                             FLT_FILE_NAME_NORMALIZED |
                                                 FLT_FILE_NAME_QUERY_DEFAULT,
                                             &dirInfo);

    if (!NT_SUCCESS(status)) {
        return FALSE;
    }

    *AtBoxRoot = FALSE;

    //
    // The private image directories live directly under each policy root, so
    // only a listing of a root itself can contain them. EncPolicyFindRoot's
    // zero-length relative part is exactly "this path is the root".
    //
    if (EncPolicyFindRoot(&dirInfo->Name, &root, &relative)) {
        *AtBoxRoot = (relative.Length == 0);
    }

    *PathBuffer = FltAllocatePoolAlignedWithTag(FltObjects->Instance,
                                               NonPagedPoolNx,
                                               dirInfo->Name.Length +
                                                   sizeof(WCHAR) +
                                                   ENC_DIR_MAX_ENTRY_PATH,
                                               ENC_POOL_TAG);

    if (*PathBuffer == NULL) {
        ENC_RELEASE_NAME_INFO(dirInfo);
        return FALSE;
    }

    *DirInfo = dirInfo;

    return TRUE;
}


static
ENC_DIR_ENTRY_REMOVAL
EncDirTryRemoveInternalEntry(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ BOOLEAN AtBoxRoot,
    _In_ const ENC_DIR_LAYOUT *Layout,
    _In_ PUCHAR Entry,
    _In_ ULONG Next,
    _In_ PWCHAR FileName,
    _In_ ULONG FileNameLength,
    _In_ ULONG Attributes,
    _In_ BOOLEAN IsDot,
    _Inout_ PULONG Length,
    _Inout_ PUCHAR *PreviousEntry
    )
/*++

Routine Description:

    Multi-image: an internal image directory in a root listing is not part of
    the application's namespace, so it is removed from the reply by shifting
    the following bytes over it. Updates IoStatus.Information and the caller's
    remaining length; reports whether the walk must continue at the same spot
    or stop (last entry).

--*/
{
    if (!AtBoxRoot ||
        IsDot ||
        (Layout->HasAttributes &&
         !FlagOn(Attributes, FILE_ATTRIBUTE_DIRECTORY)) ||
        !EncIsInternalImageDirName(FileName, FileNameLength)) {
        return EncDirEntryNotInternal;
    }

    //
    // A zero NextEntryOffset means this is the last entry in the reply: there
    // is nothing to shift over it, so the previous entry (if any) has to
    // become the last one instead.
    //
    if (Next == 0 || Next >= *Length) {

        Data->IoStatus.Information -= *Length;
        *Length = 0;

        if (*PreviousEntry != NULL) {
            *(PULONG)*PreviousEntry = 0;
        }

        return EncDirEntryRemovedLast;
    }

    Data->IoStatus.Information -= Next;
    *Length -= Next;
    RtlMoveMemory(Entry, Entry + Next, *Length);

    return EncDirEntryRemoved;
}


static
VOID
EncDirTranslateEntrySize(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PFLT_FILE_NAME_INFORMATION DirInfo,
    _In_ PUCHAR PathBuffer,
    _In_ const ENC_DIR_LAYOUT *Layout,
    _In_ PUCHAR Entry,
    _In_ PWCHAR FileName,
    _In_ ULONG FileNameLength,
    _In_ ULONG Attributes,
    _In_ BOOLEAN IsDot,
    _In_ BOOLEAN Trusted,
    _Inout_ PULONG ProbesLeft,
    _Inout_ PULONG EntriesSeen,
    _Inout_ PULONG EntriesTranslated
    )
/*++

Routine Description:

    Multi-image: a trusted lister sees the plaintext size of the B view, i.e.
    the file's PlainSize. Only entries the box serves a plaintext view for are
    probed or translated; outside the box, and with no policy at all, an
 encrypted file keeps the physical size. The per-entry verdict
    comes from Header.c's verdict cache; only the remaining probe budget may
    issue fresh header reads.

--*/
{
    NTSTATUS status;
    UNICODE_STRING entryPath;
    BOOLEAN known;
    BOOLEAN encrypted = FALSE;
    ULONG plainSize = 0;

    if (!Trusted ||
        !Layout->HasEndOfFile ||
        IsDot ||
        FlagOn(Attributes, FILE_ATTRIBUTE_DIRECTORY) ||
        DirInfo->Name.Length + sizeof(WCHAR) + FileNameLength > 0xFFFF) {
        return;
    }

    (*EntriesSeen)++;

    //
    // "<directory>\<entry>"
    //
    entryPath.Buffer = (PWCH)PathBuffer;
    entryPath.Length = (USHORT)(DirInfo->Name.Length +
                                sizeof(WCHAR) +
                                FileNameLength);
    entryPath.MaximumLength = entryPath.Length;

    RtlCopyMemory(PathBuffer,
                  DirInfo->Name.Buffer,
                  DirInfo->Name.Length);
    *(PWCHAR)(PathBuffer + DirInfo->Name.Length) = L'\\';
    RtlCopyMemory(PathBuffer + DirInfo->Name.Length + sizeof(WCHAR),
                  FileName,
                  FileNameLength);

    if (Trusted &&
        EncPolicyIsActive() &&
        EncPolicyPathIsInBox(&entryPath)) {

        known = EncDirCacheLookup(&entryPath, &encrypted, &plainSize);

        if (!known && *ProbesLeft > 0) {
            (*ProbesLeft)--;

            status = EncProbeFileByPath(FltObjects,
                                        &entryPath,
                                        &plainSize,
                                        &encrypted);

            if (NT_SUCCESS(status)) {
                EncDirCacheStore(&entryPath, plainSize, encrypted);
                known = TRUE;
            } else {
                ENC_DBG_LVL(DPFLTR_TRACE_LEVEL,
                            "dir: header probe failed 0x%08X, entry left physical\n",
                            status);
            }
        }

        if (known && encrypted) {
            ((PLARGE_INTEGER)(Entry + Layout->EndOfFileOffset))->QuadPart =
                (LONGLONG)plainSize;
            (*EntriesTranslated)++;
        }
    }
}


static
VOID
EncDirWalkReply(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ const ENC_DIR_LAYOUT *Layout,
    _In_ PUCHAR Entry,
    _In_ ULONG Length,
    _In_ PFLT_FILE_NAME_INFORMATION DirInfo,
    _In_ PUCHAR PathBuffer,
    _In_ BOOLEAN Trusted,
    _In_ BOOLEAN AtBoxRoot,
    _Out_ PULONG EntriesSeen,
    _Out_ PULONG EntriesTranslated,
    _Out_ PBOOLEAN RemovedInternal
    )
/*++

Routine Description:

    Walks the reply entries once: hide internal image directories, translate
    trusted entries' EndOfFile to PlainSize, and never fail the operation (a
    buffer fault just stops the walk; whatever was translated stays).

--*/
{
    ENC_DIR_ENTRY_REMOVAL removal;
    PUCHAR previousEntry = NULL;
    PUCHAR entry = Entry;
    ULONG length = Length;
    ULONG probesLeft = ENC_DIR_PROBE_BUDGET;
    ULONG entriesSeen = 0;
    ULONG entriesTranslated = 0;

    *RemovedInternal = FALSE;

    try {
        while (length > 0) {
            ULONG next;
            ULONG attributes;
            PWCHAR fileName;
            ULONG fileNameLength;
            BOOLEAN isDot;

            //
            // The fixed part - everything through FileNameLength, the last
            // fixed field in the family - has to fit before any of it can be
            // trusted.
            //
            if (length < Layout->FileNameLengthOffset + sizeof(ULONG)) {
                break;
            }

            //
            // The entry size is read first: removing an internal-namespace
            // entry shifts the following bytes over it, which needs the size
            // before the entry body is touched.
            //
            next = *(PULONG)entry;

            fileNameLength = *(PULONG)(entry + Layout->FileNameLengthOffset);
            fileName = (PWCHAR)(entry + Layout->FileNameOffset);

            if (fileNameLength == 0 ||
                fileNameLength > ENC_DIR_MAX_ENTRY_PATH ||
                Layout->FileNameOffset + fileNameLength > length ||
                next > length) {
                break;
            }

            attributes = Layout->HasAttributes
                             ? *(PULONG)(entry + Layout->AttributesOffset)
                             : 0;

            isDot = (fileNameLength == sizeof(WCHAR) && fileName[0] == L'.') ||
                    (fileNameLength == sizeof(WCHAR) * 2 &&
                     fileName[0] == L'.' && fileName[1] == L'.');

            removal = EncDirTryRemoveInternalEntry(Data,
                                                   AtBoxRoot,
                                                   Layout,
                                                   entry,
                                                   next,
                                                   fileName,
                                                   fileNameLength,
                                                   attributes,
                                                   isDot,
                                                   &length,
                                                   &previousEntry);

            if (removal != EncDirEntryNotInternal) {
                *RemovedInternal = TRUE;

                if (removal == EncDirEntryRemovedLast) {
                    break;
                }

                //
                // The same position now holds the following entry.
                //
                continue;
            }

            EncDirTranslateEntrySize(FltObjects,
                                     DirInfo,
                                     PathBuffer,
                                     Layout,
                                     entry,
                                     fileName,
                                     fileNameLength,
                                     attributes,
                                     isDot,
                                     Trusted,
                                     &probesLeft,
                                     &entriesSeen,
                                     &entriesTranslated);

            if (next == 0 || next >= length) {
                break;
            }

            previousEntry = entry;

            entry += next;
            length -= next;
        }

    } except (EXCEPTION_EXECUTE_HANDLER) {
        //
        // The buffer faulted mid-walk. Whatever was translated so far stays;
        // the operation's status is not touched.
        //
        ENC_DBG_LVL(DPFLTR_TRACE_LEVEL,
                    "dir: buffer faulted during translation\n");
    }

    *EntriesSeen = entriesSeen;
    *EntriesTranslated = entriesTranslated;
}


FLT_POSTOP_CALLBACK_STATUS
EncPostDirectoryControl(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID CompletionContext,
    _In_ FLT_POST_OPERATION_FLAGS Flags
    )
/*++

Routine Description:

    Rewrites the EndOfFile of every encrypted file's entry in a completed
 directory query to PlainSize - the size source Explorer, the
    copy engine and most enumeration consumers actually read. Without it an
    application sees the physical, padded length for every encrypted file.

    The per-entry verdict comes from Header.c's verdict cache: answering one
    entry means opening and reading that file's header, so answers are
    remembered and only ENC_DIR_PROBE_BUDGET fresh probes are allowed per
    listing - a first look at a big directory stays fast, later listings
    converge. An entry with no verdict keeps its physical size, which is the
    same number the application saw before this callback existed.

    A post-operation callback must never fail the operation: draining, a
    failed query, the wrong IRQL for probing, or a buffer that cannot be
    walked all leave the reply exactly as the file system produced it.

--*/
{
    PFLT_FILE_NAME_INFORMATION dirInfo = NULL;
    PUCHAR pathBuffer = NULL;
    PUCHAR entry = NULL;
    PCSTR bufferKind = NULL;
    ULONG length = 0;
    ENC_DIR_LAYOUT layout;
    BOOLEAN trusted = FALSE;
    BOOLEAN atBoxRoot = FALSE;
    BOOLEAN removedInternal = FALSE;
    ULONG entriesSeen = 0;
    ULONG entriesTranslated = 0;

    UNREFERENCED_PARAMETER(CompletionContext);

    if (!EncDirPostQueryProceed(Data,
                               Flags,
                               &layout,
                               &bufferKind,
                               &entry,
                               &length,
                               &trusted)) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    if (!EncDirResolveListingInfo(FltObjects, &dirInfo, &atBoxRoot, &pathBuffer)) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    EncDirWalkReply(Data,
                    FltObjects,
                    &layout,
                    entry,
                    length,
                    dirInfo,
                    pathBuffer,
                    trusted,
                    atBoxRoot,
                    &entriesSeen,
                    &entriesTranslated,
                    &removedInternal);

    //
    // Stage 4.2b: if hiding every internal-namespace entry emptied this reply,
    // a success status would tell the caller the directory ended here. The
    // request may have real entries after the hidden ones, so report a partial
    // (overflow) reply and let the caller retry with a larger buffer; the next
    // query that has nothing left returns STATUS_NO_MORE_FILES normally.
    //
    if (removedInternal &&
        Data->IoStatus.Information == 0 &&
        Data->IoStatus.Status == STATUS_SUCCESS) {

        Data->IoStatus.Status = STATUS_BUFFER_OVERFLOW;

        ENC_DBG_LVL(DPFLTR_TRACE_LEVEL,
                    "dir: hidden-only chunk -> STATUS_BUFFER_OVERFLOW\n");
    }

    FltFreePoolAlignedWithTag(FltObjects->Instance, pathBuffer, ENC_POOL_TAG);
    ENC_RELEASE_NAME_INFO(dirInfo);

    ENC_DBG_LVL(DPFLTR_TRACE_LEVEL,
                "dir: walked %u file entries, translated %u (buffer: %s)\n",
                entriesSeen, entriesTranslated, bufferKind);

    return FLT_POSTOP_FINISHED_PROCESSING;
}
