/*++

Module Name:

    Context.c

Abstract:

    Allocation, attachment and destruction of the encrypted-file stream
 context.

Environment:

    Kernel mode (file system minifilter)

--*/

#include "Driver.h"
#include "CallbacksPrivate.h"
#include "Sandbox.h"
#include "View.h"

static LIST_ENTRY g_EncContextRegistry;
static KSPIN_LOCK g_EncContextRegistryLock;
static BOOLEAN g_EncContextRegistryReady = FALSE;


VOID
EncContextRegistryInitialize(
    VOID
    )
{
    InitializeListHead(&g_EncContextRegistry);
    KeInitializeSpinLock(&g_EncContextRegistryLock);
    g_EncContextRegistryReady = TRUE;
}


VOID
EncContextRegistryUninitialize(
    VOID
    )
{
    g_EncContextRegistryReady = FALSE;
}


static
VOID
EncContextRegistryInsert(
    _In_ PENC_STREAM_CONTEXT Context
    )
{
    KIRQL oldIrql;

    if (!g_EncContextRegistryReady) {
        return;
    }

    KeAcquireSpinLock(&g_EncContextRegistryLock, &oldIrql);

    if (!Context->RegistryLinked) {
        InsertTailList(&g_EncContextRegistry, &Context->RegistryLink);
        Context->RegistryLinked = TRUE;
    }

    KeReleaseSpinLock(&g_EncContextRegistryLock, oldIrql);
}


static
VOID
EncContextRegistryRemove(
    _In_ PENC_STREAM_CONTEXT Context
    )
{
    KIRQL oldIrql;

    if (!g_EncContextRegistryReady || !Context->RegistryLinked) {
        return;
    }

    KeAcquireSpinLock(&g_EncContextRegistryLock, &oldIrql);

    if (Context->RegistryLinked) {
        RemoveEntryList(&Context->RegistryLink);
        Context->RegistryLinked = FALSE;
        InitializeListHead(&Context->RegistryLink);
    }

    KeReleaseSpinLock(&g_EncContextRegistryLock, oldIrql);
}


static
NTSTATUS
EncContextBuildTargetPath(
    _In_ PCUNICODE_STRING Root,
    _In_ PCUNICODE_STRING Relative,
    _Out_ PUNICODE_STRING Target
    )
{
    USHORT rootChars;
    USHORT relativeChars;
    USHORT separator;
    SIZE_T bytes;
    PWCH buffer;
    PCWCH relativeBuffer;
    BOOLEAN rootHasSeparator;

    RtlZeroMemory(Target, sizeof(*Target));

    if (Root == NULL || Relative == NULL || Root->Buffer == NULL ||
        Root->Length == 0) {
        return STATUS_INVALID_PARAMETER;
    }

    rootChars = Root->Length / sizeof(WCHAR);
    relativeChars = Relative->Length / sizeof(WCHAR);
    relativeBuffer = Relative->Buffer;

    //
    // Policy roots normally have no trailing backslash, but work-tree callers
    // can pass one; relative paths can also arrive with a leading separator.
    // Normalize both here instead of producing "...\testbox\\save.bin".
    //
    while (relativeChars > 0 && *relativeBuffer == L'\\') {
        relativeBuffer++;
        relativeChars--;
    }

    rootHasSeparator = (rootChars > 0 &&
                        Root->Buffer[rootChars - 1] == L'\\');
    separator = (rootHasSeparator || relativeChars == 0) ? 0 : 1;

    bytes = ((SIZE_T)rootChars + separator + relativeChars + 1) *
            sizeof(WCHAR);

    buffer = ExAllocatePool2(POOL_FLAG_NON_PAGED, bytes, ENC_POOL_TAG);

    if (buffer == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    RtlCopyMemory(buffer, Root->Buffer, Root->Length);

    if (separator != 0) {
        buffer[rootChars] = L'\\';
    }

    if (relativeChars != 0) {
        RtlCopyMemory(buffer + rootChars + separator,
                      relativeBuffer,
                      (SIZE_T)relativeChars * sizeof(WCHAR));
    }

    Target->Buffer = buffer;
    Target->Length = (USHORT)((rootChars + separator + relativeChars) *
                              sizeof(WCHAR));
    Target->MaximumLength = (USHORT)bytes;
    buffer[Target->Length / sizeof(WCHAR)] = L'\0';
    return STATUS_SUCCESS;
}


NTSTATUS
EncContextRemapRenameOver(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING NewRoot,
    _In_ PCUNICODE_STRING NewRelative,
    _In_ ULONGLONG ReplacedFileId,
    _In_ ULONGLONG NewFileId
    )
{
    PENC_STREAM_CONTEXT references[16];
    ULONG referenceCount = 0;
    ULONG remapped = 0;
    ULONG i;
    KIRQL oldIrql;
    NTSTATUS status = STATUS_NOT_FOUND;
    UNICODE_STRING target;

    if (!g_EncContextRegistryReady || ReplacedFileId == 0 || NewFileId == 0) {
        return STATUS_INVALID_PARAMETER;
    }

    status = EncContextBuildTargetPath(NewRoot, NewRelative, &target);

    if (!NT_SUCCESS(status)) {
        return status;
    }

    KeAcquireSpinLock(&g_EncContextRegistryLock, &oldIrql);

    for (PLIST_ENTRY link = g_EncContextRegistry.Flink;
         link != &g_EncContextRegistry && referenceCount < RTL_NUMBER_OF(references);
         link = link->Flink) {

        PENC_STREAM_CONTEXT context =
            CONTAINING_RECORD(link, ENC_STREAM_CONTEXT, RegistryLink);

        if (!context->RegistryLinked ||
            context->ViewKind != EncViewKindShadow ||
            context->ShadowFileId != ReplacedFileId ||
            context->ShadowImageId == 0) {
            continue;
        }

        FltReferenceContext(context);
        references[referenceCount++] = context;
    }

    KeReleaseSpinLock(&g_EncContextRegistryLock, oldIrql);

    for (i = 0; i < referenceCount; i++) {

        PENC_STREAM_CONTEXT context = references[i];
        UNICODE_STRING newShadow;
        PENC_PATH_REVISION batch = NULL;
        PENC_PATH_REVISION revision = NULL;
        ULONGLONG imageId = context->ShadowImageId;
        HANDLE shadowHandle = NULL;
        PFILE_OBJECT shadowFileObject = NULL;

        RtlZeroMemory(&newShadow, sizeof(newShadow));

        status = EncViewEnsureShadow(Instance,
                                     &target,
                                     imageId,
                                     &newShadow);

        if (NT_SUCCESS(status)) {
            //
            // Reload the new shadow's header before the handle is allowed to
            // continue. The new O can have a different DEK and PlainSize than
            // the replaced target; keeping the old cached values would make the
            // first write use the wrong key/physical span.
            //
            status = EncFileOpenPath(Instance,
                                     &newShadow,
                                     FILE_READ_DATA | FILE_READ_ATTRIBUTES |
                                         SYNCHRONIZE,
                                     FILE_OPEN,
                                     FILE_NON_DIRECTORY_FILE,
                                     IO_IGNORE_SHARE_ACCESS_CHECK,
                                     FILE_ATTRIBUTE_NORMAL,
                                     &shadowHandle,
                                     &shadowFileObject);

            if (NT_SUCCESS(status)) {
                status = EncViewRefreshContextFromShadowEx(Instance,
                                                           shadowFileObject,
                                                           context,
                                                           TRUE);
                EncFileCloseHandle(&shadowFileObject, &shadowHandle);
            }
        }

        if (NT_SUCCESS(status)) {
            status = EncContextPrepareRename(context,
                                             &target,
                                             &newShadow,
                                             &batch,
                                             &revision);
        }

        if (NT_SUCCESS(status)) {
            context->ShadowFileId = NewFileId;
            context->ShadowImageId = imageId;
            context->ViewGeneration = EncViewGetFileGeneration(NewFileId);
            context->WriteBackStale = FALSE;
            context->DeferredWriteStatus = 0;
            EncContextFinishRenames(&batch, TRUE);
            remapped++;
        } else {
            ENC_TRACE_ERROR("context:rename-over-remap", status);
            EncContextFinishRenames(&batch, FALSE);
        }

        EncViewFreePath(&newShadow);
        FltReleaseContext(context);
    }

    ExFreePoolWithTag(target.Buffer, ENC_POOL_TAG);

    if (referenceCount == 0) {
        return STATUS_NOT_FOUND;
    }

    //
    // If any matching context could not be remapped, report the failure so the
    // caller keeps the old shadow instead of unlinking the only B copy.
    //
    if (remapped != referenceCount) {
        return NT_SUCCESS(status) ? STATUS_UNSUCCESSFUL : status;
    }

    return STATUS_SUCCESS;
}

static PENC_PATH_REVISION
EncContextPathRevision(_In_ PENC_STREAM_CONTEXT Context)
{
    return (PENC_PATH_REVISION)InterlockedCompareExchangePointer((PVOID volatile *)&Context->PathRevision,
                                              NULL, NULL);
}

PCUNICODE_STRING EncContextOriginalPath(_In_ PENC_STREAM_CONTEXT Context)
{
    PENC_PATH_REVISION revision = EncContextPathRevision(Context);
    if (revision == NULL) return &Context->OriginalPath;
    return revision->State == 2 ? &revision->NewOriginal : &revision->OldOriginal;
}

PCUNICODE_STRING EncContextShadowPath(_In_ PENC_STREAM_CONTEXT Context)
{
    PENC_PATH_REVISION revision = EncContextPathRevision(Context);
    LONG state;
    if (revision == NULL) return &Context->ShadowPath;
    state = revision->State;
    return state == 1 || state == 2 ? &revision->NewShadow : &revision->OldShadow;
}

PCUNICODE_STRING EncContextPendingOriginalPath(_In_ PENC_STREAM_CONTEXT Context)
{
    PENC_PATH_REVISION revision = EncContextPathRevision(Context);
    if (revision == NULL || revision->State > 1) return NULL;
    return &revision->NewOriginal;
}

NTSTATUS EncContextPrepareRename(
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_ PCUNICODE_STRING NewOriginal,
    _In_ PCUNICODE_STRING NewShadow,
    _Inout_ PENC_PATH_REVISION *Batch,
    _Out_ PENC_PATH_REVISION *Revision)
{
    PENC_PATH_REVISION revision;
    PENC_PATH_REVISION previous = EncContextPathRevision(Context);
    SIZE_T bytes = sizeof(*revision) + NewOriginal->Length + NewShadow->Length + 2 * sizeof(WCHAR);
    PWCH buffer;

    *Revision = NULL;
    if (NewOriginal->Length > MAXUSHORT - sizeof(WCHAR) ||
        NewShadow->Length > MAXUSHORT - sizeof(WCHAR) ||
        NewOriginal->Length == 0 || NewShadow->Length == 0) {
        return STATUS_INVALID_PARAMETER;
    }
    if (previous != NULL && previous->State < 2) return STATUS_SHARING_VIOLATION;
    // Bound retained name memory even for a long-lived handle renamed repeatedly.
    if (InterlockedIncrement(&Context->PathRevisionCount) > 128) {
        InterlockedDecrement(&Context->PathRevisionCount);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    revision = (PENC_PATH_REVISION)ExAllocatePool2(POOL_FLAG_NON_PAGED, bytes, ENC_POOL_TAG);
    if (revision == NULL) {
        InterlockedDecrement(&Context->PathRevisionCount);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    revision->Previous = previous;
    revision->Context = Context;
    revision->OldOriginal = *EncContextOriginalPath(Context);
    revision->OldShadow = *EncContextShadowPath(Context);
    buffer = (PWCH)(revision + 1);
    revision->NewOriginal.Buffer = buffer;
    revision->NewOriginal.Length = NewOriginal->Length;
    revision->NewOriginal.MaximumLength = NewOriginal->Length + sizeof(WCHAR);
    RtlCopyMemory(buffer, NewOriginal->Buffer, NewOriginal->Length);
    buffer += NewOriginal->Length / sizeof(WCHAR) + 1;
    revision->NewShadow.Buffer = buffer;
    revision->NewShadow.Length = NewShadow->Length;
    revision->NewShadow.MaximumLength = NewShadow->Length + sizeof(WCHAR);
    RtlCopyMemory(buffer, NewShadow->Buffer, NewShadow->Length);
    FltReferenceContext(Context);
    if (InterlockedCompareExchangePointer((PVOID volatile *)&Context->PathRevision,
                                          revision, previous) != previous) {
        FltReleaseContext(Context);
        ExFreePoolWithTag(revision, ENC_POOL_TAG);
        InterlockedDecrement(&Context->PathRevisionCount);
        return STATUS_SHARING_VIOLATION;
    }
    revision->NextBatch = *Batch;
    *Batch = revision;
    *Revision = revision;
    return STATUS_SUCCESS;
}

VOID EncContextFinishRenames(_Inout_ PENC_PATH_REVISION *Batch, _In_ BOOLEAN Commit)
{
    PENC_PATH_REVISION revision = *Batch;
    *Batch = NULL;
    while (revision != NULL) {
        PENC_PATH_REVISION next = revision->NextBatch;
        PENC_STREAM_CONTEXT context = revision->Context;
        // Do not clear WriteBackStale or change generation: renaming is not
        // evidence that a failed write was repaired or another B is current.
        InterlockedExchange(&revision->State, Commit ? 2 : 3);
        TraceLoggingWrite(g_hEncVaultTraceProvider, "EncContextRename",
            TraceLoggingLevel(TRACE_LEVEL_INFORMATION),
            TraceLoggingPointer(context, "Context"),
            TraceLoggingUInt64(context->ShadowFileId, "FileId"),
            TraceLoggingBoolean(Commit, "Commit"),
            TraceLoggingCountedWideString(revision->NewOriginal.Buffer,
                revision->NewOriginal.Length / sizeof(WCHAR), "NewOriginalPath"));
        FltReleaseContext(context);
        revision = next;
    }
}

//
// Prototypes
//

static VOID
EncCleanupContext(
    _In_ PFLT_CONTEXT Context,
    _In_ FLT_CONTEXT_TYPE ContextType
    );

//
// Context registration handed to FltRegisterFilter. Size is fixed, the pool
// tag keeps the allocations greppable in poolmon, and the cleanup callback is
// the only place the key is wiped.
//
CONST FLT_CONTEXT_REGISTRATION EncContextRegistration[] = {

    { FLT_STREAM_CONTEXT,
      0,                            // Flags
      EncCleanupContext,            // ContextCleanupCallback
      sizeof(ENC_STREAM_CONTEXT),   // Size
      ENC_POOL_TAG,                 // PoolTag
      NULL,                         // ContextAllocateCallback - FltMgr allocates
      NULL,                         // ContextFreeCallback
      NULL },                       // Reserved1

    { FLT_STREAMHANDLE_CONTEXT,
      0,
      EncSandboxCleanupHandleContext,
      sizeof(ENC_SANDBOX_HANDLE_CONTEXT),
      ENC_POOL_TAG,
      NULL,
      NULL,
      NULL },

    { FLT_CONTEXT_END }
};

static VOID
EncCleanupContext(
    _In_ PFLT_CONTEXT Context,
    _In_ FLT_CONTEXT_TYPE ContextType
    )
/*++

Routine Description:

    Called by the filter manager immediately before it frees the context -
    that is, when the last reference is gone and the last handle on the stream
    has been closed.

    Two things this routine must *not* do:

      * It must not free the context memory. FltAllocateContext took it from a
        filter-manager lookaside list; the filter manager releases it. The
 original design's sample calls ExFreePoolWithTag here, which would be a
        double free.
      * It must not assume one call per file object. The context belongs to the
        stream, so a stream opened by several handles lives until the last of
        them is torn down - which is also why the DEK cannot simply be wiped in
        the per-handle IRP_MJ_CLEANUP callback (phase 3 revisits this).

Arguments:

    Context - the driver's portion of the context.

    ContextType - always FLT_STREAM_CONTEXT for this registration.

Return Value:

    VOID.

--*/
{
    PENC_STREAM_CONTEXT context = (PENC_STREAM_CONTEXT)Context;
    PENC_PATH_REVISION revision = context->PathRevision;

    UNREFERENCED_PARAMETER(ContextType);

    EncContextRegistryRemove(context);

    while (revision != NULL) {
        PENC_PATH_REVISION previous = revision->Previous;
        ExFreePoolWithTag(revision, ENC_POOL_TAG);
        revision = previous;
    }

    //
    // No file-handle work here: the data-file handle is short-lived, opened
    // and closed around each single ciphertext operation (EncOpenDataFile /
    // EncCloseDataFile), never held by the context.
    //
    // The paging queue must be empty here by construction - every pended
    // operation holds a reference on this context until its worker is done -
    // so a non-empty list would be a bug worth seeing in the log.
    //
    if (!IsListEmpty(&context->PagingQueue)) {
        ENC_TRACE_WARNING("EncCleanupContext:paging-queue-not-empty",
                          STATUS_INTERNAL_ERROR);
    }

    if (context->AdoptLockInitialized) {
        ExDeleteResourceLite(&context->AdoptLock);
        context->AdoptLockInitialized = FALSE;
    }

    //
    // Multi-image stage 2: drop the recorded main-image path.
    //
    if (context->OriginalPath.Buffer != NULL) {
        ExFreePoolWithTag(context->OriginalPath.Buffer, ENC_POOL_TAG);
        RtlZeroMemory(&context->OriginalPath, sizeof(context->OriginalPath));
    }

    if (context->ShadowPath.Buffer != NULL) {
        ExFreePoolWithTag(context->ShadowPath.Buffer, ENC_POOL_TAG);
        RtlZeroMemory(&context->ShadowPath, sizeof(context->ShadowPath));
    }

    context->ShadowFileId = 0;
    context->ShadowImageId = 0;

    //
 // Tear the key down, then wipe it. RtlSecureZeroMemory cannot
    // be optimized away, which is why it is used instead of RtlZeroMemory.
    //
    if (context->DekKey != NULL) {
        EncCryptoDestroyKey(context->DekKey);
        context->DekKey = NULL;
    }

    RtlSecureZeroMemory(context->Dek, sizeof(context->Dek));
    context->DekLoaded = FALSE;
}

VOID
EncBuildFileHeader(
    _In_ PENC_STREAM_CONTEXT Context,
    _In_ ULONG NewPlainSize,
    _Out_writes_bytes_(ENC_HEADER_SIZE) PENC_FILE_HEADER Header
    )
/*++

Routine Description:

    Builds the EDLP header image for Context with NewPlainSize. This is the
    single header builder: EncWriteFileHeader uses it for S, and View.c uses it
    for O's write-back header, so the two images cannot drift field by field.

    The Reserved area stays zero. When a shadow header is written, View.c adds
    the ESTM stamp in that area (EncViewEnsureShadow's currency check); a header
    written without it makes the next open rebuild the shadow from O, which is
    the safe outcome until the stamp update lands.

--*/
{
    RtlZeroMemory(Header, ENC_HEADER_SIZE);

    Header->Magic = ENC_HEADER_MAGIC;
    Header->Version = ENC_HEADER_VERSION;
    Header->HeaderSize = ENC_HEADER_SIZE;
    RtlCopyMemory(Header->KeyId, Context->KeyId, ENC_KEY_ID_SIZE);
    RtlCopyMemory(Header->FileNonce, Context->FileNonce, ENC_FILE_NONCE_SIZE);
    Header->BlockSize = ENC_DATA_BLOCK_SIZE;
    Header->PlainSize = NewPlainSize;
    Header->Algorithm = Context->Algorithm;
    Header->Flags = (Context->ViewKind == EncViewKindSandbox)
                        ? ENC_HEADER_FLAG_OVERLAY
                        : 0;
    RtlCopyMemory(Header->WrappedDek, Context->WrappedDek, ENC_WRAPPED_DEK_SIZE);
}

NTSTATUS
EncContextSetOriginalPath(
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_opt_ PCUNICODE_STRING Path
    )
/*++

Routine Description:

    Records the main-image (O) path a shadow context writes back to. The
    context owns a non-paged copy; replacing or clearing the value frees the
    previous one. A NULL/empty Path clears it (A-image/adoption contexts).

Return Value:

    STATUS_SUCCESS, or STATUS_INSUFFICIENT_RESOURCES for the copy.

--*/
{
    PWCH buffer;
    USHORT bytes;

    if (Context == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    if (Context->OriginalPath.Buffer != NULL) {
        ExFreePoolWithTag(Context->OriginalPath.Buffer, ENC_POOL_TAG);
        RtlZeroMemory(&Context->OriginalPath, sizeof(Context->OriginalPath));
    }

    if (Path == NULL || Path->Buffer == NULL || Path->Length == 0) {
        return STATUS_SUCCESS;
    }

    bytes = Path->Length;
    buffer = ExAllocatePool2(POOL_FLAG_NON_PAGED,
                             (SIZE_T)bytes + sizeof(WCHAR),
                             ENC_POOL_TAG);

    if (buffer == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    RtlCopyMemory(buffer, Path->Buffer, bytes);
    buffer[bytes / sizeof(WCHAR)] = L'\0';

    Context->OriginalPath.Buffer = buffer;
    Context->OriginalPath.Length = bytes;
    Context->OriginalPath.MaximumLength = bytes + sizeof(WCHAR);

    return STATUS_SUCCESS;
}

NTSTATUS
EncContextSetShadowIdentity(
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_ ULONGLONG FileId,
    _In_ ULONGLONG ImageId,
    _In_opt_ PCUNICODE_STRING Path
    )
/*++

Routine Description:

    Records the multi-B identity of this B image (the FileId / ImageId
    components of its shadow path plus a copy of the path). See Context.h.

Return Value:

    STATUS_SUCCESS, or STATUS_INSUFFICIENT_RESOURCES for the copy.

--*/
{
    PWCH buffer = NULL;
    USHORT bytes = 0;

    if (Context == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    if (Context->ShadowPath.Buffer != NULL) {
        ExFreePoolWithTag(Context->ShadowPath.Buffer, ENC_POOL_TAG);
        RtlZeroMemory(&Context->ShadowPath, sizeof(Context->ShadowPath));
    }

    Context->ShadowFileId = FileId;
    Context->ShadowImageId = ImageId;

    if (Path == NULL || Path->Buffer == NULL || Path->Length == 0) {
        return STATUS_SUCCESS;
    }

    bytes = Path->Length;
    buffer = ExAllocatePool2(POOL_FLAG_NON_PAGED,
                             (SIZE_T)bytes + sizeof(WCHAR),
                             ENC_POOL_TAG);

    if (buffer == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    RtlCopyMemory(buffer, Path->Buffer, bytes);
    buffer[bytes / sizeof(WCHAR)] = L'\0';

    Context->ShadowPath.Buffer = buffer;
    Context->ShadowPath.Length = bytes;
    Context->ShadowPath.MaximumLength = bytes + sizeof(WCHAR);

    return STATUS_SUCCESS;
}

NTSTATUS
EncAllocateStreamContext(
    _In_ PENC_FILE_HEADER Header,
    _In_ ENC_VIEW_KIND ViewKind,
    _Outptr_ PENC_STREAM_CONTEXT *Context
    )
/*++

Routine Description:

    Allocates the stream context for a file that was just identified as
    encrypted and copies everything the later phases need out of the header.
    No key is derived or unwrapped here - that is phase 4's job and it happens
    when the first data access needs the key (DekLoaded).

    ViewKind says which image of the multi-image model the file is: the A
    image (the original file, raw/ciphertext semantics), the B image (the
    encrypted shadow, plaintext semantics), or a sandbox overlay EDLP file
    (driver-owned transparent encryption, Doc/10 §6.1). The data paths branch
    on it.

Arguments:

    Header - parsed file header of the file being opened.

    ViewKind - EncViewKindOriginal, EncViewKindShadow, or EncViewKindSandbox.

    Context - receives the new context, with one reference owned by the caller.

Return Value:

    STATUS_SUCCESS, or the failure from FltAllocateContext.

--*/
{
    NTSTATUS status;
    PENC_STREAM_CONTEXT context = NULL;

    //
    // Non-paged: the context holds a key and is read from operation callbacks
    // that may run above APC_LEVEL.
    //
    status = FltAllocateContext(g_EncFilter,
                                FLT_STREAM_CONTEXT,
                                sizeof(ENC_STREAM_CONTEXT),
                                NonPagedPoolNx,
                                &context);

    if (!NT_SUCCESS(status)) {
        return status;
    }

    //
    // FltAllocateContext hands back recycled lookaside memory, so every field
    // is initialized here. Besides being correct, the zeroing matters for
    // security: a context with DekLoaded == FALSE must never carry stale bytes
    // where a key would be.
    //
    RtlZeroMemory(context, sizeof(ENC_STREAM_CONTEXT));

    context->IsEncrypted = TRUE;
    context->DekLoaded = FALSE;
    context->ViewKind = (ULONG)ViewKind;

    //
    // A stream context is only allocated on the plaintext path - the create
    // gate skips the probe for every raw view. The sandbox overlay is the one
    // encrypted stream that is deliberately outside the policy roots; the
    // data path keys off ViewKind rather than pretending it is in-box.
    //
    context->InBox = (ViewKind != EncViewKindSandbox);

    //
    // Paging-read queue (Paging.c). Empty until a memory-mapped view of this
    // stream is faulted in.
    //
    InitializeListHead(&context->PagingQueue);
    KeInitializeSpinLock(&context->PagingQueueLock);

    status = ExInitializeResourceLite(&context->AdoptLock);

    if (!NT_SUCCESS(status)) {
        FltReleaseContext(context);
        return status;
    }

    context->AdoptLockInitialized = TRUE;

    context->BlockSize = Header->BlockSize;
    context->Algorithm = Header->Algorithm;
    context->HeaderSize = Header->HeaderSize;
    context->PlainSize = (LONGLONG)Header->PlainSize;

    RtlCopyMemory(context->FileNonce, Header->FileNonce, ENC_FILE_NONCE_SIZE);
    RtlCopyMemory(context->KeyId, Header->KeyId, ENC_KEY_ID_SIZE);
    RtlCopyMemory(context->WrappedDek, Header->WrappedDek, ENC_WRAPPED_DEK_SIZE);

    EncContextRegistryInsert(context);

    *Context = context;

    return STATUS_SUCCESS;
}

NTSTATUS
EncAllocateAdoptionContext(
    _In_ ENC_VIEW_KIND ViewKind,
    _In_ BOOLEAN InBox,
    _Outptr_ PENC_STREAM_CONTEXT *Context
    )
/*++

Routine Description:

    Allocates the phase-5 adoption context (see Context.h). No header exists
    yet - the file is an empty plaintext - so this fills in nothing but the
    state bits that say what the context is:

      IsEncrypted  = FALSE  (the data paths must serve it as plaintext until
                             EncPreWrite mints the header)
      AdoptPending = TRUE   (the first write mints it - or the MZ sniff
                             exempts the file and clears this)
      InBox        = TRUE   (contexts are only ever allocated on the
                             policy's plaintext path)
      ViewKind     = EncViewKindOriginal (the adopted file is the original
                     encrypted file O - the A image's backing store)
      CreatorStartKey = the creating process, the only untrusted writer that
                     may keep writing to the A image after the mint

    The DEK and FileNonce are deliberately NOT generated here: they are
    minted with the header, so a file that is created and never written
    leaves nothing key-like in memory or on disk.

Return Value:

    STATUS_SUCCESS, or the failure from FltAllocateContext.

--*/
{
    NTSTATUS status;
    PENC_STREAM_CONTEXT context = NULL;

    status = FltAllocateContext(g_EncFilter,
                                FLT_STREAM_CONTEXT,
                                sizeof(ENC_STREAM_CONTEXT),
                                NonPagedPoolNx,
                                &context);

    if (!NT_SUCCESS(status)) {
        return status;
    }

    //
    // Recycled lookaside memory - every field is initialized here, the same
    // hygiene rule as EncAllocateStreamContext (stale key bytes must never
    // sit under DekLoaded == FALSE).
    //
    RtlZeroMemory(context, sizeof(ENC_STREAM_CONTEXT));

    context->IsEncrypted = FALSE;
    context->AdoptPending = TRUE;
    context->InBox = InBox;
    context->ViewKind = (ULONG)ViewKind;
    context->CreatorStartKey = PsGetProcessStartKey(PsGetCurrentProcess());

    InitializeListHead(&context->PagingQueue);
    KeInitializeSpinLock(&context->PagingQueueLock);

    status = ExInitializeResourceLite(&context->AdoptLock);

    if (!NT_SUCCESS(status)) {
        FltReleaseContext(context);
        return status;
    }

    context->AdoptLockInitialized = TRUE;

    *Context = context;

    return STATUS_SUCCESS;
}

static NTSTATUS
EncOpenDataFileInternal(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT StreamFileObject,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _Out_ PFILE_OBJECT *FileObject,
    _Out_ HANDLE *Handle,
    _In_opt_ PCUNICODE_STRING KnownName,
    _In_ BOOLEAN IgnoreShareChecks
    )
/*++

Routine Description:

    Opens the file once, for one ciphertext operation. All of this driver's
    reads and writes go through such a handle, and EncCloseDataFile closes it
    before the callback returns.

    The caller passes the instance and the stream's own file object (not the
    whole FLT_RELATED_OBJECTS): the paging worker runs on a system thread
    after the pre-operation callback returned, holding its own references to
    exactly those two objects.

    Why not the application's file object (the obvious choice, and the one this
    driver used first): an application handle opened without FILE_FLAG_OVERLAPPED
    has FO_SYNCHRONOUS_IO set, and the I/O manager serializes I/O on such a file
    object. Issuing a synchronous read on it from inside the callback for that
    very read waits on the I/O that is waiting on the callback - an instant
    hang. The application's handle also carries its own access and share
    decisions, which are not the driver's.

    Why short-lived rather than kept in the stream context: a held handle kept
    the file's "another handle exists" condition true for the stream's whole
    life, and an application that opens the file for writing with a narrow
    share mode (PowerShell's Set-Content and Add-Content, editors' saves)
    then failed its own open with STATUS_SHARING_VIOLATION against it.

    The handle is opened with FILE_OPEN and every share mode, so it neither
    blocks the application's opens nor is blocked by them; a handle the
    application opened with no sharing at all still fails here, and the retry
    uses IO_IGNORE_SHARE_ACCESS_CHECK, which is precisely for a filter that has
    to read a file it is filtering. Access is requested read-write because the
    file system's SetInformation(EndOfFile) checks FILE_WRITE_DATA on the file
    object (unlike the data-path writes, which go through FltWriteFile); a
    caller who may only read the file gets a read-only fallback instead of a
    failed I/O.

    The new file object is registered in the context's OpenDataFiles slots,
    which is how EncPreAcquireForSectionSync and the re-entry guards recognize
    the driver's own I/O.

Return Value:

    STATUS_SUCCESS, or the failure from the name query / open.

--*/
{
    NTSTATUS status;
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    HANDLE handle = NULL;
    PFILE_OBJECT fileObject = NULL;
    ULONG desiredAccess = FILE_READ_DATA | FILE_WRITE_DATA | SYNCHRONIZE;
    //
    // A paging worker must never let this open FAIL on a share-mode conflict:
    // that failure sends Microsoft's fileinfo filter down its
    // post-failed-create path (open + close by name), and the close's NTFS
    // cleanup asks for the file's paging resource exclusively - which the page
    // fill this very worker still owes holds. That is a self-deadlock
    // (VM 2026-12-04: nt!ExpWaitForResource under
    // NtfsAcquirePagingResourceExclusive, worker inside EncOpenDataFile).
    // Skipping the check up front removes the failing first attempt; the
    // retry below still covers ordinary callers.
    //
    ULONG createFlags = IgnoreShareChecks ? IO_IGNORE_SHARE_ACCESS_CHECK : 0;
    ULONG i;

    *FileObject = NULL;
    *Handle = NULL;

    //
    // UNSAFE is the one that takes a file object instead of callback data; it
    // is safe here because the file is open and this runs at PASSIVE_LEVEL.
    //
    if (KnownName == NULL) {
        EncTraceDataStage(Context, StreamFileObject, "data-name-begin",
                          STATUS_PENDING, 0, 0);
        status = FltGetFileNameInformationUnsafe(StreamFileObject,
                                             Instance,
                                             FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
                                             &nameInfo);
        EncTraceDataStage(Context, StreamFileObject, "data-name-end",
                          status, 0, 0);

        if (!NT_SUCCESS(status)) {
            return status;
        }
        KnownName = &nameInfo->Name;
    }

Retry:
    EncTraceDataStage(Context, StreamFileObject, "data-open-begin",
                      STATUS_PENDING, createFlags, desiredAccess);
    status = EncFileOpenPath(Instance,
                             KnownName,
                             desiredAccess,
                             FILE_OPEN,
                             FILE_NON_DIRECTORY_FILE,
                             createFlags,
                             FILE_ATTRIBUTE_NORMAL,
                             &handle,
                             &fileObject);
    EncTraceDataStage(Context, StreamFileObject, "data-open-end",
                      status, createFlags, desiredAccess);

    if (status == STATUS_SHARING_VIOLATION && createFlags == 0) {
        //
        // The application (or someone else) holds the file without sharing.
        // Read it anyway - that is the whole job - but say so, because it is
        // also the one case where this open could surprise a caller.
        //
        ENC_DBG_LVL(DPFLTR_TRACE_LEVEL,
                    "file is held without sharing, retrying with IO_IGNORE_SHARE_ACCESS_CHECK\n");
        createFlags = IO_IGNORE_SHARE_ACCESS_CHECK;
        goto Retry;
    }

    if (status == STATUS_ACCESS_DENIED &&
        desiredAccess == (FILE_READ_DATA | FILE_WRITE_DATA | SYNCHRONIZE)) {
        //
        // The caller may read but not write the file. Everything except
        // SetEndOfFile works through a read-only handle, so fall back to one
        // rather than failing the I/O - a truncation attempted through it
        // then fails closed, which is the correct outcome for a caller
        // without write access anyway.
        //
        ENC_DBG_LVL(DPFLTR_TRACE_LEVEL,
                    "no write access; falling back to a read-only data handle\n");
        desiredAccess = FILE_READ_DATA | SYNCHRONIZE;
        goto Retry;
    }

    ENC_RELEASE_NAME_INFO(nameInfo);

    if (!NT_SUCCESS(status)) {
        return status;
    }

    //
    // Register the file object as one of ours for as long as the handle is
    // open. Failing to find a free slot only costs the section-acquire
    // exemption for this one operation - a cold cache could then fail the
    // read - so it is reported but does not fail the I/O.
    //
    for (i = 0; i < ENC_MAX_OPEN_DATA_FILES; i++) {
        if (InterlockedCompareExchangePointer(&Context->OpenDataFiles[i],
                                              fileObject,
                                              NULL) == NULL) {
            break;
        }
    }

    if (i == ENC_MAX_OPEN_DATA_FILES) {
        ENC_TRACE_WARNING("EncOpenDataFile:no-free-slot", STATUS_INSUFFICIENT_RESOURCES);
    }

    ENC_DBG_LVL(DPFLTR_TRACE_LEVEL, "opened a data-file handle for one operation\n");

    *FileObject = fileObject;
    *Handle = handle;

    return STATUS_SUCCESS;
}

NTSTATUS
EncOpenDataFile(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT StreamFileObject,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _Out_ PFILE_OBJECT *FileObject,
    _Out_ HANDLE *Handle
    )
{
    //
    // A B context's file object name can become stale after a rename-over
    // remap (the old shadow is retired). The validated context shadow path is
    // the authoritative image; never re-derive it from the old file object.
    //
    if (Context->ViewKind == EncViewKindShadow &&
        EncContextShadowPath(Context)->Buffer != NULL &&
        EncContextShadowPath(Context)->Length != 0) {
        return EncOpenDataFileInternal(Instance, StreamFileObject, Context,
                                       FileObject, Handle,
                                       EncContextShadowPath(Context), FALSE);
    }

    return EncOpenDataFileInternal(Instance, StreamFileObject, Context,
                                   FileObject, Handle, NULL, FALSE);
}

NTSTATUS
EncOpenDataFilePaging(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT StreamFileObject,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _Out_ PFILE_OBJECT *FileObject,
    _Out_ HANDLE *Handle
    )
/*++
Routine Description:

    EncOpenDataFile for the paging worker: the share-mode check is skipped on
    the FIRST attempt instead of only on the retry. A paging worker that lets
    the create fail once can deadlock against the page fill it is there to
    serve (see EncOpenDataFileInternal). The caller is the driver's own I/O on
    a stream it is already filtering, so skipping the check is the documented
    use of IO_IGNORE_SHARE_ACCESS_CHECK.

--*/
{
    if (Context->ViewKind == EncViewKindShadow &&
        EncContextShadowPath(Context)->Buffer != NULL &&
        EncContextShadowPath(Context)->Length != 0) {
        return EncOpenDataFileInternal(Instance, StreamFileObject, Context,
                                       FileObject, Handle,
                                       EncContextShadowPath(Context), TRUE);
    }

    return EncOpenDataFileInternal(Instance, StreamFileObject, Context,
                                   FileObject, Handle, NULL, TRUE);
}

NTSTATUS
EncOpenShadowDataFileForGrowth(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT StreamFileObject,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _Out_ PFILE_OBJECT *FileObject,
    _Out_ HANDLE *Handle
    )
{
    // MM extension runs with section resources held; do not query the file
    // system for a normalized name. The validated B context already owns it.
    if (Context->ViewKind != EncViewKindShadow ||
        EncContextShadowPath(Context)->Buffer == NULL || EncContextShadowPath(Context)->Length == 0) {
        *FileObject = NULL;
        *Handle = NULL;
        return STATUS_INVALID_DEVICE_STATE;
    }
    return EncOpenDataFileInternal(Instance, StreamFileObject, Context,
                                   FileObject, Handle, EncContextShadowPath(Context),
                                   FALSE);
}

VOID
EncCloseDataFile(
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_ PFILE_OBJECT FileObject,
    _In_ HANDLE Handle
    )
{
    ULONG i;

    //
    // Clear the slot first: an acquire that races this close may miss the
    // handle, but by then the operation's own I/O is already done.
    //
    if (FileObject != NULL) {
        for (i = 0; i < ENC_MAX_OPEN_DATA_FILES; i++) {
            if (InterlockedCompareExchangePointer(&Context->OpenDataFiles[i],
                                                  NULL,
                                                  FileObject) == FileObject) {
                break;
            }
        }

        ObDereferenceObject(FileObject);
    }

    if (Handle != NULL) {
        FltClose(Handle);
    }
}

NTSTATUS
EncEnsureDekLoaded(
    _Inout_ PENC_STREAM_CONTEXT Context
    )
/*++

Routine Description:

    Loads the DEK on first use: ask the key service to unwrap WrappedDek,
    derive the CNG key object, remember both. Called from the data paths,
    which must treat a failure as "deny this I/O" - never as "the file must
    be plaintext after all".

Return Value:

    STATUS_SUCCESS, or the failure from the unwrap/BCrypt.

--*/
{
    NTSTATUS status;
    BCRYPT_KEY_HANDLE key = NULL;

    //
    // The service gate comes before the cached-DEK shortcut: a DEK that was
    // loaded while the service was up must not keep serving plaintext after
    // the service disconnects (the trust boundary is "service unavailable =>
    // deny"). The DEK stays in the context, so a reconnected service makes
    // the same stream usable again without re-unwrapping.
    //
    if (!EncServiceIsAvailable()) {
        return STATUS_DEVICE_NOT_READY;
    }

    if (Context->DekLoaded) {
        return STATUS_SUCCESS;
    }

    //
    // Phase 4: the unwrap is the key service's job - the driver holds no KEK
 // and no MK. No service connected means no key, and no key
    // means this I/O fails (EncServiceUnwrapDek's fail-closed contract).
    //
    status = EncServiceUnwrapDek(Context->KeyId,
                                 Context->WrappedDek,
                                 Context->Dek);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = EncCryptoOpenKey(Context->Dek, &key);
    if (!NT_SUCCESS(status)) {
        RtlSecureZeroMemory(Context->Dek, sizeof(Context->Dek));
        return status;
    }

    Context->DekKey = key;
    Context->DekLoaded = TRUE;

    ENC_DBG_LVL(DPFLTR_TRACE_LEVEL, "DEK loaded for stream\n");

    return STATUS_SUCCESS;
}

VOID
EncAttachStreamContext(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PENC_STREAM_CONTEXT Context
    )
/*++

Routine Description:

    Attaches the context to the stream of the file whose create just
    completed. Called from post-create because the filter manager cannot
    associate a context with a stream that does not exist yet.

    The caller's reference is always consumed: FltSetStreamContext adds its
    own on success, and on failure this routine releases the context.

Arguments:

    FltObjects - instance and file object of the completed create.

    Context - context allocated in pre-create for this file.

Return Value:

    VOID.

--*/
{
    NTSTATUS status;

    //
    // KEEP_IF_EXISTS: a FILE_OVERWRITE/FILE_OPEN on a stream that already
    // carries a context must not replace it - the existing one describes the
    // same file, and replacing it would drop a key other handles are using.
    //
    status = FltSetStreamContext(FltObjects->Instance,
                                 FltObjects->FileObject,
                                 FLT_SET_CONTEXT_KEEP_IF_EXISTS,
                                 Context,
                                 NULL);

    if (status == STATUS_FLT_CONTEXT_ALREADY_DEFINED) {
        //
        // Normal: another handle on this stream got there first.
        //
        ENC_DBG_LVL(DPFLTR_TRACE_LEVEL, "stream context already present, keeping it\n");
    }
    else if (NT_SUCCESS(status)) {
        //
        // The line that proves phase 2 end to end: the file was recognized and
        // the state now lives on the stream, not just on this open.
        //
        ENC_DBG_LVL(DPFLTR_TRACE_LEVEL, "stream context attached\n");
    }
    else if (!NT_SUCCESS(status)) {
        //
        // Not fatal for phase 2 (nothing decrypts yet), but it means this file
        // is untracked for as long as the open lasts, so phase 3/5 must decide
        // whether to fail closed instead.
        //
        ENC_TRACE_WARNING("FltSetStreamContext", status);
    }

    //
    // Drop the reference taken by FltAllocateContext. On success the stream
    // keeps the context alive; on any failure this frees it.
    //
    FltReleaseContext(Context);
}
