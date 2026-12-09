/*++

Module Name:

    CallbackSection.c

Abstract:

    IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION gate for memory-mapped views.

    Part of the Callbacks.c split (2026-11-01): one IRP family or one coherent
    piece of the data path per file. Cross-file helpers are declared in
    CallbacksPrivate.h; the public entry points of the original translation
    unit are unchanged and still declared in Driver.h / Service.h.

Environment:

    Kernel mode (file system minifilter)

--*/

#include "Driver.h"
#include "CallbacksPrivate.h"

//
// EncPreAcquireForSectionSync's branches, extracted so the gate reads as the
// decision list it is (2026-11-02 function split). Behaviour, trace strings and
// the "every terminal branch releases the context" rule are unchanged.
//

typedef enum _ENC_SECTION_DECISION {
    EncSectionContinue = 0,
    EncSectionAllow,
    EncSectionDeny
} ENC_SECTION_DECISION;


static
VOID
EncSectionTraceDecision(
    _In_ PFLT_CALLBACK_DATA Data,
    _In_opt_ PENC_STREAM_CONTEXT Context,
    _In_ PCSTR Reason,
    _In_ NTSTATUS Status
    )
{
    if (Data->Iopb->Parameters.AcquireForSectionSynchronization.SyncType ==
        SyncTypeCreateSection) {
        EncTraceIo(Data, Context,
                   NT_SUCCESS(Status) ? "section-allow" : "section-deny",
                   Reason, Status, 0, 0, TRUE);
    }
}


static
FLT_PREOP_CALLBACK_STATUS
EncSectionNoContextDecision(
    _Inout_ PFLT_CALLBACK_DATA Data
    )
/*++

Routine Description:

    The section create arrived on a stream with no context: the create that
    opened it never attached one, so its mapping would be served raw. Only the
    shadow namespace is fail-closed here; an in-box path is reported (ETW) and
    a plain out-of-box mapping is ordinary for every process.

--*/
{
    if (EncPolicyIsActive() &&
        Data->Iopb->Parameters.AcquireForSectionSynchronization.SyncType ==
            SyncTypeCreateSection) {
        PFLT_FILE_NAME_INFORMATION nameInfo = NULL;

        if (NT_SUCCESS(FltGetFileNameInformation(
                           Data,
                           FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
                           &nameInfo)) &&
            nameInfo != NULL) {

            //
            // A mapping of the private B namespace without a context must not
            // be allowed: the shadow's cache holds plaintext by design and a
            // raw section would expose it to whatever thread faults it.
            //
            if (EncViewIsShadowPath(&nameInfo->Name)) {
                ENC_TRACE_WARNING("SectionDeny:shadow-no-context",
                                  STATUS_ACCESS_DENIED);

                EncSectionTraceDecision(Data, NULL, "shadow-no-context", STATUS_ACCESS_DENIED);
                ENC_RELEASE_NAME_INFO(nameInfo);
                EncCompleteRequest(Data, STATUS_ACCESS_DENIED, 0);
                return FLT_PREOP_COMPLETE;
            }

            //
            // Sandbox (Doc/10): a writable mapping of a real out-of-box file
            // would let a sandbox member change it without any write IRP the
            // sandbox gates can see. A read-only mapping stays ordinary, and
            // an overlay file (which has no context) is mapped normally.
            //
            if (EncSandboxSectionDenied(Data, &nameInfo->Name)) {
                ENC_TRACE_WARNING("SectionDeny:sandbox-outside",
                                  STATUS_ACCESS_DENIED);
                EncServiceRecordEvent(ENC_EVENT_OPEN_DENIED,
                                      STATUS_ACCESS_DENIED,
                                      &nameInfo->Name);

                EncSectionTraceDecision(Data, NULL, "sandbox-outside", STATUS_ACCESS_DENIED);
                ENC_RELEASE_NAME_INFO(nameInfo);
                EncCompleteRequest(Data, STATUS_ACCESS_DENIED, 0);
                return FLT_PREOP_COMPLETE;
            }

            //
            // Out-of-box mappings are ordinary mappings for every process,
            // including trusted processes: the driver does not block a
            // writable mapping merely because it lies outside a box.
            //
            if (EncPolicyPathIsInBox(&nameInfo->Name)) {
                TraceLoggingWrite(
                    g_hEncVaultTraceProvider,
                    "EncSectionNoContext",
                    TraceLoggingLevel(TRACE_LEVEL_INFORMATION),
                    TraceLoggingCountedWideString(
                        nameInfo->Name.Buffer,
                        (unsigned)(nameInfo->Name.Length / sizeof(WCHAR)),
                        "Name"),
                    TraceLoggingUInt32(
                        Data->Iopb->Parameters.
                            AcquireForSectionSynchronization.PageProtection,
                        "Protection"),
                    TraceLoggingUInt32(KeGetCurrentIrql(), "Irql"));
            }

            ENC_RELEASE_NAME_INFO(nameInfo);
        }
    }

    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}


static
ENC_SECTION_DECISION
EncSectionRuleGates(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Inout_ PENC_STREAM_CONTEXT Context
    )
/*++

Routine Description:

    Only the driver's own data-file handles need an exemption here (the cache
    manager asks for the stream's data section for cached I/O). EncSectionAllow
    releases the context; EncSectionContinue leaves it to the caller.

--*/
{
    //
    // The driver's own data-file handles are exempt. Cached I/O through them
    // makes the cache manager ask for the stream's data section, and refusing
    // *that* fails the driver's own ciphertext read - which surfaces to the
    // application as a read error, and an application repeats a read that
    // fails (observed: thousands of retries). The handles are registered in
    // the context's OpenDataFiles slots while they are open.
    //
    if (EncIsOwnDataFile(Context, FltObjects->FileObject)) {
        ENC_DBG_LVL(DPFLTR_TRACE_LEVEL,
                    "allowing section acquire for the filter's own I/O\n");
        EncSectionTraceDecision(Data, Context, "own-data-file", STATUS_SUCCESS);
        FltReleaseContext(Context);
        return EncSectionAllow;
    }


    return EncSectionContinue;
}


// No FltGetFileNameInformation here: section synchronization can hold filesystem
// resources that make name queries unsafe or fail. Use the already-owned context.
static
VOID
EncSectionEmitCreateTrace(
    _In_ PFLT_CALLBACK_DATA Data,
    _In_ PENC_STREAM_CONTEXT Context,
    _In_ ULONG Protection
    )
{
    PCUNICODE_STRING path = EncContextShadowPath(Context)->Length != 0
        ? EncContextShadowPath(Context) : EncContextOriginalPath(Context);
    TraceLoggingWrite(g_hEncVaultTraceProvider, "EncSectionCreate",
        TraceLoggingLevel(TRACE_LEVEL_INFORMATION),
        TraceLoggingCountedWideString(path->Buffer != NULL ? path->Buffer : L"",
            path->Length / sizeof(WCHAR), "Name"),
        TraceLoggingUInt32(Protection, "Protection"),
        TraceLoggingUInt32((ULONG)Data->Iopb->Parameters.
            AcquireForSectionSynchronization.SyncType, "SyncType"),
        TraceLoggingUInt32(KeGetCurrentIrql(), "Irql"));
    EncTraceIo(Data, Context, "section-begin", "request", STATUS_PENDING, 0, 0, TRUE);
}


//
// The adopt-pending section gate's name source. The context paths are empty for
// a sandbox adoption context, so read the file object's remaining name (the
// overlay/scratch path after the redirect) and treat "~..." / "*.tmp" as a
// save temp. No FltMgr name query here: this runs in the section pre-op.
//
static
BOOLEAN
EncSectionSandboxTempName(
    _In_ PFLT_CALLBACK_DATA Data
    )
{
    PFILE_OBJECT fileObject = Data->Iopb->TargetFileObject;
    PUNICODE_STRING name;
    USHORT chars;
    USHORT leaf = 0;
    USHORT i;

    if (fileObject == NULL) {
        return FALSE;
    }

    name = &fileObject->FileName;

    if (name->Buffer == NULL || name->Length < 4 * sizeof(WCHAR)) {
        return FALSE;
    }

    chars = (USHORT)(name->Length / sizeof(WCHAR));

    for (i = 0; i < chars; i++) {
        if (name->Buffer[i] == L'\\') {
            leaf = (USHORT)(i + 1);
        }
    }

    for (i = leaf; i < chars; i++) {
        if (name->Buffer[i] == L'~') {
            return TRUE;
        }
    }

    if (chars >= 4 &&
        name->Buffer[chars - 4] == L'.' &&
        (name->Buffer[chars - 3] == L't' || name->Buffer[chars - 3] == L'T') &&
        (name->Buffer[chars - 2] == L'm' || name->Buffer[chars - 2] == L'M') &&
        (name->Buffer[chars - 1] == L'p' || name->Buffer[chars - 1] == L'P')) {
        return TRUE;
    }

    //
    // WPS's transient lock/log files: mdbx.lck (LMDB lock) and *.klog. They are
    // mapped writable during the office session and are recreated on demand;
    // denying them made WPS report the document as occupied.
    //
    if (chars >= 4 &&
        name->Buffer[chars - 4] == L'.' &&
        (name->Buffer[chars - 3] == L'l' || name->Buffer[chars - 3] == L'L') &&
        (name->Buffer[chars - 2] == L'c' || name->Buffer[chars - 2] == L'C') &&
        (name->Buffer[chars - 1] == L'k' || name->Buffer[chars - 1] == L'K')) {
        return TRUE;
    }

    if (chars >= 5 &&
        (name->Buffer[chars - 5] == L'.' ) &&
        (name->Buffer[chars - 4] == L'k' || name->Buffer[chars - 4] == L'K') &&
        (name->Buffer[chars - 3] == L'l' || name->Buffer[chars - 3] == L'L') &&
        (name->Buffer[chars - 2] == L'o' || name->Buffer[chars - 2] == L'O') &&
        (name->Buffer[chars - 1] == L'g' || name->Buffer[chars - 1] == L'G')) {
        return TRUE;
    }

    return FALSE;
}

static
ENC_SECTION_DECISION
EncSectionAdoptPendingDecision(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_ ULONG Protection
    )
/*++

Routine Description:

    An adopt-pending context describes a plaintext file (nothing has been
    minted yet): a read-only mapping is an ordinary, unencrypted mapping and
    the file system serves it itself. A writable mapping is refused - writes
    through it would never reach the driver, so the file would stay plaintext
    inside the box.

--*/
{
    if (Context->IsEncrypted) {
        return EncSectionContinue;
    }

    if (Protection == PAGE_READONLY) {
        EncSectionTraceDecision(Data, Context, "unadopted-readonly", STATUS_SUCCESS);
        FltReleaseContext(Context);
        return EncSectionAllow;
    }

    if (Context->ViewKind == EncViewKindSandbox &&
        EncSectionSandboxTempName(Data)) {
        //
        // Save temp of a sandboxed application (WPS's ~$... / *.tmp). The
        // sandbox overlay has no paging-write translation, so this mapping is
        // served as plaintext; the temp is transient and the commit path
        // converts it before it becomes a box file. Denying it made WPS's
        // Ctrl+S fail with Access Denied.
        //
        Context->AdoptPending = FALSE;
        EncSectionTraceDecision(Data, Context, "sandbox-temp-plaintext", STATUS_SUCCESS);
        FltReleaseContext(Context);
        return EncSectionAllow;
    }

    {
        PCUNICODE_STRING denyPath = EncContextOriginalPath(Context);

        if (denyPath->Buffer == NULL &&
            Data->Iopb->TargetFileObject != NULL) {
            denyPath = &Data->Iopb->TargetFileObject->FileName;
        }
        PEPROCESS requestor = FltGetRequestorProcess(Data);
        //
        // Diagnostic: name the file and the process whose writable mapping
        // was refused. The WPS 17:14 regression produced 152 of these with no
        // name; the next round must say whether they are save temps, scratch
        // files or the stale B image of a previous single-instance WPS.
        //
        TraceLoggingWrite(g_hEncVaultTraceProvider,
                          "EncSectionNotAdopted",
                          TraceLoggingLevel(TRACE_LEVEL_WARNING),
                          TraceLoggingUInt32(FltGetRequestorProcessId(Data), "RequestorPid"),
                          TraceLoggingUInt64(requestor == NULL ? 0 :
                              PsGetProcessStartKey(requestor), "ProcessStartKey"),
                          TraceLoggingUInt32(Protection, "Protection"),
                          TraceLoggingUInt32((ULONG)Context->ViewKind, "ViewKind"),
                          TraceLoggingUInt32(Context->InBox ? 1u : 0u, "InBox"),
                          TraceLoggingUInt32(Context->IsEncrypted ? 1u : 0u, "Encrypted"),
                          TraceLoggingCountedWideString(
                              denyPath->Buffer != NULL ? denyPath->Buffer : L"",
                              (USHORT)(denyPath->Length / sizeof(WCHAR)),
                              "Name"));
    }
    ENC_DBG("deny: writable memory mapping of a not-yet-adopted in-box file\n");
    ENC_TRACE_WARNING("SectionDeny:not-adopted", STATUS_ACCESS_DENIED);
    EncSectionTraceDecision(Data, Context, "not-adopted", STATUS_ACCESS_DENIED);
    EncCompleteRequest(Data, STATUS_ACCESS_DENIED, 0);
    FltReleaseContext(Context);
    return EncSectionDeny;
}


static
ENC_SECTION_DECISION
EncSectionOriginalImageDecision(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_ ULONG Protection
    )
/*++

Routine Description:

    The A image (the original encrypted file) must never have its pages
    decrypted: its cache is the promised ciphertext view. A trusted process
    that reached this stream holds a metadata handle the redirect was not
    eligible for; it must re-open the main image to get the B view. An
    untrusted process may map the raw bytes read-only - exactly the A image it
    is entitled to.

--*/
{
    if (Context->ViewKind != EncViewKindOriginal) {
        return EncSectionContinue;
    }

    if (Data->RequestorMode != UserMode ||
        EncPolicyIsCallerTrusted() ||
        (Protection & (PAGE_READWRITE | PAGE_WRITECOPY |
                       PAGE_EXECUTE_READWRITE |
                       PAGE_EXECUTE_WRITECOPY)) != 0) {

        ENC_DBG("deny: mapping of the A image (trusted or writable)\n");
        ENC_TRACE_WARNING("SectionDeny:a-image", STATUS_ACCESS_DENIED);
        EncSectionTraceDecision(Data, Context, "a-image", STATUS_ACCESS_DENIED);
        EncCompleteRequest(Data, STATUS_ACCESS_DENIED, 0);
        FltReleaseContext(Context);
        return EncSectionDeny;
    }

    ENC_DBG("allow: read-only raw mapping of the A image\n");
    EncSectionTraceDecision(Data, Context, "a-image-readonly", STATUS_SUCCESS);
    FltReleaseContext(Context);
    return EncSectionAllow;
}


static
ENC_SECTION_DECISION
EncSectionShadowViewDecision(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _Inout_ PENC_STREAM_CONTEXT Context
    )
/*++

Routine Description:

    The B image (the shadow) is the plaintext view: only a trusted process may
    map it (the create gate admits nobody else), the stream must be in the box,
    and a stale shadow (or one whose write-back failed) must not be mapped -
    its pages may no longer mirror O.

--*/
{
    PCSTR reason = "not-shadow";

    if (Context->ViewKind == EncViewKindSandbox) {
        if (!EncPlaintextViewAllowedWithReason(Context, &reason)) {
            EncSectionTraceDecision(Data, Context, reason, STATUS_ACCESS_DENIED);
            EncCompleteRequest(Data, STATUS_ACCESS_DENIED, 0);
            FltReleaseContext(Context);
            return EncSectionDeny;
        }
        if (InterlockedCompareExchange64(&Context->PagingTruncateLimit, 0, 0) != 0) {
            EncSectionTraceDecision(Data, Context, "sandbox-shrink", STATUS_RETRY);
            EncCompleteRequest(Data, STATUS_RETRY, 0);
            FltReleaseContext(Context);
            return EncSectionDeny;
        }
        return EncSectionContinue;
    }

    if (Context->ViewKind != EncViewKindShadow ||
        !EncPlaintextViewAllowedWithReason(Context, &reason)) {
        {
            PUNICODE_STRING foName = Data->Iopb->TargetFileObject != NULL ?
                &Data->Iopb->TargetFileObject->FileName : NULL;
            PEPROCESS requestor = FltGetRequestorProcess(Data);
            TraceLoggingWrite(g_hEncVaultTraceProvider,
                              "EncSectionPlaintextDenied",
                              TraceLoggingLevel(TRACE_LEVEL_WARNING),
                              TraceLoggingUInt32(FltGetRequestorProcessId(Data), "RequestorPid"),
                              TraceLoggingUInt64(requestor == NULL ? 0 :
                                  PsGetProcessStartKey(requestor), "ProcessStartKey"),
                              TraceLoggingUInt32((ULONG)Context->ViewKind, "ViewKind"),
                              TraceLoggingUInt32(Context->InBox ? 1u : 0u, "InBox"),
                              TraceLoggingUInt32(Context->IsEncrypted ? 1u : 0u, "Encrypted"),
                              TraceLoggingString(reason != NULL ? reason : "", "Reason"),
                              TraceLoggingCountedWideString(
                                  (foName != NULL && foName->Buffer != NULL) ? foName->Buffer : L"",
                                  (foName != NULL) ? (USHORT)(foName->Length / sizeof(WCHAR)) : 0,
                                  "Name"));
        }
        ENC_DBG("deny: memory mapping outside the plaintext view\n");
        ENC_TRACE_WARNING("SectionDeny:plaintext-view", STATUS_ACCESS_DENIED);
        EncSectionTraceDecision(Data, Context, reason, STATUS_ACCESS_DENIED);
        EncCompleteRequest(Data, STATUS_ACCESS_DENIED, 0);
        FltReleaseContext(Context);
        return EncSectionDeny;
    }

    if (!EncViewShadowContextCurrent(Context) || Context->WriteBackStale) {
        ENC_DBG("deny: mapping of a stale shadow\n");
        ENC_TRACE_WARNING("SectionDeny:stale", STATUS_ACCESS_DENIED);
        EncSectionTraceDecision(Data, Context, "shadow-stale", STATUS_ACCESS_DENIED);
        EncServiceRecordEvent(ENC_EVENT_SHADOW_STALE,
                              STATUS_ACCESS_DENIED,
                              NULL);
        EncCompleteRequest(Data, STATUS_ACCESS_DENIED, 0);
        FltReleaseContext(Context);
        return EncSectionDeny;
    }

    // Reject a fresh section while B is physically shortening. The NTFS
    // truncate check still adjudicates a section already past this callback.
    if (InterlockedCompareExchange64(&Context->PagingTruncateLimit, 0, 0) != 0) {
        EncSectionTraceDecision(Data, Context, "shadow-shrink", STATUS_RETRY);
        EncCompleteRequest(Data, STATUS_RETRY, 0);
        FltReleaseContext(Context);
        return EncSectionDeny;
    }

    return EncSectionContinue;
}


static
ENC_SECTION_DECISION
EncSectionProtectionDecision(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_ ULONG Protection
    )
/*++

Routine Description:

    Multi-image stage 2: a data mapping of the B image is admitted. PAGE_NOCACHE
    would bypass the cache the design decrypts into and PAGE_GUARD has no
    meaning for a file section; the execute/write-copy variants are still data
    mappings of this file. The cache must also have been purged of v1
    ciphertext pages before the section starts serving plaintext page faults.

--*/
{
    if ((Protection & (PAGE_NOCACHE | PAGE_GUARD)) != 0 ||
        (Protection & (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY |
                       PAGE_EXECUTE | PAGE_EXECUTE_READ |
                       PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) == 0) {
        ENC_DBG("deny: memory mapping protection 0x%08X of an encrypted file\n",
                Protection);
        ENC_TRACE_WARNING("SectionDeny:protection", STATUS_ACCESS_DENIED);
        EncSectionTraceDecision(Data, Context, "protection", STATUS_ACCESS_DENIED);
        EncCompleteRequest(Data, STATUS_ACCESS_DENIED, 0);
        FltReleaseContext(Context);
        return EncSectionDeny;
    }

    if (!Context->CachePurged) {
        EncSectionTraceDecision(Data, Context, "cache-not-purged", STATUS_ACCESS_DENIED);
        ENC_TRACE_WARNING("EncPreAcquireForSectionSync:cache-not-purged",
                          STATUS_ACCESS_DENIED);
        EncCompleteRequest(Data, STATUS_ACCESS_DENIED, 0);
        FltReleaseContext(Context);
        return EncSectionDeny;
    }

    ENC_DBG("allow: memory mapping of an encrypted file (protection 0x%08X)\n",
            Protection);
    EncSectionTraceDecision(Data, Context, "shadow-data-mapping", STATUS_SUCCESS);
    FltReleaseContext(Context);
    return EncSectionAllow;
}


FLT_PREOP_CALLBACK_STATUS
EncPreAcquireForSectionSync(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
    )
/*++

Routine Description:

 Refuses to map an encrypted file - the original mapped-view plan's option A, enabled now rather
    than in phase 7 because it is a *safety prerequisite* for handling data at
    all: a mapped view is served out of the stream's shared section and does
    not arrive as READ/WRITE requests this filter could complete, so it would
    read raw ciphertext straight past the filter (and a mapped write would put
    plaintext straight onto the volume).

    Only SyncTypeCreateSection is refused. Other reasons to acquire the section
    (the cache manager flushing, for one) must keep working, or the cache would
    stop being able to write back through the normal path.

--*/
{
    NTSTATUS status;
    PENC_STREAM_CONTEXT context = NULL;
    ENC_SECTION_DECISION decision;
    ULONG protection;

    *CompletionContext = NULL;

    status = FltGetStreamContext(FltObjects->Instance,
                                 FltObjects->FileObject,
                                 &context);

    if (!NT_SUCCESS(status) || context == NULL) {
        return EncSectionNoContextDecision(Data);
    }

    decision = EncSectionRuleGates(Data, FltObjects, context);

    if (decision == EncSectionAllow) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    if (decision == EncSectionDeny) {
        return FLT_PREOP_COMPLETE;
    }

    //
    // Only SyncTypeCreateSection is gated. Other reasons to acquire the
    // section (the cache manager flushing, for one) must keep working, or the
    // cache would stop being able to write back through the normal path.
    //
    if (Data->Iopb->Parameters.AcquireForSectionSynchronization.SyncType !=
        SyncTypeCreateSection) {

        FltReleaseContext(context);

        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    protection =
        Data->Iopb->Parameters.AcquireForSectionSynchronization.PageProtection;


    EncSectionEmitCreateTrace(Data, context, protection);

    decision = EncSectionAdoptPendingDecision(Data, context, protection);
    if (decision == EncSectionDeny) {
        return FLT_PREOP_COMPLETE;
    }
    if (decision == EncSectionAllow) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    decision = EncSectionOriginalImageDecision(Data, context, protection);
    if (decision == EncSectionDeny) {
        return FLT_PREOP_COMPLETE;
    }
    if (decision == EncSectionAllow) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    decision = EncSectionShadowViewDecision(Data, context);
    if (decision == EncSectionDeny) {
        return FLT_PREOP_COMPLETE;
    }

    decision = EncSectionProtectionDecision(Data, context, protection);

    if (decision == EncSectionAllow) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    return FLT_PREOP_COMPLETE;
}
