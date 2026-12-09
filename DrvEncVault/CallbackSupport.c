/*++

Module Name:

    CallbackSupport.c

Abstract:

    Predicates and gates shared by several callbacks: the per-operation plaintext
    view decision, B4 stale-shadow recovery, the create access-mask predicates,
    the internal-directory-name test and the own-data-file re-entry test.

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
// Local helpers defined in this file.
//

static
BOOLEAN
EncShadowRecoveryRateLimited(
    _Inout_ PENC_STREAM_CONTEXT Context
    );
static
NTSTATUS
EncB2bQuerySourceByPath(
    _In_ PFLT_INSTANCE Instance,
    _In_ PENC_STREAM_CONTEXT Context,
    _Out_ PULONGLONG FileId,
    _Out_ PULONGLONG EndOfFile,
    _Out_ PLONGLONG ChangeTime,
    _Out_ PLONGLONG LastWriteTime
    )
{
    NTSTATUS status;
    HANDLE handle = NULL;
    PFILE_OBJECT fileObject = NULL;
    FILE_INTERNAL_INFORMATION internalInfo;
    FILE_STANDARD_INFORMATION standardInfo;
    FILE_BASIC_INFORMATION basicInfo;

    RtlZeroMemory(&internalInfo, sizeof(internalInfo));
    RtlZeroMemory(&standardInfo, sizeof(standardInfo));
    RtlZeroMemory(&basicInfo, sizeof(basicInfo));

    status = EncViewOpenContextOriginal(Instance, Context,
                                         FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                                         &handle, &fileObject);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = FltQueryInformationFile(Instance,
                                     fileObject,
                                     &internalInfo,
                                     sizeof(internalInfo),
                                     FileInternalInformation,
                                     NULL);
    if (NT_SUCCESS(status)) {
        status = FltQueryInformationFile(Instance,
                                         fileObject,
                                         &standardInfo,
                                         sizeof(standardInfo),
                                         FileStandardInformation,
                                         NULL);
    }
    if (NT_SUCCESS(status)) {
        status = FltQueryInformationFile(Instance,
                                         fileObject,
                                         &basicInfo,
                                         sizeof(basicInfo),
                                         FileBasicInformation,
                                         NULL);
    }

    EncFileCloseHandle(&fileObject, &handle);

    if (!NT_SUCCESS(status)) {
        return status;
    }

    *FileId = (ULONGLONG)internalInfo.IndexNumber.QuadPart;
    *EndOfFile = (ULONGLONG)standardInfo.EndOfFile.QuadPart;
    *ChangeTime = basicInfo.ChangeTime.QuadPart;
    *LastWriteTime = basicInfo.LastWriteTime.QuadPart;
    return STATUS_SUCCESS;
}


BOOLEAN
EncB2bValidateOpenShadowSource(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT StreamFileObject,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_ BOOLEAN IgnoreRateLimit
    )
{
    NTSTATUS status;
    ULONGLONG now;
    ULONGLONG previous;
    ULONGLONG fileId = 0;
    ULONGLONG endOfFile = 0;
    LONGLONG changeTime = 0;
    LONGLONG lastWriteTime = 0;

    if (Context == NULL ||
        Context->ViewKind != EncViewKindShadow ||
        EncContextOriginalPath(Context)->Length == 0) {
        return TRUE;
    }

    //
    // B2b-1: only the PASSIVE ordinary paths. Paging/high-IRQL callers keep
    // the previous fail-closed generation behavior.
    //
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        return TRUE;
    }

    now = KeQueryInterruptTime();
    previous = Context->LastSourceValidationTick;

    if (previous != 0 && now - previous < 10ull * 1000ull * 1000ull) {
        return TRUE;
    }

    if (InterlockedCompareExchange64(
            (volatile LONG64 *)&Context->LastSourceValidationTick,
            (LONG64)now,
            (LONG64)previous) != (LONG64)previous) {
        return TRUE;
    }

    status = EncB2bQuerySourceByPath(Instance,
                                     Context,
                                     &fileId,
                                     &endOfFile,
                                     &changeTime,
                                     &lastWriteTime);

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("read:source-validation-query", status);
        EncServiceRecordEvent(ENC_EVENT_SHADOW_STALE,
                              STATUS_ACCESS_DENIED,
                              EncContextOriginalPath(Context));
        return FALSE;
    }

    if (!Context->SourceValidationSeeded) {
        Context->LastSourceFileId = fileId;
        Context->LastSourceEndOfFile = endOfFile;
        Context->LastSourceChangeTime = changeTime;
        Context->LastSourceLastWriteTime = lastWriteTime;
        Context->SourceValidationSeeded = TRUE;
        return TRUE;
    }

    if (Context->LastSourceFileId == fileId &&
        Context->LastSourceEndOfFile == endOfFile &&
        Context->LastSourceChangeTime == changeTime &&
        Context->LastSourceLastWriteTime == lastWriteTime) {
        return TRUE;
    }

    //
    // O moved outside the generation bookkeeping. Rebuild/revalidate through
    // the existing B4 path; if that fails, fail closed rather than keep
    // serving the old plaintext.
    //
    if (!EncRecoverShadowView(Instance, StreamFileObject, Context, IgnoreRateLimit)) {
        EncServiceRecordEvent(ENC_EVENT_SHADOW_STALE,
                              STATUS_ACCESS_DENIED,
                              EncContextOriginalPath(Context));
        return FALSE;
    }

    Context->LastSourceFileId = fileId;
    Context->LastSourceEndOfFile = endOfFile;
    Context->LastSourceChangeTime = changeTime;
    Context->LastSourceLastWriteTime = lastWriteTime;
    Context->SourceValidationSeeded = TRUE;

    EncServiceRecordEvent(ENC_EVENT_SHADOW_STALE,
                          STATUS_RETRY,
                          EncContextOriginalPath(Context));
    return TRUE;
}


//
// The per-operation plaintext-view verdict. TRUE when
// this operation may be served from the plaintext view: a policy is active,
// the stream is currently inside a box root (Context->InBox), and the
// *calling process* is on the trusted list.
//
// This is the multi-image model's process control. In the steady state a
// trusted process's main-image open has been redirected to the B image
// (EncPreCreate), so the only plaintext streams are shadow streams - but the
// predicate is still evaluated per operation, not per stream: a stream context
// has FCB lifetime, every process that opens the stream shares it, and the
// 2026-10-13 VM round showed that "a context exists" must never be the
// decryption decision.
//
// It gates the ordinary (non-paging) read path, the size/query/directory
// translation and the section gate. Paging I/O is *not* gated by it: paging
// callbacks run in arbitrary thread context, so the assisted object - the
// stream's image kind (Context->ViewKind) - decides there instead.
//
// **Policy off means no plaintext at all.** With no roots configured,
// encrypted files are denied outright by the data paths (EncPreCreate /
// EncPreRead / EncPreWrite / EncPreSetInformation). Plaintext files never have
// an encrypted context and are unaffected.
//
BOOLEAN
EncPlaintextViewAllowed(
    _In_ PENC_STREAM_CONTEXT Context
    )
{
    PCSTR reason;
    return EncPlaintextViewAllowedWithReason(Context, &reason);
}

// Same short-circuit checks as the ordinary predicate, evaluated once. The
// section diagnostic must describe the actual verdict, not a second policy query.
BOOLEAN
EncPlaintextViewAllowedWithReason(
    _In_ PENC_STREAM_CONTEXT Context,
    _Out_ PCSTR *Reason
    )
{
    //
    // IsEncrypted comes first since phase 5: an adoption context exists on a
    // plaintext file (nothing minted yet, or an MZ exemption), and every
    // caller of this predicate treats it as "run the encryption/translation
    // machinery" - which a plaintext file must never get.
    //
    if (!Context->IsEncrypted) {
        *Reason = "not-encrypted";
        return FALSE;
    }

    if (Context->ViewKind == EncViewKindSandbox) {
        //
        // The overlay is deliberately outside the policy roots. Its only
        // legitimate reader is a process already bound to the sandbox group;
        // direct opens of the overlay path never reach this context.
        //
        if (!EncPolicySandboxActive()) {
            *Reason = "sandbox-inactive";
            return FALSE;
        }
        if (!EncServiceBoxIsActive()) {
            *Reason = "box-inactive";
            return FALSE;
        }
        if (!EncSandboxCallerIsSandboxed()) {
            *Reason = "current-process-not-sandboxed";
            return FALSE;
        }
        *Reason = "sandbox-plaintext-view-allowed";
        return TRUE;
    }

    if (!EncPolicyIsActive()) {
        *Reason = "policy-inactive";
        return FALSE;
    }
    if (!Context->InBox) {
        *Reason = "context-outside-box";
        return FALSE;
    }

    //
    // B14 control plane: a locked box suppresses the plaintext view without
    // unloading the driver or clearing the policy. Paging I/O is not gated
    // here (it must be allowed to drain a cache that already holds plaintext).
    //
    if (!EncServiceBoxIsActive()) {
        *Reason = "box-inactive";
        return FALSE;
    }

    //
    // The trust decision comes last: it is the expensive one (per-process
    // image lookup, cached in Policy.c) and the cheap gates above already
    // decide most operations.
    //
    if (!EncPolicyIsCallerTrusted()) {
        *Reason = "current-process-untrusted";
        return FALSE;
    }
    *Reason = "plaintext-view-allowed";
    return TRUE;
}


BOOLEAN
EncRecoverShadowView(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT StreamFileObject,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_ BOOLEAN IgnoreRateLimit
    )
{
    NTSTATUS status;
    UNICODE_STRING renewedShadow;

    if (Context->ViewKind != EncViewKindShadow ||
        !Context->IsEncrypted ||
        EncContextOriginalPath(Context)->Buffer == NULL ||
        EncContextShadowPath(Context)->Buffer == NULL ||
        Context->ShadowFileId == 0 ||
        Context->ShadowImageId == 0) {

        return FALSE;
    }

    if (Context->ShadowRecoveryInProgress) {
        return FALSE;
    }

    if (KeGetCurrentIrql() != PASSIVE_LEVEL ||
        (!IgnoreRateLimit && EncShadowRecoveryRateLimited(Context))) {

        ENC_TRACE_WARNING("shadow-recover:rate", STATUS_ACCESS_DENIED);
        return FALSE;
    }

    RtlZeroMemory(&renewedShadow, sizeof(renewedShadow));

    Context->ShadowRecoveryInProgress = TRUE;

    EncTraceDataStage(Context, StreamFileObject, "recover-ensure-begin",
                      STATUS_PENDING, 0, 0);
    status = EncViewEnsureShadow(Instance,
                                 EncContextOriginalPath(Context),
                                 Context->ShadowImageId,
                                 &renewedShadow);
    EncTraceDataStage(Context, StreamFileObject, "recover-ensure-end",
                      status, 0, 0);

    Context->ShadowRecoveryInProgress = FALSE;

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("shadow-recover:ensure", status);
        EncViewFreePath(&renewedShadow);
        return FALSE;
    }

    if (renewedShadow.Buffer == NULL ||
        !RtlEqualUnicodeString(&renewedShadow,
                               EncContextShadowPath(Context),
                               TRUE)) {

        ENC_TRACE_WARNING("shadow-recover:path", STATUS_INVALID_DEVICE_STATE);
        EncViewFreePath(&renewedShadow);
        return FALSE;
    }

    EncViewFreePath(&renewedShadow);

    //
    // Load O's new PlainSize/format into the context before the operation is
    // retried. The old plaintext cache pages are dropped before any retry:
    // otherwise the cache could still serve bytes from the pre-rebuild S.
    //
    EncTraceDataStage(Context, StreamFileObject, "recover-refresh-begin",
                      STATUS_PENDING, 0, 0);
    status = EncViewRefreshContextFromShadowEx(Instance,
                                               StreamFileObject,
                                               Context,
                                               FALSE);
    EncTraceDataStage(Context, StreamFileObject, "recover-refresh-end",
                      status, 0, 0);

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("shadow-recover:refresh", status);
        return FALSE;
    }

    EncTraceDataStage(Context, StreamFileObject, "recover-purge-begin",
                      STATUS_PENDING, 0, 0);
    status = EncPagingPurgeStreamCache(Instance,
                                       StreamFileObject,
                                       Context);
    EncTraceDataStage(Context, StreamFileObject, "recover-purge-end",
                      status, 0, 0);

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("shadow-recover:purge", status);
        return FALSE;
    }

    Context->ViewGeneration =
        EncViewGetFileGeneration(Context->ShadowFileId);
    InterlockedExchange(&Context->DeferredWriteStatus, STATUS_SUCCESS);
    Context->WriteBackStale = FALSE;

    TraceLoggingWrite(g_hEncVaultTraceProvider,
                      "EncShadowRecover",
                      TraceLoggingLevel(TRACE_LEVEL_INFORMATION),
                      TraceLoggingCountedWideString(
                          EncContextShadowPath(Context)->Buffer,
                          (unsigned)(EncContextShadowPath(Context)->Length / sizeof(WCHAR)),
                          "ShadowPath"),
                      TraceLoggingUInt64(Context->ViewGeneration,
                                         "Generation"));

    return TRUE;
}


//
// B4: transparent recovery of a stale B image.
//
// B1 makes a stale B fail closed, which is safe but forces the application to
// close and reopen the file. B4 rebuilds S from the current O through the
// existing EncViewEnsureShadow path, refreshes the cached PlainSize/format
// from the rebuilt header, flushes the old plaintext cache, and lets the
// caller retry the SAME operation once.
//
// Rules:
//  - only ordinary (non-paging) operations at PASSIVE_LEVEL;
//  - never when WriteBackStale marks a failed S->O write-back (S may hold data
//    that O does not - rebuilding would discard it);
//  - one attempt per second per context, so a hot writer cannot create a
//    rebuild storm;
//  - if rebuild, cache purge, key refresh or the retry fails, fail closed
//    exactly as B1 did.
//
#define ENC_SHADOW_RECOVERY_INTERVAL 10000000ULL   // 1 s in 100 ns units

static
BOOLEAN
EncShadowRecoveryRateLimited(
    _Inout_ PENC_STREAM_CONTEXT Context
    )
{
    ULONGLONG now = KeQueryInterruptTime();

    if (Context->LastShadowRecoveryTick != 0 &&
        (now - Context->LastShadowRecoveryTick) <
            ENC_SHADOW_RECOVERY_INTERVAL) {

        return TRUE;
    }

    Context->LastShadowRecoveryTick = now;
    return FALSE;
}


//
// Is this directory-entry name one of the private image directories? The
// enumeration post-op removes these entries from application listings, so the
// multi-image namespace stays invisible even though it lives under the box
// root. The comparison is case-insensitive (NTFS is).
//
BOOLEAN
EncIsInternalImageDirName(
    _In_reads_bytes_(NameBytes) PCWSTR Name,
    _In_ ULONG NameBytes
    )
{
    UNICODE_STRING given;
    UNICODE_STRING shadowRoot;

    if (Name == NULL || NameBytes == 0 || NameBytes > 0xFFFF) {
        return FALSE;
    }

    given.Buffer = (PWCH)Name;
    given.Length = (USHORT)NameBytes;
    given.MaximumLength = (USHORT)NameBytes;

    RtlInitUnicodeString(&shadowRoot, ENC_SHADOW_DIR_NAME);

    return RtlEqualUnicodeString(&given, &shadowRoot, TRUE);
}


//
// Whether this file object is one the driver currently has open for its own
// ciphertext I/O. The check is plain pointer identity against the stream
// context's OpenDataFiles slots (EncOpenDataFile / EncCloseDataFile). An
// FLT_FILE_CONTEXT marker was tried first and proved unusable in the VM - an
// application's file object came back marked without this driver ever having
// set anything on it, and the read path then handed out ciphertext - so
// nothing here depends on FltMgr context semantics anymore.
//
BOOLEAN
EncIsOwnDataFile(
    _In_ PENC_STREAM_CONTEXT Context,
    _In_ PFILE_OBJECT FileObject
    )
{
    ULONG i;

    for (i = 0; i < ENC_MAX_OPEN_DATA_FILES; i++) {
        if (Context->OpenDataFiles[i] == FileObject) {
            return TRUE;
        }
    }

    return FALSE;
}


//
// Whether the create carried a disposition that truncates an existing file.
//
BOOLEAN
EncCreateTruncates(
    _In_ PFLT_CALLBACK_DATA Data
    )
{
    ULONG disposition = (Data->Iopb->Parameters.Create.Options >> 24) & 0xFF;

    return disposition == FILE_SUPERSEDE ||
           disposition == FILE_OVERWRITE ||
           disposition == FILE_OVERWRITE_IF;
}


//
// Does this create ask to write (or create/truncate) the file it targets?
// Used by the multi-image router to refuse an untrusted process the A image's
// write handles on an existing encrypted file. A non-controlled process may
// add a file to the box, but must not rewrite one that is already there.
//
// Generics are included because the security context carries the requested
// mask, not the post-access-check grant: an open that says GENERIC_WRITE or
// MAXIMUM_ALLOWED may be granted write access, so it counts as a write here.
// An access mask with no file bits at all (attribute-only opens) is not a
// write.
//
BOOLEAN
EncCreateRequestsWrite(
    _In_ PFLT_CALLBACK_DATA Data
    )
{
    ULONG disposition = (Data->Iopb->Parameters.Create.Options >> 24) & 0xFF;
    ACCESS_MASK access = 0;

    if (Data->Iopb->Parameters.Create.SecurityContext != NULL) {
        access = Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess;
    }

    if (disposition == FILE_SUPERSEDE ||
        disposition == FILE_OVERWRITE ||
        disposition == FILE_OVERWRITE_IF) {
        return TRUE;
    }

    if (BooleanFlagOn(access,
                      DELETE |
                          WRITE_DAC |
                          WRITE_OWNER |
                          FILE_WRITE_DATA |
                          FILE_APPEND_DATA |
                          FILE_WRITE_EA |
                          FILE_WRITE_ATTRIBUTES)) {
        return TRUE;
    }

    //
    // Only single-bit masks here. FILE_GENERIC_WRITE / FILE_ALL_ACCESS are
    // *combinations* (both contain SYNCHRONIZE and READ_CONTROL), so testing
    // them with & matches a plain read open (FILE_GENERIC_READ = 0x120089) and
    // turns every trusted read into a "write intent" (found by the ETL round of
    // 2026-10-21: create:b-image-read-only on Access=0x120089, Disposition=1).
    // The specific write bits above already cover both combinations.
    //
    if (BooleanFlagOn(access,
                      GENERIC_WRITE | GENERIC_ALL | MAXIMUM_ALLOWED)) {
        return TRUE;
    }

    return FALSE;
}


//
// Write intent: does this create ask to modify file content? Metadata
// operations (delete, rename, ACL, attributes) are governed by their own
// permission bits, so this predicate deliberately ignores DELETE/WRITE_DAC/
// WRITE_OWNER/WRITE_ATTRIBUTES.
//
BOOLEAN
EncCreateWantsContentWrite(
    _In_ PFLT_CALLBACK_DATA Data
    )
{
    ULONG disposition = (Data->Iopb->Parameters.Create.Options >> 24) & 0xFF;
    ACCESS_MASK access = 0;

    if (Data->Iopb->Parameters.Create.SecurityContext != NULL) {
        access = Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess;
    }

    if (disposition == FILE_SUPERSEDE ||
        disposition == FILE_OVERWRITE ||
        disposition == FILE_OVERWRITE_IF) {
        return TRUE;
    }

    return BooleanFlagOn(access,
                         FILE_WRITE_DATA |
                             FILE_APPEND_DATA |
                             GENERIC_WRITE |
                             GENERIC_ALL |
                             MAXIMUM_ALLOWED);
}


BOOLEAN
EncFileAttributesUnsupported(
    _In_ ULONG FileAttributes
    )
/*++

Routine Description:

    A3: TRUE when the file carries an NTFS attribute whose storage semantics
    break the driver's non-cached ciphertext layout. FILE_ATTRIBUTE_COMPRESSED
    makes non-cached I/O fail; FILE_ATTRIBUTE_ENCRYPTED (EFS) refuses non-cached
    I/O and stores another layer over the bytes; FILE_ATTRIBUTE_SPARSE_FILE
    makes the physical range allocation differ from the layout.

--*/
{
    return BooleanFlagOn(FileAttributes,
                         FILE_ATTRIBUTE_COMPRESSED |
                             FILE_ATTRIBUTE_ENCRYPTED |
                             FILE_ATTRIBUTE_SPARSE_FILE);
}


//
// Does this create ask for file data at all (read, execute, append or write)?
// Metadata-only opens - attribute queries, directory traversal, delete
// handles - do not, and must keep working for untrusted processes even on
// streams they may not read.
//
BOOLEAN
EncCreateWantsData(
    _In_ PFLT_CALLBACK_DATA Data
    )
{
    ULONG disposition = (Data->Iopb->Parameters.Create.Options >> 24) & 0xFF;
    ACCESS_MASK access = 0;

    if (Data->Iopb->Parameters.Create.SecurityContext != NULL) {
        access = Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess;
    }

    if (disposition == FILE_SUPERSEDE ||
        disposition == FILE_CREATE ||
        disposition == FILE_OVERWRITE ||
        disposition == FILE_OVERWRITE_IF) {
        return TRUE;
    }

    if (BooleanFlagOn(access,
                      FILE_READ_DATA |
                          FILE_WRITE_DATA |
                          FILE_APPEND_DATA |
                          FILE_EXECUTE)) {
        return TRUE;
    }

    //
    // Single-bit masks only (see EncCreateRequestsWrite): FILE_GENERIC_* and
    // FILE_ALL_ACCESS share SYNCHRONIZE/READ_CONTROL with other access masks
    // and must not be used as bits.
    //
    if (BooleanFlagOn(access,
                      GENERIC_READ | GENERIC_WRITE | GENERIC_ALL |
                          MAXIMUM_ALLOWED)) {
        return TRUE;
    }

    return FALSE;
}


//
// Separate read intent from write intent: an application that opens the file
// for reading is a read open, but a metadata open (attributes, ACL,
// delete-only handles) must not be treated as one.
//
BOOLEAN
EncCreateWantsReadData(
    _In_ PFLT_CALLBACK_DATA Data
    )
{
    ACCESS_MASK access = 0;

    if (Data->Iopb->Parameters.Create.SecurityContext != NULL) {
        access = Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess;
    }

    if (BooleanFlagOn(access,
                      FILE_READ_DATA | FILE_EXECUTE | GENERIC_READ |
                          GENERIC_ALL | MAXIMUM_ALLOWED)) {
        return TRUE;
    }

    //
    // A truncating/superseding create is a write, not a read.
    //
    return FALSE;
}


//
// May a trusted process's open of the main image be redirected to the B image?
//
// The redirect is the SimRep technique (replace the file object's name, then
// complete the create with STATUS_REPARSE / IO_REPARSE, which restarts the
// create on the IRP path). Shapes that cannot take it keep the pre-multi-image
// behavior:
//
//   * directory opens and target-directory lookups (a rename target) have no
//     data stream, and redirecting the *parent* of a rename would move the
//     wrong object;
//   * a reparse-point open asks for the link itself, not the target;
//   * a relative open cannot be expressed as the replaced absolute name;
//   * DELETE / FILE_DELETE_ON_CLOSE are rename/delete handles - the A/B
//     namespace sync for those lands in a later phase, and redirecting them
//     would silently detach the original;
//   * FILE_COMPLETE_IF_OPLOCKED documents that a filter must not initiate
//     creates/reads/writes inside that create path - and the B image may need
//     to be created right here.
//
BOOLEAN
EncCreateRedirectEligible(
    _In_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects
    )
{
    ULONG options = Data->Iopb->Parameters.Create.Options;
    ACCESS_MASK access = 0;

    if (FlagOn(options, FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT |
                            FILE_COMPLETE_IF_OPLOCKED | FILE_DELETE_ON_CLOSE)) {
        return FALSE;
    }

    if (FlagOn(Data->Iopb->OperationFlags, SL_OPEN_TARGET_DIRECTORY)) {
        return FALSE;
    }

    if (FltObjects->FileObject->RelatedFileObject != NULL) {
        return FALSE;
    }

    if (Data->Iopb->Parameters.Create.SecurityContext != NULL) {
        access = Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess;
    }

    if (BooleanFlagOn(access, DELETE | WRITE_DAC | WRITE_OWNER) &&
        !EncCreateWantsData(Data)) {
        //
        // A metadata-only rename/delete handle keeps the A-image path (the
        // stage-1 B image is read-only for namespace changes). A data-bearing
        // handle may additionally carry DELETE/WRITE_DAC/WRITE_OWNER for
        // cleanup: WPS opens its in-box temp document with such a mask, and
        // denying it made the document look occupied. Route that shape to B;
        // its later namespace changes still hit the B-image gate and fail
        // closed until the rename/delete sync lands.
        //
        return FALSE;
    }

    return TRUE;
}


//
// Shared epilogue for the ordinary data-path pre-operations: complete the
// request with the status/information the caller chose, close the
// per-operation data handle (the close tolerates a handle that was never
// opened), release the stream context exactly once, and return the
// FLT_PREOP_COMPLETE the caller propagates.
//
FLT_PREOP_CALLBACK_STATUS
EncFinishRequest(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ NTSTATUS Status,
    _In_ ULONG_PTR Information,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_opt_ PFILE_OBJECT DataFileObject,
    _In_opt_ HANDLE DataHandle
    )
{
    EncCompleteRequest(Data, Status, Information);
    EncCloseDataFile(Context, DataFileObject, DataHandle);
    FltReleaseContext(Context);

    return FLT_PREOP_COMPLETE;
}
