/*++

Module Name:

    CallbackCreate.c

Abstract:

    The multi-image create router: EncPreCreate decides the view (A/B/adoption/
    raw) and EncPostCreate attaches the stream context and settles the create.

    Part of the Callbacks.c split (2026-11-01): one IRP family or one coherent
    piece of the data path per file. Cross-file helpers are declared in
    CallbacksPrivate.h; the public entry points of the original translation
    unit are unchanged and still declared in Driver.h / Service.h.

Environment:

    Kernel mode (file system minifilter)

--*/

#include "Driver.h"
#include "CallbacksPrivate.h"
#include "FilePermissions.h"
//
// Local helpers defined in this file.
//

static
VOID
EncTraceCreateInfo(
    _In_ PFLT_CALLBACK_DATA Data,
    _In_opt_ PCUNICODE_STRING Name,
    _In_ ULONG Phase,
    _In_ ULONG Shadow,
    _In_ ULONG Trusted,
    _In_ ULONG InBox,
    _In_ ULONG Probe,
    _In_ NTSTATUS Status,
    _In_ ULONG RedirectEligible
    );

//
// EncPreCreate's branch bodies, extracted verbatim so the router reads as the
// decision list it is (2026-11-02 function split). Parameter names deliberately
// match the original local names, so the extracted bodies are unchanged code.
//

//
// One epilogue for every terminal branch of the create router and its branch
// helpers: release the name information and the header buffer, release an
// attached stream context when the branch created one, and complete the
// request only for a branch that actually decides the create
// (FLT_PREOP_COMPLETE). Pass-through and with-callback results leave the
// request to the file system.
//
static
FLT_PREOP_CALLBACK_STATUS
EncCreateFinish(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ NTSTATUS Status,
    _In_ ULONG_PTR Information,
    _In_ FLT_PREOP_CALLBACK_STATUS Result,
    _In_opt_ PENC_FILE_HEADER Header,
    _In_opt_ PFLT_FILE_NAME_INFORMATION NameInfo,
    _In_opt_ PENC_STREAM_CONTEXT Context
    )
{
    if (Context != NULL) {
        FltReleaseContext(Context);
    }

    ENC_RELEASE_NAME_INFO(NameInfo);

    if (Header != NULL) {
        FltFreePoolAlignedWithTag(FltObjects->Instance, Header, ENC_POOL_TAG);
    }

    if (Result == FLT_PREOP_COMPLETE) {
        EncCompleteRequest(Data, Status, Information);
    }

    return Result;
}


static
FLT_PREOP_CALLBACK_STATUS
EncCreateShadowImageOpen(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PENC_FILE_HEADER header,
    _In_ PFLT_FILE_NAME_INFORMATION nameInfo,
    _In_ BOOLEAN trusted,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
    )
{
    NTSTATUS status;
    PENC_STREAM_CONTEXT context = NULL;
    ENC_PROBE_RESULT probe = EncProbeSkipped;


            //
            // The redirected create arrives here from the trusted process
            // that opened the main image. Anyone else - and every directory
            // open inside the private namespace - is refused outright.
            //
            ENC_DBG_LVL(DPFLTR_TRACE_LEVEL,
                        "create: B-image open trusted=%u write=%u disposition=%u access=0x%08X options=0x%08X\n",
                        (ULONG)trusted,
                        (ULONG)EncCreateRequestsWrite(Data),
                        (Data->Iopb->Parameters.Create.Options >> 24) & 0xFF,
                        Data->Iopb->Parameters.Create.SecurityContext != NULL
                            ? Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess
                            : 0,
                        Data->Iopb->Parameters.Create.Options);

            if (!trusted ||
                FlagOn(Data->Iopb->Parameters.Create.Options, FILE_DIRECTORY_FILE)) {

                ENC_TRACE_WARNING("create:shadow-access", STATUS_ACCESS_DENIED);

                return EncCreateFinish(FltObjects, Data, STATUS_ACCESS_DENIED, 0,
                                       FLT_PREOP_COMPLETE,
                                       header, nameInfo, NULL);
            }

            //
            // Multi-image stage 2: a write handle on the B image is admitted.
            // The branch above already required a trusted caller, and the
            // redirect that brings a main-image write open here also came from
            // a trusted process; every write is mirrored to O by the data path
            // (which additionally refuses a stale shadow or a context without
            // OriginalPath). This used to be the stage-1 read-only backstop.
            //

            status = EncProbeTargetCreate(Data, FltObjects, header, &probe);

            ENC_DBG_LVL(DPFLTR_TRACE_LEVEL,
                        "create: B-image probe=%u status=0x%08X\n",
                        (ULONG)probe,
                        status);

            EncTraceCreateInfo(Data, &nameInfo->Name, 2, 1,
                               (ULONG)trusted, 1, (ULONG)probe, status, 0);

            if (probe == EncProbeSkipped) {
                //
                // Two shapes: FILE_CREATE on the shadow the main-image open
                // just materialized - the file system gives the application
                // the same collision it would have given for the original -
                // or a data-less / target-directory open with no data stream
                // to decrypt.
                //
                return EncCreateFinish(FltObjects, Data, STATUS_SUCCESS, 0,
                                       FLT_PREOP_SUCCESS_NO_CALLBACK,
                                       header, nameInfo, NULL);
            }

            if (!NT_SUCCESS(status) || probe != EncProbeEncrypted) {
                //
                // A shadow that is missing or not an EDLP file is an internal
                // state error; one that is corrupt cannot be decrypted. Fail
                // closed rather than serve anything from this namespace.
                //
                if (NT_SUCCESS(status)) {
                    status = STATUS_FILE_CORRUPT_ERROR;
                }

                ENC_TRACE_ERROR("create:shadow-probe", status);

                return EncCreateFinish(FltObjects, Data, status, 0,
                                       FLT_PREOP_COMPLETE,
                                       header, nameInfo, NULL);
            }

            status = EncAllocateStreamContext(header, EncViewKindShadow, &context);

            if (!NT_SUCCESS(status)) {
                ENC_TRACE_ERROR("FltAllocateContext", status);

                return EncCreateFinish(FltObjects, Data, status, 0,
                                       FLT_PREOP_COMPLETE,
                                       header, nameInfo, NULL);
            }

            //
            // Multi-image stage 2: record O's path so a write through this
            // handle can be mirrored back. Derive it from S's name; a write
            // handle without the path cannot be served, so it fails closed.
            //
            {
                UNICODE_STRING mainPath;
                NTSTATUS pathStatus;
                ULONGLONG shadowFileId = 0;
                ULONGLONG shadowImageId = 0;

                RtlZeroMemory(&mainPath, sizeof(mainPath));

                //
                // The multi-B identity is mandatory. A path under __@BFiles
                // without IMG-<ImageId> is the retired stage 1/2 layout; do
                // not serve it as a B image (read or write).
                //
                if (!EncViewGetShadowIdentity(&nameInfo->Name,
                                              &shadowFileId,
                                              &shadowImageId)) {

                    ENC_TRACE_ERROR("create:shadow-identity",
                                    STATUS_FILE_CORRUPT_ERROR);

                    return EncCreateFinish(FltObjects, Data,
                                           STATUS_FILE_CORRUPT_ERROR, 0,
                                           FLT_PREOP_COMPLETE,
                                           header, nameInfo, context);
                }

                pathStatus = EncViewShadowToMainPath(&nameInfo->Name, &mainPath);

                if (!NT_SUCCESS(pathStatus)) {
                    ENC_TRACE_ERROR("create:shadow-path", pathStatus);

                    return EncCreateFinish(FltObjects, Data,
                                           STATUS_ACCESS_DENIED, 0,
                                           FLT_PREOP_COMPLETE,
                                           header, nameInfo, context);
                }

                pathStatus = EncContextSetOriginalPath(context, &mainPath);
                EncViewFreePath(&mainPath);

                if (NT_SUCCESS(pathStatus)) {
                    pathStatus = EncContextSetShadowIdentity(context,
                                                             shadowFileId,
                                                             shadowImageId,
                                                             &nameInfo->Name);

                    if (NT_SUCCESS(pathStatus)) {
                        context->ViewGeneration =
                            EncViewGetFileGeneration(shadowFileId);
                    }
                }

                if (!NT_SUCCESS(pathStatus)) {
                    ENC_TRACE_ERROR("create:shadow-context", pathStatus);

                    return EncCreateFinish(FltObjects, Data,
                                           STATUS_ACCESS_DENIED, 0,
                                           FLT_PREOP_COMPLETE,
                                           header, nameInfo, context);
                }
            }

            //
            // The application's FILE_FLAG_NO_BUFFERING is stripped for the
            // same reason as on any encrypted stream: it imposes sector
            // alignment on the application's own requests, which ordinary
            // applications do not provide, and this driver does its own
            // ciphertext I/O regardless.
            //
            if (FlagOn(Data->Iopb->Parameters.Create.Options,
                       FILE_NO_INTERMEDIATE_BUFFERING)) {
                Data->Iopb->Parameters.Create.Options &=
                    ~(ULONG)FILE_NO_INTERMEDIATE_BUFFERING;
                FltSetCallbackDataDirty(Data);
            }

            *CompletionContext = context;

            ENC_DBG_LVL(DPFLTR_TRACE_LEVEL,
                        "create: B-image context attached (shadow stream)\n");

            return EncCreateFinish(FltObjects, Data, STATUS_SUCCESS, 0,
                                   FLT_PREOP_SUCCESS_WITH_CALLBACK,
                                   header, nameInfo, NULL);
}


static
FLT_PREOP_CALLBACK_STATUS
EncCreateMainEncrypted(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PENC_FILE_HEADER header,
    _In_ PFLT_FILE_NAME_INFORMATION nameInfo,
    _In_ BOOLEAN trusted,
    _In_ BOOLEAN writeIntent,
    _In_ ENC_PROBE_RESULT probe
    )
{
    NTSTATUS status;

    //
    // An overlay EDLP header must never be served as an in-box document.
    // The flags are the format's discriminator, so reject it here rather
    // than letting a copied overlay ciphertext look like a normal box file.
    //
    if (FlagOn(header->Flags, ENC_HEADER_FLAG_OVERLAY)) {
        ENC_TRACE_WARNING("create:overlay-header-in-box", STATUS_ACCESS_DENIED);
        return EncCreateFinish(FltObjects, Data, STATUS_ACCESS_DENIED, 0,
                               FLT_PREOP_COMPLETE, header, nameInfo, NULL);
    }

                //
                // Management-image rule (multi-image VM round 2026-10-26): the
                // key service trusts itself so it can read plaintext in the
                // box for the sweep, but an encrypted file must be served as
                // the raw A image, not redirected to a B image. Otherwise the
                // periodic sweep creates a shadow copy of every box file (and
                // that shadow goes stale after the next trusted write), which
                // the multi-B/write-back acceptance caught as a third, stale
                // B image. The service only needs the raw bytes to sniff the
                // EDLP magic. A write open still takes the normal B path;
                // the forced conversion above is the one raw-A write window.
                //
                if (trusted &&
                    !EncCreateRequestsWrite(Data) &&
                    EncPolicyIsCallerManagementImage()) {

                    return EncCreateFinish(FltObjects, Data, STATUS_SUCCESS, 0,
                                           FLT_PREOP_SUCCESS_NO_CALLBACK,
                                           header, nameInfo, NULL);
                }

                if (trusted) {

                    //
                    // ReplaceFile opens the destination with DELETE and no
                    // sharing mode. Redirecting that open to the B image makes
                    // ReplaceFile see a different final name (the shadow); WPS
                    // then reports ERROR_INVALID_NAME and wraps it as
                    // 0x80004005. A no-share DELETE open does not read user
                    // data; let it address O directly. The source is the
                    // in-box temp, which the set-info lifecycle converts or
                    // renames. This is the first slice of the publish path.
                    //
                    {
                        ACCESS_MASK replaceAccess =
                            Data->Iopb->Parameters.Create.SecurityContext != NULL
                                ? Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess
                                : 0;

                        if ((replaceAccess & DELETE) != 0 &&
                            Data->Iopb->Parameters.Create.ShareAccess == 0) {

                            ENC_TRACE_WARNING("create:replace-target-bypass",
                                              STATUS_SUCCESS);

                            return EncCreateFinish(FltObjects, Data,
                                                   STATUS_SUCCESS, 0,
                                                   FLT_PREOP_SUCCESS_NO_CALLBACK,
                                                   header, nameInfo, NULL);
                        }
                    }

                    //
                    // Multi-image stage 2: writable opens (including truncating
                    // creates) are admitted and redirected to the B image. The
                    // data path mirrors every ciphertext record to O, publishes
                    // the header there, and EncApplyPendingReset/
                    // EncApplySetEndOfFile apply the matching physical EOF to O.
                    //

                    //
                    // A trusted process gets the B image. The redirect can
                    // only run on the IRP path, at PASSIVE_LEVEL, and only for
                    // the create shapes the replaced name can express (see
                    // EncCreateRedirectEligible).
                    //
                    ENC_DBG_LVL(DPFLTR_TRACE_LEVEL,
                                "create: trusted redirect eligible=%u irql=%u\n",
                                (ULONG)EncCreateRedirectEligible(Data, FltObjects),
                                KeGetCurrentIrql());

                    EncTraceCreateInfo(Data, &nameInfo->Name, 4, 0, 1, 1,
                                       (ULONG)probe, STATUS_SUCCESS,
                                       (ULONG)EncCreateRedirectEligible(Data, FltObjects));

                    if (EncCreateRedirectEligible(Data, FltObjects) &&
                        KeGetCurrentIrql() == PASSIVE_LEVEL) {

                        UNICODE_STRING shadowName;
                        ULONGLONG imageId = 0;

                        RtlZeroMemory(&shadowName, sizeof(shadowName));

                        //
                        // Multi-B (multi-image stage 3): the B image is per
                        // trusted image. The caller is already known trusted; a
                        // failure to resolve its ImageId is fail-closed rather
                        // than a silent fall back to a shared legacy layout.
                        //
                        if (!EncPolicyGetCallerTrustedImageId(&imageId) ||
                            imageId == 0) {
                            ENC_TRACE_ERROR("EncPolicyGetCallerTrustedImageId",
                                            STATUS_ACCESS_DENIED);

                            return EncCreateFinish(FltObjects, Data, STATUS_ACCESS_DENIED, 0,
                                                   FLT_PREOP_COMPLETE,
                                                   header, nameInfo, NULL);
                        }

                        status = EncViewEnsureShadow(FltObjects->Instance,
                                                     &nameInfo->Name,
                                                     imageId,
                                                     &shadowName);

                        if (!NT_SUCCESS(status)) {
                            ENC_DBG_LVL(DPFLTR_TRACE_LEVEL,
                                        "create: EnsureShadow failed 0x%08X\n",
                                        status);
                            ENC_TRACE_ERROR("EncViewEnsureShadow", status);

                            return EncCreateFinish(FltObjects, Data, status, 0,
                                                   FLT_PREOP_COMPLETE,
                                                   header, nameInfo, NULL);
                        }

                        ENC_DBG_LVL(DPFLTR_TRACE_LEVEL,
                                    "create: shadow ready %wZ\n",
                                    &shadowName);

                        status = IoReplaceFileObjectName(FltObjects->FileObject,
                                                         shadowName.Buffer,
                                                         shadowName.Length);

                        ENC_DBG_LVL(DPFLTR_TRACE_LEVEL,
                                    "create: IoReplaceFileObjectName status=0x%08X\n",
                                    status);

                        EncViewFreePath(&shadowName);

                        if (!NT_SUCCESS(status)) {
                            ENC_TRACE_ERROR("IoReplaceFileObjectName", status);

                            return EncCreateFinish(FltObjects, Data, status, 0,
                                                   FLT_PREOP_COMPLETE,
                                                   header, nameInfo, NULL);
                        }

                        TraceLoggingWrite(g_hEncVaultTraceProvider,
                                          "EncViewRedirect",
                                          TraceLoggingLevel(TRACE_LEVEL_INFORMATION),
                                          TraceLoggingCountedWideString(
                                              nameInfo->Name.Buffer,
                                              (unsigned)(nameInfo->Name.Length /
                                                         sizeof(WCHAR)),
                                              "Main"));

                        return EncCreateFinish(FltObjects, Data, STATUS_REPARSE, IO_REPARSE,
                                               FLT_PREOP_COMPLETE,
                                               header, nameInfo, NULL);
                    }

                    //
                    // A metadata/rename/delete handle, or a create that cannot
                    // do its own I/O in the create path. A metadata handle
                    // keeps the raw view of the original (no context, physical
                    // sizes, no decryption; the A/B rename-delete sync lands
                    // in a later phase). A data-bearing open must not: the
                    // trusted process would silently read the raw layout
                    // instead of plaintext, so it is refused (fail closed).
                    //
                    if (EncCreateWantsData(Data)) {
                        ENC_TRACE_WARNING("create:trusted-unredirected", STATUS_ACCESS_DENIED);
                        EncServiceRecordEvent(ENC_EVENT_OPEN_DENIED,
                                              STATUS_ACCESS_DENIED,
                                              &nameInfo->Name);

                        return EncCreateFinish(FltObjects, Data, STATUS_ACCESS_DENIED, 0,
                                               FLT_PREOP_COMPLETE,
                                               header, nameInfo, NULL);
                    }

                    return EncCreateFinish(FltObjects, Data, STATUS_SUCCESS, 0,
                                           FLT_PREOP_SUCCESS_NO_CALLBACK,
                                           header, nameInfo, NULL);
                }

                //
                // An untrusted process on an existing encrypted file: the A
                // image. The raw ciphertext view is readable at the physical
 // size; any write access is refused. No context
                // is attached - there is nothing to decrypt for this caller.
                //
                if (writeIntent) {
                    ENC_TRACE_WARNING("create:a-image-write", STATUS_ACCESS_DENIED);
                    EncServiceRecordEvent(ENC_EVENT_OPEN_DENIED,
                                          STATUS_ACCESS_DENIED,
                                          &nameInfo->Name);

                    return EncCreateFinish(FltObjects, Data, STATUS_ACCESS_DENIED, 0,
                                           FLT_PREOP_COMPLETE,
                                           header, nameInfo, NULL);
                }

                return EncCreateFinish(FltObjects, Data, STATUS_SUCCESS, 0,
                                       FLT_PREOP_SUCCESS_NO_CALLBACK,
                                       header, nameInfo, NULL);
}


//
// Box creation is open to trusted processes only. A new in-box file created by
// a trusted process is an uncommitted draft by definition (Doc/06 §4.3):
// it is adopted and encrypted on its first write like any other in-box file,
// and only one rename that replaces an existing server-managed file can make
// it permanent (the commit rule in CallbackSetInfo.c).
//
// There is deliberately no file-name, extension or per-application list here:
// applications generate temp names freely (random, localized, in
// subdirectories) and the lifecycle - create, write, replace - is the only
// reliable signal. Untrusted processes still cannot create anything in the
// box, and server delivery is a kernel-side ingest that never reaches this
// branch.
//

static
FLT_PREOP_CALLBACK_STATUS
EncCreateMainMissing(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PENC_FILE_HEADER header,
    _In_ PFLT_FILE_NAME_INFORMATION nameInfo,
    _In_ BOOLEAN trusted,
    _In_ ULONG disposition,
    _In_ ENC_PROBE_RESULT probe,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
    )
{
    NTSTATUS status;
    PENC_STREAM_CONTEXT context = NULL;


                //
                // The probe skips a FILE_CREATE because it can never collide
                // with an existing file; that is the one skipped shape which
                // is a brand-new data file. Target-directory lookups, reparse
                // point opens and data-less opens keep the old behavior.
                //
                BOOLEAN creates = (probe == EncProbeMissing) ||
                                  (disposition == FILE_CREATE &&
                                   !FlagOn(Data->Iopb->Parameters.Create.Options,
                                           FILE_OPEN_REPARSE_POINT) &&
                                   !FlagOn(Data->Iopb->OperationFlags,
                                           SL_OPEN_TARGET_DIRECTORY));

                BOOLEAN directoryShape =
                    FlagOn(Data->Iopb->Parameters.Create.Options,
                           FILE_DIRECTORY_FILE) ||
                    FlagOn(Data->Iopb->OperationFlags,
                           SL_OPEN_TARGET_DIRECTORY);

                //
                // Server-managed box: an untrusted process must not create
                // anything in it. A trusted process may create a new file, but
                // that file is an uncommitted draft - it only becomes
                // permanent through the commit rename checked in
                // CallbackSetInfo.c. Server delivery is a kernel-side ingest
                // and never reaches this user-mode create path.
                //
                if (creates &&
                    Data->RequestorMode == UserMode &&
                    EncPolicyPathIsInBox(&nameInfo->Name) &&
                    !EncPolicyIsCallerManagementImage() &&
                    !trusted) {

                    ENC_TRACE_WARNING("create:box-create-denied",
                                      STATUS_ACCESS_DENIED);
                    EncServiceRecordEvent(ENC_EVENT_OPEN_DENIED,
                                          STATUS_ACCESS_DENIED,
                                          &nameInfo->Name);

                    return EncCreateFinish(FltObjects, Data, STATUS_ACCESS_DENIED, 0,
                                           FLT_PREOP_COMPLETE,
                                           header, nameInfo, NULL);
                }

                if (probe == EncProbeSkipped && !creates) {
                    //
                    // The probe was skipped (a reparse-point open, a
                    // target-directory lookup, a top-level-IRP context or a
                    // data-less access mask), so it cannot tell an EDLP file
                    // from a plaintext one. A data-bearing open must not fall
                    // through raw: a write would put plaintext into an
 // existing EDLP file and destroy it, a read
                    // of an in-box plaintext file would leak it (G2).
                    // Metadata-only opens keep the pre-multi-image behavior.
                    //
                    if (EncCreateWantsData(Data) && !directoryShape) {
                        //
                        // A directory handle is not a data stream: a rename
                        // or delete opens the parent with
                        // FILE_DIRECTORY_FILE|FILE_ADD_FILE (bit 0x2 means
                        // FILE_WRITE_DATA only on files). The probe is skipped
                        // for exactly these shapes, so pass them through like
                        // the metadata-only opens instead of denying them as
                        // unprobed data opens.
                        //
                        // WPS Word opens an existing document with
                        // FILE_OPEN_REPARSE_POINT while it probes/establishes
                        // its write lock. That skips the header probe by design;
                        // denying the data open made WPS report the document as
                        // occupied. A trusted caller may still be routed to its
                        // B image: EncViewEnsureShadow validates the EDLP header
                        // itself, so a plaintext/reparse-point file fails closed
                        // here instead of being served raw.
                        //
                        if (trusted &&
                            FlagOn(Data->Iopb->Parameters.Create.Options,
                                   FILE_OPEN_REPARSE_POINT) &&
                            IoGetTopLevelIrp() == NULL &&
                            KeGetCurrentIrql() == PASSIVE_LEVEL) {

                            UNICODE_STRING shadowName;
                            ULONGLONG imageId = 0;

                            RtlZeroMemory(&shadowName, sizeof(shadowName));

                            if (EncPolicyGetCallerTrustedImageId(&imageId) &&
                                imageId != 0) {

                                status = EncViewEnsureShadow(FltObjects->Instance,
                                                             &nameInfo->Name,
                                                             imageId,
                                                             &shadowName);

                                if (NT_SUCCESS(status)) {

                                    status = IoReplaceFileObjectName(
                                                 FltObjects->FileObject,
                                                 shadowName.Buffer,
                                                 shadowName.Length);
                                    EncViewFreePath(&shadowName);

                                    if (NT_SUCCESS(status)) {

                                        return EncCreateFinish(FltObjects, Data, STATUS_REPARSE, IO_REPARSE,
                                                               FLT_PREOP_COMPLETE,
                                                               header, nameInfo, NULL);
                                    }

                                    ENC_TRACE_ERROR("IoReplaceFileObjectName", status);
                                } else {
                                    ENC_TRACE_ERROR("EncViewEnsureShadow", status);
                                }
                            }
                        }

                        ENC_TRACE_WARNING("create:unprobed-data-open",
                                          STATUS_ACCESS_DENIED);
                        EncServiceRecordEvent(ENC_EVENT_OPEN_DENIED,
                                              STATUS_ACCESS_DENIED,
                                              &nameInfo->Name);

                        return EncCreateFinish(FltObjects, Data, STATUS_ACCESS_DENIED, 0,
                                               FLT_PREOP_COMPLETE,
                                               header, nameInfo, NULL);
                    }

                    return EncCreateFinish(FltObjects, Data, STATUS_SUCCESS, 0,
                                           FLT_PREOP_SUCCESS_NO_CALLBACK,
                                           header, nameInfo, NULL);
                }

                //
                // A new file in the box: adopt it on the first write, so a
                // copy-in becomes ciphertext regardless of which process runs
 // the copy. The creating process is recorded as
                // the one untrusted writer allowed to keep writing after the
                // mint (CreatorStartKey).
                //
                if (creates &&
                    (disposition == FILE_SUPERSEDE ||
                     disposition == FILE_CREATE ||
                     disposition == FILE_OPEN_IF ||
                     disposition == FILE_OVERWRITE ||
                     disposition == FILE_OVERWRITE_IF)) {

                    status = EncAllocateAdoptionContext(EncViewKindOriginal,
                                                        TRUE,
                                                        &context);

                    if (NT_SUCCESS(status)) {
                        *CompletionContext = context;
                    } else {
                        ENC_TRACE_ERROR("EncAllocateAdoptionContext", status);
                    }
                }

                return EncCreateFinish(FltObjects, Data, STATUS_SUCCESS, 0,
                                       (*CompletionContext != NULL)
                                           ? FLT_PREOP_SUCCESS_WITH_CALLBACK
                                           : FLT_PREOP_SUCCESS_NO_CALLBACK,
                                       header, nameInfo, NULL);
}


static
FLT_PREOP_CALLBACK_STATUS
EncCreateKernelOrPolicyOff(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PENC_FILE_HEADER header,
    _In_ BOOLEAN policyActive,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
    )
{
    NTSTATUS status;
    ENC_PROBE_RESULT probe = EncProbeSkipped;
    PENC_STREAM_CONTEXT context = NULL;

    status = EncProbeTargetCreate(Data, FltObjects, header, &probe);

    if (!NT_SUCCESS(status) || probe == EncProbeCorrupt) {
        //
        // The phase-2 fail-open applies here: an unclassifiable open in a
        // state where no plaintext promise exists must not break the
        // application.
        //
        ENC_TRACE_ERROR("create:probe", status);
        return EncCreateFinish(FltObjects, Data, STATUS_SUCCESS, 0,
                               FLT_PREOP_SUCCESS_NO_CALLBACK,
                               header, NULL, NULL);
    }

    if (probe == EncProbeEncrypted) {

        if (!policyActive) {
            //
            // No policy roots: encrypted files are denied - neither served
            // raw nor decrypted. Plaintext files are unaffected.
            //
            ENC_TRACE_WARNING("create:policy-off", STATUS_ACCESS_DENIED);
            return EncCreateFinish(FltObjects, Data, STATUS_ACCESS_DENIED, 0,
                                   FLT_PREOP_COMPLETE,
                                   header, NULL, NULL);
        }

        {
            PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
            ENC_VIEW_KIND kind = EncViewKindOriginal;
            BOOLEAN pathKnown = FALSE;
            BOOLEAN inBoxPath = FALSE;

            //
            // The stream's role decides the assisted-object view for paging
            // I/O later: a shadow path is the B image, everything else is the
            // A image (the original). The position verdict has to come with
            // it - a context whose InBox bit is hard-coded TRUE would let a
            // trusted caller decrypt an out-of-box stream later (G4), so an
            // out-of-box or unclassifiable kernel-created stream gets no
            // context at all and stays raw.
            //
            if (NT_SUCCESS(FltGetFileNameInformation(Data,
                                                     FLT_FILE_NAME_NORMALIZED |
                                                         FLT_FILE_NAME_QUERY_DEFAULT,
                                                     &nameInfo)) &&
                nameInfo != NULL) {

                pathKnown = TRUE;

                if (EncViewIsShadowPath(&nameInfo->Name)) {
                    kind = EncViewKindShadow;
                }

                inBoxPath = EncPolicyPathIsInBox(&nameInfo->Name);

                ENC_RELEASE_NAME_INFO(nameInfo);
            }

            if (!pathKnown || !inBoxPath) {
                return EncCreateFinish(FltObjects, Data, STATUS_SUCCESS, 0,
                                       FLT_PREOP_SUCCESS_NO_CALLBACK,
                                       header, NULL, NULL);
            }

            status = EncAllocateStreamContext(header, kind, &context);

            if (NT_SUCCESS(status)) {
                *CompletionContext = context;
            } else {
                ENC_TRACE_ERROR("FltAllocateContext", status);
            }

            if (FlagOn(Data->Iopb->Parameters.Create.Options,
                       FILE_NO_INTERMEDIATE_BUFFERING)) {
                Data->Iopb->Parameters.Create.Options &=
                    ~(ULONG)FILE_NO_INTERMEDIATE_BUFFERING;
                FltSetCallbackDataDirty(Data);
            }
        }
    }

    return EncCreateFinish(FltObjects, Data, STATUS_SUCCESS, 0,
                           (*CompletionContext != NULL)
                               ? FLT_PREOP_SUCCESS_WITH_CALLBACK
                               : FLT_PREOP_SUCCESS_NO_CALLBACK,
                           header, NULL, NULL);
}


//
// Phase 4 generic metadata-stream admission: a member of an app= sandbox
// (therefore trusted by the policy) may open any named data stream on a
// managed in-box file. No stream name or application image is hard-coded:
// the capability comes from the explicit sandbox membership plus the file's
// permission entry. Non-sandboxed trusted processes still get A4's blanket
// ADS refusal; drafts/unmanaged files still cannot grow an unencrypted side
// channel.
//
static
BOOLEAN
EncCreateMetadataStreamAllowed(
    _In_ PFLT_FILE_NAME_INFORMATION NameInfo,
    _In_ BOOLEAN Trusted
    )
{
    UNICODE_STRING fileName;
    ULONG mask = 0;

    if (!Trusted || !EncPolicySandboxActive() ||
        !EncSandboxCallerIsSandboxed() ||
        KeGetCurrentIrql() != PASSIVE_LEVEL) {
        return FALSE;
    }

    //
    // NameInfo->Name is the FULL normalized name including ":stream"; the
    // permission table stores the main-file path. Strip exactly the suffix the
    // parser reports.
    //
    fileName = NameInfo->Name;

    if (NameInfo->Stream.Length > 0) {
        USHORT stripChars = NameInfo->Stream.Length;

        if (NameInfo->Stream.Buffer != NULL &&
            NameInfo->Stream.Buffer[0] != L':') {
            stripChars = (USHORT)(stripChars + sizeof(WCHAR));
        }

        if (fileName.Length > stripChars) {
            fileName.Length = (USHORT)(fileName.Length - stripChars);
        }
    }

    //
    // Metadata on a delivered file only: a draft or an unmanaged file must not
    // gain an unencrypted side channel that survives into the box.
    //
    return EncFilePermissionQueryPath(&fileName, &mask);
}


//
// Phase 4 C: serve a sandbox metadata stream as its own EDLP container. The
// header and every block live in the named stream; the main file is untouched.
// A plaintext stream is converted on its first write, then reopened as an
// encrypted stream context.
//
static
FLT_PREOP_CALLBACK_STATUS
EncCreateMetadataStream(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PENC_FILE_HEADER Header,
    _In_ PFLT_FILE_NAME_INFORMATION NameInfo,
    _Outptr_ PVOID *CompletionContext
    )
{
    ENC_PROBE_RESULT probe = EncProbeSkipped;
    PENC_STREAM_CONTEXT context = NULL;
    NTSTATUS status;
    ULONG options = Data->Iopb->Parameters.Create.Options;
    ULONG disposition = (options >> 24) & 0xFF;
    BOOLEAN truncating = (disposition == FILE_SUPERSEDE ||
                          disposition == FILE_OVERWRITE ||
                          disposition == FILE_OVERWRITE_IF);

    *CompletionContext = NULL;

    status = EncProbeTargetCreate(Data, FltObjects, Header, &probe);

    if (!NT_SUCCESS(status) || probe == EncProbeCorrupt ||
        probe == EncProbeFailed) {
        return EncCreateFinish(FltObjects, Data, STATUS_NOT_SUPPORTED, 0,
                               FLT_PREOP_COMPLETE, Header, NameInfo, NULL);
    }

    if (probe == EncProbeEncrypted) {

        status = EncAllocateStreamContext(Header, EncViewKindSandbox, &context);

        if (!NT_SUCCESS(status)) {
            return EncCreateFinish(FltObjects, Data, status, 0,
                                   FLT_PREOP_COMPLETE, Header, NameInfo, NULL);
        }

        if (truncating) {
            context->NeedsReset = TRUE;
        }

        *CompletionContext = context;

        return EncCreateFinish(FltObjects, Data, STATUS_SUCCESS, 0,
                               FLT_PREOP_SUCCESS_WITH_CALLBACK,
                               Header, NameInfo, NULL);
    }

    if (probe == EncProbePlaintext && EncCreateRequestsWrite(Data)) {
        //
        // Migrate a stream written by the pre-encryption layout. The converter
        // runs on the stream path itself, then the probe sees the new header.
        //
        status = EncConvertSandboxFileInPlace(FltObjects, &NameInfo->Name);

        if (!NT_SUCCESS(status)) {
            return EncCreateFinish(FltObjects, Data, status, 0,
                                   FLT_PREOP_COMPLETE, Header, NameInfo, NULL);
        }

        status = EncProbeTargetCreate(Data, FltObjects, Header, &probe);

        if (!NT_SUCCESS(status) || probe != EncProbeEncrypted) {
            return EncCreateFinish(FltObjects, Data, STATUS_NOT_SUPPORTED, 0,
                                   FLT_PREOP_COMPLETE, Header, NameInfo, NULL);
        }

        status = EncAllocateStreamContext(Header, EncViewKindSandbox, &context);

        if (!NT_SUCCESS(status)) {
            return EncCreateFinish(FltObjects, Data, status, 0,
                                   FLT_PREOP_COMPLETE, Header, NameInfo, NULL);
        }

        *CompletionContext = context;

        return EncCreateFinish(FltObjects, Data, STATUS_SUCCESS, 0,
                               FLT_PREOP_SUCCESS_WITH_CALLBACK,
                               Header, NameInfo, NULL);
    }

    if (probe == EncProbePlaintext) {
        //
        // A legacy plaintext stream opened read-only stays readable until its
        // first write migrates it. It must not get an encrypted context: the
        // bytes on disk are not EDLP yet.
        //
        return EncCreateFinish(FltObjects, Data, STATUS_SUCCESS, 0,
                               FLT_PREOP_SUCCESS_NO_CALLBACK,
                               Header, NameInfo, NULL);
    }

    if (probe == EncProbeMissing) {

        status = EncAllocateAdoptionContext(EncViewKindSandbox, TRUE, &context);

        if (!NT_SUCCESS(status)) {
            return EncCreateFinish(FltObjects, Data, status, 0,
                                   FLT_PREOP_COMPLETE, Header, NameInfo, NULL);
        }

        *CompletionContext = context;

        return EncCreateFinish(FltObjects, Data, STATUS_SUCCESS, 0,
                               FLT_PREOP_SUCCESS_WITH_CALLBACK,
                               Header, NameInfo, NULL);
    }

    return EncCreateFinish(FltObjects, Data, STATUS_SUCCESS, 0,
                           FLT_PREOP_SUCCESS_NO_CALLBACK,
                           Header, NameInfo, NULL);
}

//
// A6 helper: TRUE when a normalized/opened full path or its immediate parent
// is a reparse point.
//
static
BOOLEAN
EncNameHasReparse(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING Name
    )
{
    UNICODE_STRING full;
    ULONG pos;
    ULONG lastSlash;
    ULONG attributes = 0;
    NTSTATUS status;

    if (Name->Length == 0) {
        return FALSE;
    }

    full.Buffer = FltAllocatePoolAlignedWithTag(Instance,
                                                NonPagedPoolNx,
                                                Name->MaximumLength + sizeof(WCHAR),
                                                ENC_POOL_TAG);
    if (full.Buffer == NULL) {
        return FALSE;
    }

    RtlCopyMemory(full.Buffer, Name->Buffer, Name->Length);
    full.Length = Name->Length;
    full.MaximumLength = (USHORT)(Name->MaximumLength + sizeof(WCHAR));

    status = EncFileQueryBasicAttributesEx(Instance,
                                           &full,
                                           FILE_OPEN_REPARSE_POINT,
                                           &attributes);

    if (NT_SUCCESS(status) && FlagOn(attributes, FILE_ATTRIBUTE_REPARSE_POINT)) {
        FltFreePoolAlignedWithTag(Instance, full.Buffer, ENC_POOL_TAG);
        return TRUE;
    }

    pos = full.Length / sizeof(WCHAR);
    while (pos > 0 && full.Buffer[pos - 1] == L'\\') {
        pos--;
    }

    lastSlash = pos;
    while (lastSlash > 0 && full.Buffer[lastSlash - 1] != L'\\') {
        lastSlash--;
    }

    if (lastSlash > 1) {
        full.Length = (USHORT)((lastSlash - 1) * sizeof(WCHAR));
        status = EncFileQueryBasicAttributesEx(Instance,
                                               &full,
                                               FILE_OPEN_REPARSE_POINT,
                                               &attributes);
        if (NT_SUCCESS(status) &&
            FlagOn(attributes, FILE_ATTRIBUTE_REPARSE_POINT)) {
            FltFreePoolAlignedWithTag(Instance, full.Buffer, ENC_POOL_TAG);
            return TRUE;
        }
    }

    FltFreePoolAlignedWithTag(Instance, full.Buffer, ENC_POOL_TAG);
    return FALSE;
}



static
BOOLEAN
EncCreateBuildOriginalPath(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PFLT_FILE_NAME_INFORMATION NameInfo,
    _Out_ PUNICODE_STRING FullPath
    )
{
    PUNICODE_STRING fileName = &FltObjects->FileObject->FileName;
    PWCHAR buffer;
    ULONG chars;
    ULONG pos = 0;

    RtlZeroMemory(FullPath, sizeof(*FullPath));

    if (fileName->Length == 0 && NameInfo->Name.Length == 0) {
        return FALSE;
    }

    chars = (NameInfo->Volume.Length + fileName->Length +
             NameInfo->Name.Length) / sizeof(WCHAR) + 4;
    buffer = FltAllocatePoolAlignedWithTag(FltObjects->Instance,
                                           NonPagedPoolNx,
                                           chars * sizeof(WCHAR),
                                           ENC_POOL_TAG);

    if (buffer == NULL) {
        return FALSE;
    }

    FullPath->Buffer = buffer;
    FullPath->MaximumLength = (USHORT)(chars * sizeof(WCHAR));

    if (fileName->Length != 0) {
        RtlCopyMemory(buffer, NameInfo->Volume.Buffer, NameInfo->Volume.Length);
        pos = NameInfo->Volume.Length / sizeof(WCHAR);
        if (pos == 0 || buffer[pos - 1] != L'\\') {
            buffer[pos++] = L'\\';
        }
        if (fileName->Length >= sizeof(WCHAR) && fileName->Buffer[0] == L'\\') {
            RtlCopyMemory(buffer + pos,
                          fileName->Buffer + 1,
                          fileName->Length - sizeof(WCHAR));
            pos += (fileName->Length - sizeof(WCHAR)) / sizeof(WCHAR);
        } else {
            RtlCopyMemory(buffer + pos, fileName->Buffer, fileName->Length);
            pos += fileName->Length / sizeof(WCHAR);
        }
    } else {
        RtlCopyMemory(buffer, NameInfo->Name.Buffer, NameInfo->Name.Length);
        pos = NameInfo->Name.Length / sizeof(WCHAR);
    }

    FullPath->Length = (USHORT)(pos * sizeof(WCHAR));
    return TRUE;
}


//
// TRUE when the original path (link included) or its immediate parent is a
// reparse point. This covers A6T2 (in-box junction to an out-of-box target)
// and A6T4 (out-of-box symlink to an in-box target) where nameInfo->Name has
// already been replaced by the resolved target.
//
static
BOOLEAN
EncCreatePathHasReparse(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PFLT_FILE_NAME_INFORMATION NameInfo
    )
{
    UNICODE_STRING full;
    ULONG pos;
    ULONG lastSlash;
    ULONG attributes = 0;
    NTSTATUS status;

    if (!EncCreateBuildOriginalPath(FltObjects, NameInfo, &full)) {
        return FALSE;
    }

    status = EncFileQueryBasicAttributesEx(FltObjects->Instance,
                                           &full,
                                           FILE_OPEN_REPARSE_POINT,
                                           &attributes);

    if (NT_SUCCESS(status) && FlagOn(attributes, FILE_ATTRIBUTE_REPARSE_POINT)) {
        FltFreePoolAlignedWithTag(FltObjects->Instance, full.Buffer, ENC_POOL_TAG);
        return TRUE;
    }

    pos = full.Length / sizeof(WCHAR);
    while (pos > 0 && full.Buffer[pos - 1] == L'\\') {
        pos--;
    }

    lastSlash = pos;
    while (lastSlash > 0 && full.Buffer[lastSlash - 1] != L'\\') {
        lastSlash--;
    }

    if (lastSlash > 1) {
        full.Length = (USHORT)((lastSlash - 1) * sizeof(WCHAR));
        status = EncFileQueryBasicAttributesEx(FltObjects->Instance,
                                               &full,
                                               FILE_OPEN_REPARSE_POINT,
                                               &attributes);
        if (NT_SUCCESS(status) &&
            FlagOn(attributes, FILE_ATTRIBUTE_REPARSE_POINT)) {
            FltFreePoolAlignedWithTag(FltObjects->Instance,
                                      full.Buffer,
                                      ENC_POOL_TAG);
            return TRUE;
        }
    }

    FltFreePoolAlignedWithTag(FltObjects->Instance, full.Buffer, ENC_POOL_TAG);
    return FALSE;
}





// Related opens under a virtual directory must reenter the logical namespace.
static NTSTATUS
EncCreateSandboxRelatedPath(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Out_ PUNICODE_STRING Path
    )
{
    PFILE_OBJECT fileObject = FltObjects->FileObject;
    PFLT_FILE_NAME_INFORMATION info = NULL;
    UNICODE_STRING logical = { 0 };
    PCUNICODE_STRING name = &fileObject->FileName;
    NTSTATUS status = STATUS_NOT_FOUND;
    ULONG bytes;

    RtlZeroMemory(Path, sizeof(*Path));
    if (fileObject->RelatedFileObject == NULL || name->Length == 0 ||
        name->Buffer[0] == L'\\') {
        return status;
    }
    status = FltGetFileNameInformationUnsafe(
        fileObject->RelatedFileObject, FltObjects->Instance,
        FLT_FILE_NAME_OPENED | FLT_FILE_NAME_QUERY_DEFAULT, &info);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    if (EncSandboxIsInternalPath(&info->Name)) {
        //
        // The parent exists only in the overlay: map the opened overlay
        // path back to its logical name, then append the relative part.
        //
        status = EncSandboxLogicalPath(FltObjects->Instance, &info->Name, &logical);
        if (!NT_SUCCESS(status)) {
            goto Exit;
        }
    } else {
        //
        // A relative create under a REAL directory (Chromium's profile
        // writes are the observed case): the opened name of the related
        // object is already the absolute logical parent, so the logical
        // path is that name plus the relative part. The previous code only
        // accepted an internal parent and fell through to the ordinary
        // router, whose normalized name query then failed with
        // STATUS_FLT_INVALID_NAME_REQUEST for these creates (Edge could not
        // create 'Local State<guid>.tmp' and crashed at startup).
        //
        logical.Buffer = ExAllocatePool2(POOL_FLAG_NON_PAGED,
                                         info->Name.Length + sizeof(WCHAR),
                                         ENC_POOL_TAG);
        if (logical.Buffer == NULL) {
            status = STATUS_INSUFFICIENT_RESOURCES;
            goto Exit;
        }
        RtlCopyMemory(logical.Buffer, info->Name.Buffer, info->Name.Length);
        logical.Buffer[info->Name.Length / sizeof(WCHAR)] = L'\0';
        logical.Length = info->Name.Length;
        logical.MaximumLength = (USHORT)(info->Name.Length + sizeof(WCHAR));
        status = STATUS_SUCCESS;
    }
    bytes = logical.Length + sizeof(WCHAR) + name->Length;
    if (bytes + sizeof(WCHAR) > MAXUSHORT) {
        status = STATUS_NAME_TOO_LONG;
        goto Exit;
    }
    Path->Buffer = ExAllocatePool2(POOL_FLAG_NON_PAGED, bytes + sizeof(WCHAR),
                                  ENC_POOL_TAG);
    if (Path->Buffer == NULL) {
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto Exit;
    }
    RtlCopyMemory(Path->Buffer, logical.Buffer, logical.Length);
    Path->Buffer[logical.Length / sizeof(WCHAR)] = L'\\';
    RtlCopyMemory((PUCHAR)Path->Buffer + logical.Length + sizeof(WCHAR),
                  name->Buffer, name->Length);
    Path->Length = (USHORT)bytes;
    Path->MaximumLength = (USHORT)(bytes + sizeof(WCHAR));

Exit:
    EncSandboxFreePath(&logical);
    ENC_RELEASE_NAME_INFO(info);
    return status;
}

//
// The sandbox branch's verdict (Doc/10, protocol v14).
//
typedef enum _ENC_CREATE_SANDBOX_DECISION {
    EncCreateSandboxNotHandled = 0,   // let the ordinary router decide
    EncCreateSandboxAllow,            // an admitted overlay open: pass through
    EncCreateSandboxRedirect,         // the name was replaced: STATUS_REPARSE
    EncCreateSandboxDeny              // refuse with *DenyStatus
} ENC_CREATE_SANDBOX_DECISION;


static UCHAR g_EncSandboxCreateCompletion;


static
FLT_PREOP_CALLBACK_STATUS
EncCreateSandboxBacking(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PENC_FILE_HEADER Header,
    _In_ PFLT_FILE_NAME_INFORMATION NameInfo,
    _Outptr_ PVOID *CompletionContext
    )
/*++

Routine Description:

    Gives an admitted overlay open the EDLP context it needs. New or
    truncating overlay files get the adoption context; an existing overlay
    EDLP file gets a sandbox stream context. A legacy plaintext overlay file
    keeps the pass-through path until the migration slice.

--*/
{
    ENC_PROBE_RESULT probe = EncProbeSkipped;
    PENC_STREAM_CONTEXT context = NULL;
    NTSTATUS status;
    ULONG options = Data->Iopb->Parameters.Create.Options;
    ULONG disposition = (options >> 24) & 0xFF;
    BOOLEAN truncating = (disposition == FILE_SUPERSEDE ||
                          disposition == FILE_OVERWRITE ||
                          disposition == FILE_OVERWRITE_IF);

    *CompletionContext = NULL;

    if (!EncCreateWantsData(Data) ||
        FlagOn(options, FILE_DIRECTORY_FILE) ||
        FlagOn(Data->Iopb->OperationFlags, SL_OPEN_TARGET_DIRECTORY)) {
        *CompletionContext = &g_EncSandboxCreateCompletion;
        return EncCreateFinish(FltObjects, Data, STATUS_SUCCESS, 0,
                               FLT_PREOP_SUCCESS_WITH_CALLBACK,
                               Header, NameInfo, NULL);
    }

    status = EncProbeTargetCreate(Data, FltObjects, Header, &probe);

    if (!NT_SUCCESS(status) || probe == EncProbeCorrupt ||
        probe == EncProbeFailed) {
        ENC_TRACE_ERROR("sandbox:probe", status);
        return EncCreateFinish(FltObjects, Data, STATUS_ACCESS_DENIED, 0,
                               FLT_PREOP_COMPLETE, Header, NameInfo, NULL);
    }

    if (probe == EncProbeDirectory) {
        *CompletionContext = &g_EncSandboxCreateCompletion;
        return EncCreateFinish(FltObjects, Data, STATUS_SUCCESS, 0,
                               FLT_PREOP_SUCCESS_WITH_CALLBACK,
                               Header, NameInfo, NULL);
    }

    if (probe == EncProbeEncrypted) {

        if (!FlagOn(Header->Flags, ENC_HEADER_FLAG_OVERLAY)) {
            ENC_TRACE_WARNING("sandbox:not-overlay-header", STATUS_ACCESS_DENIED);
            return EncCreateFinish(FltObjects, Data, STATUS_ACCESS_DENIED, 0,
                                   FLT_PREOP_COMPLETE, Header, NameInfo, NULL);
        }

        status = EncAllocateStreamContext(Header, EncViewKindSandbox, &context);

        if (!NT_SUCCESS(status)) {
            return EncCreateFinish(FltObjects, Data, status, 0,
                                   FLT_PREOP_COMPLETE, Header, NameInfo, NULL);
        }

        if (truncating) {
            context->NeedsReset = TRUE;
        }

        *CompletionContext = context;

        return EncCreateFinish(FltObjects, Data, STATUS_SUCCESS, 0,
                               FLT_PREOP_SUCCESS_WITH_CALLBACK,
                               Header, NameInfo, NULL);
    }

    if (probe == EncProbeMissing &&
        (disposition == FILE_CREATE || disposition == FILE_OPEN_IF ||
         disposition == FILE_OVERWRITE_IF || disposition == FILE_SUPERSEDE)) {

        status = EncAllocateAdoptionContext(EncViewKindSandbox, FALSE, &context);

        if (!NT_SUCCESS(status)) {
            return EncCreateFinish(FltObjects, Data, status, 0,
                                   FLT_PREOP_COMPLETE, Header, NameInfo, NULL);
        }

        *CompletionContext = context;

        return EncCreateFinish(FltObjects, Data, STATUS_SUCCESS, 0,
                               FLT_PREOP_SUCCESS_WITH_CALLBACK,
                               Header, NameInfo, NULL);
    }

    *CompletionContext = &g_EncSandboxCreateCompletion;
    return EncCreateFinish(FltObjects, Data, STATUS_SUCCESS, 0,
                           FLT_PREOP_SUCCESS_WITH_CALLBACK,
                           Header, NameInfo, NULL);
}

static
ENC_CREATE_SANDBOX_DECISION
EncCreateSandboxBranch(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PFLT_FILE_NAME_INFORMATION NameInfo,
    _In_ BOOLEAN InBox,
    _In_ BOOLEAN Sandboxed,
    _Out_ PNTSTATUS DenyStatus
    )
{
    NTSTATUS status;
    ULONG options = Data->Iopb->Parameters.Create.Options;
    ULONG disposition = (options >> 24) & 0xFF;
    UNICODE_STRING overlay;
    BOOLEAN overlayExists;
    BOOLEAN directory;
    PEPROCESS requestor;
    ULONGLONG sandboxId = 0;
    ACCESS_MASK desiredAccess = Data->Iopb->Parameters.Create.SecurityContext == NULL ?
        0 : Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess;

    *DenyStatus = STATUS_ACCESS_DENIED;
    //
    // Scratch is the trusted save-temp area; a sandboxed application's temp
    // must stay there. Redirecting the scratch path into the overlay was the
    // missing link behind WPS's 0x80070002 (VM 2026-12-02): the first create
    // reached scratch, the restarted create was sandboxed again, and the
    // later DELETE-only open then found neither scratch nor overlay.
    //
    if (EncScratchIsPath(&NameInfo->Name)) {
        return EncCreateSandboxNotHandled;
    }
    if (EncSandboxIsInternalPath(&NameInfo->Name)) {
        if (EncSandboxConsumeRedirect(Data, &NameInfo->Name)) {
            return EncCreateSandboxAllow;
        }

        //
        // The overlay root's owner must be able to create, repair and enumerate
        // its own tree: the policy push calls CreateDirectory on the root to
        // restore the DACL, and the janitor walks the group directories. That
        // create reaches the object manager as a user-mode create of an
        // internal path, so without this exemption the SECOND policy push that
        // carries app= entries fails with ACCESS_DENIED and the driver keeps
        // the previous policy (VM 2026-12-04: "sandbox overlay unavailable
        // (cannot create ... (Win32 5))").
        //
        // Only the management image (EncService/Agent) is exempt, and only
        // under the overlay root; every other process still fails closed, and
        // the DACL remains the second boundary for the root itself.
        //
        if (EncPolicyIsCallerManagementImage()) {
            ENC_TRACE_WARNING("create:sandbox-owner", STATUS_SUCCESS);
            return EncCreateSandboxNotHandled;
        }

        ENC_TRACE_WARNING("create:sandbox-internal", STATUS_ACCESS_DENIED);
        EncServiceRecordEvent(ENC_EVENT_OPEN_DENIED, STATUS_ACCESS_DENIED, &NameInfo->Name);
        return EncCreateSandboxDeny;
    }
    if (InBox || !Sandboxed) {
        return EncCreateSandboxNotHandled;
    }
    if ((BooleanFlagOn(NameInfo->NamesParsed, FLTFL_FILE_NAME_PARSED_STREAM) &&
         NameInfo->Stream.Length != 0) ||
        FlagOn(options, FILE_OPEN_BY_FILE_ID) ||
        EncCreatePathHasReparse(FltObjects, NameInfo)) {
        *DenyStatus = STATUS_NOT_SUPPORTED;
        return EncCreateSandboxDeny;
    }

    status = EncSandboxResolveCreate(
        FltObjects, &NameInfo->Name, disposition, options, desiredAccess,
        EncCreateRequestsWrite(Data) || BooleanFlagOn(options, FILE_DELETE_ON_CLOSE),
        BooleanFlagOn(Data->Iopb->OperationFlags, SL_OPEN_TARGET_DIRECTORY),
        &overlay, &overlayExists, &directory);
    if (!NT_SUCCESS(status)) {
        *DenyStatus = status;
        if (status != STATUS_OBJECT_NAME_NOT_FOUND &&
            status != STATUS_OBJECT_PATH_NOT_FOUND) {
            PUNICODE_STRING foName = &FltObjects->FileObject->FileName;
            PCWSTR foText = (foName->Buffer != NULL && foName->Length != 0) ? foName->Buffer : L"";
            USHORT foChars = (foName->Buffer != NULL) ? (USHORT)(foName->Length / sizeof(WCHAR)) : 0;
            ENC_TRACE_WARNING("create:sandbox-namespace", status);
            //
            // Diagnostic: the failing create's shape. The browser's
            // 'Local State<guid>.tmp' failures returned FLT_INVALID_NAME_REQUEST
            // on an absolute path; this event records the name the driver was
            // given, whether the file object was opened relative to another
            // object, and the create parameters so the shape can be identified.
            //
            TraceLoggingWrite(g_hEncVaultTraceProvider,
                              "EncSandboxResolveFail",
                              TraceLoggingLevel(TRACE_LEVEL_WARNING),
                              TraceLoggingUInt32(FltGetRequestorProcessId(Data), "RequestorPid"),
                              TraceLoggingUInt32((ULONG)status, "Status"),
                              TraceLoggingUInt32((ULONG)options, "Options"),
                              TraceLoggingUInt32((ULONG)disposition, "Disposition"),
                              TraceLoggingUInt32((ULONG)desiredAccess, "Access"),
                              TraceLoggingUInt32(FltObjects->FileObject->RelatedFileObject != NULL ? 1u : 0u, "RelatedObject"),
                              TraceLoggingCountedWideString(
                                  NameInfo->Name.Buffer,
                                  (USHORT)(NameInfo->Name.Length / sizeof(WCHAR)),
                                  "OriginalPath"),
                              TraceLoggingCountedWideString(foText, foChars, "FileObjectName"));
            EncServiceRecordEvent(ENC_EVENT_OPEN_DENIED, status, &NameInfo->Name);
        }
        return EncCreateSandboxDeny;
    }
    if (overlay.Buffer == NULL) {
        return EncCreateSandboxNotHandled;
    }

    status = IoReplaceFileObjectName(FltObjects->FileObject,
                                     overlay.Buffer,
                                     overlay.Length);

    if (!NT_SUCCESS(status)) {
        EncSandboxFreePath(&overlay);
        ENC_TRACE_ERROR("create:sandbox-replace", status);
        EncServiceRecordEvent(ENC_EVENT_OPEN_DENIED, status, &NameInfo->Name);
        *DenyStatus = status;
        return EncCreateSandboxDeny;
    }

    //
    // The grant is published after the name replacement succeeded: the
    // restarted create is the only one allowed to consume it, and it cannot
    // arrive before this callback returns.
    //
    EncSandboxNoteRedirect(Data, &overlay);

    //
    // Diagnostic (ETL): the logical -> overlay mapping of every redirected
    // create. The DbgPrint below needs a kernel debugger; this event is the
    // one that travels with the evidence package.
    //
    requestor = FltGetRequestorProcess(Data);
    (void)EncSandboxCallerSandboxId(&sandboxId);
    TraceLoggingWrite(g_hEncVaultTraceProvider,
                      "EncSandboxRedirect",
                      TraceLoggingLevel(TRACE_LEVEL_INFORMATION),
                      TraceLoggingUInt32(FltGetRequestorProcessId(Data), "RequestorPid"),
                      TraceLoggingUInt64(requestor == NULL ? 0 :
                          PsGetProcessStartKey(requestor), "ProcessStartKey"),
                      TraceLoggingUInt64(sandboxId, "SandboxId"),
                      TraceLoggingCountedWideString(
                          NameInfo->Name.Buffer,
                          (USHORT)(NameInfo->Name.Length / sizeof(WCHAR)),
                          "OriginalPath"),
                      TraceLoggingCountedWideString(
                          overlay.Buffer,
                          (USHORT)(overlay.Length / sizeof(WCHAR)),
                          "OverlayPath"),
                      TraceLoggingUInt32((ULONG)overlayExists, "OverlayExisted"),
                      TraceLoggingUInt32((ULONG)directory, "Directory"));

    ENC_DBG("create: sandbox redirect %wZ -> %wZ exists=%u dir=%u\n",
            &NameInfo->Name,
            &overlay,
            (ULONG)overlayExists,
            (ULONG)directory);

    EncSandboxFreePath(&overlay);

    return EncCreateSandboxRedirect;
}


//
// Builds "\Device\<volume>\<FileObject name>" - the OPENED name of a create,
// reconstructed from the volume and the file object's remaining name. It
// exists because FltGetFileNameInformation(NORMALIZED) cannot answer for a
// path whose parent exists only in the overlay: normalizing it would require
// resolving the logical parent on disk.
//
static
BOOLEAN
EncCreateSandboxOpenedPath(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Out_ PUNICODE_STRING Path
    )
{
    NTSTATUS status;
    UNICODE_STRING volume;
    PUNICODE_STRING name;
    WCHAR volumeBuffer[96];
    ULONG needed = 0;
    BOOLEAN volumeAllocated = FALSE;
    USHORT total;
    USHORT pos;
    PWCH buffer;

    RtlZeroMemory(Path, sizeof(*Path));
    RtlZeroMemory(&volume, sizeof(volume));

    if (FltObjects == NULL || FltObjects->FileObject == NULL ||
        FltObjects->Volume == NULL) {

        return FALSE;
    }

    name = &FltObjects->FileObject->FileName;

    if (name->Buffer == NULL || name->Length == 0) {
        return FALSE;
    }

    //
    // A volume name is short ("\Device\HarddiskVolume63"); the stack buffer
    // covers it, and the pool path is only the fallback for an unusual one
    // (a two-call query with a NULL buffer is not a documented shape).
    //
    volume.Buffer = volumeBuffer;
    volume.MaximumLength = (USHORT)sizeof(volumeBuffer);
    volume.Length = 0;

    status = FltGetVolumeName(FltObjects->Volume, &volume, &needed);

    if (status == STATUS_BUFFER_TOO_SMALL && needed >= sizeof(WCHAR)) {

        volume.Buffer = ExAllocatePool2(POOL_FLAG_NON_PAGED,
                                        needed,
                                        ENC_POOL_TAG);

        if (volume.Buffer == NULL) {
            return FALSE;
        }

        volume.MaximumLength = (USHORT)needed;
        volume.Length = 0;
        volumeAllocated = TRUE;

        status = FltGetVolumeName(FltObjects->Volume, &volume, &needed);
    }

    if (!NT_SUCCESS(status) || volume.Length == 0) {
        if (volumeAllocated) {
            ExFreePoolWithTag(volume.Buffer, ENC_POOL_TAG);
        }
        return FALSE;
    }

    total = (USHORT)(((volume.Length + name->Length) / sizeof(WCHAR)) + 4);

    buffer = ExAllocatePool2(POOL_FLAG_NON_PAGED,
                             (SIZE_T)total * sizeof(WCHAR),
                             ENC_POOL_TAG);

    if (buffer == NULL) {
        if (volumeAllocated) {
            ExFreePoolWithTag(volume.Buffer, ENC_POOL_TAG);
        }
        return FALSE;
    }

    RtlCopyMemory(buffer, volume.Buffer, volume.Length);
    pos = (USHORT)(volume.Length / sizeof(WCHAR));

    if (pos == 0 || buffer[pos - 1] != L'\\') {
        buffer[pos++] = L'\\';
    }

    if (name->Buffer[0] == L'\\') {
        RtlCopyMemory(buffer + pos,
                      name->Buffer + 1,
                      name->Length - sizeof(WCHAR));
        pos = (USHORT)(pos + (name->Length - sizeof(WCHAR)) / sizeof(WCHAR));
    } else {
        RtlCopyMemory(buffer + pos, name->Buffer, name->Length);
        pos = (USHORT)(pos + name->Length / sizeof(WCHAR));
    }

    buffer[pos] = L'\0';

    Path->Buffer = buffer;
    Path->Length = (USHORT)(pos * sizeof(WCHAR));
    Path->MaximumLength = (USHORT)((pos + 1) * sizeof(WCHAR));

    if (volumeAllocated) {
        ExFreePoolWithTag(volume.Buffer, ENC_POOL_TAG);
    }

    return TRUE;
}

//
// TRUE when the file object's remaining name contains a stream separator.
// The OPENED name carries no parser state, so a named stream cannot be
// classified there; refuse it instead of mapping a "name:stream" onto an
// overlay file.
//
static
BOOLEAN
EncCreateSandboxOpenedHasStream(
    _In_ PCFLT_RELATED_OBJECTS FltObjects
    )
{
    PUNICODE_STRING name;
    USHORT chars;
    USHORT i;

    if (FltObjects == NULL || FltObjects->FileObject == NULL) {
        return FALSE;
    }

    name = &FltObjects->FileObject->FileName;

    if (name->Buffer == NULL) {
        return FALSE;
    }

    chars = (USHORT)(name->Length / sizeof(WCHAR));

    for (i = 0; i < chars; i++) {
        if (name->Buffer[i] == L':') {
            return TRUE;
        }
    }

    return FALSE;
}

//
// The last name source for a sandbox member's create: when the normalized
// name is unavailable (the parent exists only in the overlay), build the
// opened name and run the ordinary sandbox decision on it.
//
// On a decision other than NotHandled the request is completed here (and the
// caller's header is consumed by EncCreateFinish); Handled stays FALSE only
// when the name could not be reconstructed either.
//
static
FLT_PREOP_CALLBACK_STATUS
EncCreateSandboxOpenedNameBranch(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PENC_FILE_HEADER Header,
    _In_ BOOLEAN Sandboxed,
    _In_ BOOLEAN RelatedOnly,
    _Out_ PBOOLEAN Handled
    )
{
    UNICODE_STRING openedPath;
    FLT_FILE_NAME_INFORMATION openedInfo;
    ENC_CREATE_SANDBOX_DECISION decision;
    NTSTATUS denyStatus = STATUS_SUCCESS;
    NTSTATUS status;
    USHORT chars;
    USHORT slashes = 0;
    USHORT volumeChars = 0;
    USHORT index;

    *Handled = FALSE;

    if (!Sandboxed) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    if (EncCreateSandboxOpenedHasStream(FltObjects)) {
        //
        // Nowhere to classify it safely; the ordinary router keeps the ADS
        // rules, so leave the request alone.
        //
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    status = EncCreateSandboxRelatedPath(FltObjects, &openedPath);
    if (status != STATUS_NOT_FOUND && !NT_SUCCESS(status)) {
        *Handled = TRUE;
        return EncCreateFinish(FltObjects, Data, status, 0,
                               FLT_PREOP_COMPLETE, Header, NULL, NULL);
    }
    if (status == STATUS_NOT_FOUND &&
        (RelatedOnly || !EncCreateSandboxOpenedPath(FltObjects, &openedPath))) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    //
    // The synthesized name info needs the volume prefix as well:
    // EncCreatePathHasReparse rebuilds the original path from
    // NameInfo->Volume + the file object's name, and an empty volume would
    // make it query a volume-less path.
    //
    chars = (USHORT)(openedPath.Length / sizeof(WCHAR));

    for (index = 0; index < chars; index++) {
        if (openedPath.Buffer[index] == L'\\') {
            slashes++;
            if (slashes == 3) {
                volumeChars = index;
                break;
            }
        }
    }

    if (volumeChars == 0) {
        EncSandboxFreePath(&openedPath);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    RtlZeroMemory(&openedInfo, sizeof(openedInfo));

    openedInfo.Name = openedPath;
    openedInfo.Volume.Buffer = openedPath.Buffer;
    openedInfo.Volume.Length = (USHORT)(volumeChars * sizeof(WCHAR));
    openedInfo.Volume.MaximumLength = openedInfo.Volume.Length;
    openedInfo.Format = FLT_FILE_NAME_OPENED;

    decision = EncCreateSandboxBranch(Data,
                                      FltObjects,
                                      &openedInfo,
                                      EncPolicyPathIsInBox(&openedPath),
                                      Sandboxed,
                                      &denyStatus);

    EncSandboxFreePath(&openedPath);

    if (decision == EncCreateSandboxNotHandled) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    *Handled = TRUE;

    if (decision == EncCreateSandboxAllow) {
        return EncCreateFinish(FltObjects, Data, STATUS_SUCCESS, 0,
                               FLT_PREOP_SUCCESS_NO_CALLBACK,
                               Header, NULL, NULL);
    }

    if (decision == EncCreateSandboxRedirect) {
        return EncCreateFinish(FltObjects, Data, STATUS_REPARSE,
                               IO_REPARSE, FLT_PREOP_COMPLETE,
                               Header, NULL, NULL);
    }

    return EncCreateFinish(FltObjects, Data, denyStatus, 0,
                           FLT_PREOP_COMPLETE,
                           Header, NULL, NULL);
}

FLT_PREOP_CALLBACK_STATUS
EncPreCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
    )
/*++

Routine Description:

 The multi-image view router.

    Inside an active policy box, a user-mode create of the main image is
    classified by the calling process:

      * trusted   -> the open is redirected to the B image, the encrypted
                     shadow under <root>\__@BFiles\<FileId>\..., which is
                     created or refreshed from the original first. The
                     redirect is the SimRep technique: replace the file
                     object's name and complete the create with
                     STATUS_REPARSE / IO_REPARSE, which makes the I/O manager
                     restart the create on the IRP path. The shadow's stream
                     then serves plaintext (decryption, mmap paging, size
                     translation).
      * untrusted -> the A image: the original encrypted file itself. A read
                     open passes through with no context attached, so the
                     caller gets the on-disk bytes at the physical size; write
                     access on an existing file is refused (G3). A create of a
                     brand-new file is admitted and adopted on its first
                     write, so a copy-in still produces ciphertext (G5).

    The B-image namespace is private: only a trusted process may open a file
    there (the redirected create is one), and directory opens in it are
    refused. The encrypted-file probe is fail-closed for every classification
    that may hand a writer - or a trusted reader - those bytes (phase-5 rule).

    Out-of-box creates, kernel-issued creates and the policy-off state keep
    the pre-multi-image behavior: outside the box every process gets the raw
    view (G4); with no policy, encrypted files are denied; a kernel create of
    an encrypted file still gets a stream context so the data paths can
    classify the stream by its image kind.

--*/
{
    NTSTATUS status;
    PENC_FILE_HEADER header;
    PENC_STREAM_CONTEXT context = NULL;
    ENC_PROBE_RESULT probe = EncProbeSkipped;
    BOOLEAN policyActive = EncPolicyIsActive();
    BOOLEAN userMode = (Data->RequestorMode == UserMode);
    BOOLEAN inBox = FALSE;
    BOOLEAN trusted = FALSE;
    BOOLEAN shadowPath = FALSE;
    BOOLEAN writeIntent = FALSE;
    ULONG disposition;

    *CompletionContext = NULL;

    //
    // B26/v10: the forced conversion's own opens bypass the create router
    // entirely. The window is armed only around the control message's
    // EncConvertFileByPath, matches the exact path, and requires the
    // management image (EncService/Agent); see EncServiceIsForceConvertOpen.
    // This must run before the user-mode view branch.
    //
    if (EncServiceForceConvertArmed()) {

        PFLT_FILE_NAME_INFORMATION forceName = NULL;

        status = FltGetFileNameInformation(Data,
                                           FLT_FILE_NAME_NORMALIZED |
                                               FLT_FILE_NAME_QUERY_DEFAULT,
                                           &forceName);

        if (NT_SUCCESS(status) && forceName != NULL) {

            BOOLEAN force = EncServiceIsForceConvertOpen(&forceName->Name);

            ENC_RELEASE_NAME_INFO(forceName);

            if (force) {
                return EncCreateFinish(FltObjects, Data, STATUS_SUCCESS, 0,
                                       FLT_PREOP_SUCCESS_NO_CALLBACK,
                                       NULL, NULL, NULL);
            }
        }
    }

    //
    // The header is 4 KB, so it comes from pool rather than the kernel stack -
    // this runs on top of an already deep create path.
    //
    header = FltAllocatePoolAlignedWithTag(FltObjects->Instance,
                                          NonPagedPoolNx,
                                          sizeof(ENC_FILE_HEADER),
                                          ENC_POOL_TAG);

    if (header == NULL) {
        ENC_TRACE_ERROR("FltAllocatePoolAlignedWithTag", STATUS_INSUFFICIENT_RESOURCES);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    disposition = (Data->Iopb->Parameters.Create.Options >> 24) & 0xFF;

    //
    // ------------------------------------------------------------------
    // Process write sandbox (v14, Doc/10): a member of a sandbox group gets
    // every out-of-box create virtualized into the overlay tree, and every
    // open of that tree itself is refused unless the driver just redirected
    // it there. This runs before the box router on purpose: an overlay path
    // lies outside every policy root, so nothing in the box branch would
    // recognize it - and the B21 export guard would refuse the write.
    // ------------------------------------------------------------------
    //
    if (userMode && EncSandboxActive()) {

        PFLT_FILE_NAME_INFORMATION sandboxName = NULL;
        NTSTATUS normalizedStatus = STATUS_SUCCESS;
        BOOLEAN sandboxed = EncSandboxCallerIsSandboxed();

        if (sandboxed &&
            FltObjects->FileObject->RelatedFileObject != NULL &&
            FltObjects->FileObject->FileName.Length != 0 &&
            FltObjects->FileObject->FileName.Buffer[0] != L'\\') {
            BOOLEAN openedHandled = FALSE;
            FLT_PREOP_CALLBACK_STATUS openedResult =
                EncCreateSandboxOpenedNameBranch(Data, FltObjects, header,
                                                 sandboxed, TRUE, &openedHandled);

            if (openedHandled) {
                return openedResult;
            }
        }

        status = FltGetFileNameInformation(Data,
                                           FLT_FILE_NAME_NORMALIZED |
                                               FLT_FILE_NAME_QUERY_DEFAULT,
                                           &sandboxName);
        normalizedStatus = status;

        if (!NT_SUCCESS(status) || sandboxName == NULL) {
            //
            // A path whose parent exists only in the overlay cannot be
            // normalized: FltMgr has to resolve the logical parent on disk for
            // that, and the logical directory was never created. The OPENED
            // name - the path the application actually asked for - is all the
            // mapping needs, and taking it here is what the fourth VM round's
            // "create:sandbox-no-name" denials were missing (every file
            // written below a sandbox-created directory).
            //
            ENC_RELEASE_NAME_INFO(sandboxName);

            status = FltGetFileNameInformation(Data,
                                               FLT_FILE_NAME_OPENED |
                                                   FLT_FILE_NAME_QUERY_DEFAULT,
                                               &sandboxName);

            if (NT_SUCCESS(status) && sandboxName != NULL) {
                ENC_DBG_LVL(DPFLTR_TRACE_LEVEL,
                            "create: sandbox opened-name fallback %wZ\n",
                            &sandboxName->Name);
            }
        }

        if (!NT_SUCCESS(status) || sandboxName == NULL) {
            if (sandboxed) {
                BOOLEAN openedHandled = FALSE;
                FLT_PREOP_CALLBACK_STATUS openedResult;

                openedResult = EncCreateSandboxOpenedNameBranch(Data,
                                                                FltObjects,
                                                                header,
                                                                sandboxed,
                                                                FALSE,
                                                                &openedHandled);
                if (openedHandled) {
                    return openedResult;
                }
            }

            if (sandboxed) {
                //
                // A sandbox member's target cannot be classified, so it cannot
                // be proved outside the sandbox. Fail closed.
                //
                PUNICODE_STRING noName = &FltObjects->FileObject->FileName;
                PCWSTR noNameText = (noName->Buffer != NULL && noName->Length != 0) ? noName->Buffer : L"";
                USHORT noNameChars = (noName->Buffer != NULL) ? (USHORT)(noName->Length / sizeof(WCHAR)) : 0;
                ENC_TRACE_WARNING("create:sandbox-no-name",
                                  STATUS_ACCESS_DENIED);
                TraceLoggingWrite(g_hEncVaultTraceProvider,
                                  "EncSandboxNoName",
                                  TraceLoggingLevel(TRACE_LEVEL_WARNING),
                                  TraceLoggingUInt32(FltGetRequestorProcessId(Data), "RequestorPid"),
                                  TraceLoggingUInt32((ULONG)normalizedStatus, "NormalizedStatus"),
                                  TraceLoggingUInt32((ULONG)status, "OpenedStatus"),
                                  TraceLoggingUInt32((ULONG)Data->Iopb->Parameters.Create.Options, "Options"),
                                  TraceLoggingUInt32((ULONG)disposition, "Disposition"),
                                  TraceLoggingUInt32(
                                      Data->Iopb->Parameters.Create.SecurityContext != NULL ?
                                          (ULONG)Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess : 0,
                                      "Access"),
                                  TraceLoggingUInt32(FltObjects->FileObject->RelatedFileObject != NULL ? 1u : 0u, "RelatedObject"),
                                  TraceLoggingCountedWideString(noNameText, noNameChars, "FileObjectName"));
                EncServiceRecordEvent(ENC_EVENT_OPEN_DENIED,
                                      STATUS_ACCESS_DENIED,
                                      NULL);

                return EncCreateFinish(FltObjects, Data,
                                       STATUS_ACCESS_DENIED, 0,
                                       FLT_PREOP_COMPLETE,
                                       header, sandboxName, NULL);
            }
        } else {

            ENC_CREATE_SANDBOX_DECISION sandboxDecision;
            NTSTATUS sandboxStatus = STATUS_SUCCESS;
            BOOLEAN sandboxInBox = EncPolicyPathIsInBox(&sandboxName->Name);

            sandboxDecision = EncCreateSandboxBranch(Data,
                                                     FltObjects,
                                                     sandboxName,
                                                     sandboxInBox,
                                                     sandboxed,
                                                     &sandboxStatus);

            if (sandboxDecision == EncCreateSandboxAllow) {
                return EncCreateSandboxBacking(Data, FltObjects, header,
                                               sandboxName, CompletionContext);
            }

            if (sandboxDecision == EncCreateSandboxRedirect) {
                return EncCreateFinish(FltObjects, Data, STATUS_REPARSE,
                                       IO_REPARSE, FLT_PREOP_COMPLETE,
                                       header, sandboxName, NULL);
            }

            if (sandboxDecision == EncCreateSandboxDeny) {
                return EncCreateFinish(FltObjects, Data, sandboxStatus, 0,
                                       FLT_PREOP_COMPLETE,
                                       header, sandboxName, NULL);
            }

            ENC_RELEASE_NAME_INFO(sandboxName);
        }
    }

    //
    // ------------------------------------------------------------------
    // The multi-image view decision: user-mode creates under an active box
 // policy.
    // ------------------------------------------------------------------
    //
    if (policyActive && userMode) {

        PFLT_FILE_NAME_INFORMATION nameInfo = NULL;

        status = FltGetFileNameInformation(Data,
                                           FLT_FILE_NAME_NORMALIZED |
                                               FLT_FILE_NAME_QUERY_DEFAULT,
                                           &nameInfo);

        if (!NT_SUCCESS(status) || nameInfo == NULL) {
            //
            // The name is what decides the view, so a data-bearing open
            // cannot be classified: fail closed rather than serve it raw (a
            // write could put plaintext into an existing EDLP file, a read of
            // an in-box plaintext file would leak it). Metadata-only opens
            // have no view to decide and keep the pre-multi-image behavior.
            //
            if (NT_SUCCESS(status)) {
                status = STATUS_INVALID_DEVICE_STATE;
            }

            EncTraceCreateInfo(Data, NULL, 3, 0, 0, 0, 0, status, 0);

            //
            // A name query failure is not a box verdict: the path may belong to
            // any namespace (the ETL round of 2026-10-21 shows system component
            // creates failing with STATUS_OBJECT_PATH_NOT_FOUND). Keep the
            // pre-multi-image behavior - pass the create through (raw) - rather
            // than denying unrelated system I/O. The failure is still recorded
            // above and by EncFailure, so a resolver problem stays visible.
            //
            if (EncCreateWantsData(Data)) {
                ENC_TRACE_WARNING("create:no-name", status);
            }

            return EncCreateFinish(FltObjects, Data, status, 0,
                                   FLT_PREOP_SUCCESS_NO_CALLBACK,
                                   header, nameInfo, NULL);
        }

        shadowPath = EncViewIsShadowPath(&nameInfo->Name);
        inBox = EncPolicyPathIsInBox(&nameInfo->Name);
        trusted = EncPolicyIsCallerTrusted();
        //
        // v11 server permissions: a write/delete open must be refused BEFORE
        // the file system acts on it. A truncating create that is allowed to
        // reach NTFS and only then has its write IRP denied would already have
        // destroyed the file. The path is the only key available pre-create;
        // the entry carries both path and file id.
        //
        if (Data->RequestorMode == UserMode && EncPolicyIsActive()) {

            ACCESS_MASK desiredAccess =
                Data->Iopb->Parameters.Create.SecurityContext != NULL
                    ? Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess
                    : 0;
            ULONG requiredMask = 0;

            if (EncCreateWantsReadData(Data)) {
                requiredMask |= ENC_PERM_READ;
            }

            if (EncCreateWantsContentWrite(Data)) {
                requiredMask |= ENC_PERM_WRITE;
            }

            if ((desiredAccess & DELETE) != 0) {
                requiredMask |= ENC_PERM_DELETE;
            }

            if (requiredMask != 0 &&
                !EncFilePermissionCheckPath(&nameInfo->Name, requiredMask)) {

                ENC_TRACE_WARNING("create:permission-denied",
                                  STATUS_ACCESS_DENIED);
                EncServiceRecordEvent(ENC_EVENT_PERMISSION_DENIED,
                                      STATUS_ACCESS_DENIED,
                                      &nameInfo->Name);

                return EncCreateFinish(FltObjects, Data, STATUS_ACCESS_DENIED, 0,
                                       FLT_PREOP_COMPLETE,
                                       header, nameInfo, NULL);
            }
        }

        //
        // Scratch redirect (2026-11-20): a trusted process creating a NEW
        // in-box file gets it outside the policy roots. Save temp files then
        // behave like ordinary plaintext files - writable memory mappings
        // included - and only a rename over an existing managed file (with
        // WRITE) commits the content, encrypted, into the box.
        //
        // An existing box file (a managed document) is never redirected; the
        // original temp path also never exists in the box, so a later open of
        // that path finds the scratch file through the same deterministic
        // name. Server ingest is kernel/management and does not come here.
        //
        if (inBox && trusted && !shadowPath &&
            Data->RequestorMode == UserMode &&
            !EncPolicyIsCallerManagementImage()) {

            //
            // No EncCreateWantsData gate: Word/Excel open the save temp with
            // DELETE only for the final rename (ETL: access=0x110080 /
            // 0x10080 on C:\testbox\1~BA125.tmp). That open must also find
            // the scratch file, or the rename source is FILE_NOT_FOUND
            // (0x80070002). EncScratchRedirectCreate still requires content
            // write before it creates a NEW scratch file.
            //
            status = EncScratchRedirectCreate(Data,
                                              FltObjects,
                                              nameInfo,
                                              disposition);

            if (status == STATUS_REPARSE) {
                return EncCreateFinish(FltObjects, Data, STATUS_REPARSE,
                                       IO_REPARSE, FLT_PREOP_COMPLETE,
                                       header, nameInfo, NULL);
            }

            if (status == STATUS_SHARING_VIOLATION) {
                //
                // Phase 2a: another process owns the checkout write lease.
                // Complete the create explicitly; falling through would let
                // the legacy in-box draft path create a second writer.
                //
                return EncCreateFinish(FltObjects, Data, status, 0,
                                       FLT_PREOP_COMPLETE,
                                       header, nameInfo, NULL);
            }

            if (!NT_SUCCESS(status)) {
                //
                // No scratch means no trusted new-in-box file. Fail closed:
                // the old path fell through and created an in-box draft.
                //
                ENC_TRACE_WARNING("create:scratch-unavailable", status);
                EncServiceRecordEvent(ENC_EVENT_OPEN_DENIED, status,
                                      &nameInfo->Name);
                return EncCreateFinish(FltObjects, Data, status, 0,
                                       FLT_PREOP_COMPLETE,
                                       header, nameInfo, NULL);
            }
        }


        //
        // B21 write protection: a process holding a protected in-box document
        // open must not be able to "Save As" its already-read plaintext to a
        // different location. Adding the guard on the read side is what makes
        // this independent of the destination path.
        //
        if (Data->RequestorMode == UserMode &&
            EncPolicyIsActive() &&
            !EncPolicyIsCallerManagementImage() &&
            EncExportGuardProcessHasProtectedRead() &&
            !inBox &&
            EncCreateWantsContentWrite(Data) &&
            !EncScratchIsPath(&nameInfo->Name) &&
            !EncSandboxIsInternalPath(&nameInfo->Name) &&
            !EncViewIsShadowPath(&nameInfo->Name)) {

            ENC_TRACE_WARNING("create:protected-read-export", STATUS_ACCESS_DENIED);
            EncServiceRecordEvent(ENC_EVENT_OPEN_DENIED,
                                  STATUS_ACCESS_DENIED,
                                  &nameInfo->Name);

            return EncCreateFinish(FltObjects, Data, STATUS_ACCESS_DENIED, 0,
                                   FLT_PREOP_COMPLETE,
                                   header, nameInfo, NULL);
        }

        //
        // Diagnostic breadcrumb for the VM acceptance rounds: one line per
        // user-mode create inside an active policy, before any decision. It is
        // TRACE-level DbgPrint, so it only shows when the IHVDRIVER mask
 // includes bit 2; it is the line that tells a failing
        // round which view the driver thought it was looking at.
        //
        ENC_DBG_LVL(DPFLTR_TRACE_LEVEL,
                    "create: %wZ trusted=%u inBox=%u shadow=%u disposition=%u access=0x%08X options=0x%08X\n",
                    &nameInfo->Name,
                    (ULONG)trusted,
                    (ULONG)inBox,
                    (ULONG)shadowPath,
                    (Data->Iopb->Parameters.Create.Options >> 24) & 0xFF,
                    Data->Iopb->Parameters.Create.SecurityContext != NULL
                        ? Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess
                        : 0,
                    Data->Iopb->Parameters.Create.Options);

        if (inBox || shadowPath) {
            EncTraceCreateInfo(Data,
                               &nameInfo->Name,
                               1,
                               (ULONG)shadowPath,
                               (ULONG)trusted,
                               (ULONG)inBox,
                               0,
                               STATUS_SUCCESS,
                               0);
        }

        //
        // A6: reparse data opens are fail-closed for the short term, in or out
        // of the box. The I/O manager can split an out-of-box symlink to an
        // in-box target into two creates: the first carries the link path but
        // the resolved target is only visible on the second, target-looking
        // create. Denying every reparse data open at the first create is the
        // only reliable boundary without resolving the reparse target itself.
        // Ordinary (non-reparse) out-of-box files are still allowed.
        //
        if (EncCreateWantsData(Data)) {

            BOOLEAN normalizedInBox = FALSE;
            BOOLEAN normalizedReparse = FALSE;
            PFLT_FILE_NAME_INFORMATION normalizedInfo = NULL;

            if (NT_SUCCESS(FltGetFileNameInformation(
                               Data,
                               FLT_FILE_NAME_NORMALIZED |
                                   FLT_FILE_NAME_QUERY_DEFAULT,
                               &normalizedInfo))) {

                normalizedInBox = EncPolicyFindRoot(&normalizedInfo->Name,
                                                    NULL,
                                                    NULL);
                normalizedReparse = EncNameHasReparse(FltObjects->Instance,
                                                      &normalizedInfo->Name);

                TraceLoggingWrite(g_hEncVaultTraceProvider,
                                  "EncCreateNormalized",
                                  TraceLoggingLevel(TRACE_LEVEL_INFORMATION),
                                  TraceLoggingCountedWideString(
                                      normalizedInfo->Name.Buffer,
                                      (USHORT)(normalizedInfo->Name.Length /
                                               sizeof(WCHAR)),
                                      "NormalizedName"),
                                  TraceLoggingUInt32((ULONG)normalizedInBox,
                                                     "NormalizedInBox"),
                                  TraceLoggingUInt32((ULONG)normalizedReparse,
                                                     "NormalizedReparse"));

                ENC_RELEASE_NAME_INFO(normalizedInfo);
            }

            if (EncCreatePathHasReparse(FltObjects, nameInfo) ||
                normalizedReparse) {

                ENC_TRACE_WARNING("create:reparse-original-unsupported",
                                  STATUS_NOT_SUPPORTED);
                EncServiceRecordEvent(ENC_EVENT_OPEN_DENIED,
                                      STATUS_NOT_SUPPORTED,
                                      &nameInfo->Name);

                return EncCreateFinish(FltObjects, Data,
                                       STATUS_NOT_SUPPORTED, 0,
                                       FLT_PREOP_COMPLETE,
                                       header, nameInfo, NULL);
            }
        }

        if (inBox && EncCreateWantsData(Data)) {

            PCWSTR fileNameBuf = FltObjects->FileObject->FileName.Buffer != NULL
                                     ? FltObjects->FileObject->FileName.Buffer
                                     : L"";
            USHORT fileNameChars = (USHORT)(FltObjects->FileObject->FileName.Length /
                                            sizeof(WCHAR));

            TraceLoggingWrite(g_hEncVaultTraceProvider,
                              "EncCreateNames",
                              TraceLoggingLevel(TRACE_LEVEL_INFORMATION),
                              TraceLoggingCountedWideString(
                                  nameInfo->Name.Buffer,
                                  (USHORT)(nameInfo->Name.Length / sizeof(WCHAR)),
                                  "Name"),
                              TraceLoggingCountedWideString(
                                  fileNameBuf,
                                  fileNameChars,
                                  "FileObjectName"),
                              TraceLoggingCountedWideString(
                                  nameInfo->ParentDir.Buffer,
                                  (USHORT)(nameInfo->ParentDir.Length / sizeof(WCHAR)),
                                  "ParentDir"),
                              TraceLoggingUInt32(nameInfo->Format, "Format"),
                              TraceLoggingUInt32((ULONG)inBox, "InBox"),
                              TraceLoggingUInt32((ULONG)trusted, "Trusted"),
                              TraceLoggingUInt32(
                                  Data->Iopb->Parameters.Create.Options,
                                  "CreateOptions"));
        }

        //
        // A4: named data streams (ADS) are not encrypted independently and
        // must not be able to bypass the main file's A/B routing. Refuse every
        // in-box data open of a stream; metadata-only opens stay ordinary.
        //
        // Phase 4 generic metadata-stream capability: a member of an explicit
        // app= sandbox may open any named stream on a managed file. No stream
        // name or application image is special-cased. Non-sandboxed processes
        // still fail closed here.
        //
        if (inBox && EncCreateWantsData(Data) &&
            BooleanFlagOn(nameInfo->NamesParsed,
                          FLTFL_FILE_NAME_PARSED_STREAM) &&
            nameInfo->Stream.Length != 0) {

            if (EncCreateMetadataStreamAllowed(nameInfo, trusted)) {

                ENC_DBG_LVL(DPFLTR_TRACE_LEVEL,
                            "create: metadata stream allowed\n");

                return EncCreateMetadataStream(Data, FltObjects, header,
                                               nameInfo, CompletionContext);
            }

            ENC_TRACE_WARNING("create:ads-unsupported", STATUS_NOT_SUPPORTED);
            EncServiceRecordEvent(ENC_EVENT_OPEN_DENIED,
                                  STATUS_NOT_SUPPORTED,
                                  &nameInfo->Name);

            return EncCreateFinish(FltObjects, Data, STATUS_NOT_SUPPORTED, 0,
                                   FLT_PREOP_COMPLETE,
                                   header, nameInfo, NULL);
        }

        //
        // A3: an in-box data open of a compressed, EFS or sparse file is
        // refused before the B-image redirect. This has to be before the
        // shadow branch: a compressed O would otherwise be redirected and the
        // shadow copy (non-cached) would fail halfway through. Metadata-only
        // opens keep working so Explorer can still list attributes.
        //
        if (inBox && EncCreateWantsData(Data)) {

            ULONG fileAttributes = Data->Iopb->Parameters.Create.FileAttributes;
            ULONG existingAttributes = 0;

            if (NT_SUCCESS(EncFileQueryBasicAttributes(FltObjects->Instance,
                                                       &nameInfo->Name,
                                                       &existingAttributes))) {
                fileAttributes |= existingAttributes;
            }

            if (EncFileAttributesUnsupported(fileAttributes)) {

                ENC_TRACE_WARNING("create:unsupported-attributes",
                                  STATUS_NOT_SUPPORTED);
                EncServiceRecordEvent(ENC_EVENT_OPEN_DENIED,
                                      STATUS_NOT_SUPPORTED,
                                      &nameInfo->Name);

                return EncCreateFinish(FltObjects, Data,
                                       STATUS_NOT_SUPPORTED, 0,
                                       FLT_PREOP_COMPLETE,
                                       header, nameInfo, NULL);
            }
        }

        //
        // ---- the B image (the encrypted shadow) ----
        //
        if (shadowPath) {
            return EncCreateShadowImageOpen(Data, FltObjects, header, nameInfo, trusted, CompletionContext);
        }

        //
        // Directories have no data stream: an existing directory keeps the
        // pre-multi-image pass-through behavior. A NEW in-box directory is a
        // persistent box entry, so user-mode callers fail closed (management
        // ingest is the only exception); the probe below is what separates the
        // two shapes. Directory opens under the private image namespace were
        // refused in the shadow branch above.
        //
        if (FlagOn(Data->Iopb->Parameters.Create.Options, FILE_DIRECTORY_FILE)) {

            if (inBox &&
                Data->RequestorMode == UserMode &&
                !EncPolicyIsCallerManagementImage()) {

                ULONG directoryAttributes = 0;
                NTSTATUS directoryStatus =
                    EncFileQueryBasicAttributesEx(FltObjects->Instance,
                                                  &nameInfo->Name,
                                                  FILE_OPEN_REPARSE_POINT,
                                                  &directoryAttributes);

                if (directoryStatus == STATUS_OBJECT_NAME_NOT_FOUND ||
                    directoryStatus == STATUS_OBJECT_PATH_NOT_FOUND) {

                    ENC_TRACE_WARNING("create:box-directory-denied",
                                      STATUS_ACCESS_DENIED);
                    EncServiceRecordEvent(ENC_EVENT_OPEN_DENIED,
                                          STATUS_ACCESS_DENIED,
                                          &nameInfo->Name);

                    return EncCreateFinish(FltObjects, Data,
                                           STATUS_ACCESS_DENIED, 0,
                                           FLT_PREOP_COMPLETE,
                                           header, nameInfo, NULL);
                }
            }

            return EncCreateFinish(FltObjects, Data, STATUS_SUCCESS, 0,
                                   FLT_PREOP_SUCCESS_NO_CALLBACK,
                                   header, nameInfo, NULL);
        }

        //
        // Out-of-box files are ordinary files from the filter's point of
        // view: every process may open, read, write, rename and delete them.
        // An encrypted file that was moved out stays raw EDLP ciphertext; a
        // trusted process is not special-cased here, so it sees the same
        // ciphertext as every other process. There is deliberately no B0
        // trusted-export write gate.
        //

        //
        // ---- the main image, inside the box ----
        //
        if (inBox) {

            writeIntent = EncCreateRequestsWrite(Data);

            status = EncProbeTargetCreate(Data, FltObjects, header, &probe);

            ENC_DBG_LVL(DPFLTR_TRACE_LEVEL,
                        "create: main probe=%u status=0x%08X trusted=%u write=%u\n",
                        (ULONG)probe,
                        status,
                        (ULONG)trusted,
                        (ULONG)writeIntent);

            EncTraceCreateInfo(Data, &nameInfo->Name, 2, 0,
                               (ULONG)trusted, (ULONG)inBox,
                               (ULONG)probe, status, 0);

            if (probe == EncProbeDirectory) {
                //
                // A folder opened without FILE_DIRECTORY_FILE - Explorer's
                // FILE_FLAG_BACKUP_SEMANTICS shape. The probe says "directory",
                // not "in-box plaintext file": there is no data stream to
                // protect and no view to decide, so keep the pre-multi-image
                // pass-through for every caller. Without this the box root (or
                // any folder inside it) was denied to untrusted applications as
                // create:plaintext-in-box, and Explorer reported "you don't
                // currently have permission to access this folder" (VM,
                // 2026-10-21).
                //
                return EncCreateFinish(FltObjects, Data, STATUS_SUCCESS, 0,
                                       FLT_PREOP_SUCCESS_NO_CALLBACK,
                                       header, nameInfo, NULL);
            }

            if (!NT_SUCCESS(status) || probe == EncProbeCorrupt) {
                //
                // Two different failures, two different safe answers:
                //
                //  * "cannot tell" (probe failure): the file may be an EDLP
                //    document this design wrote or an in-box plaintext file.
                //    A trusted reader must not get an unverified view and an
                //    untrusted reader must not get content that might be
                //    plaintext - deny everyone (fail closed).
                //
                //  * "ours but corrupt": the magic matched, so the bytes are
                //    not plaintext. A trusted reader must not be handed a raw
                //    view of a document it can no longer decrypt; an untrusted
                //    read-only open may still see the raw A image, and a write
                //    open is refused.
                //
                if (probe == EncProbeCorrupt) {

                    ENC_TRACE_ERROR("create:corrupt-header",
                                    STATUS_FILE_CORRUPT_ERROR);
                    status = STATUS_FILE_CORRUPT_ERROR;

                    if (trusted || writeIntent) {
                        return EncCreateFinish(FltObjects, Data, status, 0,
                                               FLT_PREOP_COMPLETE,
                                               header, nameInfo, NULL);
                    }

                } else {

                    ENC_TRACE_ERROR("create:probe", status);

                    return EncCreateFinish(FltObjects, Data, status, 0,
                                           FLT_PREOP_COMPLETE,
                                           header, nameInfo, NULL);
                }

                return EncCreateFinish(FltObjects, Data, STATUS_SUCCESS, 0,
                                       FLT_PREOP_SUCCESS_NO_CALLBACK,
                                       header, nameInfo, NULL);
            }

            if (probe == EncProbeEncrypted) {
                return EncCreateMainEncrypted(Data, FltObjects, header, nameInfo, trusted, writeIntent, probe);
            }

            if (probe == EncProbeMissing || probe == EncProbeSkipped) {
                return EncCreateMainMissing(Data, FltObjects, header, nameInfo, trusted, disposition, probe, CompletionContext);
            }

            //
            // probe == EncProbePlaintext: an existing plaintext file inside
            // the box. The box invariant says there should be none, but a
            // crash or a foreign writer can leave one. An untrusted process
 // must not get its content, so any data-bearing open
            // is refused; metadata-only opens pass. A trusted process keeps
            // the pre-multi-image behavior, and a truncating create still
            // adopts the file in place.
            //
            if (!trusted && EncCreateWantsData(Data)) {
                ENC_TRACE_WARNING("create:plaintext-in-box", STATUS_ACCESS_DENIED);

                return EncCreateFinish(FltObjects, Data, STATUS_ACCESS_DENIED, 0,
                                       FLT_PREOP_COMPLETE,
                                       header, nameInfo, NULL);
            }

            if (trusted &&
                (disposition == FILE_SUPERSEDE ||
                 disposition == FILE_CREATE ||
                 disposition == FILE_OPEN_IF ||
                 disposition == FILE_OVERWRITE ||
                 disposition == FILE_OVERWRITE_IF)) {

                status = EncAllocateAdoptionContext(EncViewKindOriginal,
                                                    TRUE,
                                                    &context);

                if (NT_SUCCESS(status)) {
                    *CompletionContext = context;
                } else {
                    ENC_TRACE_ERROR("EncAllocateAdoptionContext", status);
                }
            }

            return EncCreateFinish(FltObjects, Data, STATUS_SUCCESS, 0,
                                   (*CompletionContext != NULL)
                                       ? FLT_PREOP_SUCCESS_WITH_CALLBACK
                                       : FLT_PREOP_SUCCESS_NO_CALLBACK,
                                   header, nameInfo, NULL);
        }

        //
 // Outside the box: the raw ciphertext view for every process. No probe
        // runs, no context is ever attached; ordinary reads,
        // sizes and mappings are the physical ones, and moving the file back
        // restores the B view on the next open.
        //
        return EncCreateFinish(FltObjects, Data, STATUS_SUCCESS, 0,
                               FLT_PREOP_SUCCESS_NO_CALLBACK,
                               header, nameInfo, NULL);
    }

    //
    // ------------------------------------------------------------------
    // Policy-off and kernel-issued creates: the pre-multi-image behavior.
    // ------------------------------------------------------------------
    //
    return EncCreateKernelOrPolicyOff(Data, FltObjects, header, policyActive, CompletionContext);
}


static
BOOLEAN
EncCreateAdoptTempPath(
    _In_ PENC_STREAM_CONTEXT Context
    )
{
    PCUNICODE_STRING path;
    USHORT i;
    USHORT leaf = 0;

    path = EncContextOriginalPath(Context);

    if (path == NULL || path->Buffer == NULL || path->Length < 4 * sizeof(WCHAR)) {
        return FALSE;
    }

    for (i = 0; i < path->Length / sizeof(WCHAR); i++) {
        if (path->Buffer[i] == L'\\') leaf = (USHORT)(i + 1);
    }

    for (i = leaf; i < path->Length / sizeof(WCHAR); i++) {
        if (path->Buffer[i] == L'~') {
            return TRUE;
        }
    }

    if (path->Length / sizeof(WCHAR) >= 4) {
        USHORT n = path->Length / sizeof(WCHAR);
        if (path->Buffer[n - 4] == L'.' &&
            (path->Buffer[n - 3] == L't' || path->Buffer[n - 3] == L'T') &&
            (path->Buffer[n - 2] == L'm' || path->Buffer[n - 2] == L'M') &&
            (path->Buffer[n - 1] == L'p' || path->Buffer[n - 1] == L'P')) {
            return TRUE;
        }
    }

    return FALSE;
}


FLT_POSTOP_CALLBACK_STATUS
EncPostCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID CompletionContext,
    _In_ FLT_POST_OPERATION_FLAGS Flags
    )
/*++

Routine Description:

    Attaches the stream context that EncPreCreate allocated, now that the
    stream exists. Always consumes the pre-create reference - EncAttachStreamContext
    takes over that for the success case, and a create that failed (or a
    draining unload) releases it here.

Arguments:

    CompletionContext - the ENC_STREAM_CONTEXT from pre-create, or NULL when
        nothing needs tracking. It may be an encrypted-file context (attached
        on any successful create) or a phase-5 adoption context
        (IsEncrypted FALSE, attached only when the create actually
        (re)created the file).

Return Value:

    FLT_POSTOP_FINISHED_PROCESSING.

--*/
{
    PENC_STREAM_CONTEXT context = (PENC_STREAM_CONTEXT)CompletionContext;
    BOOLEAN draftCandidate = FALSE;

    if (CompletionContext == &g_EncSandboxCreateCompletion) {
        if (!FlagOn(Flags, FLTFL_POST_OPERATION_DRAINING) &&
            NT_SUCCESS(Data->IoStatus.Status)) {
            EncSandboxOpenedBacking(Data, FltObjects);
        }
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    if (context == NULL) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    //
    // The pre-create allocates an adoption context only for an in-box file
    // (new, or a truncating create of an existing plaintext one). Capture that
    // verdict before the reference is attached or released: the create post-op
    // must not run another name query to classify the path.
    //
    draftCandidate = (!context->IsEncrypted &&
                      context->InBox &&
                      context->ViewKind == EncViewKindOriginal);

    if (FlagOn(Flags, FLTFL_POST_OPERATION_DRAINING)) {
        //
        // The filter is unloading; nothing may be attached anymore and no
        // callback will come for this context, so drop the reference.
        //
        FltReleaseContext(context);
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    if (NT_SUCCESS(Data->IoStatus.Status)) {
        if (context->IsEncrypted ||
            Data->IoStatus.Information == FILE_CREATED ||
            Data->IoStatus.Information == FILE_SUPERSEDED ||
            Data->IoStatus.Information == FILE_OVERWRITTEN) {
            if (context->ViewKind == EncViewKindSandbox) {
                EncSandboxOpenedBacking(Data, FltObjects);
            }
            EncExportGuardMaybeAdd(Data, FltObjects, context);
            EncAttachStreamContext(FltObjects, context);

        } else {
            //
            // An adoption context on a create that only OPENED an existing
            // file (FILE_OPEN_IF): adoption is triggered by (re)creation
 // only, so there is nothing to track on this open.
            //
            FltReleaseContext(context);
        }
    } else {
        //
        // The create failed - typically a sharing violation or access denied
        // on the application's own request. Nothing to track; the context goes
        // away with this release and EncCleanupContext wipes its key area.
        //
        FltReleaseContext(context);
    }

    if (NT_SUCCESS(Data->IoStatus.Status) && EncCreateTruncates(Data)) {
        //
        // FILE_SUPERSEDE / FILE_OVERWRITE(_IF) on an encrypted file: the file
        // system has just truncated the physical file to zero, which took the
        // header with it. Flag the stream so the first read or write rewrites
        // the header with PlainSize = 0 first - doing that I/O here would mean
        // doing it above PASSIVE_LEVEL, and it would be wasted on a file that
        // is never touched again. The lookup is separate from the attach
        // because with FLT_SET_CONTEXT_KEEP_IF_EXISTS the tracked context may
        // be an older one, not the one this create allocated.
        //
        PENC_STREAM_CONTEXT tracked = NULL;

        if (NT_SUCCESS(FltGetStreamContext(FltObjects->Instance,
                                           FltObjects->FileObject,
                                           &tracked)) &&
            tracked != NULL) {

            tracked->NeedsReset = TRUE;
            FltReleaseContext(tracked);

            ENC_DBG_LVL(DPFLTR_TRACE_LEVEL,
                        "truncating create: stream flagged for header reset\n");
        }
    }

    if (NT_SUCCESS(Data->IoStatus.Status)) {
        //
        // Multi-B coherence (multi-image stage 3): a trusted re-open of a main
        // image ran EncViewEnsureShadow in pre-create, so S was current then.
        // The stream context kept by FLT_SET_CONTEXT_KEEP_IF_EXISTS may be an
        // older one that observed a generation from before another B image
        // wrote O; without refreshing it every read of this stream would fail
        // closed with read:shadow-stale forever (the VM 2026-10-21 23:40 run:
        // an mmap image wrote, PowerShell's cached S context stayed one
        // generation behind, and all 40 retries were denied).
        //
        // Revalidation instead of an unconditional refresh: only when the
        // tracked context is stale do we run EnsureShadow again (the fast path
        // when S is already current, a rebuild otherwise). That closes the
        // race between pre-create's EnsureShadow and another B image's write:
        // the generation is adopted only after S is proven current with O.
        //
        PENC_STREAM_CONTEXT tracked = NULL;

        if (NT_SUCCESS(FltGetStreamContext(FltObjects->Instance,
                                           FltObjects->FileObject,
                                           &tracked)) &&
            tracked != NULL) {

            //
            // A file keeps its stream context across a rename. A directory
            // rename moves the B subtree, but the context still carries the
            // old OriginalPath/ShadowPath; the next data open then follows the
            // old path and fails with OBJECT_PATH_NOT_FOUND (VM 2026-12-01,
            // acceptance step 18). Refresh both paths from the current B name.
            //
            if (tracked->ViewKind == EncViewKindShadow) {
                PFLT_FILE_NAME_INFORMATION currentInfo = NULL;

                if (NT_SUCCESS(FltGetFileNameInformation(
                                   Data,
                                   FLT_FILE_NAME_NORMALIZED |
                                       FLT_FILE_NAME_QUERY_DEFAULT,
                                   &currentInfo)) &&
                    currentInfo != NULL) {

                    UNICODE_STRING currentMain;
                    ULONGLONG currentFileId = 0;
                    ULONGLONG currentImageId = 0;

                    RtlZeroMemory(&currentMain, sizeof(currentMain));

                    if (EncViewGetShadowIdentity(&currentInfo->Name,
                                                 &currentFileId,
                                                 &currentImageId) &&
                        NT_SUCCESS(EncViewShadowToMainPath(&currentInfo->Name,
                                                           &currentMain))) {

                        (VOID)EncContextSetOriginalPath(tracked, &currentMain);
                        (VOID)EncContextSetShadowIdentity(tracked,
                                                          currentFileId,
                                                          currentImageId,
                                                          &currentInfo->Name);
                        EncViewFreePath(&currentMain);
                    }

                    ENC_RELEASE_NAME_INFO(currentInfo);
                }
            }

            if (tracked->IsEncrypted &&
                tracked->ViewKind == EncViewKindShadow &&
                tracked->ShadowImageId != 0 &&
                EncContextOriginalPath(tracked)->Buffer != NULL &&
                KeGetCurrentIrql() == PASSIVE_LEVEL &&
                (!EncViewShadowContextCurrent(tracked) ||
                 tracked->WriteBackStale)) {

                if (!EncRecoverShadowView(FltObjects->Instance,
                                           FltObjects->FileObject,
                                           tracked,
                                           FALSE)) {
                    FltCancelFileOpen(FltObjects->Instance, FltObjects->FileObject);
                    EncCompleteRequest(Data, STATUS_RETRY, 0);
                }
            }

            FltReleaseContext(tracked);
        }
    }

    if (NT_SUCCESS(Data->IoStatus.Status) &&
        (Data->IoStatus.Information == FILE_CREATED ||
         Data->IoStatus.Information == FILE_SUPERSEDED ||
         Data->IoStatus.Information == FILE_OVERWRITTEN)) {
        //
        // The file system just (re)created the file empty - phase 5's
 // adoption trigger. The tracked context is (re)marked
        // adopt-pending rather than relying on the one this create
        // allocated: with FLT_SET_CONTEXT_KEEP_IF_EXISTS the tracked context
        // may be an older one whose adopt-pending bit a previous MZ
        // exemption cleared - and that verdict is stale now, the file was
        // just truncated to zero. (An already-encrypted context is the
        // NeedsReset path above and is left alone.)
        //
        PENC_STREAM_CONTEXT tracked = NULL;

        if (NT_SUCCESS(FltGetStreamContext(FltObjects->Instance,
                                           FltObjects->FileObject,
                                           &tracked)) &&
            tracked != NULL) {

            if (!tracked->IsEncrypted) {
                tracked->AdoptPending = TRUE;

                //
                // WPP creates its save temp, writes bytes, then acquires a
                // writable section. An adopt-pending stream is refused by the
                // section gate, so mint the empty header now for a fresh
                // temp-like file. Other new files keep the first-write path.
                //
                //
                // Reverted 2026-12-09: pre-adopting every sandbox overlay
                // create minted an EDLP header, but a writable section on the
                // overlay file is still mapped against the PHYSICAL file, so
                // the application's first mapped page overwrote the header
                // (N3: 8704-byte backing starting with MMAP-NEW). Until the
                // sandbox paging write path exists, only the narrow temp-like
                // predicate is adopted here; mmap-first overlay files stay
                // plaintext (documented in Doc/10 section 13.52).
                //
                if (EncPolicyIsCallerTrusted() &&
                    KeGetCurrentIrql() == PASSIVE_LEVEL &&
                    EncCreateAdoptTempPath(tracked)) {

                    NTSTATUS adoptStatus =
                        EncAdoptEmptyInBox(FltObjects, tracked);

                    if (!NT_SUCCESS(adoptStatus)) {
                        ENC_TRACE_WARNING("create:adopt-empty",
                                          adoptStatus);
                    }
                }
            }

            FltReleaseContext(tracked);
        }
    }

    if (NT_SUCCESS(Data->IoStatus.Status)) {
        //
 // mmap migration purge: v1's buffered data I/O left
        // ciphertext in the stream cache, and a section interprets those pages
        // as plaintext by file offset. Flush + purge once per stream, on the
        // first create after the driver loaded, before any section can exist.
        //
        // Post-create is the safe place for it: it is documented to run at
        // PASSIVE_LEVEL in the creating thread, and no file-system resource
        // from the create is held here - unlike the section-acquire callback,
        // which the file system invokes while creating the section.
        //
        PENC_STREAM_CONTEXT tracked = NULL;

        if (NT_SUCCESS(FltGetStreamContext(FltObjects->Instance,
                                           FltObjects->FileObject,
                                           &tracked)) &&
            tracked != NULL) {

            //
            // Purge on EVERY encrypted create, not just the first: the
            // cache can already hold raw (physical-layout) pages from a
            // period when the file was out of the box, from an earlier
            // mapping before the decrypt path existed, or from a foreign
            // reader. A section created on top of those pages is served
            // them without a single paging read - which is exactly the
            // "mapped file shows binary, no paging I/O" failure the VM
            // trace showed. Once the single-cache model can guarantee a
            // clean cache this can go back to a flag.
            //
            if (tracked->IsEncrypted &&
                KeGetCurrentIrql() == PASSIVE_LEVEL) {

                NTSTATUS purgeStatus = EncPagingPurgeStreamCache(FltObjects->Instance,
                                                                 FltObjects->FileObject,
                                                                 tracked);

                if (NT_SUCCESS(purgeStatus)) {
                    tracked->CachePurged = TRUE;
                } else {
                    //
                    // Not fatal for the open (ordinary I/O does not use the
                    // cache); section creation is refused until this works.
                    //
                    ENC_TRACE_ERROR("EncPagingPurgeStreamCache", purgeStatus);
                }
            }

            FltReleaseContext(tracked);
        }
    }

    //
    // Draft tracking (Doc/06 §4.3): a user-mode create that actually
    // CREATED an in-box file is a draft until a commit or a delete. The
    // adoption context already says "in-box"; the management image (ingest) is
    // exempt, and directories never get this context.
    //
    if (draftCandidate &&
        NT_SUCCESS(Data->IoStatus.Status) &&
        Data->IoStatus.Information == FILE_CREATED &&
        Data->RequestorMode == UserMode &&
        !EncPolicyIsCallerManagementImage()) {

        ULONGLONG draftId = 0;

        if (NT_SUCCESS(EncFileQueryFileId(FltObjects->Instance,
                                          FltObjects->FileObject,
                                          &draftId))) {
            EncDraftMark(draftId);
            ENC_DBG("draft: fileid 0x%llX marked\n", draftId);
        }
    }

    return FLT_POSTOP_FINISHED_PROCESSING;
}


//
// Diagnostic ETW event for the multi-image create router. EncFailure only
// carries Operation/Status; this one carries the classification that made the
// decision (name, disposition, access mask, options, trust, image kind, probe
// result), which is what a VM round needs to explain an unexpected denial.
// Emitted at TRACE_LEVEL_INFORMATION; the WPR profile enables level 5.
//
// Phase: 1 = classified, 2 = probe result, 3 = name query failure,
//        4 = redirect decision.
//
static
VOID
EncTraceCreateInfo(
    _In_ PFLT_CALLBACK_DATA Data,
    _In_opt_ PCUNICODE_STRING Name,
    _In_ ULONG Phase,
    _In_ ULONG Shadow,
    _In_ ULONG Trusted,
    _In_ ULONG InBox,
    _In_ ULONG Probe,
    _In_ NTSTATUS Status,
    _In_ ULONG RedirectEligible
    )
{
    ACCESS_MASK access = 0;
    PCWSTR nameBuffer = L"";
    unsigned nameChars = 0;

    if (Data->Iopb->Parameters.Create.SecurityContext != NULL) {
        access = Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess;
    }

    if (Name != NULL && Name->Buffer != NULL) {
        nameBuffer = Name->Buffer;
        nameChars = (unsigned)(Name->Length / sizeof(WCHAR));
    }

    TraceLoggingWrite(g_hEncVaultTraceProvider,
                      "EncCreateInfo",
                      TraceLoggingLevel(TRACE_LEVEL_INFORMATION),
                      TraceLoggingUInt32(Phase, "Phase"),
                      TraceLoggingCountedWideString(nameBuffer, nameChars, "Name"),
                      TraceLoggingUInt32(
                          (ULONG)((Data->Iopb->Parameters.Create.Options >> 24) & 0xFF),
                          "Disposition"),
                      TraceLoggingUInt32((ULONG)access, "Access"),
                      TraceLoggingUInt32(Data->Iopb->Parameters.Create.Options,
                                         "Options"),
                      TraceLoggingUInt32(Shadow, "Shadow"),
                      TraceLoggingUInt32(Trusted, "Trusted"),
                      TraceLoggingUInt32(InBox, "InBox"),
                      TraceLoggingUInt32(Probe, "Probe"),
                      TraceLoggingUInt32((ULONG)Status, "Status"),
                      TraceLoggingUInt32(RedirectEligible, "Redirect"));
}
