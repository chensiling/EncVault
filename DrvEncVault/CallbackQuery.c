/*++

Module Name:

    CallbackQuery.c

Abstract:

    IRP_MJ_QUERY_INFORMATION translation of EndOfFile to PlainSize.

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

FLT_POSTOP_CALLBACK_STATUS
EncSafeQueryCompletion(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID CompletionContext,
    _In_ FLT_POST_OPERATION_FLAGS Flags
    );
//
// Local helpers defined in this file.
//

static
VOID
EncTranslateQueryReply(
    _In_ PFLT_CALLBACK_DATA Data,
    _In_ PENC_STREAM_CONTEXT Context
    );


FLT_PREOP_CALLBACK_STATUS
EncPreQueryInformation(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
    )
/*++

Routine Description:

    Sets up the phase-6 size translation for queries of an encrypted file
the file system's reply carries the *physical* length, and
    EncPostQueryInformation rewrites the EndOfFile fields to PlainSize before
    the application sees them. That post-op callback only runs on the IRP
    path, so a fast I/O query of a length-carrying class is disallowed here -
    the I/O manager then re-issues it as an IRP. Classes with no length in
    their reply (basic information, names, ...) pass untouched.

--*/
{
    NTSTATUS status;
    PENC_STREAM_CONTEXT context = NULL;
    FILE_INFORMATION_CLASS infoClass;
    BOOLEAN translated;

    *CompletionContext = NULL;

    if (EncSandboxQueryName(Data, FltObjects)) {
        return FLT_PREOP_COMPLETE;
    }

    status = FltGetStreamContext(FltObjects->Instance,
                                 FltObjects->FileObject,
                                 &context);

    if (!NT_SUCCESS(status) || context == NULL) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    if (!EncPlaintextViewAllowed(context)) {
        //
        // Phase 5 raw view: no translation - the caller sees the physical
        // size, consistent with the bytes its reads return.
        //
        FltReleaseContext(context);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    infoClass = Data->Iopb->Parameters.QueryFileInformation.FileInformationClass;

    translated = (infoClass == FileStandardInformation ||
                  infoClass == FileEndOfFileInformation ||
                  infoClass == FileNetworkOpenInformation ||
                  infoClass == FileAllInformation);

    //
    // Which classes an application queries (GetFileSizeEx and
    // GetFileInformationByHandle use different ones) and whether the driver
    // translates them. The VM showed the two disagreeing on an encrypted
    // file - 48 vs 8704 - so this event names the class behind each value.
    //
    TraceLoggingWrite(g_hEncVaultTraceProvider,
                      "EncQueryIn",
                      TraceLoggingLevel(TRACE_LEVEL_INFORMATION),
                      TraceLoggingUInt32((ULONG)infoClass, "Class"),
                      TraceLoggingUInt32((ULONG)translated, "Translated"),
                      TraceLoggingUInt32((ULONG)Data->RequestorMode, "Mode"),
                      TraceLoggingUInt32(KeGetCurrentIrql(), "Irql"),
                      TraceLoggingUInt32(
                          FlagOn(Data->Iopb->OperationFlags,
                                 FLTFL_CALLBACK_DATA_FAST_IO_OPERATION),
                          "FastIo"),
                      TraceLoggingString(
                          (PCSTR)PsGetProcessImageFileName(PsGetCurrentProcess()),
                          "Image"));

    //
    // Only an application's queries get the plaintext size. A kernel query
    // (the cache manager sizing its own view of the file, for one) must keep
    // seeing the physical truth - the same principle as the set-information
    // path, where translating a kernel-issued EOF set produced a runaway
    // growth loop.
    //
    if (!translated || Data->RequestorMode != UserMode) {
        FltReleaseContext(context);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    if (FlagOn(Data->Iopb->OperationFlags, FLTFL_CALLBACK_DATA_FAST_IO_OPERATION)) {
        FltReleaseContext(context);
        return FLT_PREOP_DISALLOW_FASTIO;
    }

    //
    // Hand the context reference to the post-op through CompletionContext.
    // The post-op cannot fetch it itself: a query's completion can run above
    // APC_LEVEL, where FltGetStreamContext is documented not to work - which
    // is exactly how FileAllInformation (GetFileInformationByHandle) escaped
    // the translation and reported the physical size (VM 2026-10-18:
    // Class=18 had no EncQueryOut, size 8704 instead of 48).
    //
    *CompletionContext = context;
    return FLT_PREOP_SUCCESS_WITH_CALLBACK;
}


FLT_POSTOP_CALLBACK_STATUS
EncPostQueryInformation(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID CompletionContext,
    _In_ FLT_POST_OPERATION_FLAGS Flags
    )
/*++

Routine Description:

    Rewrites the completed query's reply so the application sees PlainSize
 instead of the physical length. A post-operation callback must
    never fail the operation: if anything is unexpected (draining, a failed
    query, no context any more) the reply is left exactly as the file system
    produced it.

--*/
{
    //
    // The reference comes from the pre-op: this callback can run above
    // APC_LEVEL, where contexts cannot be retrieved.
    //
    PENC_STREAM_CONTEXT context = (PENC_STREAM_CONTEXT)CompletionContext;
    FLT_POSTOP_CALLBACK_STATUS result = FLT_POSTOP_FINISHED_PROCESSING;
    BOOLEAN contextOwned = TRUE;

    UNREFERENCED_PARAMETER(FltObjects);

    TraceLoggingWrite(
        g_hEncVaultTraceProvider,
        "EncQueryPost",
        TraceLoggingLevel(TRACE_LEVEL_INFORMATION),
        TraceLoggingUInt32(
            (ULONG)Data->Iopb->Parameters.QueryFileInformation.FileInformationClass,
            "Class"),
        TraceLoggingUInt32(KeGetCurrentIrql(), "Irql"),
        TraceLoggingInt32((LONG)Data->IoStatus.Status, "Status"),
        TraceLoggingUInt32(context != NULL, "Context"),
        TraceLoggingUInt32((ULONG)Flags, "Flags"),
        TraceLoggingString(
            (PCSTR)PsGetProcessImageFileName(PsGetCurrentProcess()),
            "Image"));

    if (FlagOn(Flags, FLTFL_POST_OPERATION_DRAINING)) {
        goto Exit;
    }

    //
    // STATUS_BUFFER_OVERFLOW is a successful partial reply: the fixed fields
    // (including EndOfFile) are filled, only the variable tail (the name) did
    // not fit. GetFileInformationByHandle issues exactly such a query for
    // FileAllInformation, so rejecting it here left the physical size in
    // place (VM 2026-10-18: EncQueryPost Class=18 Status=0x80000005).
    //
    if ((!NT_SUCCESS(Data->IoStatus.Status) &&
         Data->IoStatus.Status != STATUS_BUFFER_OVERFLOW) ||
        context == NULL) {
        goto Exit;
    }

    //
    // Above APC_LEVEL neither the reply buffer nor user memory may be
    // touched. Hand the translation to the filter manager's safe completion
    // path, which runs at IRQL <= APC_LEVEL in the requesting thread.
    //
    if (KeGetCurrentIrql() > APC_LEVEL) {
        FLT_POSTOP_CALLBACK_STATUS safeStatus = FLT_POSTOP_FINISHED_PROCESSING;
        NTSTATUS safeResult;

        safeResult = FltDoCompletionProcessingWhenSafe(Data,
                                                       FltObjects,
                                                       CompletionContext,
                                                       Flags,
                                                       EncSafeQueryCompletion,
                                                       &safeStatus);

        if (NT_SUCCESS(safeResult)) {
            //
            // The safe completion now owns the reference and releases it when
            // it runs.
            //
            contextOwned = FALSE;
            result = safeStatus;
        }

        goto Exit;
    }

    EncTranslateQueryReply(Data, context);

Exit:
    if (contextOwned && context != NULL) {
        FltReleaseContext(context);
    }

    return result;
}


FLT_POSTOP_CALLBACK_STATUS
EncSafeQueryCompletion(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID CompletionContext,
    _In_ FLT_POST_OPERATION_FLAGS Flags
    )
{
    PENC_STREAM_CONTEXT context = (PENC_STREAM_CONTEXT)CompletionContext;

    UNREFERENCED_PARAMETER(FltObjects);

    TraceLoggingWrite(
        g_hEncVaultTraceProvider,
        "EncQuerySafe",
        TraceLoggingLevel(TRACE_LEVEL_INFORMATION),
        TraceLoggingUInt32(
            (ULONG)Data->Iopb->Parameters.QueryFileInformation.FileInformationClass,
            "Class"),
        TraceLoggingUInt32(KeGetCurrentIrql(), "Irql"),
        TraceLoggingUInt32(context != NULL, "Context"),
        TraceLoggingString(
            (PCSTR)PsGetProcessImageFileName(PsGetCurrentProcess()),
            "Image"));

    if (FlagOn(Flags, FLTFL_POST_OPERATION_DRAINING)) {
        if (context != NULL) {
            FltReleaseContext(context);
        }

        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    if ((NT_SUCCESS(Data->IoStatus.Status) ||
         Data->IoStatus.Status == STATUS_BUFFER_OVERFLOW) &&
        context != NULL) {
        EncTranslateQueryReply(Data, context);
    }

    if (context != NULL) {
        FltReleaseContext(context);
    }

    return FLT_POSTOP_FINISHED_PROCESSING;
}


//
// The per-class rewrite behind EncPostQueryInformation. Offsets come from
// FIELD_OFFSET on the real structures so a header change cannot silently move
// them; every access is bounds-checked against the buffer length the caller
// passed and wrapped - a reply that cannot be rewritten is left as it is,
// never failed.
//
static
VOID
EncTranslateQueryReply(
    _In_ PFLT_CALLBACK_DATA Data,
    _In_ PENC_STREAM_CONTEXT Context
    )
{
    PVOID buffer = Data->Iopb->Parameters.QueryFileInformation.InfoBuffer;
    ULONG length = Data->Iopb->Parameters.QueryFileInformation.Length;
    ULONG offset;

    if (buffer == NULL) {
        return;
    }

    switch (Data->Iopb->Parameters.QueryFileInformation.FileInformationClass) {

    case FileStandardInformation:
        offset = FIELD_OFFSET(FILE_STANDARD_INFORMATION, EndOfFile);
        break;

    case FileEndOfFileInformation:
        offset = FIELD_OFFSET(FILE_END_OF_FILE_INFORMATION, EndOfFile);
        break;

    case FileNetworkOpenInformation:
        offset = FIELD_OFFSET(FILE_NETWORK_OPEN_INFORMATION, EndOfFile);
        break;

    case FileAllInformation:
        offset = FIELD_OFFSET(FILE_ALL_INFORMATION, StandardInformation) +
                 FIELD_OFFSET(FILE_STANDARD_INFORMATION, EndOfFile);
        break;

    default:
        return;
    }

    if (length < offset + sizeof(LONGLONG)) {
        return;
    }

    try {
        LONGLONG original =
            ((PLARGE_INTEGER)((PUCHAR)buffer + offset))->QuadPart;

        ((PLARGE_INTEGER)((PUCHAR)buffer + offset))->QuadPart = Context->PlainSize;

        TraceLoggingWrite(
            g_hEncVaultTraceProvider,
            "EncQueryOut",
            TraceLoggingLevel(TRACE_LEVEL_INFORMATION),
            TraceLoggingUInt32(
                (ULONG)Data->Iopb->Parameters.QueryFileInformation.FileInformationClass,
                "Class"),
            TraceLoggingInt64(original, "Original"),
            TraceLoggingInt64(Context->PlainSize, "Translated"),
            TraceLoggingString(
                (PCSTR)PsGetProcessImageFileName(PsGetCurrentProcess()),
                "Image"));

        ENC_DBG_LVL(DPFLTR_TRACE_LEVEL,
                    "query: EndOfFile rewritten to %I64d (class %u)\n",
                    Context->PlainSize,
                    (ULONG)Data->Iopb->Parameters.QueryFileInformation.FileInformationClass);
    } except (EXCEPTION_EXECUTE_HANDLER) {
        //
        // The buffer became unreachable before the rewrite - the file system
        // already produced the reply, so there is nothing left to do about it.
        //
    }
}
