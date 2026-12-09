/* Diagnostic observation only: no file opens, name queries, or policy decisions. */
#include "Driver.h"
#include "CallbacksPrivate.h"

// Internal synchronous I/O boundaries. Correlate nested calls by ETW thread,
// context and file object; Offset is physical for span-*, logical for eof-*.
VOID
EncTraceDataStage(
    _In_ PENC_STREAM_CONTEXT Context,
    _In_ PFILE_OBJECT FileObject,
    _In_ PCSTR Stage,
    _In_ NTSTATUS Status,
    _In_ ULONGLONG Offset,
    _In_ ULONG Length
    )
{
    UNICODE_STRING empty = { 0 };
    PCUNICODE_STRING original = &empty;
    if (!TraceLoggingProviderEnabled(g_hEncVaultTraceProvider,
                                    TRACE_LEVEL_INFORMATION, 0)) {
        return;
    }
    // Queue insertion may run at elevated IRQL. Keep only nonpaged context
    // scalars there; path buffers are optional diagnostics, never an I/O.
    if (KeGetCurrentIrql() <= APC_LEVEL) {
        original = EncContextOriginalPath(Context);
    }
    TraceLoggingWrite(g_hEncVaultTraceProvider, "EncDataStageDiagnostic",
        TraceLoggingLevel(TRACE_LEVEL_INFORMATION),
        TraceLoggingString(Stage, "Stage"),
        TraceLoggingPointer(Context, "Context"),
        TraceLoggingPointer(FileObject, "FileObject"),
        TraceLoggingUInt32(KeGetCurrentIrql(), "Irql"),
        TraceLoggingUInt32((ULONG)Status, "Status"),
        TraceLoggingUInt64(Offset, "Offset"),
        TraceLoggingUInt32(Length, "Length"),
        TraceLoggingUInt64(Context->PlainSize, "PlainSize"),
        TraceLoggingUInt64(Context->ViewGeneration, "Generation"),
        TraceLoggingBoolean(Context->WriteBackStale, "WriteBackStale"),
        TraceLoggingBoolean(Context->ShadowRecoveryInProgress, "Recovering"),
        TraceLoggingCountedWideString(original->Buffer != NULL
            ? original->Buffer : L"",
            original->Length / sizeof(WCHAR), "OriginalPath"));
}

VOID
EncTraceIo(
    _In_ PFLT_CALLBACK_DATA Data,
    _In_opt_ PENC_STREAM_CONTEXT Context,
    _In_ PCSTR Stage,
    _In_ PCSTR Reason,
    _In_ NTSTATUS Status,
    _In_ ULONG_PTR Information,
    _In_ ULONG PreResult,
    _In_ BOOLEAN IncludePaths
    )
{
    UNICODE_STRING empty = { 0 };
    PCUNICODE_STRING original = &empty;
    PCUNICODE_STRING shadow = &empty;
    PCUNICODE_STRING opened = &empty;
    PFILE_OBJECT fileObject = Data->Iopb->TargetFileObject;
    ULONG major = Data->Iopb->MajorFunction;
    ULONG detail = 0;
    ULONG length = 0;
    LONGLONG offset = 0;
    BOOLEAN ownDataFile = FALSE;
    BOOLEAN sizeValueValid = FALSE;
    LONGLONG sizeValue = 0;
    BOOLEAN advanceOnly = FALSE;

    if (!TraceLoggingProviderEnabled(g_hEncVaultTraceProvider,
                                    TRACE_LEVEL_INFORMATION, 0)) {
        return;
    }

    // Post-op can run at DISPATCH_LEVEL: only scalar IOPB fields there.
    // Paths are read only while the caller holds the context in pre-op / worker.
    if (IncludePaths && KeGetCurrentIrql() <= APC_LEVEL) {
        if (Context != NULL) {
            original = EncContextOriginalPath(Context);
            shadow = EncContextShadowPath(Context);
            ownDataFile = fileObject != NULL && EncIsOwnDataFile(Context, fileObject);
        }
        if (fileObject != NULL) {
            opened = &fileObject->FileName;
        }
    }

    if (major == IRP_MJ_READ) {
        offset = Data->Iopb->Parameters.Read.ByteOffset.QuadPart;
        length = Data->Iopb->Parameters.Read.Length;
    } else if (major == IRP_MJ_WRITE) {
        offset = Data->Iopb->Parameters.Write.ByteOffset.QuadPart;
        length = Data->Iopb->Parameters.Write.Length;
    } else if (major == IRP_MJ_SET_INFORMATION) {
        detail = Data->Iopb->Parameters.SetFileInformation.FileInformationClass;
        length = Data->Iopb->Parameters.SetFileInformation.Length;
        if (detail == FileEndOfFileInformation ||
            detail == FileAllocationInformation ||
            detail == FileValidDataLengthInformation) {
            // The union's AdvanceOnly member is meaningful only for EOF.
            if (detail == FileEndOfFileInformation) {
                advanceOnly = Data->Iopb->Parameters.SetFileInformation.AdvanceOnly;
            }
            // Never dereference InfoBuffer in post-op. Record the input in
            // pre-op so the kernel's physical EOF and MM extension requests
            // can be distinguished by value/flags, not process name alone.
            if (IncludePaths && KeGetCurrentIrql() <= APC_LEVEL &&
                length >= sizeof(sizeValue) &&
                Data->Iopb->Parameters.SetFileInformation.InfoBuffer != NULL) {
                try {
                    RtlCopyMemory(&sizeValue,
                        Data->Iopb->Parameters.SetFileInformation.InfoBuffer,
                        sizeof(sizeValue));
                    sizeValueValid = TRUE;
                } except (EXCEPTION_EXECUTE_HANDLER) {
                    sizeValue = 0;
                }
            }
        }
    } else if (major == IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION) {
        detail = Data->Iopb->Parameters.AcquireForSectionSynchronization.PageProtection;
    }

    TraceLoggingWrite(g_hEncVaultTraceProvider, "EncIoDiagnostic",
        TraceLoggingLevel(TRACE_LEVEL_INFORMATION),
        TraceLoggingString(Stage, "Stage"),
        TraceLoggingString(Reason, "Reason"),
        TraceLoggingPointer(Data, "Request"),
        TraceLoggingUInt64((ULONGLONG)(ULONG_PTR)Data, "RequestValue"),
        TraceLoggingPointer(fileObject, "FileObject"),
        TraceLoggingPointer(Data->Iopb->TargetInstance, "Instance"),
        TraceLoggingPointer(Context, "Context"),
        TraceLoggingUInt32(FltGetRequestorProcessId(Data), "RequestorPid"),
        TraceLoggingUInt32(HandleToULong(PsGetCurrentProcessId()), "CurrentPid"),
        TraceLoggingUInt32(HandleToULong(PsGetCurrentThreadId()), "CurrentTid"),
        TraceLoggingString(PsGetProcessImageFileName(PsGetCurrentProcess()), "CurrentImage"),
        TraceLoggingUInt32(Data->RequestorMode, "RequestorMode"),
        TraceLoggingUInt32(KeGetCurrentIrql(), "Irql"),
        TraceLoggingUInt32(major, "Major"),
        TraceLoggingUInt32(detail, "Detail"),
        TraceLoggingInt64(offset, "Offset"),
        TraceLoggingUInt32(length, "Length"),
        TraceLoggingBoolean(sizeValueValid, "SizeValueValid"),
        TraceLoggingInt64(sizeValue, "SizeValue"),
        TraceLoggingBoolean(advanceOnly, "AdvanceOnly"),
        TraceLoggingUInt32(Data->Iopb->IrpFlags, "IrpFlags"),
        TraceLoggingUInt32(Data->Flags, "CallbackFlags"),
        TraceLoggingUInt32((ULONG)Status, "Status"),
        TraceLoggingUInt64((ULONGLONG)Information, "Information"),
        TraceLoggingUInt32(PreResult, "PreResult"),
        TraceLoggingBoolean(ownDataFile, "OwnDataFile"),
        TraceLoggingBoolean(Context != NULL && Context->IsEncrypted, "IsEncrypted"),
        TraceLoggingBoolean(Context != NULL && Context->InBox, "InBox"),
        TraceLoggingBoolean(Context != NULL && Context->AdoptPending, "AdoptPending"),
        TraceLoggingBoolean(Context != NULL && Context->CachePurged, "CachePurged"),
        TraceLoggingBoolean(Context != NULL && Context->WriteBackStale, "WriteBackStale"),
        TraceLoggingUInt32(Context != NULL ? Context->ViewKind : 0, "ViewKind"),
        TraceLoggingUInt64(Context != NULL ? Context->ViewGeneration : 0, "Generation"),
        TraceLoggingUInt64(Context != NULL ? Context->PlainSize : 0, "PlainSize"),
        TraceLoggingCountedWideString(original->Buffer != NULL ? original->Buffer : L"",
            original->Length / sizeof(WCHAR), "OriginalPath"),
        TraceLoggingCountedWideString(shadow->Buffer != NULL ? shadow->Buffer : L"",
            shadow->Length / sizeof(WCHAR), "ShadowPath"),
        TraceLoggingCountedWideString(opened->Buffer != NULL ? opened->Buffer : L"",
            opened->Length / sizeof(WCHAR), "FileObjectName"));
}

FLT_PREOP_CALLBACK_STATUS
EncPreDiagnosticIo(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
    )
{
    PENC_STREAM_CONTEXT context = NULL;
    FLT_PREOP_CALLBACK_STATUS result;
    UCHAR major = Data->Iopb->MajorFunction;
    BOOLEAN observe = FALSE;

    if (TraceLoggingProviderEnabled(g_hEncVaultTraceProvider,
                                   TRACE_LEVEL_INFORMATION, 0) &&
        KeGetCurrentIrql() <= APC_LEVEL) {
        // A volume flush need not have a stream file object.
        if (FltObjects->Instance != NULL && FltObjects->FileObject != NULL) {
            (VOID)FltGetStreamContext(FltObjects->Instance, FltObjects->FileObject, &context);
        }
        observe = context != NULL ||
            (Data->RequestorMode == UserMode && major != IRP_MJ_READ && EncPolicyIsActive());
        if (observe) {
            EncTraceIo(Data, context, "begin", "request", STATUS_PENDING, 0, 0, TRUE);
        }
    }

    if (major == IRP_MJ_READ) {
        result = EncPreRead(Data, FltObjects, CompletionContext);
    } else if (major == IRP_MJ_WRITE) {
        result = EncPreWrite(Data, FltObjects, CompletionContext);
    } else if (major == IRP_MJ_SET_INFORMATION) {
        result = EncPreSetInformation(Data, FltObjects, CompletionContext);
    } else if (major == IRP_MJ_FLUSH_BUFFERS) {
        result = EncPreFlushBuffers(Data, FltObjects, CompletionContext);
    } else {
        *CompletionContext = NULL;
        result = FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // A paging worker may already have completed/freed Data on PENDING.
    // Its completion is traced in Paging.c before handing Data back to FltMgr.
    if (result != FLT_PREOP_PENDING && observe) {
        if (result == FLT_PREOP_COMPLETE) {
            PCSTR reason = major == IRP_MJ_WRITE &&
                FlagOn(Data->Iopb->IrpFlags, IRP_PAGING_IO) &&
                context != NULL && context->ViewKind == EncViewKindShadow &&
                NT_SUCCESS(Data->IoStatus.Status) && Data->IoStatus.Information != 0
                    ? "paging-buffer-accepted" : "filter-completed";
            EncTraceIo(Data, context, "pre-complete", reason,
                       Data->IoStatus.Status, Data->IoStatus.Information, result, TRUE);
        } else {
            // Observe lower completions of ordinary IRPs only. Keep the existing
            // operation's CompletionContext intact; the post wrapper forwards it.
            if (result == FLT_PREOP_SUCCESS_NO_CALLBACK &&
                FLT_IS_IRP_OPERATION(Data) &&
                ((Data->RequestorMode == UserMode &&
                  !FlagOn(Data->Iopb->IrpFlags, IRP_PAGING_IO)) ||
                 (major == IRP_MJ_SET_INFORMATION &&
                  Data->Iopb->Parameters.SetFileInformation.FileInformationClass ==
                      FileEndOfFileInformation))) {
                result = FLT_PREOP_SUCCESS_WITH_CALLBACK;
            }
            EncTraceIo(Data, context, "pre-return", "not-a-completion",
                       STATUS_PENDING, 0, result, TRUE);
        }
    }

    if (context != NULL) {
        FltReleaseContext(context);
    }
    return result;
}

FLT_POSTOP_CALLBACK_STATUS
EncPostDiagnosticIo(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID CompletionContext,
    _In_ FLT_POST_OPERATION_FLAGS Flags
    )
{
    if (!FlagOn(Flags, FLTFL_POST_OPERATION_DRAINING)) {
        EncTraceIo(Data, NULL, "lower-complete", "filesystem-result",
                   Data->IoStatus.Status, Data->IoStatus.Information, 0, FALSE);
    }
    if (Data->Iopb->MajorFunction == IRP_MJ_SET_INFORMATION) {
        return EncPostSetInformation(Data, FltObjects, CompletionContext, Flags);
    }
    if (Data->Iopb->MajorFunction == IRP_MJ_FLUSH_BUFFERS &&
        CompletionContext != NULL) {
        return EncPostFlushBuffers(Data, FltObjects, CompletionContext, Flags);
    }
    return FLT_POSTOP_FINISHED_PROCESSING;
}
