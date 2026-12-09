/*++

Module Name:

    CallbacksPrivate.h

Abstract:

    Private interface shared by the eleven implementation files of the
    Callbacks.c split.

    The IRP callback entry points stay declared where they always were (the
    registration table is in Callbacks.c); Driver.h / Service.h keep the few
    functions the rest of the driver calls. Everything in this header is
    driver-internal: the operation handlers the table references and the
    helpers that more than one split file calls.

Environment:

    Kernel mode (file system minifilter)

--*/

#ifndef _ENC_CALLBACKS_PRIVATE_H_
#define _ENC_CALLBACKS_PRIVATE_H_

#include "Driver.h"

//
// Not declared by the kernel headers used here, but exported by ntoskrnl and
// documented (returns the 15-character image name of a process).
//
NTSYSAPI
PCHAR
NTAPI
PsGetProcessImageFileName(
    _In_ PEPROCESS Process
    );

//
// Operation handlers referenced by the registration table.
//

VOID EncTraceDataStage(
    _In_ PENC_STREAM_CONTEXT Context,
    _In_ PFILE_OBJECT FileObject,
    _In_ PCSTR Stage,
    _In_ NTSTATUS Status,
    _In_ ULONGLONG Offset,
    _In_ ULONG Length);

VOID EncTraceIo(
    _In_ PFLT_CALLBACK_DATA Data,
    _In_opt_ PENC_STREAM_CONTEXT Context,
    _In_ PCSTR Stage,
    _In_ PCSTR Reason,
    _In_ NTSTATUS Status,
    _In_ ULONG_PTR Information,
    _In_ ULONG PreResult,
    _In_ BOOLEAN IncludePaths);

FLT_PREOP_CALLBACK_STATUS EncPreDiagnosticIo(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext);

FLT_POSTOP_CALLBACK_STATUS EncPostDiagnosticIo(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID CompletionContext,
    _In_ FLT_POST_OPERATION_FLAGS Flags);

BOOLEAN EncPlaintextViewAllowedWithReason(
    _In_ PENC_STREAM_CONTEXT Context,
    _Out_ PCSTR *Reason);

FLT_PREOP_CALLBACK_STATUS
EncPreCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
    );

FLT_POSTOP_CALLBACK_STATUS
EncPostCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID CompletionContext,
    _In_ FLT_POST_OPERATION_FLAGS Flags
    );

FLT_PREOP_CALLBACK_STATUS
EncPreRead(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
    );

FLT_PREOP_CALLBACK_STATUS
EncPreWrite(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
    );

FLT_PREOP_CALLBACK_STATUS
EncPreQueryInformation(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
    );

FLT_POSTOP_CALLBACK_STATUS
EncPostQueryInformation(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID CompletionContext,
    _In_ FLT_POST_OPERATION_FLAGS Flags
    );

FLT_PREOP_CALLBACK_STATUS
EncPreSetInformation(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
    );

FLT_POSTOP_CALLBACK_STATUS
EncPostSetInformation(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID CompletionContext,
    _In_ FLT_POST_OPERATION_FLAGS Flags
    );

FLT_PREOP_CALLBACK_STATUS
EncPreDirectoryControl(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
    );

FLT_POSTOP_CALLBACK_STATUS
EncPostDirectoryControl(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID CompletionContext,
    _In_ FLT_POST_OPERATION_FLAGS Flags
    );

FLT_PREOP_CALLBACK_STATUS
EncPreCleanup(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
    );

FLT_PREOP_CALLBACK_STATUS
EncPreAcquireForSectionSync(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
    );

//
// Helpers shared across the split files.
//

BOOLEAN
EncExportGuardProcessHasProtectedRead(
    VOID
    );

VOID
EncExportGuardClassify(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _Out_ PBOOLEAN OutOfBox,
    _Out_ PBOOLEAN Scratch,
    _Out_ PBOOLEAN Sandbox,
    _Out_ PBOOLEAN Shadow
    );

//
// Out-of-box scratch area for trusted save temp files (Scratch.c). The name
// is deterministic: SHA-256(upcased original in-box path) + '-' + leaf. The
// marker is "\ProgramData\EncVault\scratch\" on the box volume.
//
typedef enum _ENC_SCRATCH_DECISION {
    EncScratchNotHandled = 0,
    EncScratchHandledAllow,
    EncScratchHandledDeny
} ENC_SCRATCH_DECISION;

BOOLEAN
EncScratchIsPath(
    _In_ PCUNICODE_STRING Path
    );

NTSTATUS
EncScratchRedirectCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PFLT_FILE_NAME_INFORMATION NameInfo,
    _In_ ULONG Disposition
    );

ENC_SCRATCH_DECISION
EncScratchCommitPrepare(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects
    );

VOID
EncExportGuardMaybeAdd(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PENC_STREAM_CONTEXT Context
    );

BOOLEAN
EncPlaintextViewAllowed(
    _In_ PENC_STREAM_CONTEXT Context
    );

BOOLEAN
EncB2bValidateOpenShadowSource(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT StreamFileObject,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_ BOOLEAN IgnoreRateLimit
    );

BOOLEAN
EncRecoverShadowView(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT StreamFileObject,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_ BOOLEAN IgnoreRateLimit
    );

VOID
EncCompleteRequest(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ NTSTATUS Status,
    _In_ ULONG_PTR Information
    );

BOOLEAN
EncCreateTruncates(
    _In_ PFLT_CALLBACK_DATA Data
    );

BOOLEAN
EncCreateRequestsWrite(
    _In_ PFLT_CALLBACK_DATA Data
    );

BOOLEAN
EncCreateWantsContentWrite(
    _In_ PFLT_CALLBACK_DATA Data
    );

BOOLEAN
EncCreateWantsData(
    _In_ PFLT_CALLBACK_DATA Data
    );

BOOLEAN
EncCreateWantsReadData(
    _In_ PFLT_CALLBACK_DATA Data
    );

//
// A3: NTFS compressed, EFS and sparse files cannot be served by this driver's
// non-cached ciphertext I/O. The create/set-info gates use this one predicate.
//
BOOLEAN
EncFileAttributesUnsupported(
    _In_ ULONG FileAttributes
    );

BOOLEAN
EncCreateRedirectEligible(
    _In_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects
    );

BOOLEAN
EncIsInternalImageDirName(
    _In_reads_bytes_(NameBytes) PCWSTR Name,
    _In_ ULONG NameBytes
    );

VOID
EncNoteOriginalWritten(
    _Inout_ PENC_STREAM_CONTEXT Context
    );

NTSTATUS
EncOpenShadowDataFileForGrowth(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT StreamFileObject,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _Out_ PFILE_OBJECT *FileObject,
    _Out_ HANDLE *Handle
    );

VOID
EncResolveOriginalFileId(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT FileObject,
    _Inout_ PENC_STREAM_CONTEXT Context
    );

NTSTATUS
EncAdoptOnFirstWrite(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_ PFLT_CALLBACK_DATA Data,
    _Out_ PBOOLEAN Adopted
    );

NTSTATUS
EncAdoptEmptyInBox(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Inout_ PENC_STREAM_CONTEXT Context
    );

NTSTATUS
EncConvertFileInPlace(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PCUNICODE_STRING FullPath,
    _In_ BOOLEAN Force
    );

NTSTATUS
EncConvertSandboxFileInPlace(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PCUNICODE_STRING FullPath
    );

NTSTATUS
EncConvertSandboxFileByPath(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING FullPath
    );

BOOLEAN
EncIsOwnDataFile(
    _In_ PENC_STREAM_CONTEXT Context,
    _In_ PFILE_OBJECT FileObject
    );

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
    );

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
    );

NTSTATUS
EncApplySetEndOfFile(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT StreamFileObject,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_ PFILE_OBJECT DataFileObject,
    _In_ ULONG NewPlainSize
    );

NTSTATUS
EncApplySetEndOfFileHeld(PFLT_INSTANCE Instance, PFILE_OBJECT StreamFileObject,
                        PENC_STREAM_CONTEXT Context, PFILE_OBJECT DataFileObject,
                        ULONG NewPlainSize);

VOID
EncRecordFileOp(
    _In_ ULONG Operation,
    _In_ ULONG Result,
    _In_ ULONG Encryption,
    _In_ NTSTATUS Status,
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PCUNICODE_STRING PathOverride,
    _In_opt_ PCUNICODE_STRING PreviousPath,
    _In_ BOOLEAN Dedupe
    );

VOID
EncRecordSetInfoFileOp(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ ULONG Result
    );

BOOLEAN
EncIsRenameInformationClass(
    _In_ FILE_INFORMATION_CLASS InfoClass
    );

NTSTATUS
EncGetRenameDestinationInfo(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Out_ PFLT_FILE_NAME_INFORMATION *DestInfo
    );

FLT_PREOP_CALLBACK_STATUS
EncPrepareLifecycleSync(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PENC_STREAM_CONTEXT Context,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
    );

FLT_PREOP_CALLBACK_STATUS
EncPreLifecycleSyncForContextless(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
    );

FLT_PREOP_CALLBACK_STATUS
EncFinishRequest(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ NTSTATUS Status,
    _In_ ULONG_PTR Information,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_opt_ PFILE_OBJECT DataFileObject,
    _In_opt_ HANDLE DataHandle
    );

#endif // _ENC_CALLBACKS_PRIVATE_H_
