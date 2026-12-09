/*++

Module Name:

    Driver.h

Abstract:

    Shared definitions for the DrvEncVault file system minifilter.

 Phases 1-6: the filter registers with the filter manager, attaches
    to local disk volumes, recognizes encrypted files on the create path
    (Header.c, Context.c), serves their reads and writes by doing the
    ciphertext I/O itself (Callbacks.c), translates the sizes applications
    see, and since phase 4 gets every DEK from EncService.exe over the
    communication port (Service.c) - never from a key of its own. The policy
    that decides who sees plaintext and where (Policy.c) is delivered by that
 same service. The per-operation callbacks in Callbacks.c carry a
    phase map of what each one owns.

Environment:

    Kernel mode (file system minifilter)

--*/

#ifndef _ENC_DRIVER_H_
#define _ENC_DRIVER_H_

#include <fltKernel.h>

//
// Pool tag for every allocation made by this driver. 'cNeD' renders as "DEnc"
// and matches the design so poolmon / !poolused stay
// greppable.
//
#define ENC_POOL_TAG 'cNeD'

//
// Release a FLT_FILE_NAME_INFORMATION only when it is non-NULL, and clear the
// pointer afterwards.
//
// The filter manager's Filter Verifier treats FltReleaseFileNameInformation
// (NULL) as "a filter tried to release an object it does not own" and stops
// the machine - which is how this guard came to exist: the multi-image create
// path releases the file-name information on a FltGetFileNameInformation
// failure, and on that path the pointer is still NULL. Every release in this
// driver goes through this macro; clearing the pointer also makes a second
// release impossible.
//
#define ENC_RELEASE_NAME_INFO(p)                    \
    do {                                            \
        if ((p) != NULL) {                          \
            FltReleaseFileNameInformation(p);       \
            (p) = NULL;                             \
        }                                           \
    } while (0)

//
// The communication port name and the message layout live in the shared
// header, so the driver and EncService.exe are compiled from one definition
//The port is created with an explicit security descriptor and
// a single allowed connection - see Service.c.
//
#include "../Shared/EncProtocol.h"

//
// Tracing: ENC_DBG for the normal path (DbgPrintEx, read in the kernel
// debugger), ENC_TRACE_ERROR/ENC_TRACE_WARNING for failure paths
// (TraceLogging/ETW). See Tracing.h for the convention and for the commands
// that make each channel visible.
//
#include "Tracing.h"

//
// On-disk format, physical layout, block crypto, stream context, header
// probing and the user-mode key service.
//
#include "EncFileHeader.h"
#include "Layout.h"
#include "Crypto.h"
#include "Context.h"
#include "Header.h"
#include "Policy.h"
#include "View.h"
#include "Service.h"
#include "Paging.h"

//
// Filter handle returned by FltRegisterFilter. Non-NULL only between
// DriverEntry and the unload callback; everything that needs the filter
// handle (FltAllocateContext, FltSendMessage, ...) uses this.
//
extern PFLT_FILTER g_EncFilter;

//
// B21 export guard: initialized once by DriverEntry; tracks processes with a
// write-protected in-box file open for reading (see CallbackPolicyTelemetry.c).
//
VOID
EncExportGuardInitialize(
    VOID
    );

//
// Policy changed: clear per-process export guards so a trusted-list update
// takes effect immediately for the write/export restriction.
//
VOID
EncExportGuardReset(
    VOID
    );

//
// Operation callback table (defined in Callbacks.c).
//
extern CONST FLT_OPERATION_REGISTRATION EncCallbacks[];

FLT_PREOP_CALLBACK_STATUS
EncPreFlushBuffers(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
    );

FLT_POSTOP_CALLBACK_STATUS
EncPostFlushBuffers(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID CompletionContext,
    _In_ FLT_POST_OPERATION_FLAGS Flags
    );

//
// Header publication (Callbacks.c), shared with Paging.c: a paging read that
// arrives on a stream whose truncating create has not settled yet must
// rewrite the header before it can trust PlainSize, and it only has the
// instance and the stream's file object to do that with.
//
NTSTATUS
EncWriteFileHeader(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT StreamFileObject,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_ ULONG NewPlainSize,
    _In_ PFILE_OBJECT DataFileObject
    );

NTSTATUS
EncApplyPendingReset(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT StreamFileObject,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_ PFILE_OBJECT DataFileObject
    );

//
// Publishes the stream's header as an in-box container (ENC_HEADER_FLAG_OVERLAY
// cleared). Used by the sandbox commit immediately before the overlay file is
// renamed into the box; the key material does not change.
//
NTSTATUS
EncSandboxWriteInBoxHeader(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT StreamFileObject,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_ PFILE_OBJECT DataFileObject
    );

//
// Shared file-operation primitives (EncFileOps.c): every module that opens or
// closes its own file handles uses these instead of spelling out the same
// FltCreateFileEx2 / FltClose boilerplate again.
//
#include "EncFileOps.h"

//
// Process write sandbox (Doc/10, protocol v14): the out-of-box overlay that
// replaces per-application temp-path allowlists.
//
#include "Sandbox.h"

#endif // _ENC_DRIVER_H_
