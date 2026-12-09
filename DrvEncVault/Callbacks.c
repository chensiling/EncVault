/*++

Module Name:

    Callbacks.c

Abstract:

    Operation registration table and its phase map, plus the two shared helpers
    that have no better home (EncCompleteRequest, EncPreCleanup).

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
// Operation registration table.
//
// Phase map - which phase gives each entry its real body:
//
// Multi-image phase 1 cuts across the table:
//   CREATE routes a user-mode open inside the box by the caller's trust - a
//   trusted process is redirected (STATUS_REPARSE) to the B image (the
//   encrypted shadow under <root>\__@BFiles\<FileId>\...), an untrusted one
//   gets the A image (the original file's raw bytes), a brand-new in-box file
//   is still adopted on its first write. The data paths then branch on the
//   stream's ENC_VIEW_KIND: the A image's cache is ciphertext (paging I/O is
//   never decrypted), the B image's cache is plaintext (paging read decrypts,
//   paging write encrypts). Ordinary decryption, size translation and
//   directory enumeration are gated on EncPolicyIsCallerTrusted().
//
//   IRP_MJ_CREATE                    (post)    phase 2  done: detect the ENC_FILE_HEADER,
//                                                       attach the stream context, flag a
//                                                       truncating create for the header
//                                                       reset (see EncPostCreate)
//   IRP_MJ_CREATE                    (pre)     phase 5  done: the multi-image view router
//                                                       trusted -> B image via
//                                                       name replacement + STATUS_REPARSE,
//                                                       untrusted -> A image raw, new in-box
//                                                       files adopted on first write), the
//                                                       fail-closed probe closure (5b), and
//                                                       stripping an application's
//                                                       FILE_FLAG_NO_BUFFERING (phase 2, see
//                                                       EncPreCreate)
//   IRP_MJ_READ                                phase 3  done: ciphertext is read through the
//                                                       driver's own handle, decrypted into
//                                                       the application's buffer; paging
//                                                       reads of the A image are passed
//                                                       through raw, B-image paging reads are
//                                                       decrypted by Paging.c
//   IRP_MJ_WRITE                               phase 3  done: the range is re-encrypted onto
//                                                       the block layout (partial blocks as
//                                                       read-modify-write, fresh nonce per
//                                                       block) and written through the
//                                                       driver's own handle
//   IRP_MJ_QUERY_INFORMATION                   phase 6  done: the reply's EndOfFile
//                                                       field is rewritten to PlainSize
//                                                       in EncPostQueryInformation - for
//                                                       UserMode requestors only (a kernel
//                                                       query must keep seeing the physical
//                                                       truth); fast I/O is disallowed for
//                                                       the classes that carry a length
//   IRP_MJ_SET_INFORMATION                     phase 6  partly done: UserMode (application)
//                                                       EOF sets are mapped (truncate/grow,
//                                                       zero-padding) and completed here;
//                                                       allocation below PlainSize maps as a
//                                                       truncation (Set-Content's primitive),
//                                                       at or above it is a no-op hint;
//                                                       EVERYTHING kernel-issued passes
//                                                       through untouched (physical terms -
//                                                       the Cc write-behind EOF extension);
//                                                       a successful rename (all four
//                                                       FileRenameInformation spellings)
//                                                       flushes the directory-verdict
//                                                       cache, refreshes the phase-5
//                                                       InBox bit, and converts a
//                                                       plaintext file moved into the
//                                                       box in place (5d)
//   IRP_MJ_DIRECTORY_CONTROL                  phase 6  done: the pre-op synchronizes queries
//                                                       (FLT_PREOP_SYNCHRONIZE) so the post-op
//                                                       may touch the user-mode reply buffer;
//                                                       the post-op rewrites per-entry EndOfFile
//                                                       of encrypted files to PlainSize
//                                                       (verdicts cached in Header.c, probe
//                                                       budget per callback, not per listing)
//   IRP_MJ_CLEANUP                             -        pass-through by design: the DEK is
//                                                       wiped by EncCleanupContext when the
//                                                       stream's last reference goes, never
//                                                       per handle (see EncPreCleanup)
//   IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION phase 7  done early (a data-path prerequisite,
//                                                       see EncPreAcquireForSectionSync):
//                                                       deny an application's memory mapping
//                                                       (a mapped view is served from the
// stream's shared section);
//                                                       the driver's own file object passes
//
// IRP_MJ_DIRECTORY_CONTROL is done as of phase 6's close (2026-10-13): the
// table entry above carries the pre-op that synchronizes queries and the
// post-op that translates the per-entry EndOfFile.
//
// Phase 5 (policy) is position-bound and process-controlled and gates the
// create path: EncPreCreate evaluates UserMode + path inside a policy root +
// caller trusted, and routes everything else to the raw view by not probing
// and not attaching a stream context (which is also why no data-path callback
// needs a policy branch: without a context, no size translation runs and reads
// pass through); it also allocates the adoption context (5c) for (re)created
// in-box files, with EncPreWrite minting the header on the first write. The
// trusted list is the authoritative process half of that predicate.
// EncPreSetInformation translates size sets only for a handle that carries
// write access (the operation runs through the driver's own write-capable
// handle); EncPostDirectoryControl translates in-box entries and skips
// out-of-box ones.
//
// Flags are deliberately 0:
//
//   * FLTFL_OPERATION_REGISTRATION_SKIP_CACHED_IO is not set and will not be.
//     It belonged to the original design, which opened encrypted files with
// FILE_FLAG_NO_BUFFERING; a later revision dropped that (the flag
//     imposes sector alignment on the *application's* own requests, which
//     ordinary applications cannot satisfy), and the flag went with it. The
//     cached path must keep arriving here: plaintext never enters the cache,
//     but the ciphertext in it is this driver's own doing, and another
//     handle's cached I/O must not slip past.
//
//   * FLTFL_OPERATION_REGISTRATION_SKIP_PAGING_IO stays a phase-7 question
//it decides whether this filter ever wants to see paging I/O
//     at all. Not set today - which is why EncPreRead fails a paging read
//     closed should one show up.
//
// The trailing Reserved1 member of FLT_OPERATION_REGISTRATION stays zero, and
// is therefore not spelled out here.
//
CONST FLT_OPERATION_REGISTRATION EncCallbacks[] = {

    { IRP_MJ_CREATE,
      0,
      EncPreCreate,
      EncPostCreate },

    { IRP_MJ_READ,
      0,
      EncPreDiagnosticIo,
      EncPostDiagnosticIo },

    { IRP_MJ_WRITE,
      0,
      EncPreDiagnosticIo,
      EncPostDiagnosticIo },

    { IRP_MJ_FLUSH_BUFFERS,
      0,
      EncPreDiagnosticIo,
      EncPostDiagnosticIo },

    { IRP_MJ_QUERY_INFORMATION,
      0,
      EncPreQueryInformation,
      EncPostQueryInformation },

    { IRP_MJ_SET_INFORMATION,
      0,
      EncPreDiagnosticIo,
      EncPostDiagnosticIo },

    { IRP_MJ_DIRECTORY_CONTROL,
      0,
      EncPreDirectoryControl,
      EncPostDirectoryControl },

    { IRP_MJ_CLEANUP,
      0,
      EncPreCleanup,
      NULL },

    { IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION,
      0,
      EncPreAcquireForSectionSync,
      NULL },

    { IRP_MJ_OPERATION_END }
};


//
// Completes an operation from a pre-operation callback. Setting IoStatus is
// enough - the filter manager does not require FltSetCallbackDataDirty when
// the status/information pair is what changed.
//
VOID
EncCompleteRequest(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ NTSTATUS Status,
    _In_ ULONG_PTR Information
    )
{
    Data->IoStatus.Status = Status;
    Data->IoStatus.Information = Information;
}


FLT_PREOP_CALLBACK_STATUS
EncPreCleanup(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
    )
/*++

Routine Description:

 Pass-through. The key-wipe rule wants the DEK wiped here, but IRP_MJ_CLEANUP is per file
    object while the stream context is shared by every handle on the stream -
    zeroing it here would pull the key out from under the other handles. The
    wipe lives in EncCleanupContext, which the filter manager calls when the
    last reference to the stream's context is gone.

--*/
{
    UNREFERENCED_PARAMETER(Data);
    UNREFERENCED_PARAMETER(FltObjects);

    *CompletionContext = NULL;

    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}
