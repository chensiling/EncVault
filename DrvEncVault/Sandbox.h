/*++

Module Name:

    Sandbox.h

Abstract:

    The process write sandbox (Doc/10, protocol v14): a controlled process
    group's writes OUTSIDE the policy roots are redirected into a private
    overlay tree, so an application that reads an in-box document can keep
    writing its own temp/cache files without either being denied (the B21
    export guard) or putting plaintext at the path it asked for.

    Model (phase 1):

      * membership is per process *group*: a profile image (policy "app=") and
        its direct children (inherited through the process-create notify);
      * the target path is mapped to
            <overlay root>\<sandbox id 16 hex>\<SHA-256(path) 32 hex>-<leaf>
        where the sandbox id is a hash of the image path and the logon
        identity, so two users or two applications never share a directory;
      * a create of a NEW out-of-box file (or any later open of a path that
        already has an overlay file) is redirected with
        IoReplaceFileObjectName + STATUS_REPARSE, the same technique the B
        image uses; a redirected create is admitted by a one-shot ledger
        entry, so a process cannot open an overlay path it did not get from
        the driver;
      * a write to an EXISTING out-of-box file is copy-up'd into the overlay
        on first write; deletes/renames are then satisfied inside the overlay
        namespace, and the real file is never modified;
      * a sandboxed rename of its own overlay entry over an existing in-box
        file is the commit (Doc/10 §8.1): the header's overlay bit is cleared
        and the file system performs the replacement atomically.

    Overlay files are EDLP containers (ENC_HEADER_FLAG_OVERLAY) outside every
    policy root, so an overlay temp is ciphertext at rest; the only on-disk
    difference from a box file is that header bit.

Environment:

    Kernel mode (file system minifilter)

--*/

#ifndef _ENC_SANDBOX_H_
#define _ENC_SANDBOX_H_

#include "Driver.h"

//
// Initializes the process table, the redirect ledger and the process-create
// notify routine. Called from DriverEntry before FltStartFiltering. Registering
// the notify is best effort: without it direct children do not inherit the
// sandbox, and the log says so.
//
VOID
EncSandboxInitialize(
    VOID
    );

//
// Removes the notify routine and clears both tables. Called from the shared
// teardown, after FltUnregisterFilter; safe when Initialize never ran.
//
VOID
EncSandboxUninitialize(
    VOID
    );

//
// TRUE while the policy carries a sandbox profile and an overlay root.
//
BOOLEAN
EncSandboxActive(
    VOID
    );

//
// TRUE when NormalizedPath is the overlay root or lies below it. Every
// user-mode open of such a path is refused unless the create router just
// redirected into it.
//
BOOLEAN
EncSandboxIsInternalPath(
    _In_ PCUNICODE_STRING NormalizedPath
    );

//
// TRUE when the calling process belongs to a sandbox group. Binds the process
// on first use (image path + logon identity) and remembers the verdict for the
// policy generation it was computed under.
//
BOOLEAN
EncSandboxCallerIsSandboxed(
    VOID
    );

//
// Same, and writes the group's sandbox id. FALSE leaves *SandboxId at 0.
//
BOOLEAN
EncSandboxCallerSandboxId(
    _Out_ PULONGLONG SandboxId
    );

ULONG
EncSandboxActiveIds(
    _Out_writes_to_(Max, return) PULONGLONG Ids,
    _In_ ULONG Max
    );

typedef struct _ENC_SANDBOX_HANDLE_CONTEXT {
    KMUTEX Lock;
    UNICODE_STRING Pattern;
    UNICODE_STRING OpenedLogical;
    PVOID Entries;
    ULONG Count;
    ULONG Cursor;
    ULONG DirectoryGeneration;
    ULONGLONG SandboxId;
    ULONGLONG OpenedSandboxId;
    BOOLEAN Started;
    BOOLEAN SnapshotReady;
} ENC_SANDBOX_HANDLE_CONTEXT, *PENC_SANDBOX_HANDLE_CONTEXT;

VOID
EncSandboxCleanupHandleContext(
    _In_ PFLT_CONTEXT Context,
    _In_ FLT_CONTEXT_TYPE ContextType
    );

NTSTATUS
EncSandboxResolveCreate(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PCUNICODE_STRING Logical,
    _In_ ULONG Disposition,
    _In_ ULONG Options,
    _In_ ACCESS_MASK DesiredAccess,
    _In_ BOOLEAN Writes,
    _In_ BOOLEAN OpensTargetDirectory,
    _Out_ PUNICODE_STRING Backing,
    _Out_ PBOOLEAN Existed,
    _Out_ PBOOLEAN Directory
    );

NTSTATUS
EncSandboxLogicalPath(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING Physical,
    _Out_ PUNICODE_STRING Logical
    );

VOID
EncSandboxOpenedBacking(
    _In_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects
    );

BOOLEAN
EncSandboxQueryDirectory(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects
    );

//
// Pends an IRP_MN_NOTIFY_CHANGE_DIRECTORY for a sandboxed directory and waits
// for an overlay create/rename/delete event. Returns TRUE when the callback
// data was queued; the caller must return FLT_PREOP_PENDING.
//
BOOLEAN
EncSandboxNotifyPrepare(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects
    );

BOOLEAN
EncSandboxQueryName(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects
    );

//
// Builds the overlay path a sandboxed create of OriginalPath maps to. Fails
// closed with STATUS_NOT_SAME_DEVICE when the original is on another volume
// than the overlay root (the redirect cannot cross volumes), and with
// STATUS_ACCESS_DENIED when the caller is not sandboxed. OverlayPath receives
// an allocated buffer; free it with EncSandboxFreePath.
//
NTSTATUS
EncSandboxBuildOverlayPath(
    _In_ PCUNICODE_STRING OriginalPath,
    _Out_ PUNICODE_STRING OverlayPath
    );

VOID
EncSandboxFreePath(
    _Inout_ PUNICODE_STRING Path
    );

//
// Creates (or opens) the per-group directory the overlay path lives in, hidden
// and system, with the driver's own I/O.
//
NTSTATUS
EncSandboxEnsureDirectory(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING OverlayPath
    );

//
// Copy-up (phase 2): copies an existing real out-of-box file into the overlay so
// a sandbox member can modify it without changing the real file. Called from the
// create branch on the first WRITE open of such a file; every later open is
// redirected to the copy. A failure deletes the partial copy.
//
// IRQL: PASSIVE_LEVEL.
//
NTSTATUS
EncSandboxCopyUp(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING SourcePath,
    _In_ PCUNICODE_STRING DestinationPath
    );

//
// The one-shot admission ledger for redirected creates: NoteRedirect is called
// by the router that replaced the file object's name, ConsumeRedirect by the
// restarted create. A create that cannot show a grant is refused, which is what
// keeps the overlay tree unreadable to every other open (including a process
// that constructs the path itself).
//
VOID
EncSandboxNoteRedirect(
    _In_ PFLT_CALLBACK_DATA Data,
    _In_ PCUNICODE_STRING OverlayPath
    );

BOOLEAN
EncSandboxConsumeRedirect(
    _In_ PFLT_CALLBACK_DATA Data,
    _In_ PCUNICODE_STRING NormalizedPath
    );

//
// Data-path gates for a sandboxed caller. Each returns TRUE when it denied and
// completed the request; FALSE leaves the request to the ordinary path.
//
BOOLEAN
EncSandboxWriteGate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects
    );

//
// Performs a sandbox rename inside the overlay: the overlay entry standing for
// NameInfo->Name becomes the overlay entry standing for Destination. Called
// only by the set-info gate; a missing overlay source fails closed.
//
BOOLEAN
EncSandboxSetInfoGate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ FILE_INFORMATION_CLASS InfoClass
    );

//
// TRUE when a writable section of NormalizedPath must be refused for the
// calling sandboxed process: the file is a real out-of-box file, not an
// overlay file. A read-only section of the original is ordinary.
//
BOOLEAN
EncSandboxSectionDenied(
    _In_ PFLT_CALLBACK_DATA Data,
    _In_ PCUNICODE_STRING NormalizedPath
    );

#endif // _ENC_SANDBOX_H_
