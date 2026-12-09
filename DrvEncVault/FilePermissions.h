/*++

Module Name:

    FilePermissions.h

Abstract:

    Server-issued per-file permissions (Doc/02 §8).

    The server (through EncService) sets a file's allowed mask; the driver
    enforces it on data reads, data writes, delete and rename. Entries are keyed
    by the NTFS file id, so a rename does not lose the mask. Files without an
    entry keep the pre-permission behavior (no new denials): the feature is
    opt-in until ingest registers the delivered files.

Environment:

    Kernel mode (file system minifilter)

--*/

#ifndef _ENC_FILE_PERMISSIONS_H_
#define _ENC_FILE_PERMISSIONS_H_

#include "Driver.h"

//
// Initialize/teardown the fixed-size (file id -> mask) table. Called from
// DriverEntry/EncDriverTeardown; both are safe on a partial load.
//
VOID
EncFilePermissionInitialize(
    VOID
    );

VOID
EncFilePermissionUninitialize(
    VOID
    );

//
// Resolve NtPath to its file id and publish Mask for it. PASSIVE_LEVEL.
// The caller supplies the volume instance (Service.c resolves it from the
// control-message path).
//
NTSTATUS
EncFilePermissionSetByPath(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING NtPath,
    _In_ ULONG Mask
    );
//
// Ingest already knows the target's file id (it created the file itself), so
// it publishes the mask without reopening the path.
//
NTSTATUS
EncFilePermissionSetByFileId(
    _In_ ULONGLONG FileId,
    _In_ PCUNICODE_STRING NtPath,
    _In_ ULONG Mask
    );
//
// Drop an entry (used by ingest rollback when the commit rename did not run).
//
VOID
EncFilePermissionRemoveByFileId(
    _In_ ULONGLONG FileId
    );

//
// Drop every entry whose stored path matches NtPath (used by ingest replace:
// the old target's entry must not keep applying to the new file id).
//
VOID
EncFilePermissionRemoveByPath(
    _In_ PCUNICODE_STRING NtPath
    );

//
// Path-keyed check for the create gate: the target file id is not available
// before the create is issued, but a truncating/write open must be refused
// BEFORE the file system acts on it (a denied write IRP after a truncating
// create would already have destroyed the file). RequiredMask is a combination
// of ENC_PERM_*; TRUE when the path has no entry or the entry allows all bits.
//
BOOLEAN
EncFilePermissionCheckPath(
    _In_ PCUNICODE_STRING NtPath,
    _In_ ULONG RequiredMask
    );
//
// One table query for the draft/commit rules (Doc/06 §4.3) and the
// service's managed-file check: TRUE when an entry matches. The path check is
// skipped when NtPath is NULL (an id-only lookup); a zero id never matches.
//
BOOLEAN
EncFilePermissionQuery(
    _In_ ULONGLONG FileId,
    _In_opt_ PCUNICODE_STRING NtPath,   // may be NULL: id-only lookup
    _Out_ PULONG Mask
    );

//
// Path-only query: the create gate and the destination side of a commit have
// no file id yet. TRUE when a stored path matches.
//
BOOLEAN
EncFilePermissionQueryPath(
    _In_ PCUNICODE_STRING NtPath,
    _Out_ PULONG Mask
    );

//
// Draft tracking (Doc/06 §4.3). A "draft" is a file a trusted process
// created through the create gate during THIS driver session; it is not yet a
// permanent box file. The table is keyed by file id and reset on load, so a
// file that predates the load is never a draft (pre-existing files keep the
// old rename behavior until the box is migrated).
//
// EncDraftMark: record a just-created file. EncDraftClear: drop the record
// after a commit/delete. EncDraftIsDraft: the rename gate's question.
//
VOID
EncDraftMark(
    _In_ ULONGLONG FileId
    );

VOID
EncDraftClear(
    _In_ ULONGLONG FileId
    );

BOOLEAN
EncDraftIsDraft(
    _In_ ULONGLONG FileId
    );

//
// Refresh the stored path of a permission entry after a successful rename
// (the file id survives, the path does not). PASSIVE_LEVEL.
//
VOID
EncFilePermissionRefreshPathForFileObject(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT FileObject,
    _In_ PCUNICODE_STRING NewPath
    );
//
// TRUE when the operation may proceed. A file without a permission entry is
// allowed (pre-permission behavior). A denied operation records
// ENC_EVENT_PERMISSION_DENIED with the file path.
//
// Only enforced at PASSIVE_LEVEL ordinary I/O; paging/section callbacks keep
// the existing behavior (see Doc/02 §15).
//
BOOLEAN
EncFilePermissionCheck(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ ULONG RequiredBit
    );

#endif // _ENC_FILE_PERMISSIONS_H_
