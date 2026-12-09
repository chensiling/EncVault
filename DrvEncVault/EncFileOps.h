/*++

Module Name:

    EncFileOps.h

Abstract:

    The driver's small file-operation primitives, shared by every module that
    opens, closes, queries or sets up files itself: the A/B image carriers
    (View*.c), the header probe (Header.c), the stream-context path (Context.c)
    and the conversion helper (CallbackData.c).

    These exist because the same FltCreateFileEx2 / FltSetInformationFile /
    FltQueryInformationFile boilerplate was otherwise copied into every one of
    those call sites (22 open sites, 14 set-information sites, 5 file-id
    queries at the time of the 2026-11-02 refactor). Keeping the rules in one
    place is what makes "every share mode + IO_IGNORE_SHARE_ACCESS_CHECK" and
    the handle/reference close order true everywhere instead of per site.

Environment:

    Kernel mode (file system minifilter)

--*/

#ifndef _ENC_FILE_OPS_H_
#define _ENC_FILE_OPS_H_

#include "Driver.h"

//
// Opens a file or directory by a normalized NT device path with the driver's
// standard shaping: OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, every share mode,
// no EaBuffer/DriverContext. The caller owns the returned handle and object
// reference and closes them with EncFileCloseHandle.
//
// CreateDisposition: FILE_OPEN / FILE_OPEN_IF / FILE_OVERWRITE_IF (or any
// other FltCreateFileEx2 disposition the caller needs).
// CreateOptions: FILE_NON_DIRECTORY_FILE, FILE_DIRECTORY_FILE or 0.
// CreateFlags: IO_IGNORE_SHARE_ACCESS_CHECK, or 0 for an ordinary access
// check. Every driver-internal open that races an application create passes
// IO_IGNORE_SHARE_ACCESS_CHECK.
// FileAttributes: FILE_ATTRIBUTE_NORMAL, except a newly created directory
// that must be hidden (View.c).
//
// IRQL: PASSIVE_LEVEL (FltCreateFileEx2 requirement).
//
// On failure *Handle and *FileObject are NULL; nothing was opened.
//
NTSTATUS
EncFileOpenPath(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING Path,
    _In_ ACCESS_MASK DesiredAccess,
    _In_ ULONG CreateDisposition,
    _In_ ULONG CreateOptions,
    _In_ ULONG CreateFlags,
    _In_ ULONG FileAttributes,
    _Out_ PHANDLE Handle,
    _Out_ PFILE_OBJECT *FileObject
    );

//
// Closes a file object and its handle opened by EncFileOpenPath (or by the same
// FltCreateFileEx2 shape) and clears both variables, so error paths can call it
// unconditionally. The object reference is dropped before the handle is closed,
// matching Context.c's EncCloseDataFile.
//
VOID
EncFileCloseHandle(
    _Inout_ PFILE_OBJECT *FileObject,
    _Inout_ PHANDLE Handle
    );

//
// Returns the volume's sector size - the alignment non-cached I/O requires.
// Falls back to 4096 when the query fails or returns something that cannot be
// an alignment: 4096 is a multiple of 512 and valid on 4Kn volumes, so the
// query is an optimization, never a correctness dependency (same rule the
// paging and view paths state at their call sites).
//
ULONG
EncFileSectorSize(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT FileObject
    );

//
// Queries a handle's NTFS file id (FILE_INTERNAL_INFORMATION). The multi-image
// code keys shadows, generations and the ESTM stamp on this id; every caller
// used to open-query-copy the same 10 lines.
//
// Return Value: the query's status. *FileId is written only on success.
//
NTSTATUS
EncFileQueryFileId(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT FileObject,
    _Out_ PULONGLONG FileId
    );

//
// Queries a file's FILE_BASIC_INFORMATION attributes by path. Used by the A3
// gate before any data-view decision: NTFS compressed, EFS and sparse files
// cannot be served by this driver's non-cached ciphertext I/O.
//
// Return Value: the open/query status. *Attributes is written only on success.
//
NTSTATUS
EncFileQueryBasicAttributes(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING Path,
    _Out_ PULONG Attributes
    );

//
// Same query with extra create options. A6 passes FILE_OPEN_REPARSE_POINT so
// the attributes describe the link/junction itself instead of its target; a
// directory junction is retried with FILE_DIRECTORY_FILE.
//
NTSTATUS
EncFileQueryBasicAttributesEx(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING Path,
    _In_ ULONG CreateOptions,
    _Out_ PULONG Attributes
    );

//
// Opens or creates one directory of a driver-private tree (the __@BFiles
// shadow tree, the sandbox overlay tree) and marks it hidden + system. Callers
// get STATUS_SUCCESS when the directory exists afterwards.
//
NTSTATUS
EncFileCreateHiddenDirectory(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING DirectoryPath
    );

//
// SHA-256 over the up-cased path: the stable file-name component both private
// trees derive from an application path (Scratch.c, Sandbox.c).
//
NTSTATUS
EncFileHashUpcasedPath(
    _In_ PCUNICODE_STRING Path,
    _Out_writes_(32) PUCHAR Digest
    );

#endif // _ENC_FILE_OPS_H_
