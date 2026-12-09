/*++

Module Name:

    Ingest.h

Abstract:

    Server-delivery ingest: copy an already-encrypted EDLP file from a staging
    path outside the box into its final box path WITHOUT re-encrypting it, then
    publish the file id and the server permission mask.

    Staging is deliberately outside every policy root: the driver neither
    encrypts nor decrypts there, so the bytes stay exactly as EncService
    verified them. The target create/delete is done with the driver's own
    kernel handles, so the normal create/adoption path does not run.

Environment:

    Kernel mode (file system minifilter)

--*/

#ifndef _ENC_INGEST_H_
#define _ENC_INGEST_H_

#include "Driver.h"

//
// Copy StagingPath (outside the box) to TargetPath (inside the box, must not
// already exist) byte-for-byte, verify the EDLP header, flush the target, then
// register PermissionMask for the target's file id. PASSIVE_LEVEL.
//
// On success *FileId and *PhysicalSize describe the new target. On failure a
// newly-created target is deleted again, so the caller never sees a partial
// file.
//
NTSTATUS
EncIngestFromStaging(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING StagingPath,
    _In_ PCUNICODE_STRING TargetPath,
    _In_ ULONG PermissionMask,
    _In_ ULONG Flags,
    _Out_ PULONGLONG FileId,
    _Out_ PULONG PhysicalSize
    );

//
// v16 server directory: create TargetPath (inside the box) if missing, then
// register PermissionMask for its FileId. The parent must already exist.
// PASSIVE_LEVEL.
//
NTSTATUS
EncIngestDirectory(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING TargetPath,
    _In_ ULONG PermissionMask,
    _Out_ PULONGLONG FileId
    );

//
// v12 server delete: drop the path's permission entry and delete the file.
// A missing file is success. PASSIVE_LEVEL.
//
NTSTATUS
EncDeleteFileByPath(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING TargetPath
    );

#endif // _ENC_INGEST_H_
