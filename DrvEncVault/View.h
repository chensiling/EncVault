/*++

Module Name:

    View.h

Abstract:

 The B image of the multi-image model (stage 1): a separate encrypted shadow
    file S that the plaintext view of an
    in-box encrypted file O is served from, plus the path mapping between the
    two.

    Layout of the physical view:

        main image path   <policy root>\Dir\file.ext          (what applications
                                                               open; never data)
        A image           <policy root>\Dir\file.ext          (O itself, raw)
        B image           <policy root>\__@BFiles\<FileId 16 upper-case hex>\
                              Dir\file.ext                     (S)

    S is an EDLP file byte-identical to O apart from a stamp stored in O's
    header Reserved area. The stamp records which generation of O the shadow
    mirrors - source file id, physical end-of-file and change time - so a later
 open can tell a current shadow from a stale one and rebuild it ("external
    modification detection"). S is written data-first,
    stamped-header-last, so an interrupted rebuild never leaves a valid stamp
    over partial data.

    The paths are NT device paths in FLT_FILE_NAME_NORMALIZED form, e.g.
    "\Device\HarddiskVolume3\test\a.enc" - the form EncPolicyIsInBox and the
    rest of the driver already speak. The matched policy root is found by
    EncPolicyFindRoot (Policy.c), which is also what EncViewIsShadowPath uses
    to decide whether a path is one of the shadow paths this design reserved.

    What this module does NOT do: it does not decide which view a process gets
    (the create-path integration in Callbacks.c does), it does not hide the
 __@BFiles tree, and it does not sync write-back of S to O (a later phase).
    It only creates/maintains the physical B backing and maps
    the two names onto each other.

Environment:

    Kernel mode (file system minifilter)

--*/

#ifndef _ENC_VIEW_H_
#define _ENC_VIEW_H_

#include <fltKernel.h>
#include "EncFileHeader.h"
#include "Policy.h"

//
// The special directory that holds the B-image shadows, one component below
// the matched policy root: <root>\__@BFiles\<FileId>\<relative path>. The name
// is a single path component; ENC_SHADOW_DIR_NAME_LENGTH is its length in
// characters (without the surrounding backslashes).
//
#define ENC_SHADOW_DIR_NAME        L"__@BFiles"
#define ENC_SHADOW_DIR_NAME_LENGTH 9u

//
// Multi-B (multi-image stage 3): the second component below __@BFiles is the
// ImageId of the trusted image whose B view this is, spelled "IMG-" followed by
// 16 upper-case hex digits. Stage 1/2 shadows have no such component; the IMG-
// prefix keeps the two layouts unambiguous.
//
#define ENC_SHADOW_IMAGE_PREFIX       L"IMG-"
#define ENC_SHADOW_IMAGE_PREFIX_CHARS 4u

//
// The shadow stamp: stored at FIELD_OFFSET(ENC_FILE_HEADER, Reserved) inside
// S's copy of O's header. It answers "which generation of O is this shadow
// byte-copy of". SourceFileId is the FILE_INTERNAL_INFORMATION file id of O;
// SourceEndOfFile is O's physical end-of-file (the number of bytes mirrored);
// SourceChangeTime is O's FILE_BASIC_INFORMATION change time. Reserved keeps
// the structure 8-byte aligned and room for a future version.
//
#define ENC_SHADOW_STAMP_MAGIC   0x4D545345u    // 'ESTM' - EncVault Shadow STaMp
//
// Version 2 introduces the stage 4.3 metadata: a v1
// shadow built before the metadata-copy work is treated as stale by
// EncViewStampLooksValid, so the next trusted open rebuilds it and copies the
// 4.3 BasicInformation/DACL metadata. New stamps are v2.
//
#define ENC_SHADOW_STAMP_VERSION 2u

#pragma pack(push, 1)

typedef struct _ENC_SHADOW_STAMP {

    ULONG     Magic;               // ENC_SHADOW_STAMP_MAGIC
    ULONG     Version;             // ENC_SHADOW_STAMP_VERSION
    ULONGLONG SourceFileId;        // O's file id when the copy was made
    ULONGLONG SourceEndOfFile;     // O's physical size when the copy was made
    LONGLONG  SourceChangeTime;    // O's change time when the copy was made
    ULONGLONG Reserved;            // must be 0 in v1

} ENC_SHADOW_STAMP, *PENC_SHADOW_STAMP;

#pragma pack(pop)

C_ASSERT(sizeof(ENC_SHADOW_STAMP) == 40);

//
// The stamp has to fit in the header's Reserved area, which starts after the
// named fields - the same arithmetic EncFileHeader.h pins for the whole header.
//
C_ASSERT(FIELD_OFFSET(ENC_FILE_HEADER, Reserved) + sizeof(ENC_SHADOW_STAMP) <=
         ENC_HEADER_SIZE);

//
// TRUE when NormalizedPath is a shadow path of this design: a path inside a
// policy root whose first component after the root is __@BFiles (compared
// case-insensitively, whole component). This is how the create path recognizes
// a direct open of a B backing - the tree is reserved and only this driver's
// own I/O may touch it.
//
// Uses the live policy (EncPolicyFindRoot): a path that is structurally a
// shadow but no longer under any configured root is not reported here.
//
BOOLEAN
EncViewIsShadowPath(
    _In_ PCUNICODE_STRING NormalizedPath
    );

//
// Maps a shadow path back to the main-image path it backs:
//
//     <root>\__@BFiles\<FileId>\<relative>   ->   <root>\<relative>
//
// The exact inverse of the path construction EncViewEnsureShadow performs, and
// deliberately independent of the live policy generation: the __@BFiles
// component and the 16 hex digits are found structurally, so a shadow left
// behind by an earlier policy (or reached by the phase-3 rename/delete sync) is
// still mappable. A path without that structure is STATUS_INVALID_PARAMETER.
//
// MainPath receives a fresh pool buffer; the caller frees it with
// EncViewFreePath. ShadowPath itself is not modified.
//
NTSTATUS
EncViewShadowToMainPath(
    _In_ PCUNICODE_STRING ShadowPath,
    _Out_ PUNICODE_STRING MainPath
    );

//
// Multi-B (multi-image stage 3): extracts the identity components of a shadow
// path (<root>\__@BFiles\<FileId 16 hex>\IMG-<ImageId 16 hex>\<relative>).
// FALSE for a path without the IMG- component; the legacy stage 1/2 layout is
// no longer recognized.
//
BOOLEAN
EncViewGetShadowIdentity(
    _In_ PCUNICODE_STRING ShadowPath,
    _Out_ PULONGLONG FileId,
    _Out_ PULONGLONG ImageId
    );

//
// Multi-image stage 4.1: A/B lifecycle sync (rename / delete of the main
// image). EncViewMoveShadowTree renames every IMG-<ImageId> B image from the
// old root/relative pair to the new one (Reverse=TRUE rolls back after a
// failed rename); EncViewDeleteShadowTree removes every B image of a deleted
// main image (best effort - clean-orphan-shadows.ps1 remains the backstop).
// Both work on <root>\__@BFiles\<FileId>\IMG-<ImageId>\<relative> and are
// PASSIVE_LEVEL, fail-closed operations.
//
NTSTATUS
EncViewMoveShadowTree(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING OldRoot,
    _In_ PCUNICODE_STRING OldRelative,
    _In_ PCUNICODE_STRING NewRoot,
    _In_ PCUNICODE_STRING NewRelative,
    _In_ ULONGLONG FileId,
    _In_ BOOLEAN Reverse,
    _In_opt_ PCUNICODE_STRING NewOriginalPath,
    _Inout_opt_ PENC_PATH_REVISION *PathUpdates
    );

NTSTATUS
EncViewPurgeMainImageCache(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING MainPath
    );

NTSTATUS
EncViewQueryFileIdByPath(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING Path,
    _Out_ PULONGLONG FileId
    );

NTSTATUS
EncViewDeleteShadowTree(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING Root,
    _In_ PCUNICODE_STRING Relative,
    _In_ ULONGLONG FileId
    );
//
// Multi-B coherence (multi-image stage 3). The per-file generation is bumped by
// every successful write-back into O; a shadow context compares the value it
// observed against the current one. Get inserts a fresh entry (generation 1)
// when the file is first seen.
//
ULONGLONG
EncViewGetFileGeneration(
    _In_ ULONGLONG FileId
    );

ULONGLONG
EncViewBumpFileGeneration(
    _In_ ULONGLONG FileId
    );

ULONGLONG
EncViewBumpFileGenerationForImage(
    _In_ ULONGLONG FileId,
    _In_ ULONGLONG ImageId
    );

ULONGLONG
EncViewGetFileLastWriterImage(
    _In_ ULONGLONG FileId
    );

//
// TRUE when Context's observed generation is still current (or the context is
// not a multi-B shadow, where there is no cross-image coherence to track).
// FALSE - and the context is marked WriteBackStale - when another B image wrote
// O after this context last synced, so the caller must fail closed.
//
BOOLEAN
EncViewShadowContextCurrent(
    _Inout_ PENC_STREAM_CONTEXT Context
    );

//
// Makes sure the B backing of the main-image file MainPath exists and is
// current, and returns its path.
//
// Multi-B (multi-image stage 3): ImageId identifies the trusted image whose B
// view is wanted (EncPolicyGetCallerTrustedImageId), and lands in the path as
// <root>\__@BFiles\<FileId>\IMG-<ImageId 16 hex>\<relative>. Different trusted
// programs get independent B images; instances of the same program share one.
// The create path always passes a non-zero id; a path without IMG- is rejected
// (the stage 1/2 layout is no longer recognized).
//
// PASSIVE_LEVEL only: it opens and closes filter-manager handles, flushes O
// when it is writable, creates directories and may copy the whole file. The
// create-path integration calls it from the pre-operation of a trusted
// process's open of the main image, before redirecting that open
// (STATUS_REPARSE) to the shadow.
//
// What it does:
//   1. matches MainPath against a policy root (EncPolicyFindRoot; no root, or
//      the root itself, fails closed),
//   2. opens O read-only and validates its EDLP header, queries the file id /
//      physical size / change time that the stamp mirrors,
//   3. builds the shadow path (<root>\__@BFiles\<FileId>\<relative>) without
//      creating anything yet,
//   4. fast path: if S exists and is current (structural header fields, stamp
//      and size all match O), returns immediately - no write access to O or S
// is needed, so a trusted read of a read-only archive file works,
//   5. rebuild path: creates the __@BFiles\<FileId>\... directories, reopens O
//      writable and flushes it (a read-only O skips the flush - a file nobody
//      can write has no dirty cache writers - and is copied through its
//      read-only handle), replaces S through a FILE_OVERWRITE_IF open, copies
//      O's physical bytes non-cached and sector-aligned (data first, stamped
//      header last), sets S's end-of-file to O's exact physical size. If the
//      overwrite open loses a race to a concurrent trusted open, the shadow is
//      classified once more and used if it is now current; only otherwise does
//      the open fail.
//
// Every failure is fail-closed: the caller must deny the open rather than serve
// the main path from an unmaintained shadow. ShadowPath
// receives an allocated buffer on success; the caller frees it with
// EncViewFreePath.
//
NTSTATUS
EncViewEnsureShadow(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING MainPath,
    _In_ ULONGLONG ImageId,
    _Out_ PUNICODE_STRING ShadowPath
    );

//
// Frees a path buffer returned by these routines (EncViewShadowToMainPath,
// EncViewEnsureShadow) and zeroes the structure. Tolerates a NULL pointer and
// an empty structure.
//
VOID
EncViewFreePath(
    _Inout_opt_ PUNICODE_STRING Path
    );

// Multi-image stage 2: writes the ciphertext records [FirstBlock, +Blocks) to
// the original O. Cipher is exactly the buffer written to S: same layout, same
// DEK and per-block nonces travel with the records, so O and S stay identical.
// Opens O writable for the duration of the call (share everything + ignore the
// share access check, like EncViewEnsureShadow), writes non-cached through
// Paging.c's record helper, then flushes and purges O's cache so the raw A
// image cannot keep serving stale pages. PASSIVE_LEVEL; fails closed.
//
NTSTATUS
EncViewWriteBackCipherRecords(
    _In_ PFLT_INSTANCE Instance,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_ ULONG FirstBlock,
    _In_ ULONG Blocks,
    _In_reads_bytes_(Blocks * ENC_BLOCK_STRIDE) const VOID *Cipher
    );

// Multi-image stage 2: publishes Context's header (PlainSize = NewPlainSize)
// into O and flushes+purges O's cache, so the A image reports the new physical
// layout and mapping it cannot serve stale pages. Fails closed; the caller
// marks the context stale on failure. PASSIVE_LEVEL.
//
NTSTATUS
EncViewSyncOriginalHeader(
    _In_ PFLT_INSTANCE Instance,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_ ULONG NewPlainSize
    );

// Multi-image stage 2: applies a plaintext end-of-file change (truncate or
// grow) to O, then publishes the matching header and purges O's cache. For a
// growth the caller has already written the new blocks to O (they travel with
// the S write); this routine sets the exact physical EOF and the new PlainSize.
// For a truncation it shrinks O to the new physical size. Fails closed.
//
NTSTATUS
EncViewApplyOriginalEndOfFile(
    _In_ PFLT_INSTANCE Instance,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_ ULONG NewPlainSize
    );

// Multi-image stage 2: stamps a built S header with O's current generation
// (file id / physical EOF / change time) and writes that 4 KB header through
// the caller's shadow data handle. Used after the header's own write so the
// ESTM stamp stays current instead of forcing a shadow rebuild on the next
// open. Fails closed (the caller marks the context stale).
//
NTSTATUS
EncViewWriteStampedShadowHeader(
    _In_ PFLT_INSTANCE Instance,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_ PFILE_OBJECT ShadowDataFileObject,
    _Inout_ PENC_FILE_HEADER Header
    );

// Multi-image stage 2: rebuilds S's header from the context's current PlainSize,
// stamps it and writes it. Called after a truncation was mirrored into O, which
// changes O's size/change time after EncWriteFileHeader had already stamped it.
//
NTSTATUS
EncViewRefreshShadowStamp(
    _In_ PFLT_INSTANCE Instance,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_ PFILE_OBJECT ShadowDataFileObject
    );

// B4: after EncViewEnsureShadow rebuilt S from O, reload the EDLP header
// through ShadowFileObject and update the cached PlainSize/format fields in
// Context. The wrapped DEK and key id must be unchanged; a changed key means
// the loaded DEK is no longer valid, so the caller fails closed instead of
// serving data under the old key. PASSIVE_LEVEL; the caller has already
// verified that the shadow is the context's own B image.
//
//
// Phase 3a/paging serialization: paging writes hold the existing shadow-build
// lock across B/O writeback and stamp refresh. EncViewEnsureShadow's rebuild
// re-check then cannot run in the middle of a WPP save's dirty-page drain.
//
NTSTATUS
EncViewShadowBuildLockAcquire(
    VOID
    );

VOID
EncViewShadowBuildLockRelease(
    VOID
    );

NTSTATUS
EncViewRefreshContextFromShadow(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT ShadowFileObject,
    _Inout_ PENC_STREAM_CONTEXT Context
    );

//
// Phase 3a: same header reload, but a rename-over remap is allowed to adopt a
// different DEK/KeyId. The old DEK is destroyed and lazily reloaded from the
// new shadow header, so the remapped handle writes with the new file's key.
//
NTSTATUS
EncViewRefreshContextFromShadowEx(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT ShadowFileObject,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_ BOOLEAN AllowKeyChange
    );

//
// Multi-image stage 4.2a: directory lifecycle sync. A main-image directory
// rename moves the B-image subtree of every FileId/ImageId below it
// (<root>\__@BFiles\<FileId>\IMG-<ImageId>\<relative-dir> -> new root/relative);
// Reverse=TRUE rolls back after a failed rename. A directory delete cleans the
// now-empty shadow directories left behind (best effort - Windows deletes a
// directory only when it is empty, and each file delete already removed its own
// shadow file). Both are PASSIVE_LEVEL and fail closed: a moved-app handle that
// does not share DELETE makes the directory rename fail and the caller denies
// the operation.
//
NTSTATUS
EncViewMoveShadowDirectory(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING OldRoot,
    _In_ PCUNICODE_STRING OldRelative,
    _In_ PCUNICODE_STRING NewRoot,
    _In_ PCUNICODE_STRING NewRelative,
    _In_ BOOLEAN Reverse
    );

NTSTATUS
EncViewCleanupShadowDirectory(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING Root,
    _In_ PCUNICODE_STRING Relative
    );
// Multi-image stage 4.3: copy O's FileBasicInformation to S (times and
// attributes) when the shadow is built, and copy O's DACL (protected) so the
// B view's access checks and metadata match the main image. Called after
// EncViewRebuildShadow on the rebuild path; a FileBasicInformation failure is
// fail-closed, a DACL copy failure is logged and leaves S's inherited ACL.
//

// Multi-image stage 4.3: mirrors a B-handle FileBasicInformation set onto O
// before the shadow applies it, so SetFileTime / SetFileAttributes through the
// plaintext view are visible in the A view as well. PASSIVE_LEVEL; fails closed.
//
NTSTATUS EncViewOpenContextOriginal(
    _In_ PFLT_INSTANCE Instance,
    _In_ PENC_STREAM_CONTEXT Context,
    _In_ ACCESS_MASK DesiredAccess,
    _Out_ PHANDLE Handle,
    _Out_ PFILE_OBJECT *FileObject);

NTSTATUS
EncViewSetOriginalBasicInformation(
    _In_ PFLT_INSTANCE Instance,
    _In_ PENC_STREAM_CONTEXT Context,
    _In_reads_bytes_(Length) const VOID *Buffer,
    _In_ ULONG Length
    );

// Multi-image stage 4.3: after a plaintext-view write, copies O's current
// FileBasicInformation to S so timestamps/attributes do not drift between the
// two images. Best effort (the data write already succeeded); PASSIVE_LEVEL.
//
NTSTATUS
EncViewSyncShadowMetadata(
    _In_ PFLT_INSTANCE Instance,
    _Inout_ PENC_STREAM_CONTEXT Context
    );
#endif // _ENC_VIEW_H_
