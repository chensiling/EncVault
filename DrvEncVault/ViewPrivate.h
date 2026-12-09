/*++

Module Name:

    ViewPrivate.h

Abstract:

    Private interface shared by the five implementation files of the View.c
    split (View.c, ViewPath.c, ViewShadow.c, ViewWriteBack.c, ViewTree.c).

    The public contract of the B image - the shadow model, the path layout and
    the ESTM stamp - lives in View.h and is unchanged. Everything here is
    driver-internal: the shadow path-layout constants, the two classification
    enums, and the helpers that more than one split file calls.

Environment:

    Kernel mode (file system minifilter)

--*/

#ifndef _ENC_VIEW_PRIVATE_H_
#define _ENC_VIEW_PRIVATE_H_

#include "Driver.h"

//
// The shadow copy is streamed in 1 MB chunks: one I/O per megabyte, and the
// non-paged buffer stays uninteresting. The chunk has to be a multiple of the
// volume sector size; every sector size this driver meets divides 1 MB, and a
// (hypothetical) larger sector simply becomes its own chunk size.
//
#define ENC_VIEW_COPY_CHUNK (1024u * 1024u)

//
// B1: serializes the shadow rebuild path so concurrent first opens cannot
// build the same S twice. DriverEntry calls initialize; the teardown path
// calls uninitialize after FltUnregisterFilter.
//
NTSTATUS
EncViewShadowLockInitialize(
    VOID
    );

VOID
EncViewShadowLockUninitialize(
    VOID
    );

//
// Length of the file-id path component: the FILE_INTERNAL_INFORMATION file id
// formatted as ENC_SHADOW_ID_CHARS upper-case hex digits.
//
#define ENC_SHADOW_ID_CHARS 16u

//
// Multi-B (multi-image stage 3): each trusted image gets its own B image, in a
// component named "IMG-<16 hex ImageId>" between the file id and the relative
// path. The IMG- prefix makes the new layout unambiguous against the stage 1/2
// layout (<FileId>\<relative>), whose relative path may itself start with a
// directory that happens to look like 16 hex digits.
//
#define ENC_SHADOW_IMAGE_PREFIX        L"IMG-"
#define ENC_SHADOW_IMAGE_PREFIX_CHARS  4u
#define ENC_SHADOW_IMAGE_NAME_CHARS    (ENC_SHADOW_IMAGE_PREFIX_CHARS + ENC_SHADOW_ID_CHARS)
#define ENC_SHADOW_IMAGE_INSERT_CHARS  (1u + ENC_SHADOW_IMAGE_NAME_CHARS)

//
// Characters inserted between the policy root and the relative path:
// "\__@BFiles\<FileId>" = 1 + ENC_SHADOW_DIR_NAME_LENGTH + 1 + 16.
//
#define ENC_SHADOW_INSERT_CHARS \
    (1u + ENC_SHADOW_DIR_NAME_LENGTH + 1u + ENC_SHADOW_ID_CHARS)

//
// Phase 1b work views: <volume>\ProgramData\EncVault\work\views\
// <rootHash16>\<FileId16>\IMG-<ImageId16>\<relative>. The root hash names the
// policy root; the reverse lookup iterates the current policy set.
//
#define ENC_VIEW_WORK_VIEWS_SUFFIX        L"\\ProgramData\\EncVault\\work\\views"
#define ENC_VIEW_WORK_VIEWS_MARKER        L"\\ProgramData\\EncVault\\work\\views\\"
#define ENC_VIEW_WORK_ROOT_HASH_CHARS     ENC_SHADOW_ID_CHARS
#define ENC_VIEW_WORK_INSERT_CHARS \
    (1u + ENC_VIEW_WORK_ROOT_HASH_CHARS + 1u + ENC_SHADOW_ID_CHARS + \
     1u + ENC_SHADOW_IMAGE_NAME_CHARS)

//
// Largest path this module will build into a UNICODE_STRING: MaximumLength is
// a USHORT and has to cover the terminating NUL as well.
//
#define ENC_VIEW_MAX_PATH_CHARS 32766u

//
// Bounds for the two enumerations the shadow-tree lifecycle performs: one
// directory can hold at most this many IMG-<ImageId> shadows, and the root
// walk covers at most this many file-id directories.
//
#define ENC_VIEW_MAX_IMAGE_IDS 64u
#define ENC_VIEW_MAX_SHADOW_FILE_IDS 4096u

//
// Why a shadow was rebuilt (the EncShadowRebuild ETW event's Reason field).
//
typedef enum _ENC_SHADOW_REBUILD_REASON {

    EncShadowRebuildCreated = 0,   // no shadow existed yet
    EncShadowRebuildStale = 1,     // a valid stamp, but of an older O generation
    EncShadowRebuildInvalid = 2    // no usable EDLP header or stamp

} ENC_SHADOW_REBUILD_REASON;

//
// What an existing shadow is, relative to a freshly-read O (see
// EncViewClassifyShadow).
//
typedef enum _ENC_SHADOW_STATE {

    EncShadowStateCurrent = 0,     // mirror of the current O; usable as is
    EncShadowStateStale = 1,       // valid EDLP + stamp, but a different O state
    EncShadowStateInvalid = 2      // no usable EDLP header / stamp / size

} ENC_SHADOW_STATE, *PENC_SHADOW_STATE;

//
// Helpers shared across the split files.
//

ULONG
EncViewSectorSize(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT FileObject
    );

VOID
EncViewCloseHandle(
    _Inout_ PFILE_OBJECT *FileObject,
    _Inout_ HANDLE *Handle
    );

NTSTATUS
EncViewReadHeader(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT FileObject,
    _In_ ULONG Sector,
    _Out_writes_bytes_(ENC_HEADER_SIZE) PUCHAR Header,
    _Out_ PULONG BytesRead
    );

NTSTATUS
EncViewWriteHeader(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT FileObject,
    _In_ ULONG Sector,
    _In_reads_bytes_(ENC_HEADER_SIZE) const UCHAR *Header
    );

BOOLEAN
EncViewHeaderLooksOurs(
    _In_reads_bytes_(ENC_HEADER_SIZE) const UCHAR *Header
    );

VOID
EncViewFormatFileId(
    _Out_writes_(ENC_SHADOW_ID_CHARS) PWCHAR Buffer,
    _In_ ULONGLONG FileId
    );

VOID
EncViewInitializeStamp(
    _Out_ PENC_SHADOW_STAMP Stamp,
    _In_ ULONGLONG SourceFileId,
    _In_ ULONGLONG SourceEndOfFile,
    _In_ LONGLONG SourceChangeTime
    );

BOOLEAN
EncViewStampLooksValid(
    _In_ const ENC_SHADOW_STAMP *Stamp
    );

BOOLEAN
EncViewIsHexDigit(
    _In_ WCHAR Character
    );

NTSTATUS
EncViewBuildShadowPath(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING Root,
    _In_ PCUNICODE_STRING Relative,
    _In_ ULONGLONG FileId,
    _In_ ULONGLONG ImageId,
    _Out_ PUNICODE_STRING ShadowPath
    );

NTSTATUS
EncViewCreateShadowDirectories(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING ShadowPath
    );

NTSTATUS
EncViewGetShadowLayout(
    _In_ PCUNICODE_STRING ShadowPath,
    _Out_ PULONG ShadowRootChars,
    _Out_ PULONG FileIdEndChars,
    _Out_ PULONG ImageEndChars
    );

ULONGLONG
EncViewHexToUlong64(
    _In_reads_(Count) const WCHAR *Chars,
    _In_ ULONG Count
    );

NTSTATUS
EncViewOpenOriginalAttributes(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING MainPath,
    _In_ BOOLEAN ForWrite,
    _Out_ PHANDLE Handle,
    _Out_ PFILE_OBJECT *FileObject
    );

NTSTATUS
EncViewOpenShadowAttributes(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING ShadowPath,
    _Out_ PHANDLE Handle,
    _Out_ PFILE_OBJECT *FileObject
    );

NTSTATUS
EncViewBuildShadowBasePath(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING Root,
    _In_ ULONGLONG FileId,
    _Out_ PUNICODE_STRING BasePath
    );

BOOLEAN
EncViewImageNameToId(
    _In_reads_(NameChars) const WCHAR *Name,
    _In_ ULONG NameChars,
    _Out_ PULONGLONG ImageId
    );

NTSTATUS
EncViewBuildShadowRootPath(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING Root,
    _Out_ PUNICODE_STRING Path
    );

#endif // _ENC_VIEW_PRIVATE_H_
