/*++

Module Name:

    Header.h

Abstract:

    Detection and parsing of the encrypted-file header on the create path

Environment:

    Kernel mode (file system minifilter)

--*/

#ifndef _ENC_HEADER_H_
#define _ENC_HEADER_H_

#include <fltKernel.h>
#include "EncFileHeader.h"

//
// Validates the structural fields of an already-read 4 KB header. This is the
// same rule the create probe applies after the magic matched, exposed so
// the adoption path can validate a header that arrived in a write buffer
// without issuing its own read.
//
// STATUS_SUCCESS only when Magic/Version/HeaderSize/BlockSize/Algorithm/Flags
// all pass. A non-EDLP magic is STATUS_INVALID_PARAMETER here (the probe treats
// "no magic" as a plain file before calling this, so it never sees that case).
//
NTSTATUS
EncValidateFileHeaderBuffer(
    _In_reads_bytes_(ENC_HEADER_SIZE) const ENC_FILE_HEADER *Header
    );

//
// What a create-target probe found (multi-image phase 1). The create path has
// to tell a brand-new target from an existing plaintext file and from a probe
// it could not run - the A/B view decision differs for each.
//
typedef enum _ENC_PROBE_RESULT {

    //
    // The cheap pre-filters said the probe is not meaningful for this create
    // (a directory, a target-directory lookup, a reparse-point open, a
    // data-less open, or FILE_CREATE - which cannot collide with an existing
    // file). The caller keeps the pre-multi-image behavior for these.
    //
    EncProbeSkipped = 0,

    //
    // The target does not exist. A creating disposition will make it.
    //
    EncProbeMissing,

    //
    // The target exists and does not carry an EDLP header: an ordinary
    // plaintext file (or something smaller than one header).
    //
    EncProbePlaintext,

    //
    // The target is a directory, not a data stream. Applications open folders
    // with FILE_FLAG_BACKUP_SEMANTICS and *without* FILE_DIRECTORY_FILE
    // (Explorer does), so the cheap pre-filters do not catch them; the probe
    // learns it from the file system instead. Directories keep the
    // pre-multi-image pass-through behavior for every caller - there is no data
    // stream to protect and no view to decide. Treating them as in-box
    // plaintext files denied Explorer's folder opens as
    // create:plaintext-in-box (VM, 2026-10-21).
    //
    EncProbeDirectory,

    //
    // The target is one of ours; *Header holds the parsed header.
    //
    EncProbeEncrypted,

    //
    // The target carries our magic but the header does not validate. The
    // create path fails closed on these (it may be a document this design
    // wrote); a raw reader would only see ciphertext, but a writer must not.
    //
    EncProbeCorrupt,

    //
    // The probe could not run (pool, name query, an open or read the file
    // system refused). The returned NTSTATUS says why; a caller that cannot
    // decide the view must fail closed.
    //
    EncProbeFailed

} ENC_PROBE_RESULT, *PENC_PROBE_RESULT;

//
// The create-target probe for the multi-image view decision. Fills *Header
// (a caller-provided ENC_HEADER_SIZE buffer) when the result is
// EncProbeEncrypted. Returns STATUS_SUCCESS for every result except
// EncProbeFailed/EncProbeCorrupt, where the status is the probe's or the
// parse's failure. Must be called at PASSIVE_LEVEL.
//
NTSTATUS
EncProbeTargetCreate(
    _In_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Out_writes_bytes_(sizeof(ENC_FILE_HEADER)) PENC_FILE_HEADER Header,
    _Out_ PENC_PROBE_RESULT Result
    );

//
// Reads one file's header by full path and reports whether it is one of ours
// plus its PlainSize. This is the per-entry verdict the directory-enumeration
// translation needs, using the same detection rules as the create path.
// "Not ours" covers every expected miss; a failure means the probe could not
// run at all. Must be called at PASSIVE_LEVEL (it opens and reads).
//
NTSTATUS
EncProbeFileByPath(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PCUNICODE_STRING FullPath,
    _Out_ PULONG PlainSize,
    _Out_ PBOOLEAN IsEncrypted
    );

//
// B14 control plane: one path's on-disk state, physical size and PlainSize.
// Missing paths are reported as STATUS_SUCCESS with State == ENC_FILE_STATE_
// MISSING; a failure means the query itself could not run. Must be called at
// PASSIVE_LEVEL.
//
NTSTATUS
EncQueryFileStateByPath(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING FullPath,
    _Out_ PULONG State,
    _Out_ PULONG PhysicalSize,
    _Out_ PULONG PlainSize
    );

//
// How many fresh header probes a single directory listing may pay for (see
// the cache below). A first look at a big directory stays fast; entries the
// budget does not reach keep their physical size, which is what the
// application saw before this feature existed.
//
#define ENC_DIR_PROBE_BUDGET 64u

//
// The directory-enumeration verdict cache. Answering one entry of a listing
// means opening and reading that file's header, so each verdict is
// remembered, keyed by the case-folded full path. Verdicts are refreshed
// when this driver publishes a header (the only moment a known file's
// PlainSize changes, see EncWriteFileHeader) and the cache is flushed whole
// on any rename (names are the key and renames are rare).
//
// Known v1 corner: a deleted encrypted file whose name is reused by a
// plaintext file keeps its stale "encrypted" verdict until a flush or the
// new file's first header write - the box model's adoption (phase 5) will
// make names inside a policy root encrypted by construction.
//
VOID
EncDirCacheInitialize(
    VOID
    );

VOID
EncDirCacheStore(
    _In_ PCUNICODE_STRING FullPath,
    _In_ ULONG PlainSize,
    _In_ BOOLEAN IsEncrypted
    );

//
// TRUE when the path has a remembered verdict; *PlainSize is only meaningful
// when *IsEncrypted is TRUE. A cached plaintext verdict is a hit too - it is
// what keeps the probe budget from being spent on the same plain files on
// every listing.
//
BOOLEAN
EncDirCacheLookup(
    _In_ PCUNICODE_STRING FullPath,
    _Out_ PBOOLEAN IsEncrypted,
    _Out_ PULONG PlainSize
    );

VOID
EncDirCacheFlush(
    VOID
    );

#endif // _ENC_HEADER_H_
