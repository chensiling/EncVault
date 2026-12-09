/*++

Module Name:

    Context.h

Abstract:

    The per-stream context that carries a file's encryption state and key
 material across I/O operations.

    Lifecycle, as documented by the filter manager:

      PreCreate   FltAllocateContext and fill it from the file header; the
                  context cannot be attached here - at pre-create time the
                  stream does not exist yet.
      PostCreate  FltSetStreamContext attaches it, then the pre-create
                  reference is released and the stream owns the context.
      ...         every read/write callback gets it with FltGetStreamContext
                  (phase 3) and must match that with FltReleaseContext.
      teardown    when the last handle on the stream goes away the reference
                  count reaches zero and EncCleanupContext wipes the key
                  before the filter manager frees the memory.

Environment:

    Kernel mode (file system minifilter)

--*/

#ifndef _ENC_CONTEXT_H_
#define _ENC_CONTEXT_H_

#include <fltKernel.h>
#include <bcrypt.h>
#include "EncFileHeader.h"

//
// How many per-operation ciphertext handles one stream may have open at once
// (and therefore tracked as "the driver's own" for the section-acquire
// exemption). Data operations are short and rarely concurrent on one stream;
// eight slots is generous, and a miss only costs the exemption for that one
// operation.
//
#define ENC_MAX_OPEN_DATA_FILES 8

//
// Which image of the multi-image model this
// stream is:
//
//   Original  the original encrypted file O itself, i.e. the A image. Its
//             system cache must always hold the on-disk bytes (ciphertext);
//             untrusted processes read and map it raw.
//   Shadow    the B image backing - a separate EDLP file under
//             <root>\__@BFiles\<FileId>\..., byte-identical to O apart from a
//             stamp in the header's Reserved area. Its system cache holds
//             plaintext; trusted processes are redirected here and the
//             paging/ordinary data paths decrypt it.
//
// A plaintext (never minted) stream has ViewKind None.
//
typedef enum _ENC_VIEW_KIND {

    EncViewKindNone = 0,
    EncViewKindOriginal = 1,
    EncViewKindShadow = 2,

    //
    // Sandbox overlay EDLP (Doc/10 §6.1). The file is outside the box and is
    // not an A/B image: the driver owns decryption/encryption directly, with
    // no shadow copy and no B write-back. Plumbing lands in slices B-E; the
    // kind is reserved here so allocations and diagnostics are unambiguous.
    //
    EncViewKindSandbox = 3

} ENC_VIEW_KIND, *PENC_VIEW_KIND;

// Immutable name revisions survive until context cleanup. Readers never hold
// a lock across filesystem I/O, and a rename never frees a reader's name.
typedef struct _ENC_PATH_REVISION {
    struct _ENC_PATH_REVISION *Previous;
    struct _ENC_PATH_REVISION *NextBatch;
    struct _ENC_STREAM_CONTEXT *Context;
    UNICODE_STRING OldOriginal;
    UNICODE_STRING OldShadow;
    UNICODE_STRING NewOriginal;
    UNICODE_STRING NewShadow;
    volatile LONG State; // 0 prepared, 1 B moved, 2 O committed, 3 rolled back
} ENC_PATH_REVISION, *PENC_PATH_REVISION;

typedef struct _ENC_STREAM_CONTEXT {

    //
    // TRUE for files whose header identified them as ours. Since phase 5 a
    // context also exists for adopt-pending plaintext files (see
    // AdoptPending), so the data paths check this flag - not the context's
    // mere existence - before running any encryption or translation.
    //
    BOOLEAN  IsEncrypted;

    //
    // ENC_VIEW_KIND: which image this stream is. The A image's cache is
    // ciphertext by construction, so its paging I/O must never be decrypted;
    // the B image is the plaintext view (see the type comment above).
    //
    ULONG    ViewKind;

    //
    // Start key of the process that created/adopted this file (0 when not an
    // adoption). It is the only untrusted process allowed to keep writing to
    // an A-image stream after its header was minted: writes must continue to
 // be encrypted, not become raw plaintext writes. A non-controlled process
    // may add a file to the box and its bytes are encrypted on the way in.
    // Every other untrusted write is refused.
    //
    ULONGLONG CreatorStartKey;

    //
    // Multi-image stage 2: the main-image (O) path this B-image context writes
    // back to, in FLT_FILE_NAME_NORMALIZED form. Empty for A-image, adoption and
    // kernel contexts. The buffer is non-paged pool owned by the context
    // (EncContextSetOriginalPath / EncCleanupContext).
    //
    UNICODE_STRING OriginalPath;

    //
    // Multi-B (multi-image stage 3): the identity of this B image. ShadowFileId
    // and ShadowImageId are the two hex components of the shadow path
    // (<root>\__@BFiles\<FileId>\IMG-<ImageId>\<relative>); ShadowPath is a
    // non-paged copy of that path. They are what the cross-image coherence
    // checks (write-back invalidation of the other B images) key on. All are
    // zero/empty for A-image, adoption and kernel contexts. The path buffer is
    // owned by the context (EncContextSetShadowIdentity / EncCleanupContext).
    //
    UNICODE_STRING ShadowPath;
    LIST_ENTRY RegistryLink;
    BOOLEAN RegistryLinked;
    PENC_PATH_REVISION volatile PathRevision;
    volatile LONG PathRevisionCount;
    ULONGLONG ShadowFileId;
    ULONGLONG ShadowImageId;

    //
    // B1 (A->B invalidation): the main-image NTFS file id for an Original
    // context. A successful ordinary write to O bumps this file's generation
    // so every already-open B image of the same file notices its mirror is
    // stale on the next operation (fail-closed; transparent rebuild is B4).
    // Filled lazily from FileInternalInformation on the first Original write.
    //
    ULONGLONG OriginalFileId;

    //
    // Multi-B coherence: the per-file generation this B image observed when its
    // context was created (and after each of its own successful write-backs).
    // A different value means another B image wrote O in between; the context
    // fails closed (WriteBackStale) until the shadow is rebuilt from O.
    // 0 for A-image/adoption/kernel/legacy single-B contexts.
    //
    ULONGLONG ViewGeneration;

    //
    // Set when a write-back to O failed after S had already accepted the data:
    // the two images may have diverged, so the trusted (B) view fails closed
    // until the shadow is rebuilt from O. A raw A read is unaffected (it reads
    // O, which is the image that got the newer data).
    //
    BOOLEAN  WriteBackStale;
    // First failure of a paging write which already completed to NTFS.
    // A user flush returns it until a successful rebuild and cache purge.
    volatile LONG DeferredWriteStatus;

    //
    // B4: last attempt to recover this stale B context (KeQueryInterruptTime,
    // 100 ns units). Rate-limits transparent rebuilds to one per second per
    // context so two writers cannot turn a hot file into a rebuild storm.
    //
    ULONGLONG LastShadowRecoveryTick;

    //
    // B4: TRUE while this context is inside EncViewEnsureShadow's rebuild. The
    // rebuild's own metadata/EOF set-info calls must not re-enter the recovery
    // path (that would recurse); they keep the pre-B4 stale semantics.
    //
    BOOLEAN  ShadowRecoveryInProgress;

    //
    // B2b: low-frequency validation of an already-open B context against O.
    // LastSourceValidationTick rate-limits the source query (KeQueryInterruptTime,
    // 100 ns units). The seeded values are O's metadata from the previous
    // successful validation; a mismatch means O changed outside the driver's
    // generation bookkeeping.
    //
    ULONGLONG LastSourceValidationTick;
    ULONGLONG LastSourceFileId;
    ULONGLONG LastSourceEndOfFile;
    LONGLONG  LastSourceChangeTime;
    LONGLONG  LastSourceLastWriteTime;
    BOOLEAN   SourceValidationSeeded;


    //
 // Phase 5 adoption: TRUE on a
    // context allocated for a create that may have just (re)created an
    // in-box file empty. EncPostCreate attaches it only when the file system
    // confirms the (re)creation, and EncPreWrite mints the header on the
    // first write - unless that write's leading bytes are "MZ", which
    // exempts a program image and clears this flag for good (PE files must
    // stay loadable for every process). Until the mint, IsEncrypted is FALSE
    // and the file is served as ordinary plaintext.
    //
    BOOLEAN  AdoptPending;

    //
    // Serializes the first-write adoption decision. A copy engine may issue
    // several writes at once (observed: 0/256 KB/512 KB in parallel); without
    // this lock every writer ran EncAdoptOnFirstWrite against the same
    // pending context and raced header/key material.
    //
    ERESOURCE AdoptLock;
    BOOLEAN   AdoptLockInitialized;

    //
    // B26c: TRUE when the first write was a genuine EDLP copy and this stream
    // is therefore a raw ciphertext passthrough. Subsequent writes stay raw
    // (they must not be encrypted a second time) but each complete block
    // record in the write buffer is GCM-verified before it is allowed.
    //
    BOOLEAN  EdlpPassthrough;

    //
    // Set once the DEK below holds a usable key - unwrapped by the user-mode
    // key service (phase 4). Any I/O path that needs the key and cannot get
    // it from the service fails closed (STATUS_DEVICE_NOT_READY).
    //
    BOOLEAN  DekLoaded;

    //
    // Set by EncPostCreate when the create that opened this stream truncates
    // the file (FILE_SUPERSEDE / FILE_OVERWRITE / FILE_OVERWRITE_IF). By then
    // the file system has already zeroed the physical file, so the on-disk
    // header is gone and PlainSize must start over at 0: the next read or
    // write through this context rewrites the header before anything else
    // (EncApplyPendingReset). Deferred on purpose - post-create may run above
    // PASSIVE_LEVEL, where the driver cannot issue its own I/O.
    //
    BOOLEAN  NeedsReset;

    //
    // Phase 5: the file's current location verdict - TRUE while the stream
 // lives inside a policy root (decryption eligibility is bound to position). Set when the context is allocated (contexts are
    // only ever allocated on the plaintext path, so it starts TRUE) and
    // refreshed by EncPostSetInformation on a successful rename, the only way
    // a file changes box membership without a new stream being created.
    //
    // Deliberately NOT the whole verdict: the context has FCB lifetime -
    // every process that opens the stream shares it and it survives close and
    // rename - so "may this operation see plaintext" is decided per operation
    // (EncPlaintextViewAllowed in Callbacks.c), not cached here. Caching the
    // whole verdict here was the first VM round's bug (2026-10-13): a
    // stream's location can change under old handles.
    //
    BOOLEAN  InBox;

    //
    // TRUE once the stream's cache has been flushed and purged for the
 // mmap design. v1 filled the cache with ciphertext through
    // its buffered data I/O; a section that interprets cache pages as
    // plaintext must not be created on top of them. The purge happens once,
    // on the first create (post-create, PASSIVE), and section creation is
    // refused until it has succeeded. Remove this once the cache always
    // starts as plaintext (a reboot or a running upgrade has no stale pages).
    //
    BOOLEAN  CachePurged;

    ULONG    BlockSize;
    ULONG    Algorithm;
    ULONG    HeaderSize;
    LONGLONG PlainSize;                        // authoritative plaintext length

    //
    // Last physical byte this context knows about: derived once from the
    // published header and advanced by every span written. Used only to tell a
    // legitimate read past end-of-file from a truncation underneath us - it
    // never decides whether the read-modify-write read happens (VM 2026-11-23:
    // skipping that read on an estimate wrote zeros over live ciphertext).
    //
    ULONGLONG PhysicalEndOfFile;

    UCHAR    FileNonce[ENC_FILE_NONCE_SIZE];   // per-file random value; carried
                                               // so header rewrites preserve the
                                               // field (data nonces are per block,
                                               // see Layout.h)
    UCHAR    KeyId[ENC_KEY_ID_SIZE];
    UCHAR    WrappedDek[ENC_WRAPPED_DEK_SIZE]; // unwrapped lazily, on first data access

    //
    // CNG key object derived from Dek when the key is first needed.
    //
    BCRYPT_KEY_HANDLE DekKey;

    //
    // The file objects of the ciphertext handles currently open for this
    // stream (EncOpenDataFile / EncCloseDataFile). The re-entry guards and the
    // section-acquire exemption compare against this - file-object identity,
    // not a FltMgr context. An FLT_FILE_CONTEXT marker was tried first and
    // proved unusable: the VM showed an *application's* file object coming
    // back marked without this driver ever having set anything on it, and the
 // whole read path then passed ciphertext through. Slots
    // are claimed and released with interlocked operations; NULL is empty.
    //
    PVOID    OpenDataFiles[ENC_MAX_OPEN_DATA_FILES];


    //
    // The volume's sector size, queried lazily by the non-cached span I/O
    // (Paging.c). Non-cached reads and writes must be sector-aligned and the
    // 4124-byte block stride is not, so every physical span is rounded
    // outward to this boundary. Zero means "not queried yet".
    //
    ULONG    BytesPerSector;

    //
    // Paging-I/O queue (Paging.c). Paging reads that fill a memory-mapped
    // view's cache pages are pended here and served by one system worker at
    // PASSIVE_LEVEL; the flag guarantees at most one worker per stream, which
    // also serializes the read-modify-write spans of paging writes. The spin
    // lock protects the list and the flag only - no I/O is ever issued while
    // it is held. Each queued item holds its own context reference, so the
    // cleanup callback cannot run while work is outstanding.
    //
    LIST_ENTRY PagingQueue;
    KSPIN_LOCK PagingQueueLock;
    BOOLEAN  PagingWorkerScheduled;

    // A queued user EOF shrink is in progress. Zero means inactive; otherwise
    // the value is the target plaintext EOF plus one (so EOF zero is valid).
    // Only whole discarded blocks may be served as zero without queueing.
    // PlainSize remains the committed header length. The worker clears this
    // after success, or after marking the shadow stale on any failure.
    // Access atomically: paging callbacks can race the PASSIVE_LEVEL worker.
    volatile LONG64 PagingTruncateLimit;

    //
    // The unwrapped data encryption key. Never persisted, never handed to user
    // mode, and wiped by EncCleanupContext before the context is freed. Kept
    // last on purpose: it is the field whose lifetime matters.
    //
    UCHAR    Dek[ENC_DEK_SIZE];

} ENC_STREAM_CONTEXT, *PENC_STREAM_CONTEXT;

PCUNICODE_STRING EncContextOriginalPath(_In_ PENC_STREAM_CONTEXT Context);
PCUNICODE_STRING EncContextShadowPath(_In_ PENC_STREAM_CONTEXT Context);
PCUNICODE_STRING EncContextPendingOriginalPath(_In_ PENC_STREAM_CONTEXT Context);
NTSTATUS EncContextPrepareRename(
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_ PCUNICODE_STRING NewOriginal,
    _In_ PCUNICODE_STRING NewShadow,
    _Inout_ PENC_PATH_REVISION *Batch,
    _Out_ PENC_PATH_REVISION *Revision);
VOID EncContextFinishRenames(_Inout_ PENC_PATH_REVISION *Batch, _In_ BOOLEAN Commit);

//
// Phase 3a: open stream-context registry. It lets the rename post-op find the
// still-open B contexts of a target that a temp file just replaced and remap
// them to the new O. Contexts are registered at allocation and removed at
// cleanup; enumeration is PASSIVE_LEVEL and takes a reference.
//
VOID
EncContextRegistryInitialize(
    VOID
    );

VOID
EncContextRegistryUninitialize(
    VOID
    );

NTSTATUS
EncContextRemapRenameOver(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING NewRoot,
    _In_ PCUNICODE_STRING NewRelative,
    _In_ ULONGLONG ReplacedFileId,
    _In_ ULONGLONG NewFileId
    );

//
// Context type registration, passed to FltRegisterFilter. Stream
// contexts can come from paged or non-paged pool; this one is non-paged
// because it holds a key and is touched from callbacks that may run at
// DISPATCH_LEVEL.
//
extern CONST FLT_CONTEXT_REGISTRATION EncContextRegistration[];

//
// Multi-image stage 2 helpers.
//
// EncBuildFileHeader builds the EDLP header image for Context with
// NewPlainSize. The Reserved area stays zero; the shadow stamp is added by
// View.c when a shadow header is written. The caller provides an
// ENC_HEADER_SIZE buffer.
//
VOID
EncBuildFileHeader(
    _In_ PENC_STREAM_CONTEXT Context,
    _In_ ULONG NewPlainSize,
    _Out_writes_bytes_(ENC_HEADER_SIZE) PENC_FILE_HEADER Header
    );

//
// Records the main-image (O) path a shadow context writes back to. Idempotent;
// replaces an existing value. A NULL/empty Path clears it. The context owns a
// copy of the buffer from non-paged pool.
//
// STATUS_SUCCESS, or STATUS_INSUFFICIENT_RESOURCES when the copy cannot be
// allocated.
//
NTSTATUS
EncContextSetOriginalPath(
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_opt_ PCUNICODE_STRING Path
    );

//
// Multi-B (multi-image stage 3): records the identity of this B image - the
// FileId / ImageId components of its shadow path and a copy of the path
// itself. Idempotent; replaces existing values; a NULL/empty Path clears the
// path (the ids are then 0). The context owns a non-paged copy of the buffer.
//
// STATUS_SUCCESS, or STATUS_INSUFFICIENT_RESOURCES when the copy cannot be
// allocated.
//
NTSTATUS
EncContextSetShadowIdentity(
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_ ULONGLONG FileId,
    _In_ ULONGLONG ImageId,
    _In_opt_ PCUNICODE_STRING Path
    );

//
// Allocates and fills a stream context from a parsed file header. The caller
// owns one reference on success and must either attach it (see below) or
// release it with FltReleaseContext.
//
NTSTATUS
EncAllocateStreamContext(
    _In_ PENC_FILE_HEADER Header,
    _In_ ENC_VIEW_KIND ViewKind,
    _Outptr_ PENC_STREAM_CONTEXT *Context
    );

//
// Allocates the phase-5 adoption context for a create that may have just
// (re)created an empty file inside a policy root. Unlike the above there is
// no header yet: the context starts with IsEncrypted = FALSE,
// AdoptPending = TRUE and InBox = TRUE, and no key material - the DEK is
// generated only when EncPreWrite actually mints the header, so a file that
// is created and never written leaves nothing key-like behind.
//
NTSTATUS
EncAllocateAdoptionContext(
    _In_ ENC_VIEW_KIND ViewKind,
    _In_ BOOLEAN InBox,
    _Outptr_ PENC_STREAM_CONTEXT *Context
    );

//
// Attaches the context to the stream of the file that was just opened, during
// post-create. Always consumes the caller's reference: on success the stream
// holds its own, otherwise the context is released here.
//
VOID
EncAttachStreamContext(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PENC_STREAM_CONTEXT Context
    );

//
// Makes sure the context has a usable DEK and key object, unwrapping and
// deriving them on first use - the unwrap is a round trip to the user-mode key
// service. Data paths must call this and fail closed on error - "no key" must
// never mean "hand out ciphertext", and "no service" must never mean
// "plaintext after all".
//
// Must be called at PASSIVE_LEVEL (BCrypt and the service call).
//
NTSTATUS
EncEnsureDekLoaded(
    _Inout_ PENC_STREAM_CONTEXT Context
    );

//
// Opens a short-lived handle on the file, for one ciphertext operation, with
// every share mode. The handle is deliberately NOT kept in the stream context:
// a handle held for the stream's lifetime kept the file's "another handle
// exists" condition true forever, and applications that open this file for
// writing with a narrow share mode (PowerShell's Set-Content and
// Add-Content, editors' saves) then failed their own open against it with
// STATUS_SHARING_VIOLATION. Per-operation handles shrink that window to the
// operation itself. The new file object is registered in the context's
// OpenDataFiles slots for as long as the handle is open.
//
// Fail closed on error: without a handle the I/O cannot be served.
//
// Must be called at PASSIVE_LEVEL.
//
//
// Takes the instance and the stream's own file object rather than the whole
// FLT_RELATED_OBJECTS: the paging worker runs after the pre-operation callback
// has returned, so it holds references to those two objects instead.
//
NTSTATUS
EncOpenDataFile(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT StreamFileObject,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _Out_ PFILE_OBJECT *FileObject,
    _Out_ HANDLE *Handle
    );

//
// Same, for the paging worker: IO_IGNORE_SHARE_ACCESS_CHECK on the first
// attempt. A paging worker must not let the create fail on a share conflict -
// the failure sends fileinfo down its post-failed-create path, whose NTFS
// cleanup waits for the paging resource this worker's own pended read holds
// (VM 2026-12-04 deadlock).
//
NTSTATUS
EncOpenDataFilePaging(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT StreamFileObject,
    _Inout_ PENC_STREAM_CONTEXT Context,
    _Out_ PFILE_OBJECT *FileObject,
    _Out_ HANDLE *Handle
    );

//
// Closes what EncOpenDataFile opened and clears its slot. Tolerates NULLs.
//
VOID
EncCloseDataFile(
    _Inout_ PENC_STREAM_CONTEXT Context,
    _In_ PFILE_OBJECT FileObject,
    _In_ HANDLE Handle
    );

#endif // _ENC_CONTEXT_H_
