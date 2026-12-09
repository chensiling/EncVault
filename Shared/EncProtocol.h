/*++

Module Name:

    EncProtocol.h

Abstract:

    The wire format of the \EncCtlPort messages between DrvEncVault.sys and
    EncService.exe (Doc 6.2, phase 4). Shared verbatim by both sides so the
    two cannot drift - the driver includes it after <fltKernel.h>, the service
    after <windows.h>; it deliberately includes nothing itself and uses only
    ULONG/UCHAR/WCHAR.

    Direction and ownership of each message:

      driver -> service   EncMsgUnwrapDek, EncMsgWrapDek
                          (FltSendMessage; the service answers with
                          FilterReplyMessage)
      service -> driver   EncMsgHandshake, EncMsgPolicy
                          (FilterSendMessage; the driver answers from
                          EncServiceMessageNotify)

    Reply framing, measured rather than assumed (2026-10-15, VM): MS Learn's
    FltSendMessage page shows the kernel declaring
    { FILTER_REPLY_HEADER; payload; } and finding the payload with
    offsetof(REPLY_STRUCT, Data). On the build this driver runs against that
    is NOT what arrives: the reply payload lands at offset 0 of the kernel's
    reply buffer and ReplyLength comes back as the payload's own length - the
    filter's FILTER_REPLY_HEADER never appears in the kernel buffer. (The
    probe that established it: a 40-byte ENC_UNWRAP_REPLY arrived as
    [Status][Size][Dek...] at offset 0, while reading offset 16 returned the
    DEK's own bytes - and because a DEK byte can look like a success
    severity, NT_SUCCESS accepted the garbage. Hence the rule below.)

    Every reply payload therefore carries its own ENC_REPLY_HEADER, and the
    driver accepts either framing by validating that header's Size against
    the payload it expects - a reply that fits neither is rejected. All
    payloads are multiples of 8 bytes with no alignment above 4, so neither
    framing can be confused by padding (x64 and ARM64).

    The KEK never crosses this port. The DEK does: the service unwraps a
    file's WrappedDek and hands the driver the 32 plaintext bytes, which the
    driver keeps only in the stream context and wipes with the context
    (Doc 3.1 - the MK and KEK stay in user mode).

Environment:

    Kernel mode and user mode (see include note above).

--*/

#ifndef _ENC_PROTOCOL_H_
#define _ENC_PROTOCOL_H_

//
// Communication port name. Created by the driver (kernel side, so it needs the
// leading backslash); EncService.exe connects with the same string.
//
#define ENC_PORT_NAME L"\\EncCtlPort"

//
// Bumped when a message layout changes. Both sides compare it during the
// handshake and refuse to run against a mismatched peer: a driver that cannot
// talk to its service must fail closed, not guess.
//
// 3 (2026-10-20): the policy message carries two lists - roots and trusted
// process images - and the policy reply reports both counts. A v2 .sys and a
// v3 service (or the reverse) refuse each other's handshake on purpose, so a
// stale binary cannot misinterpret the other's policy message: rebuild both
// DrvEncVault.sys and EncService.exe together.
//
// 4 (2026-10-27): B14 - the service can poll a driver-side denial/event ring
// (EncMsgEventPoll). A v3 binary and a v4 one refuse each other's handshake,
// so the event record layout can never be mistaken for the v3 policy layout.
//
// 5 (2026-10-27): B14 event stream identity - the handshake reply carries a
// driver-load StreamId so the service can persist its last event sequence
// across a service restart without confusing a new driver load's sequence 1
// for "nothing new". The poll reply reports LatestSequence for the same check.
//
// 6 (2026-10-28): B14 control plane - QueryFileState / ConvertFile /
// SetBoxState messages and their fixed-size path/state payloads. A v5 binary
// and a v6 one refuse each other's handshake, so a stale service cannot send
// an unknown control message to the driver.
//
// 7 (2026-10-29): B21 file operation policy - the policy message carries a
// third REG_MULTI_SZ-shaped list of file rules ("<NT path>|<mask>"). A v6
// binary cannot decode the v7 layout (it would treat the third list as part
// of the trusted list), so the handshake rejects a mixed pair.
//
// 8 (2026-11-01): B22-2c dashboard file-operation events. A separate ring
// and poll message carry operation/result/encryption/process/path snapshots,
// without changing the B14 denial record or the v7 policy layout. Mixed v7/v8
// binaries still refuse each other's handshake.
//
// 9 (2026-11-10): the service opens a second, send-only control connection so
// policy pushes and event/file-op polls never share the connection whose
// pending FilterGetMessage is serving driver->service key requests. Windows 10
// can invalidate that pending receive when a worker thread sends on the same
// client port; Windows 11 delivers a harmless zero message. The message
// layouts are unchanged; the connection context below tells the driver which
// client port is which. A v8 binary and a v9 one refuse each other's
// handshake.
//
// 10 (2026-11-11): B26 forced conversion. ENC_CONVERT_FILE_REQUEST's formerly
// reserved ULONG becomes Flags; bit 0 (FORCE) tells the driver to ignore the
// file's EDLP header and convert every current byte as plaintext. The message
// size is unchanged, but a v9 binary must not interpret bit 0 as "reserved
// must be zero", so v9/v10 refuse each other's handshake. Used by the sweep to
// repair a forged/invalid EDLP container.
//
// v12 (2026-11-16): B21 policy file rules removed (policy = roots + trusted only);
// v11 added the lease + FileId permission messages. v11 services and v12 drivers refuse
// each other, so rebuild both together.
//
// v13 (2026-11-19): draft/commit enforcement (Doc/06).
// ENC_FILE_STATE_REPLY's former Reserved field now carries the file's
// permission mask (or ENC_FILE_PERMISSION_NONE), so the service can tell a
// server-managed file from an uncommitted draft. v12 and v13 refuse each
// other's handshake, so rebuild both together.
//
// v15 (2026-12-02): sandbox janitor active-id query. The driver returns the
// distinct sandbox ids currently bound to live processes; the service excludes
// them from age/quota cleanup.
// v14 (2026-11-22): process write sandbox (Doc/10). The policy message gains a
// third list - one record per sandboxed application, "<NT image path>|sandbox|
// <NT overlay root>" - and the policy reply reports how many were applied. The
// overlay root travels in the record (not in a global field) so a policy is
// still one atomic message; every record must carry the same root, and the
// driver rejects an update whose records disagree. v13 and v14 refuse each
// other's handshake, so rebuild both together.
#define ENC_PROTOCOL_VERSION 15u

//
// Role passed as the FilterConnectCommunicationPort connection context. The
// key connection is the one the driver sends unwrap/wrap requests to and the
// one the service blocks on in FilterGetMessage; the control connection is
// only ever used for service->driver messages (policy, event poll, file-op
// poll, control commands).
//
#define ENC_CONNECT_ROLE_KEY     0u
#define ENC_CONNECT_ROLE_CONTROL 1u

typedef struct _ENC_CONNECT_CONTEXT {
    ULONG Role;
    ULONG Reserved;      // must be 0
} ENC_CONNECT_CONTEXT, *PENC_CONNECT_CONTEXT;

#define ENC_MSG_HANDSHAKE  1u   // service -> driver
#define ENC_MSG_POLICY     2u   // service -> driver
#define ENC_MSG_UNWRAP_DEK 3u   // driver -> service
#define ENC_MSG_WRAP_DEK   4u   // driver -> service
#define ENC_MSG_EVENT_POLL 5u   // service -> driver (B14)
#define ENC_MSG_QUERY_FILE_STATE 6u   // service -> driver (B14 control)
#define ENC_MSG_CONVERT_FILE     7u   // service -> driver (B14 control)
#define ENC_MSG_SET_BOX_STATE    8u   // service -> driver (B14 control)
#define ENC_MSG_FILE_OP_POLL     9u   // service -> driver (B22-2c)
#define ENC_MSG_SET_LEASE       10u   // service -> driver (v11 lease)
#define ENC_MSG_SET_FILE_PERMISSION 11u // service -> driver (v11 permissions)
#define ENC_MSG_INGEST_FILE     12u // service -> driver (v12 ingest)
#define ENC_MSG_DELETE_FILE     13u // service -> driver (v12 server delete)
#define ENC_MSG_QUERY_SANDBOXES 14u // service -> driver (v15 active sandbox ids)
#define ENC_MSG_INGEST_DIRECTORY 15u // service -> driver (v16 server directory)

//
// Key material sizes. These mirror EncFileHeader.h (kernel-only); Service.c
// carries C_ASSERTs pinning them together, so a change on one side fails the
// driver build instead of silently mis-framing a message.
//
#define ENC_PROTO_KEY_ID_BYTES      16u
#define ENC_PROTO_WRAPPED_DEK_BYTES 64u
#define ENC_PROTO_DEK_BYTES         32u

//
// WrappedDek layout, shared with the on-disk header and implemented by three
// independent code bases (the service, tools\make-encrypted-file.ps1, and the
// pre-phase-4 driver): AES-256-GCM under the KEK over the 32-byte DEK, with a
// fresh random 12-byte nonce per wrap.
//
//     [ 0..11] wrap nonce (random, never reused)
//     [12..43] DEK ciphertext
//     [44..59] GCM tag
//     [60..63] zero padding
//
#define ENC_WRAP_NONCE_OFFSET 0u
#define ENC_WRAP_NONCE_BYTES  12u
#define ENC_WRAP_CT_OFFSET    12u
#define ENC_WRAP_TAG_OFFSET   44u
#define ENC_WRAP_TAG_BYTES    16u

//
// How long the driver waits for the service to answer a key request before
// failing the I/O. Long enough for a busy service to get to the message, short
// enough that a wedged one surfaces as an error instead of a hung application.
//
#define ENC_SERVICE_TIMEOUT_MS 5000u

//
// Common header of every message. Size lets either side reject a peer that
// sent a structure it does not know; Type selects the handler.
//
typedef struct _ENC_MSG_HEADER {
    ULONG Type;
    ULONG Size;
} ENC_MSG_HEADER;

//
// Common header of every reply payload - see the framing note above. Status is
// the verdict (STATUS_SUCCESS or why the request was refused) and Size is the
// payload's own length, which is what makes a reply self-locating: a payload
// found at the wrong offset cannot claim the size the driver expects.
//
typedef struct _ENC_REPLY_HEADER {
    ULONG Status;
    ULONG Size;
} ENC_REPLY_HEADER, *PENC_REPLY_HEADER;

//
// Driver -> service: give me the DEK this WrappedDek holds.
//
typedef struct _ENC_UNWRAP_REQUEST {
    ENC_MSG_HEADER Header;                              // EncMsgUnwrapDek
    UCHAR KeyId[ENC_PROTO_KEY_ID_BYTES];                // which KEK wrapped it
    UCHAR WrappedDek[ENC_PROTO_WRAPPED_DEK_BYTES];
} ENC_UNWRAP_REQUEST;                                   // 88 bytes

typedef struct _ENC_UNWRAP_REPLY {
    ENC_REPLY_HEADER Header;                            // NTSTATUS verdict + payload size
    UCHAR Dek[ENC_PROTO_DEK_BYTES];                     // wiped by the driver after use
} ENC_UNWRAP_REPLY, *PENC_UNWRAP_REPLY;                                     // 40 bytes

//
// Driver -> service: wrap this fresh DEK (a file being adopted into the box).
// The service decides which KEK to use and returns its KeyId, which the driver
// stores in the file header.
//
typedef struct _ENC_WRAP_REQUEST {
    ENC_MSG_HEADER Header;                              // EncMsgWrapDek
    UCHAR Dek[ENC_PROTO_DEK_BYTES];
} ENC_WRAP_REQUEST;                                     // 40 bytes

typedef struct _ENC_WRAP_REPLY {
    ENC_REPLY_HEADER Header;
    UCHAR KeyId[ENC_PROTO_KEY_ID_BYTES];
    UCHAR WrappedDek[ENC_PROTO_WRAPPED_DEK_BYTES];
} ENC_WRAP_REPLY, *PENC_WRAP_REPLY;                                       // 88 bytes

//
// Service -> driver, first message after every connect (FilterSendMessage).
// The driver answers with its own version; a mismatch is a hard failure on
// both sides.
//
typedef struct _ENC_HANDSHAKE_REQUEST {
    ENC_MSG_HEADER Header;                              // EncMsgHandshake
    ULONG ProtocolVersion;
    ULONG Reserved;
} ENC_HANDSHAKE_REQUEST;                                // 16 bytes

typedef struct _ENC_HANDSHAKE_REPLY {
    ENC_REPLY_HEADER Header;
    ULONG ProtocolVersion;
    ULONG Reserved;                                    // must be zero
    ULONGLONG DriverStreamId;                           // changes on every driver load
} ENC_HANDSHAKE_REPLY, *PENC_HANDSHAKE_REPLY;                                  // 24 bytes

//
// Service -> driver: replace the policy (Doc 13, Doc 00 G2). The policy is
// position-bound AND process-controlled:
//
//     plaintext view  <=>  UserMode AND in a root AND caller trusted
//
// Three REG_MULTI_SZ-shaped buffers follow the header, roots first, trusted
// second, sandbox profiles third: UTF-16, each string NUL-terminated, each
// list terminated by an extra NUL, carrying NT device paths
// ("\Device\HarddiskVolumeN\..."). Roots are directories; the driver trims
// their trailing backslashes before prefix matching. Trusted entries are exact
// process image paths, compared with RtlEqualUnicodeString against the
// caller's image. The byte counts include the terminators; zero means an
// empty list. Empty roots means "policy off"; empty trusted means "nobody
// trusted" (an empty security list is never "everybody"). One reserved ULONG
// must be zero; the three lists start at offset 24 and stay 8-byte aligned.
// The whole message must stay within ENC_POLICY_MAX_BYTES.
//
// v14 sandbox profiles (Doc/10): each profile record is one string of the form
//
//     <NT image path>|sandbox|<NT overlay root>
//
// "<NT image path>" is the exact process image the profile applies to (the
// service also puts it on the trusted list: app= implies trusted). "<NT
// overlay root>" is the directory the process group's out-of-box writes are
// redirected into; every record must carry the same root (one sandbox area per
// machine in this phase) and the driver rejects an update whose records
// disagree, whose root lies inside a policy root, or whose root is missing.
// An entry with any other mode token fails the update: a mode this driver does
// not implement must not silently behave like "no sandbox". An empty list
// means no sandbox profile.
//


typedef struct _ENC_POLICY_REQUEST {
    ENC_MSG_HEADER Header;                              // EncMsgPolicy
    ULONG RootsBytes;
    ULONG TrustedBytes;
    ULONG ProfilesBytes;                                // v14 sandbox profiles
    ULONG Reserved;                                    // must be zero
    // WCHAR Roots[RootsBytes / 2];
    // WCHAR Trusted[TrustedBytes / 2];
    // WCHAR Profiles[ProfilesBytes / 2];
} ENC_POLICY_REQUEST;                                   // 24 bytes + lists

typedef struct _ENC_POLICY_REPLY {
    ENC_REPLY_HEADER Header;
    ULONG Roots;                                        // root entries applied
    ULONG Trusted;                                      // trusted entries applied
    ULONG Profiles;                                     // v14 sandbox entries applied
} ENC_POLICY_REPLY, *PENC_POLICY_REPLY;                                     // 20 bytes

//
// Bounds. The driver refuses a policy message larger than this (the service is
// trusted, but a bound keeps a malformed or hostile sender from making the
// kernel allocate arbitrarily); the user side must stay inside it too.
//
#define ENC_POLICY_MAX_BYTES (16u * 1024u)

//
// B14 (protocol v4 ring, v5 stream identity): driver-side event ring + poll.
//
// The driver records denial/state events in a fixed ring (no allocation, safe
// from the hot create/set-info paths). The service polls with AfterSequence and
// writes the returned records to %ProgramData%\EncVault\events.jsonl; the
// Agent/UI consumes that file in a later slice. Path is informational only and
// is truncated to ENC_EVENT_PATH_CHARS; no plaintext content ever crosses the
// port. A sequence gap (Lost > 0) means the ring wrapped before the service
// polled - the service must log that instead of pretending the stream is
// complete.
//
#define ENC_EVENT_PATH_CHARS  260u
#define ENC_EVENT_RING_SIZE   1024u
#define ENC_EVENT_POLL_MAX    32u

#define ENC_EVENT_NONE           0u
#define ENC_EVENT_OPEN_DENIED    1u
// 2 and 5 were ENC_EVENT_SECTION_DENIED / ENC_EVENT_CONVERT_NEEDED; no
// component ever produced them (retired 2026-11-21). Keep the numbers unused.
#define ENC_EVENT_SETINFO_DENIED 3u
#define ENC_EVENT_SERVICE_LOST   4u
#define ENC_EVENT_SHADOW_STALE   6u
#define ENC_EVENT_BOX_STATE      7u
#define ENC_EVENT_PERMISSION_DENIED 8u   // v11 per-file permission gate

typedef struct _ENC_EVENT_RECORD {
    ULONGLONG Sequence;                                 // 1-based, monotonic
    ULONGLONG Timestamp;                                // UTC, 100 ns since 1601
    ULONG Type;                                         // ENC_EVENT_*
    ULONG Status;                                       // NTSTATUS as ULONG
    ULONG PathLength;                                   // bytes, excluding NUL
    ULONG Reserved;
    WCHAR Path[ENC_EVENT_PATH_CHARS];                   // NUL-terminated
} ENC_EVENT_RECORD, *PENC_EVENT_RECORD;                                    // 552 bytes

//
// Service -> driver: return records with Sequence > AfterSequence. The reply is
// variable-size: EventCount records follow the fixed header. The driver caps
// the count at ENC_EVENT_POLL_MAX and at the caller's OutputBufferLength; the
// service must call again with the last returned Sequence until Count == 0.
//
typedef struct _ENC_EVENT_POLL_REQUEST {
    ENC_MSG_HEADER Header;                              // EncMsgEventPoll
    ULONGLONG AfterSequence;
} ENC_EVENT_POLL_REQUEST;                               // 16 bytes

typedef struct _ENC_EVENT_POLL_REPLY {
    ENC_REPLY_HEADER Header;
    ULONG EventCount;
    ULONG Lost;                                         // records overwritten before this poll
    ULONG OldestSequence;                               // oldest record still in the ring
    ULONG LatestSequence;                               // newest record the ring has
    ENC_EVENT_RECORD Events[1];                         // EventCount valid entries
} ENC_EVENT_POLL_REPLY, *PENC_EVENT_POLL_REPLY;

//
// B22-2c: box file-operation events (protocol v8). A second fixed ring, kept
// separate from the B14 denial ring so existing events.jsonl consumers do not
// see a changed record. Path/previous path are immutable event-time snapshots;
// no file content crosses the port. ImageName is the process image leaf only;
// the full process path is best-effort in user mode.
//
#define ENC_FILE_OP_PATH_CHARS  260u
#define ENC_FILE_OP_IMAGE_CHARS 64u
#define ENC_FILE_OP_RING_SIZE   256u
#define ENC_FILE_OP_POLL_MAX    32u

#define ENC_FILE_OP_READ   1u
#define ENC_FILE_OP_WRITE  2u
#define ENC_FILE_OP_RENAME 3u
#define ENC_FILE_OP_DELETE 4u
#define ENC_FILE_OP_MOVE_OUT 5u
#define ENC_FILE_OP_MOVE_IN 6u

#define ENC_FILE_OP_ALLOW 0u
#define ENC_FILE_OP_DENY  1u

#define ENC_FILE_OP_PLAINTEXT 0u
#define ENC_FILE_OP_ENCRYPTED 1u

typedef struct _ENC_FILE_OP_RECORD {
    ULONGLONG Sequence;
    ULONGLONG Timestamp;                                // UTC, 100 ns since 1601
    ULONG Operation;                                    // ENC_FILE_OP_*
    ULONG Result;                                       // ALLOW / DENY
    ULONG Encryption;                                   // PLAINTEXT / ENCRYPTED
    ULONG Status;                                       // NTSTATUS as ULONG
    ULONG ProcessId;
    ULONG Trusted;
    ULONG PathLength;                                   // bytes, excluding NUL
    ULONG PreviousPathLength;                           // bytes, excluding NUL
    WCHAR ImageName[ENC_FILE_OP_IMAGE_CHARS];
    WCHAR Path[ENC_FILE_OP_PATH_CHARS];
    WCHAR PreviousPath[ENC_FILE_OP_PATH_CHARS];
} ENC_FILE_OP_RECORD, *PENC_FILE_OP_RECORD;

typedef struct _ENC_FILE_OP_POLL_REQUEST {
    ENC_MSG_HEADER Header;                              // EncMsgFileOpPoll
    ULONGLONG AfterSequence;
} ENC_FILE_OP_POLL_REQUEST;                             // 16 bytes

typedef struct _ENC_FILE_OP_POLL_REPLY {
    ENC_REPLY_HEADER Header;
    ULONG EventCount;
    ULONG Lost;
    ULONG OldestSequence;
    ULONG LatestSequence;
    ENC_FILE_OP_RECORD Events[1];
} ENC_FILE_OP_POLL_REPLY, *PENC_FILE_OP_POLL_REPLY;

//
// B14 control plane (protocol v6). Three service -> driver commands:
//
//   QueryFileState  - ask the driver for one path's on-disk state and sizes;
//   ConvertFile     - convert one in-box plaintext file through the driver's
//                     own conversion path (no rename side effect);
//   SetBoxState     - lock/unlock the plaintext view without unloading the
//                     driver or clearing the policy.
//
// The path is a full NT device path (for example
// \Device\HarddiskVolume3\testbox\hello.enc), in WCHARs, NUL-terminated inside
// the fixed array. This is a control message, not a data channel: the path is
// metadata only and no file content crosses the port.
//
#define ENC_CONTROL_PATH_CHARS 520u

#define ENC_BOX_STATE_LOCKED 0u
#define ENC_BOX_STATE_ACTIVE 1u

//
// B26 (v10): ENC_MSG_CONVERT_FILE flags. FORCE means "the file's current bytes
// are not trusted; ignore any EDLP header and convert the whole file as
// plaintext". The sweep uses it only after its authentication check failed.
//
#define ENC_CONVERT_FILE_FLAG_FORCE 0x00000001u

#define ENC_FILE_STATE_MISSING   0u
#define ENC_FILE_STATE_PLAINTEXT 1u
#define ENC_FILE_STATE_ENCRYPTED 2u
#define ENC_FILE_STATE_CORRUPT   3u

typedef struct _ENC_FILE_STATE_REQUEST {
    ENC_MSG_HEADER Header;                              // EncMsgQueryFileState
    ULONG PathChars;                                    // excluding NUL
    ULONG Reserved;                                    // must be zero
    WCHAR Path[ENC_CONTROL_PATH_CHARS];
} ENC_FILE_STATE_REQUEST, *PENC_FILE_STATE_REQUEST;     // 1056 bytes

//
// v13: no permission entry = not a server-managed file. The caller must not
// trim the mask with ENC_PERM_ALL: 0xFFFFFFFF is the "no entry" sentinel.
//
#define ENC_FILE_PERMISSION_NONE 0xFFFFFFFFu

typedef struct _ENC_FILE_STATE_REPLY {
    ENC_REPLY_HEADER Header;
    ULONG State;                                        // ENC_FILE_STATE_*
    ULONG InBox;                                        // 1 = inside a policy root
    ULONG BoxState;                                     // ENC_BOX_STATE_*
    ULONG PermissionMask;                               // ENC_PERM_* or
                                                        // ENC_FILE_PERMISSION_NONE
    ULONG PhysicalSize;
    ULONG PlainSize;                                    // 0 unless encrypted
} ENC_FILE_STATE_REPLY, *PENC_FILE_STATE_REPLY;         // 32 bytes

typedef struct _ENC_CONVERT_FILE_REQUEST {
    ENC_MSG_HEADER Header;                              // EncMsgConvertFile
    ULONG PathChars;
    ULONG Flags;                                        // ENC_CONVERT_FILE_FLAG_*
    WCHAR Path[ENC_CONTROL_PATH_CHARS];
} ENC_CONVERT_FILE_REQUEST, *PENC_CONVERT_FILE_REQUEST; // 1056 bytes

typedef struct _ENC_CONVERT_FILE_REPLY {
    ENC_REPLY_HEADER Header;                            // NTSTATUS verdict
    ULONG Reserved[2];                                  // keep the reply at
                                                        // least 16 bytes: the
                                                        // driver's message
                                                        // entrypoint requires a
                                                        // full ENC_POLICY_REPLY
                                                        // sized output buffer
} ENC_CONVERT_FILE_REPLY, *PENC_CONVERT_FILE_REPLY;     // 16 bytes

typedef struct _ENC_SET_BOX_STATE_REQUEST {
    ENC_MSG_HEADER Header;                              // EncMsgSetBoxState
    ULONG State;                                        // ENC_BOX_STATE_*
    ULONG Reserved;                                    // must be zero
} ENC_SET_BOX_STATE_REQUEST, *PENC_SET_BOX_STATE_REQUEST; // 16 bytes

typedef struct _ENC_SET_BOX_STATE_REPLY {
    ENC_REPLY_HEADER Header;
    ULONG State;                                        // state now in effect
    ULONG Reserved;
} ENC_SET_BOX_STATE_REPLY, *PENC_SET_BOX_STATE_REPLY; // 16 bytes

//
// v15: active sandbox ids for the janitor. The driver fills the distinct ids
// currently bound to live processes; the service must not age/quota-delete
// those groups. The fixed bound keeps the message well below the port limit.
//
#define ENC_SANDBOX_ACTIVE_MAX 64u

typedef struct _ENC_QUERY_SANDBOXES_REQUEST {
    ENC_MSG_HEADER Header;                              // EncMsgQuerySandboxes
} ENC_QUERY_SANDBOXES_REQUEST, *PENC_QUERY_SANDBOXES_REQUEST;

typedef struct _ENC_QUERY_SANDBOXES_REPLY {
    ENC_REPLY_HEADER Header;
    ULONG Count;
    ULONG Reserved;
    ULONGLONG Ids[ENC_SANDBOX_ACTIVE_MAX];
} ENC_QUERY_SANDBOXES_REPLY, *PENC_QUERY_SANDBOXES_REPLY;

//
// v11: the lease the service got from the (simulated or real) server. The first
// SET_LEASE switches the driver into lease mode; from then on the box is
// considered LOCKED once the last validSeconds have elapsed, even if
// g_EncBoxState still says ACTIVE. Expiry is evaluated lazily on every box
// access (no timer), so a service crash or a server outage locks the box
// without any extra thread.
//
typedef struct _ENC_SET_LEASE_REQUEST {
    ENC_MSG_HEADER Header;                              // EncMsgSetLease
    ULONG ValidSeconds;                                 // 1..86400
    ULONG Reserved;                                    // must be zero
} ENC_SET_LEASE_REQUEST, *PENC_SET_LEASE_REQUEST;       // 16 bytes

typedef struct _ENC_SET_LEASE_REPLY {
    ENC_REPLY_HEADER Header;
    ULONG State;                                        // ENC_BOX_STATE_* in effect
    ULONG Reserved;                                    // must be zero
} ENC_SET_LEASE_REPLY, *PENC_SET_LEASE_REPLY;           // 16 bytes

//
// v11 permissions: the server-issued allowed mask for one file. Path is a full
// NT device path (same shape as the other control messages); the driver resolves
// it to the NTFS file id and enforces the mask on data read/write, delete and
// rename. A file without an entry keeps the pre-permission behavior, which makes
// the feature opt-in until ingest registers delivered files.
//
#define ENC_PERM_READ   0x0001u
#define ENC_PERM_WRITE  0x0002u
#define ENC_PERM_DELETE 0x0004u
#define ENC_PERM_RENAME 0x0008u
#define ENC_PERM_ALL    0x000Fu

typedef struct _ENC_SET_FILE_PERMISSION_REQUEST {
    ENC_MSG_HEADER Header;                              // EncMsgSetFilePermission
    ULONG PathChars;                                    // excluding NUL
    ULONG Mask;                                         // ENC_PERM_*
    WCHAR Path[ENC_CONTROL_PATH_CHARS];
} ENC_SET_FILE_PERMISSION_REQUEST, *PENC_SET_FILE_PERMISSION_REQUEST; // 1056 bytes

typedef struct _ENC_SET_FILE_PERMISSION_REPLY {
    ENC_REPLY_HEADER Header;
    ULONG Mask;                                         // mask now in effect
    ULONG Reserved;
} ENC_SET_FILE_PERMISSION_REPLY, *PENC_SET_FILE_PERMISSION_REPLY;     // 16 bytes

//
// v12 ingest: copy an already-encrypted EDLP file from a staging path outside
// the box into its final in-box path without re-encrypting it, then publish the
// server permission mask. Both paths are full NT device paths. The target must
// not already exist (replace/rollback is a later slice).
//
//
// Ingest flags (the former Reserved field). Bit 0 replaces an existing target
// atomically: the staging EDLP is renamed over it, so readers either see the old
// complete file or the new complete file, never a partial one.
//
#define ENC_INGEST_FLAG_REPLACE 0x1u

typedef struct _ENC_INGEST_FILE_REQUEST {
    ENC_MSG_HEADER Header;                              // EncMsgIngestFile
    ULONG StagingChars;
    ULONG TargetChars;
    ULONG Mask;                                         // ENC_PERM_*
    ULONG Flags;                                        // ENC_INGEST_FLAG_*
    WCHAR Staging[ENC_CONTROL_PATH_CHARS];
    WCHAR Target[ENC_CONTROL_PATH_CHARS];
} ENC_INGEST_FILE_REQUEST, *PENC_INGEST_FILE_REQUEST;   // 8+16+2080 = 2104

//
// v12 server delete: remove one in-box file at the server's request. The path is
// a full NT device path. The driver removes the path's permission entry first,
// then deletes the file; a missing file is success (idempotent retry).
//
typedef struct _ENC_DELETE_FILE_REQUEST {
    ENC_MSG_HEADER Header;                              // EncMsgDeleteFile
    ULONG PathChars;                                    // excluding NUL
    ULONG Reserved;                                     // must be zero
    WCHAR Path[ENC_CONTROL_PATH_CHARS];
} ENC_DELETE_FILE_REQUEST, *PENC_DELETE_FILE_REQUEST;   // 8+8+1040 = 1056

typedef struct _ENC_DELETE_FILE_REPLY {
    ENC_REPLY_HEADER Header;
    ULONG Reserved[2];
} ENC_DELETE_FILE_REPLY, *PENC_DELETE_FILE_REPLY;       // 16 bytes

typedef struct _ENC_INGEST_FILE_REPLY {
    ENC_REPLY_HEADER Header;
    ULONGLONG FileId;                                   // new target's NTFS id
    ULONG PhysicalSize;
    ULONG Reserved;
} ENC_INGEST_FILE_REPLY, *PENC_INGEST_FILE_REPLY;       // 24 bytes

//
// v16 server directory: create one directory below the box and publish its
// permission mask. Parent directories must already exist; the server sends
// them in order. This is the management-side counterpart of INGEST_FILE.
//

typedef struct _ENC_INGEST_DIRECTORY_REQUEST {
    ENC_MSG_HEADER Header;                              // EncMsgIngestDirectory
    ULONG PathChars;                                    // excluding NUL
    ULONG Mask;                                         // ENC_PERM_*
    WCHAR Path[ENC_CONTROL_PATH_CHARS];
} ENC_INGEST_DIRECTORY_REQUEST, *PENC_INGEST_DIRECTORY_REQUEST;

typedef struct _ENC_INGEST_DIRECTORY_REPLY {
    ENC_REPLY_HEADER Header;
    ULONGLONG FileId;
    ULONG Mask;
    ULONG Reserved;
} ENC_INGEST_DIRECTORY_REPLY, *PENC_INGEST_DIRECTORY_REPLY;

#endif // _ENC_PROTOCOL_H_

