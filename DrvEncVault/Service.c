/*++

Module Name:

    Service.c

Abstract:

    See Service.h: the communication port to EncService.exe and the DEK
 wrap/unwrap requests that go through it.

Environment:

    Kernel mode (file system minifilter)

--*/

#include "Driver.h"
#include "FilePermissions.h"
#include "Ingest.h"
#include "Sandbox.h"

//
// The wire sizes and the on-disk ones have to agree or every request is
// mis-framed; the shared header cannot see EncFileHeader.h, so pin them here.
//
C_ASSERT(ENC_PROTO_DEK_BYTES == ENC_DEK_SIZE);
C_ASSERT(ENC_PROTO_KEY_ID_BYTES == ENC_KEY_ID_SIZE);
C_ASSERT(ENC_PROTO_WRAPPED_DEK_BYTES == ENC_WRAPPED_DEK_SIZE);

//
// The policy message and reply are fixed-size, and both ends place the list
// payloads right after sizeof(ENC_POLICY_REQUEST). Pin the layout here so a
// future edit to the shared header fails this build instead of silently
// mis-framing what EncService.exe sends.
//
C_ASSERT(sizeof(ENC_POLICY_REQUEST) == 24);
C_ASSERT(FIELD_OFFSET(ENC_POLICY_REQUEST, Reserved) == 20);
C_ASSERT(sizeof(ENC_POLICY_REPLY) == 20);

//
// The message entrypoint's floor for every reply buffer. It stays at the
// pre-v14 policy reply size (16) so the control messages whose replies are
// exactly that size keep working; the policy case checks for its own, larger
// reply itself.
//
#define ENC_MSG_MIN_REPLY_BYTES 16u

//
// B14 event wire layout: pinned here so a change to the shared header fails
// this build instead of silently changing what the service decodes.
//
C_ASSERT(sizeof(ENC_EVENT_RECORD) == 552);
C_ASSERT(FIELD_OFFSET(ENC_EVENT_POLL_REPLY, Events) == 24);
C_ASSERT(sizeof(ENC_EVENT_POLL_REQUEST) == 16);
C_ASSERT(sizeof(ENC_FILE_OP_RECORD) == 1216);
C_ASSERT(FIELD_OFFSET(ENC_FILE_OP_POLL_REPLY, Events) == 24);
C_ASSERT(sizeof(ENC_FILE_OP_POLL_REQUEST) == 16);
C_ASSERT(sizeof(ENC_HANDSHAKE_REPLY) == 24);

//
// The protocol's fixed-size structures are all 4-byte aligned, so building
// the reply buffer as { FILTER_REPLY_HEADER; payload; } puts the payload
// exactly at sizeof(FILTER_REPLY_HEADER) with no padding in between - which is
// what both ends of the port assume (EncProtocol.h).
//
typedef struct _ENC_UNWRAP_REPLY_BUFFER {
    FILTER_REPLY_HEADER Header;
    ENC_UNWRAP_REPLY Reply;
} ENC_UNWRAP_REPLY_BUFFER;

typedef struct _ENC_WRAP_REPLY_BUFFER {
    FILTER_REPLY_HEADER Header;
    ENC_WRAP_REPLY Reply;
} ENC_WRAP_REPLY_BUFFER;

C_ASSERT(FIELD_OFFSET(ENC_UNWRAP_REPLY_BUFFER, Reply) == sizeof(FILTER_REPLY_HEADER));
C_ASSERT(FIELD_OFFSET(ENC_WRAP_REPLY_BUFFER, Reply) == sizeof(FILTER_REPLY_HEADER));

//
// Server port (listening), created once in DriverEntry.
//
static PFLT_PORT g_EncServiceServerPort = NULL;

//
// Client port of the connected service, NULL when none is. Never touched
// outside g_EncServiceLock; the lock is also held across every FltSendMessage
// so that a disconnect cannot pull the port out from under a send.
//
static PFLT_PORT g_EncServiceClientPort = NULL;

//
// Protocol v9: a second, send-only control connection. Policy pushes,
// event/file-op polls and control commands use it, so they never share the
// client port whose pending FilterGetMessage serves driver->service key
// requests. On Windows 10 a send on that same port can invalidate the pending
// receive (the acceptance races at 21:04/21:17); a separate client port makes
// the control traffic independent of the receive. Protected by the same
// g_EncServiceLock.
//
static PFLT_PORT g_EncServiceControlPort = NULL;

//
// B26/v10: exact-path raw-A window for the forced conversion. The control
// message handler arms this before EncConvertFileByPath and clears it after;
// only kernel-mode opens of that exact path are served raw, so ordinary
// management writes still take the normal (encrypted) path.
//
static volatile LONG g_EncForceConvertActive = 0;
static WCHAR g_EncForceConvertPath[ENC_CONTROL_PATH_CHARS];
static USHORT g_EncForceConvertPathChars = 0;

//
// Serializes the client port's lifetime.
//
static ERESOURCE g_EncServiceLock;
static BOOLEAN g_EncServiceLockReady = FALSE;

//
// Set by a successful handshake, cleared by every connect and disconnect.
// Deliberately a LONG rather than a BOOLEAN under the lock: the message-notify
// callback must not take g_EncServiceLock (see EncServiceMessageNotify).
//
static LONG g_EncServiceHandshaken = 0;

//
// B14: denial/state events. Written from create/set-info cheap paths (no
// allocation, spin-locked record copy) and drained by EncMsgEventPoll from the
// service. The ring is intentionally small: a service that cannot keep up
// loses records and reports Lost rather than growing the kernel allocation.
//
static KSPIN_LOCK g_EncEventLock;
static LONG g_EncEventSequence = 0;
static ENC_EVENT_RECORD g_EncEventRing[ENC_EVENT_RING_SIZE];
//
// B22-2c file-operation ring. Kept separate from the B14 denial ring; the
// service writes it to file-ops.jsonl instead of events.jsonl.
//
static KSPIN_LOCK g_EncFileOpLock;
static LONG g_EncFileOpSequence = 0;
static ENC_FILE_OP_RECORD g_EncFileOpRing[ENC_FILE_OP_RING_SIZE];

//
// Identifies this driver load. The service persists its last event sequence;
// a new load starts its sequence at 1, so the service must be able to tell
// "same driver, resume" from "new driver, reset and replay" (protocol v5).
//
static ULONGLONG g_EncEventStreamId = 0;

//
// B14 control plane: ACTIVE by default, LOCKED suppresses the plaintext view.
// A driver load always starts ACTIVE so a reboot cannot leave a stale lock.
//
static volatile LONG g_EncBoxState = ENC_BOX_STATE_ACTIVE;

//
// v11 server lease. g_EncLeaseRequired stays 0 until the service reports the
// first lease; the pre-lease behaviour (old tests, no SimServer) is unchanged.
// After that, an expired deadline makes EncServiceBoxIsActive() return FALSE
// even though g_EncBoxState was last set ACTIVE. Every field is read/written
// lock-free: this is consulted from paging workers at DISPATCH_LEVEL.
//
static volatile LONG g_EncLeaseRequired = 0;
static volatile LONG64 g_EncLeaseDeadline = 0;

//
// Prototypes
//

static NTSTATUS
EncServiceConnect(
    _In_ PFLT_PORT ClientPort,
    _In_opt_ PVOID ServerPortCookie,
    _In_reads_bytes_opt_(SizeOfContext) PVOID ConnectionContext,
    _In_ ULONG SizeOfContext,
    _Outptr_result_maybenull_ PVOID *ConnectionPortCookie
    );

static VOID
EncServiceDisconnect(
    _In_opt_ PVOID ConnectionCookie
    );

static NTSTATUS
EncServiceMessageNotify(
    _In_opt_ PVOID PortCookie,
    _In_reads_bytes_opt_(InputBufferLength) PVOID InputBuffer,
    _In_ ULONG InputBufferLength,
    _Out_writes_bytes_to_opt_(OutputBufferLength, *ReturnOutputBufferLength) PVOID OutputBuffer,
    _In_ ULONG OutputBufferLength,
    _Out_ PULONG ReturnOutputBufferLength
    );

//
// B14 control plane: resolve the filter's instance on the volume named by an
// NT path. The earlier version cached FltObjects->Instance from
// EncInstanceSetup, but that pointer is not a stable FLT_INSTANCE across the
// setup callback's lifetime (the first control query dereferenced a stale
// object and bugchecked 0x3B inside FltCreateFileEx2). Resolve per request and
// dereference the volume/instance references before returning.
//
static NTSTATUS
EncServiceInstanceFromPath(
    _In_ PCUNICODE_STRING FullPath,
    _Out_ PFLT_INSTANCE *Instance
    )
{
    NTSTATUS status;
    UNICODE_STRING volumeName;
    PFLT_VOLUME volume = NULL;
    USHORT slashes = 0;
    USHORT i;

    *Instance = NULL;

    if (FullPath == NULL || FullPath->Buffer == NULL ||
        FullPath->Length < 3 * sizeof(WCHAR)) {
        return STATUS_INVALID_PARAMETER;
    }

    //
    // A full NT path looks like \Device\HarddiskVolume3\...; the volume name
    // is everything before the third backslash.
    //
    for (i = 0; i < FullPath->Length / sizeof(WCHAR); i++) {
        if (FullPath->Buffer[i] == L'\\') {
            slashes++;
            if (slashes == 3) {
                break;
            }
        }
    }

    if (slashes < 2) {
        return STATUS_INVALID_PARAMETER;
    }

    volumeName.Buffer = FullPath->Buffer;
    volumeName.Length = (USHORT)(i * sizeof(WCHAR));
    volumeName.MaximumLength = volumeName.Length;

    status = FltGetVolumeFromName(g_EncFilter, &volumeName, &volume);

    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = FltGetVolumeInstanceFromName(g_EncFilter,
                                          volume,
                                          NULL,
                                          Instance);

    FltObjectDereference(volume);

    return status;
}

static NTSTATUS
EncServiceSend(
    _In_reads_bytes_(RequestLength) PVOID Request,
    _In_ ULONG RequestLength,
    _Out_writes_bytes_(*ReplyLength) PVOID Reply,
    _Inout_ PULONG ReplyLength
    );

NTSTATUS
EncServiceInitialize(
    VOID
    )
/*++

Routine Description:

    Creates the server port. See Service.h for why a failure is fatal and what
    the security descriptor and connection limit are for.

    On failure the routine releases anything it had already created, so the
    caller has no partial state to undo.

--*/
{
    NTSTATUS status;
    OBJECT_ATTRIBUTES objectAttributes;
    UNICODE_STRING portName = RTL_CONSTANT_STRING(ENC_PORT_NAME);
    PSECURITY_DESCRIPTOR securityDescriptor = NULL;

    status = ExInitializeResourceLite(&g_EncServiceLock);

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("ExInitializeResourceLite", status);
        return status;
    }

    g_EncServiceLockReady = TRUE;

    //
    // The event ring is only written after DriverEntry reaches the create/
    // set-info callbacks, which is after this initialization.
    //
    KeInitializeSpinLock(&g_EncEventLock);
    KeInitializeSpinLock(&g_EncFileOpLock);

    {
        LARGE_INTEGER now;

        KeQuerySystemTime(&now);
        g_EncEventStreamId = (ULONGLONG)now.QuadPart;
    }

    //
    // A default filter-port descriptor grants access to administrators and
    // SYSTEM only. Without it any local process could connect and hand the
 // driver keys of its choosing.
    //
    status = FltBuildDefaultSecurityDescriptor(&securityDescriptor,
                                               FLT_PORT_ALL_ACCESS);

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("FltBuildDefaultSecurityDescriptor", status);
        EncServiceDeleteLock();
        return status;
    }

    InitializeObjectAttributes(&objectAttributes,
                               &portName,
                               OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
                               NULL,
                               securityDescriptor);

    status = FltCreateCommunicationPort(g_EncFilter,
                                        &g_EncServiceServerPort,
                                        &objectAttributes,
                                        NULL,
                                        EncServiceConnect,
                                        EncServiceDisconnect,
                                        EncServiceMessageNotify,
                                        2);              // key + control (v9)

    FltFreeSecurityDescriptor(securityDescriptor);

    if (!NT_SUCCESS(status)) {
        //
        // STATUS_OBJECT_NAME_COLLISION here would mean another filter already
        // owns this port name - a configuration error worth seeing clearly.
        //
        ENC_TRACE_ERROR("FltCreateCommunicationPort", status);
        EncServiceDeleteLock();
        return status;
    }

    ENC_DBG("service: port \\EncCtlPort created, key requests fail closed until a service connects\n");

    return STATUS_SUCCESS;
}

VOID
EncServiceShutdown(
    VOID
    )
{
    if (g_EncServiceServerPort != NULL) {
        //
        // Stops new connections. The existing one (if any) is torn down by the
        // filter manager as part of the unload, which runs the disconnect
        // callback; nothing here blocks on a send in flight.
        //
        FltCloseCommunicationPort(g_EncServiceServerPort);
        g_EncServiceServerPort = NULL;
    }
}

VOID
EncServiceDeleteLock(
    VOID
    )
/*++

Routine Description:

    Unlinks the send lock from the kernel's global resource list. Called from
    the unload callback *after* FltUnregisterFilter, when no callback can still
    hold it.

    This is not optional housekeeping: ExInitializeResourceLite puts the
    resource on ExpSystemResourcesList, and the list keeps pointing at the
    driver's image after the image is gone. The next component that deletes any
    resource then walks into that dangling entry and bugchecks 0x139
    (CORRUPT_LIST_ENTRY) - observed in the VM on 2026-10-15, where the crash
    landed on an unrelated lazy-write thread inside Cc with no DrvEncVault
    frame on the stack, and the only trace of us was this lock's address in a
    register.

--*/
{
    if (g_EncServiceLockReady) {
        ExDeleteResourceLite(&g_EncServiceLock);
        g_EncServiceLockReady = FALSE;
    }
}

static NTSTATUS
EncServiceConnect(
    _In_ PFLT_PORT ClientPort,
    _In_opt_ PVOID ServerPortCookie,
    _In_reads_bytes_opt_(SizeOfContext) PVOID ConnectionContext,
    _In_ ULONG SizeOfContext,
    _Outptr_result_maybenull_ PVOID *ConnectionPortCookie
    )
/*++

Routine Description:

    A user-mode process passed the port's security descriptor. The descriptor
    is the gate (administrators/SYSTEM); this callback records who connected
    and stores the client port the sends go through.

--*/
{
    PUNICODE_STRING imagePath = NULL;
    ULONG role = ENC_CONNECT_ROLE_KEY;

    UNREFERENCED_PARAMETER(ServerPortCookie);

    *ConnectionPortCookie = NULL;

    //
    // Protocol v9+: every connection names its role. A missing/short context,
    // an unknown role or a non-zero reserved field is refused. The old silent
    // default to the key role is gone: a caller that forgot the context must
    // not be able to look like a key connection.
    //
    if (ConnectionContext == NULL ||
        SizeOfContext < sizeof(ENC_CONNECT_CONTEXT)) {

        ENC_TRACE_ERROR("service:connect-context", STATUS_INVALID_PARAMETER);
        return STATUS_INVALID_PARAMETER;
    }

    {
        const ENC_CONNECT_CONTEXT *connectContext =
            (const ENC_CONNECT_CONTEXT *)ConnectionContext;

        if (connectContext->Reserved != 0 ||
            (connectContext->Role != ENC_CONNECT_ROLE_KEY &&
             connectContext->Role != ENC_CONNECT_ROLE_CONTROL)) {

            ENC_TRACE_ERROR("service:connect-role", STATUS_INVALID_PARAMETER);
            return STATUS_INVALID_PARAMETER;
        }

        role = connectContext->Role;
    }

    if (NT_SUCCESS(SeLocateProcessImageName(PsGetCurrentProcess(), &imagePath)) &&
        imagePath != NULL) {

        ENC_DBG("service: connect from pid %u role=%u (%wZ)\n",
                (ULONG)(ULONG_PTR)PsGetCurrentProcessId(),
                role,
                imagePath);
        ExFreePool(imagePath);

    } else {
        ENC_DBG("service: connect from pid %u role=%u (image path unavailable)\n",
                (ULONG)(ULONG_PTR)PsGetCurrentProcessId(),
                role);
    }

    ExAcquireResourceExclusiveLite(&g_EncServiceLock, TRUE);

    if (role == ENC_CONNECT_ROLE_CONTROL) {

        if (g_EncServiceControlPort != NULL) {
            ExReleaseResourceLite(&g_EncServiceLock);

            ENC_TRACE_WARNING("EncServiceConnect:control-busy", STATUS_DEVICE_BUSY);
            return STATUS_DEVICE_BUSY;
        }

        g_EncServiceControlPort = ClientPort;
        *ConnectionPortCookie = ClientPort;

        ExReleaseResourceLite(&g_EncServiceLock);

        return STATUS_SUCCESS;
    }

    if (g_EncServiceClientPort != NULL) {
        //
        // MaxConnections is 2 (key + control), but only one key connection is
        // allowed; keeping the check costs nothing and the failure is loud if
        // a future change raises the limit.
        //
        ExReleaseResourceLite(&g_EncServiceLock);

        ENC_TRACE_WARNING("EncServiceConnect:busy", STATUS_DEVICE_BUSY);
        return STATUS_DEVICE_BUSY;
    }

    g_EncServiceClientPort = ClientPort;
    *ConnectionPortCookie = ClientPort;
    InterlockedExchange(&g_EncServiceHandshaken, 0);

    ExReleaseResourceLite(&g_EncServiceLock);

    return STATUS_SUCCESS;
}

static VOID
EncServiceDisconnect(
    _In_opt_ PVOID ConnectionCookie
    )
/*++

Routine Description:

    The service closed its handle (or the filter is unloading). Closes the
    client port - the documented place for it - and marks the driver
    service-less.

    Already-loaded DEKs stay in their stream contexts, but they are no longer
    *usable*: EncServiceIsAvailable() goes FALSE here, and every data path
    that needs a DEK checks it before touching the key (EncEnsureDekLoaded),
    so an open file stops serving plaintext the moment the service goes away.
    The key bytes remain in the context (they cannot be wiped under a
    concurrent I/O safely) and become usable again when a handshake brings a
    service back.

--*/
{
    PFLT_PORT closedPort = (PFLT_PORT)ConnectionCookie;

    ExAcquireResourceExclusiveLite(&g_EncServiceLock, TRUE);

    //
    // Protocol v9: the cookie is the client port of THIS connection, not a
    // role tag, so a disconnect that arrives after a newer connection was
    // established is ignored instead of closing the new port.
    //
    if (closedPort != NULL && closedPort == g_EncServiceControlPort) {

        FltCloseClientPort(g_EncFilter, &g_EncServiceControlPort);
        g_EncServiceControlPort = NULL;

        ExReleaseResourceLite(&g_EncServiceLock);

        ENC_DBG("service: control connection closed\n");
        return;
    }

    if (closedPort != NULL && closedPort != g_EncServiceClientPort) {
        //
        // A stale key or control disconnect from an earlier connection. Do not
        // touch the current key port or the handshake.
        //
        ExReleaseResourceLite(&g_EncServiceLock);

        ENC_DBG("service: stale connection disconnect ignored\n");
        return;
    }

    InterlockedExchange(&g_EncServiceHandshaken, 0);

    //
    // v11: losing the service must also void a lease that was granted through
    // it. Otherwise a lease with a long TTL would keep the box unlocked for as
    // long as the deadline allows even though nothing can renew it.
    //
    if (InterlockedCompareExchange(&g_EncLeaseRequired, 1, 1) != 0) {
        InterlockedExchange64((volatile LONG64 *)&g_EncLeaseDeadline, 0);
    }

    if (g_EncServiceClientPort != NULL) {
        FltCloseClientPort(g_EncFilter, &g_EncServiceClientPort);
        g_EncServiceClientPort = NULL;
    }

    ExReleaseResourceLite(&g_EncServiceLock);

    //
    // B14: the next service connection should learn that the previous one
    // disappeared; the event ring outlives the port, so poll it after
    // reconnect. No path is attached.
    //
    EncServiceRecordEvent(ENC_EVENT_SERVICE_LOST,
                          STATUS_DEVICE_NOT_READY,
                          NULL);

    ENC_DBG("service: disconnected, key requests now fail closed\n");
}

//
// B26/v10: arm/clear the exact-path raw-A window used by the forced
// conversion. The path comes from the control message and is copied so the
// stack request can go away before the conversion opens its own handles.
//
static
VOID
EncServiceForceConvertBegin(
    _In_ PCUNICODE_STRING Path
    )
{
    if (Path == NULL ||
        Path->Buffer == NULL ||
        Path->Length == 0 ||
        Path->Length >= sizeof(g_EncForceConvertPath) ||
        (Path->Length % sizeof(WCHAR)) != 0) {

        return;
    }

    RtlCopyMemory(g_EncForceConvertPath, Path->Buffer, Path->Length);
    g_EncForceConvertPath[Path->Length / sizeof(WCHAR)] = L'\0';
    g_EncForceConvertPathChars = Path->Length;
    KeMemoryBarrier();
    InterlockedExchange(&g_EncForceConvertActive, 1);
}

static
VOID
EncServiceForceConvertEnd(
    VOID
    )
{
    InterlockedExchange(&g_EncForceConvertActive, 0);
    KeMemoryBarrier();
    g_EncForceConvertPathChars = 0;
}

BOOLEAN
EncServiceForceConvertArmed(
    VOID
    )
{
    return InterlockedCompareExchange(&g_EncForceConvertActive, 1, 1) != 0;
}

BOOLEAN
EncServiceIsForceConvertOpen(
    _In_ PCUNICODE_STRING Path
    )
/*++

Routine Description:

    Whether this create is one of the forced conversion's own opens for the
    armed path. The caller must be the management image (EncService/Agent);
    this is stronger than a RequestorMode check because FltCreateFileEx2's
    requestor mode depends on the issuing thread, while the management image
    is the process that owns the conversion.

--*/
{
    UNICODE_STRING forced;

    if (Path == NULL ||
        Path->Buffer == NULL ||
        g_EncForceConvertPathChars == 0) {

        return FALSE;
    }

    if (InterlockedCompareExchange(&g_EncForceConvertActive, 1, 1) == 0) {
        return FALSE;
    }

    //
    // Only the management image (a trusted EncService.exe/Agent process) may
    // use the window. A user process that happens to open the same path while
    // the conversion is armed never matches. The System process is allowed as
    // a fallback for a filter-manager worker that runs the message callback
    // outside the service's thread context.
    //
    if (!EncPolicyIsCallerManagementImage() &&
        PsGetCurrentProcess() != PsInitialSystemProcess) {
        return FALSE;
    }

    forced.Buffer = g_EncForceConvertPath;
    forced.Length = g_EncForceConvertPathChars;
    forced.MaximumLength = sizeof(g_EncForceConvertPath);

    return RtlEqualUnicodeString(Path, &forced, TRUE);
}

BOOLEAN
EncServiceIsAvailable(
    VOID
    )
/*++

Routine Description:

    Whether a key service is connected and has completed the handshake.
    Deliberately a lock-free read of the handshake flag: this is called from
    every encrypted I/O path (including paging workers at DISPATCH_LEVEL),
    and must never wait on g_EncServiceLock - a disconnect holds that lock
    only briefly, but an I/O path waiting on it would stall behind a
    FltSendMessage wait.

--*/
{
    //
    // InterlockedCompareExchange is the barrier-correct way to read a LONG
    // that another thread flips with InterlockedExchange.
    //
    return InterlockedCompareExchange(&g_EncServiceHandshaken, 1, 1) != 0;
}

BOOLEAN
EncServiceBoxIsActive(
    VOID
    )
{
    //
    // v11: a lease, once granted, is the authority on box availability. The
    // deadline is compared against the monotonic interrupt time, so changing
    // the wall clock cannot extend it.
    //
    if (InterlockedCompareExchange(&g_EncLeaseRequired, 1, 1) != 0) {

        LONGLONG deadline = InterlockedCompareExchange64(
                                (volatile LONG64 *)&g_EncLeaseDeadline,
                                0,
                                0);

        if (KeQueryInterruptTime() >= (ULONGLONG)deadline) {
            return FALSE;
        }
    }

    return InterlockedCompareExchange(&g_EncBoxState,
                                      ENC_BOX_STATE_ACTIVE,
                                      ENC_BOX_STATE_ACTIVE) == ENC_BOX_STATE_ACTIVE;
}

VOID
EncServiceSetBoxState(
    _In_ ULONG State
    )
{
    InterlockedExchange(&g_EncBoxState, (LONG)State);
}

VOID
EncServiceSetLease(
    _In_ ULONG ValidSeconds
    )
/*++

Routine Description:

    v11: apply a lease granted by the service's server-side lease endpoint.
    The first call switches the driver into lease mode; a zero deadline (set on
    disconnect) locks the box immediately. The box state is also switched to
    ACTIVE here, because a fresh lease is the service saying "unlocked".

--*/
{
    LONGLONG deadline = (LONGLONG)KeQueryInterruptTime() +
                        (LONGLONG)ValidSeconds * 10000000LL;

    InterlockedExchange(&g_EncLeaseRequired, 1);
    InterlockedExchange64((volatile LONG64 *)&g_EncLeaseDeadline, deadline);
    InterlockedExchange(&g_EncBoxState, ENC_BOX_STATE_ACTIVE);

    EncServiceRecordEvent(ENC_EVENT_BOX_STATE, STATUS_SUCCESS, NULL);

    ENC_DBG("lease: granted for %lu s\n", ValidSeconds);
}

VOID
EncServiceRecordEvent(
    _In_ ULONG Type,
    _In_ NTSTATUS Status,
    _In_opt_ PCUNICODE_STRING Path
    )
/*++

Routine Description:

    B14 producer: append one record to the driver-side ring. Allocation-free and
    IRQL-safe up to DISPATCH_LEVEL (spin lock only). Path is copied into the
    fixed record and truncated; it is informational, never plaintext content.

--*/
{
    ENC_EVENT_RECORD entry;
    KIRQL oldIrql;
    LONG sequence;
    ULONG chars = 0;
    LARGE_INTEGER now;

    sequence = InterlockedIncrement(&g_EncEventSequence);

    RtlZeroMemory(&entry, sizeof(entry));

    entry.Sequence = (ULONGLONG)sequence;
    KeQuerySystemTime(&now);
    entry.Timestamp = (ULONGLONG)now.QuadPart;
    entry.Type = Type;
    entry.Status = (ULONG)Status;

    if (Path != NULL && Path->Buffer != NULL && Path->Length != 0) {

        chars = Path->Length / sizeof(WCHAR);

        if (chars > ENC_EVENT_PATH_CHARS - 1) {
            chars = ENC_EVENT_PATH_CHARS - 1;
        }

        RtlCopyMemory(entry.Path, Path->Buffer, chars * sizeof(WCHAR));
        entry.Path[chars] = L'\0';
        entry.PathLength = chars * sizeof(WCHAR);
    }

    KeAcquireSpinLock(&g_EncEventLock, &oldIrql);
    g_EncEventRing[(ULONG)sequence % ENC_EVENT_RING_SIZE] = entry;
    KeReleaseSpinLock(&g_EncEventLock, oldIrql);
}

VOID
EncServiceRecordFileOp(
    _In_ ULONG Operation,
    _In_ ULONG Result,
    _In_ ULONG Encryption,
    _In_ NTSTATUS Status,
    _In_opt_ PCUNICODE_STRING Path,
    _In_opt_ PCUNICODE_STRING PreviousPath
    )
/*++

Routine Description:

    B22-2c producer: append one box file-operation record to its own ring.
    Separate from the B14 denial ring so events.jsonl keeps its existing shape.
    Allocation-free and IRQL-safe up to DISPATCH_LEVEL (spin lock only).

--*/
{
    ENC_FILE_OP_RECORD entry;
    KIRQL oldIrql;
    LONG sequence;
    ULONG chars;
    LARGE_INTEGER now;
    PEPROCESS process;
    PUNICODE_STRING imagePath = NULL;
    ULONG pathChars;
    ULONG start;
    ULONG copied;
    ULONG position;

    sequence = InterlockedIncrement(&g_EncFileOpSequence);
    RtlZeroMemory(&entry, sizeof(entry));

    entry.Sequence = (ULONGLONG)sequence;
    KeQuerySystemTime(&now);
    entry.Timestamp = (ULONGLONG)now.QuadPart;
    entry.Operation = Operation;
    entry.Result = Result;
    entry.Encryption = Encryption;
    entry.Status = (ULONG)Status;
    entry.ProcessId = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
    entry.Trusted = EncPolicyIsCallerTrusted() ? 1u : 0u;

    process = PsGetCurrentProcess();

    //
    // SeLocateProcessImageName is PASSIVE-only (it may touch the image path).
    // The dashboard recorder is allowed to lose the process name at raised
    // IRQL; the PID is always available. The Service filters PID-only rows.
    //
    if (KeGetCurrentIrql() == PASSIVE_LEVEL &&
        NT_SUCCESS(SeLocateProcessImageName(process, &imagePath)) &&
        imagePath != NULL) {
        pathChars = imagePath->Length / sizeof(WCHAR);
        start = 0;
        copied = 0;

        for (position = 0; position < pathChars; position++) {
            if (imagePath->Buffer[position] == L'\\' ||
                imagePath->Buffer[position] == L'/') {
                start = position + 1;
            }
        }

        for (position = start;
             position < pathChars && copied < ENC_FILE_OP_IMAGE_CHARS - 1;
             position++) {
            entry.ImageName[copied++] = imagePath->Buffer[position];
        }

        entry.ImageName[copied] = L'\0';

        ExFreePool(imagePath);
    }

    if (Path != NULL && Path->Buffer != NULL && Path->Length != 0) {

        chars = Path->Length / sizeof(WCHAR);

        if (chars > ENC_FILE_OP_PATH_CHARS - 1) {
            chars = ENC_FILE_OP_PATH_CHARS - 1;
        }

        RtlCopyMemory(entry.Path, Path->Buffer, chars * sizeof(WCHAR));
        entry.Path[chars] = L'\0';
        entry.PathLength = chars * sizeof(WCHAR);
    }

    if (PreviousPath != NULL && PreviousPath->Buffer != NULL &&
        PreviousPath->Length != 0) {

        chars = PreviousPath->Length / sizeof(WCHAR);

        if (chars > ENC_FILE_OP_PATH_CHARS - 1) {
            chars = ENC_FILE_OP_PATH_CHARS - 1;
        }

        RtlCopyMemory(entry.PreviousPath,
                      PreviousPath->Buffer,
                      chars * sizeof(WCHAR));
        entry.PreviousPath[chars] = L'\0';
        entry.PreviousPathLength = chars * sizeof(WCHAR);
    }

    KeAcquireSpinLock(&g_EncFileOpLock, &oldIrql);
    g_EncFileOpRing[(ULONG)sequence % ENC_FILE_OP_RING_SIZE] = entry;
    KeReleaseSpinLock(&g_EncFileOpLock, oldIrql);
}

static NTSTATUS
EncServicePollFileOperations(
    _In_ const ENC_FILE_OP_POLL_REQUEST *Request,
    _Out_writes_bytes_(OutputBufferLength) PVOID OutputBuffer,
    _In_ ULONG OutputBufferLength,
    _Out_ PULONG ReturnOutputBufferLength
    )
{
    PENC_FILE_OP_POLL_REPLY reply = (PENC_FILE_OP_POLL_REPLY)OutputBuffer;
    ULONG capacity;
    ULONG count = 0;
    ULONG lost = 0;
    ULONG oldest;
    ULONG start;
    ULONG latest;
    ULONGLONG after;
    KIRQL oldIrql;
    ULONG index;

    *ReturnOutputBufferLength = 0;

    if (OutputBufferLength < FIELD_OFFSET(ENC_FILE_OP_POLL_REPLY, Events) +
                             sizeof(ENC_FILE_OP_RECORD)) {
        return STATUS_BUFFER_TOO_SMALL;
    }

    capacity = (OutputBufferLength - FIELD_OFFSET(ENC_FILE_OP_POLL_REPLY, Events)) /
               sizeof(ENC_FILE_OP_RECORD);

    if (capacity > ENC_FILE_OP_POLL_MAX) {
        capacity = ENC_FILE_OP_POLL_MAX;
    }

    latest = (ULONG)InterlockedCompareExchange(&g_EncFileOpSequence, 0, 0);
    oldest = (latest > ENC_FILE_OP_RING_SIZE)
                 ? latest - ENC_FILE_OP_RING_SIZE + 1
                 : 1;

    after = Request->AfterSequence;
    start = (ULONG)(after + 1);

    if (start < oldest) {
        lost = oldest - start;
        start = oldest;
    }

    if (latest >= start) {
        count = latest - start + 1;

        if (count > capacity) {
            count = capacity;
        }
    }

    RtlZeroMemory(reply, FIELD_OFFSET(ENC_FILE_OP_POLL_REPLY, Events));
    reply->Header.Size = sizeof(ENC_FILE_OP_POLL_REPLY);
    reply->Header.Status = STATUS_SUCCESS;
    reply->OldestSequence = oldest;
    reply->LatestSequence = latest;
    reply->Lost = lost;

    KeAcquireSpinLock(&g_EncFileOpLock, &oldIrql);

    for (index = 0; index < count; index++) {

        ULONG sequence = start + index;
        const ENC_FILE_OP_RECORD *source =
            &g_EncFileOpRing[sequence % ENC_FILE_OP_RING_SIZE];

        if (source->Sequence != (ULONGLONG)sequence) {
            lost++;
            continue;
        }

        reply->Events[reply->EventCount] = *source;
        reply->EventCount++;
    }

    KeReleaseSpinLock(&g_EncFileOpLock, oldIrql);

    reply->Lost = lost;
    reply->Header.Size = FIELD_OFFSET(ENC_FILE_OP_POLL_REPLY, Events) +
                         reply->EventCount * sizeof(ENC_FILE_OP_RECORD);
    *ReturnOutputBufferLength = reply->Header.Size;

    return STATUS_SUCCESS;
}

static NTSTATUS
EncServicePollEvents(
    _In_ const ENC_EVENT_POLL_REQUEST *Request,
    _Out_writes_bytes_(OutputBufferLength) PVOID OutputBuffer,
    _In_ ULONG OutputBufferLength,
    _Out_ PULONG ReturnOutputBufferLength
    )
/*++

Routine Description:

    Copies the records newer than Request->AfterSequence into the caller's
    buffer, oldest first, capped at ENC_EVENT_POLL_MAX and the buffer capacity.
    Lost reports records already overwritten by the ring; a service that sees a
    gap must log it, never claim a complete event stream.

--*/
{
    PENC_EVENT_POLL_REPLY reply = (PENC_EVENT_POLL_REPLY)OutputBuffer;
    ULONG capacity;
    ULONG count = 0;
    ULONG lost = 0;
    ULONG oldest;
    ULONG start;
    ULONG latest;
    ULONGLONG after;
    KIRQL oldIrql;
    ULONG index;

    *ReturnOutputBufferLength = 0;

    if (OutputBufferLength < FIELD_OFFSET(ENC_EVENT_POLL_REPLY, Events) +
                             sizeof(ENC_EVENT_RECORD)) {
        return STATUS_BUFFER_TOO_SMALL;
    }

    capacity = (OutputBufferLength - FIELD_OFFSET(ENC_EVENT_POLL_REPLY, Events)) /
               sizeof(ENC_EVENT_RECORD);

    if (capacity > ENC_EVENT_POLL_MAX) {
        capacity = ENC_EVENT_POLL_MAX;
    }

    latest = (ULONG)InterlockedCompareExchange(&g_EncEventSequence, 0, 0);
    oldest = (latest > ENC_EVENT_RING_SIZE)
                 ? latest - ENC_EVENT_RING_SIZE + 1
                 : 1;

    after = Request->AfterSequence;
    start = (ULONG)(after + 1);

    if (start < oldest) {
        lost = oldest - start;
        start = oldest;
    }

    if (latest >= start) {
        count = latest - start + 1;

        if (count > capacity) {
            count = capacity;
        }
    }

    RtlZeroMemory(reply, FIELD_OFFSET(ENC_EVENT_POLL_REPLY, Events));
    reply->Header.Size = sizeof(ENC_EVENT_POLL_REPLY);
    reply->Header.Status = STATUS_SUCCESS;
    reply->OldestSequence = oldest;
    reply->LatestSequence = latest;
    reply->Lost = lost;

    KeAcquireSpinLock(&g_EncEventLock, &oldIrql);

    for (index = 0; index < count; index++) {

        ULONG sequence = start + index;
        const ENC_EVENT_RECORD *source =
            &g_EncEventRing[sequence % ENC_EVENT_RING_SIZE];

        if (source->Sequence != (ULONGLONG)sequence) {
            //
            // The producer has bumped the sequence but has not stored this
            // slot yet, or the slot was overwritten. The service will poll
            // again; count it as a gap so the report is honest.
            //
            lost++;
            continue;
        }

        reply->Events[reply->EventCount] = *source;
        reply->EventCount++;
    }

    KeReleaseSpinLock(&g_EncEventLock, oldIrql);

    reply->Lost = lost;
    reply->Header.Size = FIELD_OFFSET(ENC_EVENT_POLL_REPLY, Events) +
                         reply->EventCount * sizeof(ENC_EVENT_RECORD);
    *ReturnOutputBufferLength = reply->Header.Size;

    return STATUS_SUCCESS;
}

static NTSTATUS
EncServiceSend(
    _In_reads_bytes_(RequestLength) PVOID Request,
    _In_ ULONG RequestLength,
    _Out_writes_bytes_(*ReplyLength) PVOID Reply,
    _Inout_ PULONG ReplyLength
    )
/*++

Routine Description:

    One request/reply round trip, under the lock that also guards the client
    port - the documented way to keep a concurrent disconnect from closing the
    port a send is using.

Return Value:

    The service's answer, or:
      STATUS_DEVICE_NOT_READY - no service connected (the fail-closed path)
      STATUS_IO_TIMEOUT       - connected but silent past ENC_SERVICE_TIMEOUT_MS
      STATUS_PORT_DISCONNECTED, STATUS_INSUFFICIENT_RESOURCES, ...

--*/
{
    NTSTATUS status;
    PFLT_PORT clientPort;      // local copy: the global may be NULLed by a disconnect
    LARGE_INTEGER timeout;

    timeout.QuadPart = -(LONGLONG)ENC_SERVICE_TIMEOUT_MS * 10000;   // relative

    if (KeGetCurrentIrql() > APC_LEVEL) {
        //
        // FltSendMessage waits and the lock is an ERESOURCE; a caller that got
        // here above APC_LEVEL has a bug upstream, and failing it is the only
        // safe answer.
        //
        return STATUS_INVALID_DEVICE_STATE;
    }

    ExAcquireResourceExclusiveLite(&g_EncServiceLock, TRUE);

    clientPort = g_EncServiceClientPort;

    if (clientPort == NULL) {
        ExReleaseResourceLite(&g_EncServiceLock);
        return STATUS_DEVICE_NOT_READY;
    }

    status = FltSendMessage(g_EncFilter,
                            &clientPort,
                            Request,
                            RequestLength,
                            Reply,
                            ReplyLength,
                            &timeout);

    ExReleaseResourceLite(&g_EncServiceLock);

    if (status == STATUS_TIMEOUT) {
        //
        // STATUS_TIMEOUT is a *success* code and therefore easy to mistake for
        // an answer; it means the service was connected but did not reply in
        // time. Nothing was obtained, so the caller must fail closed.
        //
        ENC_TRACE_ERROR("EncServiceSend:timeout", STATUS_IO_TIMEOUT);
        return STATUS_IO_TIMEOUT;
    }

    return status;
}

static NTSTATUS
EncServiceLocateReply(
    _In_ PVOID ReplyBuffer,
    _In_ ULONG ReplyLength,
    _In_ ULONG ExpectedPayloadSize,
    _Outptr_ PVOID *Payload,
    _In_ PCSTR Operation
    )
/*++

Routine Description:

    Finds the reply payload and validates it (EncProtocol.h's framing note
    explains why this is a search rather than an offsetof).

    Two framings are possible and the payload itself says which one it is:
    MS Learn documents { FILTER_REPLY_HEADER; payload; }, while the build this
    driver runs against delivers the payload at the start of the buffer. A
    candidate counts only if the whole payload would fit and its own Size field
    matches what the caller expects - so reading the wrong offset cannot
    silently produce a plausible-looking structure, and every other shape
    fails closed with STATUS_INVALID_BUFFER_SIZE.

--*/
{
    ULONG framedOffset = (ULONG)sizeof(FILTER_REPLY_HEADER);
    ULONG i;

    for (i = 0; i < 2; i++) {
        ULONG offset = (i == 0) ? framedOffset : 0;
        ENC_REPLY_HEADER header;

        if (ReplyLength < offset + ExpectedPayloadSize) {
            continue;
        }

        RtlCopyMemory(&header,
                      (PUCHAR)ReplyBuffer + offset,
                      sizeof(header));

        if (header.Size != ExpectedPayloadSize) {
            continue;
        }

        *Payload = (PUCHAR)ReplyBuffer + offset;

        if (i == 1) {
            //
            // Worth a breadcrumb: the documented framing is what the code
            // prefers, so landing here means the transport behaved the other
            // way (or a future OS switched back).
            //
            ENC_DBG_LVL(DPFLTR_TRACE_LEVEL,
                        "service: reply payload at offset 0 (no FILTER_REPLY_HEADER)\n");
        }

        return STATUS_SUCCESS;
    }

    ENC_TRACE_ERROR(Operation, STATUS_INVALID_BUFFER_SIZE);
    *Payload = NULL;

    return STATUS_INVALID_BUFFER_SIZE;
}

static NTSTATUS
EncServiceReadReplyStatus(
    _In_ PVOID Payload,
    _In_ PCSTR Operation
    )
/*++

Routine Description:

    The verdict inside a located payload. Anything that is not exactly
    STATUS_SUCCESS fails the caller's I/O: a near-success severity (a stray
    DEK byte, say) must never be mistaken for an answer.

--*/
{
    NTSTATUS status = (NTSTATUS)((PENC_REPLY_HEADER)Payload)->Status;

    if (status != STATUS_SUCCESS) {
        ENC_TRACE_ERROR(Operation, status);
    }

    return status;
}

NTSTATUS
EncServiceUnwrapDek(
    _In_reads_bytes_(ENC_KEY_ID_SIZE) const UCHAR *KeyId,
    _In_reads_bytes_(ENC_WRAPPED_DEK_SIZE) const UCHAR *WrappedDek,
    _Out_writes_bytes_(ENC_DEK_SIZE) UCHAR *Dek
    )
{
    ENC_UNWRAP_REQUEST request;
    ENC_UNWRAP_REPLY_BUFFER reply;
    ULONG replyLength = sizeof(reply);
    NTSTATUS status;

    RtlZeroMemory(&request, sizeof(request));
    RtlZeroMemory(&reply, sizeof(reply));

    request.Header.Type = ENC_MSG_UNWRAP_DEK;
    request.Header.Size = sizeof(request);
    RtlCopyMemory(request.KeyId, KeyId, ENC_KEY_ID_SIZE);
    RtlCopyMemory(request.WrappedDek, WrappedDek, ENC_WRAPPED_DEK_SIZE);

    status = EncServiceSend(&request,
                            sizeof(request),
                            &reply,
                            &replyLength);

    if (NT_SUCCESS(status)) {
        PENC_UNWRAP_REPLY payload = NULL;

        status = EncServiceLocateReply(&reply,
                                       replyLength,
                                       sizeof(ENC_UNWRAP_REPLY),
                                       (PVOID *)&payload,
                                       "EncServiceUnwrapDek:framing");

        if (NT_SUCCESS(status)) {
            status = EncServiceReadReplyStatus(payload,
                                               "EncServiceUnwrapDek:status");
        }

        if (NT_SUCCESS(status)) {
            RtlCopyMemory(Dek, payload->Dek, ENC_DEK_SIZE);
        }
    }

    //
    // The request holds a wrapped key and the reply a plaintext one; neither
    // may be left on the stack.
    //
    RtlSecureZeroMemory(&request, sizeof(request));
    RtlSecureZeroMemory(&reply, sizeof(reply));

    return status;
}

NTSTATUS
EncServiceWrapDek(
    _In_reads_bytes_(ENC_DEK_SIZE) const UCHAR *Dek,
    _Out_writes_bytes_(ENC_KEY_ID_SIZE) UCHAR *KeyId,
    _Out_writes_bytes_(ENC_WRAPPED_DEK_SIZE) UCHAR *WrappedDek
    )
{
    ENC_WRAP_REQUEST request;
    ENC_WRAP_REPLY_BUFFER reply;
    ULONG replyLength = sizeof(reply);
    NTSTATUS status;

    RtlZeroMemory(&request, sizeof(request));
    RtlZeroMemory(&reply, sizeof(reply));

    request.Header.Type = ENC_MSG_WRAP_DEK;
    request.Header.Size = sizeof(request);
    RtlCopyMemory(request.Dek, Dek, ENC_DEK_SIZE);

    status = EncServiceSend(&request,
                            sizeof(request),
                            &reply,
                            &replyLength);

    if (NT_SUCCESS(status)) {
        PENC_WRAP_REPLY payload = NULL;

        status = EncServiceLocateReply(&reply,
                                       replyLength,
                                       sizeof(ENC_WRAP_REPLY),
                                       (PVOID *)&payload,
                                       "EncServiceWrapDek:framing");

        if (NT_SUCCESS(status)) {
            status = EncServiceReadReplyStatus(payload,
                                               "EncServiceWrapDek:status");
        }

        if (NT_SUCCESS(status)) {
            RtlCopyMemory(KeyId, payload->KeyId, ENC_KEY_ID_SIZE);
            RtlCopyMemory(WrappedDek, payload->WrappedDek, ENC_WRAPPED_DEK_SIZE);
        }
    }

    RtlSecureZeroMemory(&request, sizeof(request));
    RtlSecureZeroMemory(&reply, sizeof(reply));

    return status;
}

static NTSTATUS
EncServiceMessageNotify(
    _In_opt_ PVOID PortCookie,
    _In_reads_bytes_opt_(InputBufferLength) PVOID InputBuffer,
    _In_ ULONG InputBufferLength,
    _Out_writes_bytes_to_opt_(OutputBufferLength, *ReturnOutputBufferLength) PVOID OutputBuffer,
    _In_ ULONG OutputBufferLength,
    _Out_ PULONG ReturnOutputBufferLength
    )
/*++

Routine Description:

    A message the service sent (FilterSendMessage): the handshake, then the
    policy.

    This routine must not take g_EncServiceLock. That lock is held across
    FltSendMessage waits, and the service is single-threaded - blocking its
    send here would stall the very thread that would have to answer a key
    request, and the driver's request would then time out.

--*/
{
    ENC_MSG_HEADER header;
    ENC_POLICY_REQUEST request;
    ENC_POLICY_REPLY *reply = (ENC_POLICY_REPLY *)OutputBuffer;
    ULONG replyLength = sizeof(ENC_POLICY_REPLY);
    NTSTATUS status;

    UNREFERENCED_PARAMETER(PortCookie);

    *ReturnOutputBufferLength = 0;

    if (InputBuffer == NULL ||
        InputBufferLength < sizeof(ENC_MSG_HEADER) ||
        OutputBuffer == NULL ||
        OutputBufferLength < ENC_MSG_MIN_REPLY_BYTES) {

        return STATUS_INVALID_PARAMETER;
    }

    RtlCopyMemory(&header, InputBuffer, sizeof(header));

    if (header.Size > InputBufferLength) {
        return STATUS_INVALID_PARAMETER;
    }

    RtlZeroMemory(reply, sizeof(*reply));
    reply->Header.Size = sizeof(*reply);
    status = STATUS_INVALID_PARAMETER;

    switch (header.Type) {

    case ENC_MSG_HANDSHAKE:
    {
        ENC_HANDSHAKE_REQUEST handshake;
        ENC_HANDSHAKE_REPLY handshakeReply;

        if (header.Size != sizeof(ENC_HANDSHAKE_REQUEST) ||
            InputBufferLength < sizeof(handshake) ||
            OutputBufferLength < sizeof(handshakeReply)) {

            status = STATUS_INVALID_PARAMETER;
            break;
        }

        RtlCopyMemory(&handshake, InputBuffer, sizeof(handshake));

        RtlZeroMemory(&handshakeReply, sizeof(handshakeReply));
        handshakeReply.Header.Size = sizeof(handshakeReply);
        handshakeReply.ProtocolVersion = ENC_PROTOCOL_VERSION;
        handshakeReply.Header.Status = STATUS_SUCCESS;
        handshakeReply.DriverStreamId = g_EncEventStreamId;

        if (handshake.ProtocolVersion != ENC_PROTOCOL_VERSION) {
            //
            // A driver and a service that disagree about the wire format must
            // not run together; the service exits on this status.
            //
            ENC_TRACE_ERROR("EncServiceHandshake:version",
                            STATUS_REVISION_MISMATCH);
            handshakeReply.Header.Status = (ULONG)STATUS_REVISION_MISMATCH;
        } else {
            InterlockedExchange(&g_EncServiceHandshaken, 1);
            ENC_DBG("service: handshake ok (protocol %u)\n",
                    handshake.ProtocolVersion);
        }

        RtlCopyMemory(OutputBuffer, &handshakeReply, sizeof(handshakeReply));
        replyLength = sizeof(handshakeReply);
        status = (NTSTATUS)handshakeReply.Header.Status;
        break;
    }

    case ENC_MSG_POLICY:
    {
        const WCHAR *roots;
        const WCHAR *trusted;
        const WCHAR *profiles;
        ULONG rootCount = 0;
        ULONG trustedCount = 0;
        ULONG profileCount = 0;
        ULONGLONG messageBytes;

        if (header.Size != sizeof(ENC_POLICY_REQUEST) ||
            InputBufferLength < sizeof(request) ||
            OutputBufferLength < sizeof(ENC_POLICY_REPLY)) {

            status = STATUS_INVALID_PARAMETER;
            break;
        }

        RtlCopyMemory(&request, InputBuffer, sizeof(request));

        messageBytes = (ULONGLONG)sizeof(request) +
                       request.RootsBytes +
                       request.TrustedBytes +
                       request.ProfilesBytes;

        if (InterlockedCompareExchange(&g_EncServiceHandshaken, 1, 1) != 1 ||
            request.RootsBytes % sizeof(WCHAR) != 0 ||
            request.TrustedBytes % sizeof(WCHAR) != 0 ||
            request.ProfilesBytes % sizeof(WCHAR) != 0 ||
            request.RootsBytes > ENC_POLICY_MAX_BYTES ||
            request.TrustedBytes > ENC_POLICY_MAX_BYTES ||
            request.ProfilesBytes > ENC_POLICY_MAX_BYTES ||
            messageBytes > ENC_POLICY_MAX_BYTES ||
            messageBytes > InputBufferLength ||
            request.Reserved != 0) {

            //
            // Out of order (policy before handshake), out of bounds, or a
            // non-zero reserved field. The running policy is left as it was,
            // which is the fail-closed behavior for a malformed update.
            //
            ENC_TRACE_WARNING("EncServicePolicy:invalid", STATUS_INVALID_PARAMETER);
            status = STATUS_INVALID_PARAMETER;
            break;
        }

        roots = (const WCHAR *)((const UCHAR *)InputBuffer + sizeof(request));
        trusted = (const WCHAR *)((const UCHAR *)roots + request.RootsBytes);
        profiles = (const WCHAR *)((const UCHAR *)trusted +
                                   request.TrustedBytes);

        status = EncPolicyUpdate(roots,
                                 request.RootsBytes,
                                 trusted,
                                 request.TrustedBytes,
                                 profiles,
                                 request.ProfilesBytes,
                                 &rootCount,
                                 &trustedCount,
                                 &profileCount);

        reply->Header.Status = (ULONG)status;
        reply->Roots = rootCount;
        reply->Trusted = trustedCount;
        reply->Profiles = profileCount;
        break;
    }

    case ENC_MSG_EVENT_POLL:
    {
        ENC_EVENT_POLL_REQUEST poll;

        if (header.Size != sizeof(poll) ||
            InputBufferLength < sizeof(poll)) {

            status = STATUS_INVALID_PARAMETER;
            break;
        }

        //
        // Polling before the handshake would let an unauthenticated client
        // drain path-bearing records; keep the same fail-closed ordering as
        // the policy message.
        //
        if (InterlockedCompareExchange(&g_EncServiceHandshaken, 1, 1) != 1) {
            status = STATUS_INVALID_DEVICE_STATE;
            break;
        }

        RtlCopyMemory(&poll, InputBuffer, sizeof(poll));

        return EncServicePollEvents(&poll,
                                    OutputBuffer,
                                    OutputBufferLength,
                                    ReturnOutputBufferLength);
    }

    case ENC_MSG_FILE_OP_POLL:
    {
        ENC_FILE_OP_POLL_REQUEST poll;

        if (header.Size != sizeof(poll) ||
            InputBufferLength < sizeof(poll)) {

            status = STATUS_INVALID_PARAMETER;
            break;
        }

        if (InterlockedCompareExchange(&g_EncServiceHandshaken, 1, 1) != 1) {
            status = STATUS_INVALID_DEVICE_STATE;
            break;
        }

        RtlCopyMemory(&poll, InputBuffer, sizeof(poll));

        return EncServicePollFileOperations(&poll,
                                            OutputBuffer,
                                            OutputBufferLength,
                                            ReturnOutputBufferLength);
    }

    case ENC_MSG_QUERY_FILE_STATE:
    {
        ENC_FILE_STATE_REQUEST queryRequest;
        PENC_FILE_STATE_REPLY stateReply = (PENC_FILE_STATE_REPLY)OutputBuffer;
        UNICODE_STRING path;
        PFLT_INSTANCE instance = NULL;
        ULONG fileState = 0;
        ULONG physicalSize = 0;
        ULONG plainSize = 0;

        if (header.Size != sizeof(queryRequest) ||
            InputBufferLength < sizeof(queryRequest) ||
            OutputBufferLength < sizeof(ENC_FILE_STATE_REPLY)) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }

        if (InterlockedCompareExchange(&g_EncServiceHandshaken, 1, 1) != 1) {
            status = STATUS_INVALID_DEVICE_STATE;
            break;
        }

        RtlCopyMemory(&queryRequest, InputBuffer, sizeof(queryRequest));

        if (queryRequest.PathChars == 0 ||
            queryRequest.PathChars >= ENC_CONTROL_PATH_CHARS ||
            queryRequest.Path[queryRequest.PathChars] != L'\0' ||
            queryRequest.Reserved != 0) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }

        path.Buffer = queryRequest.Path;
        path.Length = (USHORT)(queryRequest.PathChars * sizeof(WCHAR));
        path.MaximumLength = (USHORT)sizeof(queryRequest.Path);

        status = EncServiceInstanceFromPath(&path, &instance);

        if (!NT_SUCCESS(status)) {
            break;
        }

        status = EncQueryFileStateByPath(instance,
                                         &path,
                                         &fileState,
                                         &physicalSize,
                                         &plainSize);

        FltObjectDereference(instance);

        if (NT_SUCCESS(status)) {
            ULONG permissionMask = 0;

            stateReply->State = fileState;
            stateReply->InBox = EncPolicyPathIsInBox(&path) ? 1u : 0u;
            stateReply->BoxState = EncServiceBoxIsActive()
                                   ? ENC_BOX_STATE_ACTIVE
                                   : ENC_BOX_STATE_LOCKED;
            //
            // v13: the draft/commit rules key "managed" on the FileId
            // permission table. A path with no entry is an uncommitted draft.
            //
            stateReply->PermissionMask =
                EncFilePermissionQueryPath(&path, &permissionMask)
                    ? permissionMask
                    : ENC_FILE_PERMISSION_NONE;
            stateReply->PhysicalSize = physicalSize;
            stateReply->PlainSize = plainSize;
            stateReply->Header.Status = STATUS_SUCCESS;
            stateReply->Header.Size = sizeof(*stateReply);
            replyLength = sizeof(*stateReply);
        } else {
            stateReply->Header.Status = (ULONG)status;
            stateReply->Header.Size = sizeof(*stateReply);
            replyLength = sizeof(*stateReply);
        }

        break;
    }

    case ENC_MSG_CONVERT_FILE:
    {
        ENC_CONVERT_FILE_REQUEST convertRequest;
        PENC_CONVERT_FILE_REPLY convertReply = (PENC_CONVERT_FILE_REPLY)OutputBuffer;
        UNICODE_STRING path;
        PFLT_INSTANCE instance = NULL;

        if (header.Size != sizeof(convertRequest) ||
            InputBufferLength < sizeof(convertRequest) ||
            OutputBufferLength < sizeof(ENC_CONVERT_FILE_REPLY)) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }

        if (InterlockedCompareExchange(&g_EncServiceHandshaken, 1, 1) != 1) {
            status = STATUS_INVALID_DEVICE_STATE;
            break;
        }

        RtlCopyMemory(&convertRequest, InputBuffer, sizeof(convertRequest));

        if (convertRequest.PathChars == 0 ||
            convertRequest.PathChars >= ENC_CONTROL_PATH_CHARS ||
            convertRequest.Path[convertRequest.PathChars] != L'\0' ||
            (convertRequest.Flags & ~ENC_CONVERT_FILE_FLAG_FORCE) != 0) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }

        path.Buffer = convertRequest.Path;
        path.Length = (USHORT)(convertRequest.PathChars * sizeof(WCHAR));
        path.MaximumLength = (USHORT)sizeof(convertRequest.Path);

        status = EncServiceInstanceFromPath(&path, &instance);

        if (!NT_SUCCESS(status)) {
            break;
        }

        {
            BOOLEAN force =
                (convertRequest.Flags & ENC_CONVERT_FILE_FLAG_FORCE) != 0;

            if (force) {
                EncServiceForceConvertBegin(&path);
            }

            status = EncConvertFileByPath(instance, &path, force);

            if (force) {
                EncServiceForceConvertEnd();
            }
        }

        FltObjectDereference(instance);

        if (NT_SUCCESS(status)) {
            convertReply->Header.Status = STATUS_SUCCESS;
            convertReply->Header.Size = sizeof(*convertReply);
            replyLength = sizeof(*convertReply);
        } else {
            convertReply->Header.Status = (ULONG)status;
            convertReply->Header.Size = sizeof(*convertReply);
            replyLength = sizeof(*convertReply);
        }

        break;
    }

    case ENC_MSG_QUERY_SANDBOXES:
    {
        PENC_QUERY_SANDBOXES_REPLY sandboxReply =
            (PENC_QUERY_SANDBOXES_REPLY)OutputBuffer;

        if (header.Size != sizeof(ENC_QUERY_SANDBOXES_REQUEST) ||
            InputBufferLength < sizeof(ENC_QUERY_SANDBOXES_REQUEST) ||
            OutputBufferLength < sizeof(ENC_QUERY_SANDBOXES_REPLY) ||
            InterlockedCompareExchange(&g_EncServiceHandshaken, 1, 1) != 1) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }

        RtlZeroMemory(sandboxReply, sizeof(*sandboxReply));
        sandboxReply->Count = EncSandboxActiveIds(
            sandboxReply->Ids, ENC_SANDBOX_ACTIVE_MAX);
        sandboxReply->Header.Status = STATUS_SUCCESS;
        sandboxReply->Header.Size = sizeof(*sandboxReply);
        replyLength = sizeof(*sandboxReply);
        status = STATUS_SUCCESS;
        break;
    }

    case ENC_MSG_SET_BOX_STATE:
    {
        ENC_SET_BOX_STATE_REQUEST stateRequest;
        PENC_SET_BOX_STATE_REPLY stateReply = (PENC_SET_BOX_STATE_REPLY)OutputBuffer;

        if (header.Size != sizeof(stateRequest) ||
            InputBufferLength < sizeof(stateRequest) ||
            OutputBufferLength < sizeof(ENC_SET_BOX_STATE_REPLY)) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }

        if (InterlockedCompareExchange(&g_EncServiceHandshaken, 1, 1) != 1) {
            status = STATUS_INVALID_DEVICE_STATE;
            break;
        }

        RtlCopyMemory(&stateRequest, InputBuffer, sizeof(stateRequest));

        if ((stateRequest.State != ENC_BOX_STATE_ACTIVE &&
             stateRequest.State != ENC_BOX_STATE_LOCKED) ||
            stateRequest.Reserved != 0) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }

        EncServiceSetBoxState(stateRequest.State);
        EncServiceRecordEvent(ENC_EVENT_BOX_STATE,
                              stateRequest.State == ENC_BOX_STATE_ACTIVE
                                  ? STATUS_SUCCESS
                                  : STATUS_ACCESS_DENIED,
                              NULL);

        stateReply->Header.Status = STATUS_SUCCESS;
        stateReply->Header.Size = sizeof(*stateReply);
        stateReply->State = stateRequest.State;
        stateReply->Reserved = 0;
        replyLength = sizeof(*stateReply);
        status = STATUS_SUCCESS;
        break;
    }

    case ENC_MSG_SET_FILE_PERMISSION:
    {
        ENC_SET_FILE_PERMISSION_REQUEST permissionRequest;
        PENC_SET_FILE_PERMISSION_REPLY permissionReply =
            (PENC_SET_FILE_PERMISSION_REPLY)OutputBuffer;
        UNICODE_STRING permissionPath;
        PFLT_INSTANCE permissionInstance = NULL;

        if (header.Size != sizeof(permissionRequest) ||
            InputBufferLength < sizeof(permissionRequest) ||
            OutputBufferLength < sizeof(ENC_SET_FILE_PERMISSION_REPLY)) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }

        if (InterlockedCompareExchange(&g_EncServiceHandshaken, 1, 1) != 1) {
            status = STATUS_INVALID_DEVICE_STATE;
            break;
        }

        RtlCopyMemory(&permissionRequest, InputBuffer, sizeof(permissionRequest));

        if (permissionRequest.PathChars == 0 ||
            permissionRequest.PathChars >= ENC_CONTROL_PATH_CHARS ||
            permissionRequest.Path[permissionRequest.PathChars] != L'\0' ||
            (permissionRequest.Mask & ~ENC_PERM_ALL) != 0) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }

        permissionPath.Buffer = permissionRequest.Path;
        permissionPath.Length =
            (USHORT)(permissionRequest.PathChars * sizeof(WCHAR));
        permissionPath.MaximumLength = (USHORT)sizeof(permissionRequest.Path);

        status = EncServiceInstanceFromPath(&permissionPath, &permissionInstance);

        if (!NT_SUCCESS(status)) {
            break;
        }

        status = EncFilePermissionSetByPath(permissionInstance,
                                            &permissionPath,
                                            permissionRequest.Mask);

        FltObjectDereference(permissionInstance);

        permissionReply->Header.Status = (ULONG)status;
        permissionReply->Header.Size = sizeof(*permissionReply);
        permissionReply->Mask = NT_SUCCESS(status) ? permissionRequest.Mask : 0;
        permissionReply->Reserved = 0;
        replyLength = sizeof(*permissionReply);
        status = STATUS_SUCCESS;
        break;
    }

    case ENC_MSG_INGEST_FILE:
    {
        ENC_INGEST_FILE_REQUEST ingestRequest;
        PENC_INGEST_FILE_REPLY ingestReply = (PENC_INGEST_FILE_REPLY)OutputBuffer;
        UNICODE_STRING stagingPath;
        UNICODE_STRING targetPath;
        PFLT_INSTANCE stagingInstance = NULL;
        PFLT_INSTANCE targetInstance = NULL;
        ULONGLONG newFileId = 0;
        ULONG physicalSize = 0;

        if (header.Size != sizeof(ingestRequest) ||
            InputBufferLength < sizeof(ingestRequest) ||
            OutputBufferLength < sizeof(ENC_INGEST_FILE_REPLY)) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }

        if (InterlockedCompareExchange(&g_EncServiceHandshaken, 1, 1) != 1) {
            status = STATUS_INVALID_DEVICE_STATE;
            break;
        }

        RtlCopyMemory(&ingestRequest, InputBuffer, sizeof(ingestRequest));

        if (ingestRequest.StagingChars == 0 ||
            ingestRequest.StagingChars >= ENC_CONTROL_PATH_CHARS ||
            ingestRequest.TargetChars == 0 ||
            ingestRequest.TargetChars >= ENC_CONTROL_PATH_CHARS ||
            ingestRequest.Staging[ingestRequest.StagingChars] != L'\0' ||
            ingestRequest.Target[ingestRequest.TargetChars] != L'\0' ||
            (ingestRequest.Mask & ~ENC_PERM_ALL) != 0 ||
            (ingestRequest.Flags & ~ENC_INGEST_FLAG_REPLACE) != 0) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }

        stagingPath.Buffer = ingestRequest.Staging;
        stagingPath.Length = (USHORT)(ingestRequest.StagingChars * sizeof(WCHAR));
        stagingPath.MaximumLength = (USHORT)sizeof(ingestRequest.Staging);

        targetPath.Buffer = ingestRequest.Target;
        targetPath.Length = (USHORT)(ingestRequest.TargetChars * sizeof(WCHAR));
        targetPath.MaximumLength = (USHORT)sizeof(ingestRequest.Target);

        status = EncServiceInstanceFromPath(&stagingPath, &stagingInstance);

        if (!NT_SUCCESS(status)) {
            break;
        }

        status = EncServiceInstanceFromPath(&targetPath, &targetInstance);

        if (!NT_SUCCESS(status)) {
            FltObjectDereference(stagingInstance);
            break;
        }

        if (stagingInstance != targetInstance) {
            status = STATUS_NOT_SAME_DEVICE;
        } else {
            status = EncIngestFromStaging(stagingInstance,
                                          &stagingPath,
                                          &targetPath,
                                          ingestRequest.Mask,
                                          ingestRequest.Flags,
                                          &newFileId,
                                          &physicalSize);
        }

        FltObjectDereference(targetInstance);
        FltObjectDereference(stagingInstance);

        ingestReply->Header.Status = (ULONG)status;
        ingestReply->Header.Size = sizeof(*ingestReply);
        ingestReply->FileId = NT_SUCCESS(status) ? newFileId : 0;
        ingestReply->PhysicalSize = NT_SUCCESS(status) ? physicalSize : 0;
        ingestReply->Reserved = 0;
        replyLength = sizeof(*ingestReply);
        status = STATUS_SUCCESS;
        break;
    }

    case ENC_MSG_INGEST_DIRECTORY:
    {
        ENC_INGEST_DIRECTORY_REQUEST directoryRequest;
        PENC_INGEST_DIRECTORY_REPLY directoryReply =
            (PENC_INGEST_DIRECTORY_REPLY)OutputBuffer;
        UNICODE_STRING directoryPath;
        PFLT_INSTANCE directoryInstance = NULL;
        ULONGLONG directoryFileId = 0;

        if (header.Size != sizeof(directoryRequest) ||
            InputBufferLength < sizeof(directoryRequest) ||
            OutputBufferLength < sizeof(ENC_INGEST_DIRECTORY_REPLY)) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }

        if (InterlockedCompareExchange(&g_EncServiceHandshaken, 1, 1) != 1) {
            status = STATUS_INVALID_DEVICE_STATE;
            break;
        }

        RtlCopyMemory(&directoryRequest, InputBuffer, sizeof(directoryRequest));

        if (directoryRequest.PathChars == 0 ||
            directoryRequest.PathChars >= ENC_CONTROL_PATH_CHARS ||
            directoryRequest.Path[directoryRequest.PathChars] != L'\0' ||
            (directoryRequest.Mask & ~ENC_PERM_ALL) != 0) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }

        directoryPath.Buffer = directoryRequest.Path;
        directoryPath.Length =
            (USHORT)(directoryRequest.PathChars * sizeof(WCHAR));
        directoryPath.MaximumLength = (USHORT)sizeof(directoryRequest.Path);

        status = EncServiceInstanceFromPath(&directoryPath, &directoryInstance);
        if (!NT_SUCCESS(status)) {
            break;
        }

        status = EncIngestDirectory(directoryInstance, &directoryPath,
                                    directoryRequest.Mask, &directoryFileId);
        FltObjectDereference(directoryInstance);

        directoryReply->Header.Status = (ULONG)status;
        directoryReply->Header.Size = sizeof(*directoryReply);
        directoryReply->FileId = NT_SUCCESS(status) ? directoryFileId : 0;
        directoryReply->Mask = NT_SUCCESS(status) ? directoryRequest.Mask : 0;
        directoryReply->Reserved = 0;
        replyLength = sizeof(*directoryReply);
        status = STATUS_SUCCESS;
        break;
    }

    case ENC_MSG_DELETE_FILE:
    {
        ENC_DELETE_FILE_REQUEST deleteRequest;
        PENC_DELETE_FILE_REPLY deleteReply = (PENC_DELETE_FILE_REPLY)OutputBuffer;
        UNICODE_STRING deletePath;
        PFLT_INSTANCE deleteInstance = NULL;

        if (header.Size != sizeof(deleteRequest) ||
            InputBufferLength < sizeof(deleteRequest) ||
            OutputBufferLength < sizeof(ENC_DELETE_FILE_REPLY)) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }

        if (InterlockedCompareExchange(&g_EncServiceHandshaken, 1, 1) != 1) {
            status = STATUS_INVALID_DEVICE_STATE;
            break;
        }

        RtlCopyMemory(&deleteRequest, InputBuffer, sizeof(deleteRequest));

        if (deleteRequest.PathChars == 0 ||
            deleteRequest.PathChars >= ENC_CONTROL_PATH_CHARS ||
            deleteRequest.Path[deleteRequest.PathChars] != L'\0' ||
            deleteRequest.Reserved != 0) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }

        deletePath.Buffer = deleteRequest.Path;
        deletePath.Length = (USHORT)(deleteRequest.PathChars * sizeof(WCHAR));
        deletePath.MaximumLength = (USHORT)sizeof(deleteRequest.Path);

        status = EncServiceInstanceFromPath(&deletePath, &deleteInstance);

        if (NT_SUCCESS(status)) {
            status = EncDeleteFileByPath(deleteInstance, &deletePath);
            FltObjectDereference(deleteInstance);
        }

        deleteReply->Header.Status = (ULONG)status;
        deleteReply->Header.Size = sizeof(*deleteReply);
        deleteReply->Reserved[0] = 0;
        deleteReply->Reserved[1] = 0;
        replyLength = sizeof(*deleteReply);
        status = STATUS_SUCCESS;
        break;
    }

    case ENC_MSG_SET_LEASE:
    {
        ENC_SET_LEASE_REQUEST leaseRequest;
        PENC_SET_LEASE_REPLY leaseReply = (PENC_SET_LEASE_REPLY)OutputBuffer;

        if (header.Size != sizeof(leaseRequest) ||
            InputBufferLength < sizeof(leaseRequest) ||
            OutputBufferLength < sizeof(ENC_SET_LEASE_REPLY)) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }

        if (InterlockedCompareExchange(&g_EncServiceHandshaken, 1, 1) != 1) {
            status = STATUS_INVALID_DEVICE_STATE;
            break;
        }

        RtlCopyMemory(&leaseRequest, InputBuffer, sizeof(leaseRequest));

        if (leaseRequest.ValidSeconds == 0 ||
            leaseRequest.ValidSeconds > 86400 ||
            leaseRequest.Reserved != 0) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }

        EncServiceSetLease(leaseRequest.ValidSeconds);

        leaseReply->Header.Status = STATUS_SUCCESS;
        leaseReply->Header.Size = sizeof(*leaseReply);
        leaseReply->State = ENC_BOX_STATE_ACTIVE;
        leaseReply->Reserved = 0;
        replyLength = sizeof(*leaseReply);
        status = STATUS_SUCCESS;
        break;
    }

    default:

        status = STATUS_NOT_SUPPORTED;
        break;
    }

    *ReturnOutputBufferLength = replyLength;

    return status;
}
