/*++

Module Name:

    Sandbox.c

Abstract:

    See Sandbox.h. The pieces:

      * a fixed process table keyed by PsGetProcessStartKey, with the verdict
        bound lazily (image path + logon identity) and stamped with the policy
        generation it was computed under;
      * a process-create notify routine that copies a parent's sandbox id to
        direct children (the inheritance the design asks for: WPS/Office start
        helpers);
      * the overlay path mapping and its per-group directory;
      * a one-shot redirect ledger, so the restarted create that the
        STATUS_REPARSE produces is the only open of an overlay path that is
        admitted;
      * the write / set-information / section gates that keep a sandboxed
        process from touching a real out-of-box file;
      * overlay files are EDLP containers (ENC_HEADER_FLAG_OVERLAY), so an
        overlay temp is ciphertext at rest like a box file;
      * the commit (Doc/10 §8.1): a rename of the group's own overlay entry
        over an existing in-box file publishes an in-box header and lets the
        file system replace the document atomically (EncSandboxCommitToBox).

    Everything here is fail-closed in the direction that matters: when the
    driver cannot tell whether a caller is sandboxed (no name, no image path,
    a full table) the caller is treated as NOT sandboxed for reads - it then
    takes the ordinary rules, where the B21 write guard still applies - but a
    create that IS known to be sandboxed is refused whenever its overlay
    decision cannot be made.

Environment:

    Kernel mode (file system minifilter)

--*/

#include "Driver.h"
#include "CallbacksPrivate.h"
#include "FilePermissions.h"
#include "Sandbox.h"

//
// Overlay path shape:
//
//   <overlay root>\<sandbox id 16 hex>\<SHA-256(path) 32 hex>-<leaf, max 96>
//
// The id directory separates applications (and logon sessions); the hashed
// name keeps two distinct original paths distinct even when their leaves are
// equal or truncated, which is what makes the mapping a function of the path.
//
#define ENC_SANDBOX_ID_CHARS       16u
#define ENC_SANDBOX_HASH_CHARS     32u
#define ENC_SANDBOX_LEAF_CHARS     96u

//
// Fixed tables: no allocation on any hot path, so a sandbox miss can never be
// an allocation failure. The process table is a direct-mapped cache with a
// small probe window; a miss (evicted or never seen) is re-evaluated.
//
#define ENC_SANDBOX_PROCESS_SLOTS  256u
#define ENC_SANDBOX_PROCESS_PROBE  8u
#define ENC_SANDBOX_REDIRECT_SLOTS 32u

//
// A redirect grant is only good for the restarted create that follows it. The
// window is generous (30 s) because only the timer resolution matters here: a
// grant that is never consumed is simply overwritten.
//
#define ENC_SANDBOX_REDIRECT_WINDOW (30ull * 10000000ull)

typedef struct _ENC_SANDBOX_PROCESS {

    ULONG64 StartKey;           // process instance key; 0 = not bound
    ULONG64 SandboxId;
    ULONG   ProcessId;
    LONG    Generation;         // policy generation the verdict belongs to
    BOOLEAN Used;
    BOOLEAN Bound;
    BOOLEAN Sandboxed;

} ENC_SANDBOX_PROCESS, *PENC_SANDBOX_PROCESS;

typedef struct _ENC_SANDBOX_REDIRECT {

    ULONG64 StartKey;
    PETHREAD Thread;
    ULONG64 PathHash;
    ULONG64 Tick;
    LONG    Armed;

} ENC_SANDBOX_REDIRECT, *PENC_SANDBOX_REDIRECT;

static ENC_SANDBOX_PROCESS g_EncSandboxProcesses[ENC_SANDBOX_PROCESS_SLOTS];
static KSPIN_LOCK g_EncSandboxProcessLock;
static ULONG g_EncSandboxProcessNext;

static ENC_SANDBOX_REDIRECT g_EncSandboxRedirects[ENC_SANDBOX_REDIRECT_SLOTS];
static KSPIN_LOCK g_EncSandboxRedirectLock;
static ULONG g_EncSandboxRedirectNext;

static BOOLEAN g_EncSandboxNotifyRegistered = FALSE;

//
// Directory change notification projection. A sandboxed notify IRP cannot be
// forwarded to the real directory (the overlay writes never touch it), so it
// is pended here. Overlay namespace mutations publish an event; the worker
// fills the waiting FILE_NOTIFY_INFORMATION buffer and completes the IRP.
//
// This first slice covers create/rename/delete for overlay entries. Native
// changes to the real directory are not merged yet.
//
#define ENC_SANDBOX_NOTIFY_EVENT_LIMIT 64u

typedef struct _ENC_SANDBOX_NOTIFY_EVENT {
    LIST_ENTRY Link;
    ULONG64 SandboxId;
    UNICODE_STRING Directory;
    UNICODE_STRING Name;
    ULONG Action;
} ENC_SANDBOX_NOTIFY_EVENT, *PENC_SANDBOX_NOTIFY_EVENT;

typedef struct _ENC_SANDBOX_NOTIFY_NAME {
    LIST_ENTRY Link;
    UNICODE_STRING Name;
} ENC_SANDBOX_NOTIFY_NAME, *PENC_SANDBOX_NOTIFY_NAME;

typedef struct _ENC_SANDBOX_NOTIFY_WAIT {
    LIST_ENTRY Link;
    PFLT_CALLBACK_DATA Data;
    PFLT_INSTANCE Instance;
    ULONG64 SandboxId;
    UNICODE_STRING Directory;
    LIST_ENTRY RealNames;
    ULONG CompletionFilter;
    LARGE_INTEGER Deadline;
    BOOLEAN RealNamesReady;
    BOOLEAN WatchTree;
} ENC_SANDBOX_NOTIFY_WAIT, *PENC_SANDBOX_NOTIFY_WAIT;

static LIST_ENTRY g_EncSandboxNotifyEvents;
static LIST_ENTRY g_EncSandboxNotifyWaits;
static KSPIN_LOCK g_EncSandboxNotifyLock;
static KEVENT g_EncSandboxNotifyWake;
static PETHREAD g_EncSandboxNotifyThread;
static volatile LONG g_EncSandboxNotifyStop;
static BOOLEAN g_EncSandboxNotifyStarted;

static KMUTEX g_EncSandboxNamespaceLock;
static volatile LONG g_EncSandboxDirectoryGeneration;
static LIST_ENTRY g_EncSandboxNamespaces;
static BOOLEAN g_EncSandboxNamespaceInitialized;

static VOID EncSandboxFreeNamespaces(VOID);
static VOID EncSandboxNotifyWorker(_In_ PVOID Context);
static VOID EncSandboxNotifyCancelAll(VOID);
static VOID EncSandboxNotifyPublish(
    _In_ ULONG64 SandboxId,
    _In_ PCUNICODE_STRING Logical,
    _In_ ULONG Action
    );
static NTSTATUS EncSandboxDirectoryContext(
    _In_ PCFLT_RELATED_OBJECTS Objects,
    _Outptr_ PENC_SANDBOX_HANDLE_CONTEXT *Context
    );

//
// FNV-1a over the up-cased string. Used for the process table's slot index,
// the redirect ledger's path key and the sandbox id; never for content, so a
// collision can only alias a path inside one and the same sandbox group.
//
#define ENC_SANDBOX_FNV_OFFSET 1469598103934665603ull
#define ENC_SANDBOX_FNV_PRIME  1099511628211ull

static
ULONGLONG
EncSandboxHashPath(
    _In_ PCUNICODE_STRING Path
    )
/*++

Routine Description:

    Case-insensitive FNV-1a over an NT path.

    PASSIVE_LEVEL only: RtlUpcaseUnicodeChar is pageable code, so a caller that
    already holds a spinlock (IRQL DISPATCH_LEVEL) must compute the hash before
    acquiring it. The 2026-12-06 Driver Verifier round caught the opposite order
    (EncSandboxNoteRedirect hashed inside its lock): bugcheck 0xA,
    IRQL_NOT_LESS_OR_EQUAL at nt!RtlUpcaseUnicodeChar with the page paged out.

--*/
{
    ULONGLONG hash = ENC_SANDBOX_FNV_OFFSET;
    ULONG chars;
    ULONG i;

    if (Path == NULL || Path->Buffer == NULL) {
        return 0;
    }

    chars = Path->Length / sizeof(WCHAR);

    for (i = 0; i < chars; i++) {
        hash ^= (ULONGLONG)(USHORT)RtlUpcaseUnicodeChar(Path->Buffer[i]);
        hash *= ENC_SANDBOX_FNV_PRIME;
    }

    return hash;
}


static
ULONG
EncSandboxProcessBase(
    _In_ ULONG64 StartKey
    )
{
    ULONG64 mixed = StartKey;

    mixed ^= mixed >> 33;
    mixed *= 0xFF51AFD7ED558CCDull;
    mixed ^= mixed >> 33;

    return (ULONG)mixed & (ENC_SANDBOX_PROCESS_SLOTS - 1u);
}


//
// Exact-instance lookup inside the probe window. The caller holds the lock.
//
static
PENC_SANDBOX_PROCESS
EncSandboxFindLocked(
    _In_ ULONG64 StartKey
    )
{
    ULONG base = EncSandboxProcessBase(StartKey);
    ULONG i;

    if (StartKey == 0) {
        return NULL;
    }

    for (i = 0; i < ENC_SANDBOX_PROCESS_PROBE; i++) {
        PENC_SANDBOX_PROCESS entry =
            &g_EncSandboxProcesses[(base + i) &
                                   (ENC_SANDBOX_PROCESS_SLOTS - 1u)];

        if (entry->Used && entry->Bound && entry->StartKey == StartKey) {
            return entry;
        }
    }

    return NULL;
}


//
// Publishes one verdict. The caller holds the lock. Prefers a free slot inside
// the probe window, then a slot holding another verdict for the same process,
// then evicts the window's first slot (that process is simply re-evaluated the
// next time it shows up).
//
static
VOID
EncSandboxStoreLocked(
    _In_ ULONG64 StartKey,
    _In_ ULONG ProcessId,
    _In_ BOOLEAN Sandboxed,
    _In_ ULONG64 SandboxId,
    _In_ LONG Generation
    )
{
    ULONG base = EncSandboxProcessBase(StartKey);
    ULONG i;
    PENC_SANDBOX_PROCESS target = NULL;

    for (i = 0; i < ENC_SANDBOX_PROCESS_PROBE; i++) {
        PENC_SANDBOX_PROCESS entry =
            &g_EncSandboxProcesses[(base + i) &
                                   (ENC_SANDBOX_PROCESS_SLOTS - 1u)];

        if (entry->Used && entry->Bound && entry->StartKey == StartKey) {
            target = entry;
            break;
        }

        if (!entry->Used && target == NULL) {
            target = entry;
        }
    }

    if (target == NULL) {
        target = &g_EncSandboxProcesses[base];
    }

    RtlZeroMemory(target, sizeof(*target));
    target->StartKey = StartKey;
    target->SandboxId = Sandboxed ? SandboxId : 0;
    target->ProcessId = ProcessId;
    target->Generation = Generation;
    target->Used = TRUE;
    target->Bound = (StartKey != 0);
    target->Sandboxed = Sandboxed;
}


//
// A direct child inherits the parent's group. The entry stays unbound (no
// start key yet) until the child's first lookup, which is also what keeps a
// PID that is recycled inside that window from inheriting anything: the entry
// is removed by the exit notification below.
//
static
VOID
EncSandboxStoreInheritedLocked(
    _In_ ULONG ChildId,
    _In_ ULONG64 SandboxId,
    _In_ LONG Generation
    )
{
    ULONG i;
    PENC_SANDBOX_PROCESS target = NULL;

    for (i = 0; i < ENC_SANDBOX_PROCESS_SLOTS; i++) {
        PENC_SANDBOX_PROCESS entry = &g_EncSandboxProcesses[i];

        if (!entry->Used) {
            target = entry;
            break;
        }

        if (!entry->Bound && entry->ProcessId == ChildId) {
            target = entry;
            break;
        }
    }

    if (target == NULL) {
        target = &g_EncSandboxProcesses[
            (g_EncSandboxProcessNext++) & (ENC_SANDBOX_PROCESS_SLOTS - 1u)];
    }

    RtlZeroMemory(target, sizeof(*target));
    target->ProcessId = ChildId;
    target->SandboxId = SandboxId;
    target->Generation = Generation;
    target->Used = TRUE;
    target->Bound = FALSE;
    target->Sandboxed = TRUE;
}


static
VOID
EncSandboxProcessNotify(
    _In_ HANDLE ParentId,
    _In_ HANDLE ProcessId,
    _In_ BOOLEAN Create
    )
/*++

Routine Description:

    Create: copies the parent's sandbox id to a direct child, so the helper
    processes an application starts stay in its group (MVP covers direct
    children; a reparented broker helper is a known limit, Doc/10 §10).

    Exit: drops every entry of the process, which is what bounds the table and
    keeps a recycled PID from inheriting.

    Runs for every process create/exit on the machine: no allocation, one spin
    lock, and an immediate return while no sandbox profile is published.

--*/
{
    KIRQL oldIrql;
    ULONG i;
    ULONG childId = (ULONG)(ULONG_PTR)ProcessId;
    LONG generation;

    if (Create) {

        ULONG parentId = (ULONG)(ULONG_PTR)ParentId;
        ULONG64 sandboxId = 0;
        BOOLEAN found = FALSE;

        if (!EncSandboxActive() || parentId == 0 || childId == 0) {
            return;
        }

        generation = EncPolicyGeneration();

        KeAcquireSpinLock(&g_EncSandboxProcessLock, &oldIrql);

        for (i = 0; i < ENC_SANDBOX_PROCESS_SLOTS; i++) {
            PENC_SANDBOX_PROCESS entry = &g_EncSandboxProcesses[i];

            if (entry->Used &&
                entry->Sandboxed &&
                entry->ProcessId == parentId &&
                entry->Generation == generation) {

                sandboxId = entry->SandboxId;
                found = TRUE;
                break;
            }
        }

        if (found) {
            EncSandboxStoreInheritedLocked(childId, sandboxId, generation);
        }

        KeReleaseSpinLock(&g_EncSandboxProcessLock, oldIrql);

        return;
    }

    if (childId == 0) {
        return;
    }

    KeAcquireSpinLock(&g_EncSandboxProcessLock, &oldIrql);

    for (i = 0; i < ENC_SANDBOX_PROCESS_SLOTS; i++) {
        PENC_SANDBOX_PROCESS entry = &g_EncSandboxProcesses[i];

        if (entry->Used && entry->ProcessId == childId) {
            RtlZeroMemory(entry, sizeof(*entry));
        }
    }

    KeReleaseSpinLock(&g_EncSandboxProcessLock, oldIrql);
}


VOID
EncSandboxInitialize(
    VOID
    )
{
    NTSTATUS status;

    KeInitializeSpinLock(&g_EncSandboxProcessLock);
    KeInitializeSpinLock(&g_EncSandboxRedirectLock);
    KeInitializeSpinLock(&g_EncSandboxNotifyLock);
    KeInitializeEvent(&g_EncSandboxNotifyWake, NotificationEvent, FALSE);
    InitializeListHead(&g_EncSandboxNotifyEvents);
    InitializeListHead(&g_EncSandboxNotifyWaits);
    InterlockedExchange(&g_EncSandboxNotifyStop, 0);
    g_EncSandboxNotifyStarted = FALSE;
    g_EncSandboxNotifyThread = NULL;
    KeInitializeMutex(&g_EncSandboxNamespaceLock, 0);
    InitializeListHead(&g_EncSandboxNamespaces);
    g_EncSandboxNamespaceInitialized = TRUE;

    RtlZeroMemory(g_EncSandboxProcesses, sizeof(g_EncSandboxProcesses));
    RtlZeroMemory(g_EncSandboxRedirects, sizeof(g_EncSandboxRedirects));

    g_EncSandboxProcessNext = 0;
    g_EncSandboxRedirectNext = 0;

    status = PsSetCreateProcessNotifyRoutine(EncSandboxProcessNotify, FALSE);

    if (NT_SUCCESS(status)) {
        g_EncSandboxNotifyRegistered = TRUE;
        ENC_DBG("sandbox: process-group inheritance armed\n");
    } else {
        //
        // Without the notify only the profile image itself is sandboxed; its
        // helper processes are not. That is a functional limit, not a security
        // one (a helper then takes the ordinary B21 rules), so the driver still
        // loads - but the operator must see it.
        //
        ENC_DBG("sandbox: process notify unavailable (0x%08X); "
                "helper inheritance disabled\n",
                status);
    }

    {
        HANDLE threadHandle = NULL;

        status = PsCreateSystemThread(&threadHandle,
                                      THREAD_ALL_ACCESS,
                                      NULL,
                                      NULL,
                                      NULL,
                                      EncSandboxNotifyWorker,
                                      NULL);
        if (NT_SUCCESS(status)) {
            (VOID)ObReferenceObjectByHandle(threadHandle,
                                            THREAD_ALL_ACCESS,
                                            *PsThreadType,
                                            KernelMode,
                                            (PVOID *)&g_EncSandboxNotifyThread,
                                            NULL);
            ZwClose(threadHandle);
            g_EncSandboxNotifyStarted = TRUE;
        } else {
            ENC_DBG("sandbox: directory-notify worker unavailable (0x%08X)\n",
                    status);
        }
    }
}


VOID
EncSandboxUninitialize(
    VOID
    )
{
    if (g_EncSandboxNotifyRegistered) {
        //
        // Returns after no callback is running; the routine only touches the
        // static tables below, which are not freed by this driver.
        //
        PsSetCreateProcessNotifyRoutine(EncSandboxProcessNotify, TRUE);
        g_EncSandboxNotifyRegistered = FALSE;
    }

    RtlZeroMemory(g_EncSandboxProcesses, sizeof(g_EncSandboxProcesses));
    RtlZeroMemory(g_EncSandboxRedirects, sizeof(g_EncSandboxRedirects));

    if (g_EncSandboxNotifyStarted && g_EncSandboxNotifyThread != NULL) {
        InterlockedExchange(&g_EncSandboxNotifyStop, 1);
        KeSetEvent(&g_EncSandboxNotifyWake, IO_NO_INCREMENT, FALSE);
        KeWaitForSingleObject(g_EncSandboxNotifyThread, Executive, KernelMode,
                              FALSE, NULL);
        ObDereferenceObject(g_EncSandboxNotifyThread);
        g_EncSandboxNotifyThread = NULL;
        g_EncSandboxNotifyStarted = FALSE;
    }
    EncSandboxNotifyCancelAll();

    if (g_EncSandboxNamespaceInitialized) {
        EncSandboxFreeNamespaces();
        g_EncSandboxNamespaceInitialized = FALSE;
    }
}


BOOLEAN
EncSandboxActive(
    VOID
    )
{
    return EncPolicySandboxActive();
}


BOOLEAN
EncSandboxIsInternalPath(
    _In_ PCUNICODE_STRING NormalizedPath
    )
{
    UNICODE_STRING root;

    EncPolicyOverlayRoot(&root);

    if (root.Length == 0 || NormalizedPath == NULL) {
        return FALSE;
    }

    return EncPolicyPathHasPrefix(&root, NormalizedPath);
}


VOID
EncSandboxFreePath(
    _Inout_ PUNICODE_STRING Path
    )
{
    if (Path == NULL) {
        return;
    }

    if (Path->Buffer != NULL) {
        ExFreePoolWithTag(Path->Buffer, ENC_POOL_TAG);
    }

    RtlZeroMemory(Path, sizeof(*Path));
}


//
// The sandbox id: the image path and the logon identity of the caller. Two
// applications never share a directory, and neither do two users (or the same
// user in two logon sessions) - which is what keeps one application's overlay
// plaintext out of another's reach even though the directories live side by
// side.
//
static
ULONGLONG
EncSandboxComputeId(
    _In_ PCUNICODE_STRING ImagePath
    )
{
    ULONGLONG hash = EncSandboxHashPath(ImagePath);
    PACCESS_TOKEN token;
    LUID authenticationId;

    RtlZeroMemory(&authenticationId, sizeof(authenticationId));

    token = PsReferencePrimaryToken(PsGetCurrentProcess());

    if (token != NULL) {

        //
        // SeQueryAuthenticationIdToken writes into the caller's LUID: no
        // allocation, so there is no buffer whose ownership could be got
        // wrong on an error path.
        //
        if (NT_SUCCESS(SeQueryAuthenticationIdToken(token, &authenticationId))) {
            hash ^= (ULONGLONG)authenticationId.LowPart;
            hash *= ENC_SANDBOX_FNV_PRIME;
            hash ^= (ULONGLONG)authenticationId.HighPart;
            hash *= ENC_SANDBOX_FNV_PRIME;
        }

        PsDereferencePrimaryToken(token);
    }

    if (hash == 0) {
        hash = 1;
    }

    return hash;
}


static
BOOLEAN
EncSandboxEvaluateCaller(
    _Out_ PULONGLONG SandboxId
    )
{
    PEPROCESS process = PsGetCurrentProcess();
    PUNICODE_STRING imagePath = NULL;
    BOOLEAN sandboxed = FALSE;

    *SandboxId = 0;

    if (!NT_SUCCESS(SeLocateProcessImageName(process, &imagePath)) ||
        imagePath == NULL) {

        return FALSE;
    }

    if (EncPolicyImageIsSandboxed(imagePath)) {
        *SandboxId = EncSandboxComputeId(imagePath);
        sandboxed = TRUE;
    }

    ExFreePool(imagePath);

    return sandboxed;
}


ULONG
EncSandboxActiveIds(
    _Out_writes_to_(Max, return) PULONGLONG Ids,
    _In_ ULONG Max
    )
{
    KIRQL oldIrql;
    ULONG count = 0;

    if (Ids == NULL || Max == 0) {
        return 0;
    }

    KeAcquireSpinLock(&g_EncSandboxProcessLock, &oldIrql);

    for (ULONG i = 0; i < ENC_SANDBOX_PROCESS_SLOTS && count < Max; i++) {
        ULONGLONG id = g_EncSandboxProcesses[i].SandboxId;
        BOOLEAN seen = FALSE;

        if (!g_EncSandboxProcesses[i].Used ||
            !g_EncSandboxProcesses[i].Sandboxed || id == 0) {
            continue;
        }

        for (ULONG j = 0; j < count; j++) {
            if (Ids[j] == id) {
                seen = TRUE;
                break;
            }
        }

        if (!seen) {
            Ids[count++] = id;
        }
    }

    KeReleaseSpinLock(&g_EncSandboxProcessLock, oldIrql);
    return count;
}


BOOLEAN
EncSandboxCallerSandboxId(
    _Out_ PULONGLONG SandboxId
    )
/*++

Routine Description:

    The per-process verdict. Fast path: one probe-window lookup under the spin
    lock. Second path: an unbound entry the create notification left for this
    PID (sandbox group inheritance). Slow path: query the image path and cache
    the answer for this policy generation.

--*/
{
    PEPROCESS process;
    ULONG64 startKey;
    ULONG pid;
    LONG generation;
    KIRQL oldIrql;
    ULONG i;
    BOOLEAN decided = FALSE;
    BOOLEAN sandboxed = FALSE;
    ULONG64 id = 0;

    *SandboxId = 0;

    if (!EncSandboxActive()) {
        return FALSE;
    }

    process = PsGetCurrentProcess();
    startKey = (ULONG64)PsGetProcessStartKey(process);
    pid = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
    generation = EncPolicyGeneration();

    KeAcquireSpinLock(&g_EncSandboxProcessLock, &oldIrql);

    if (startKey != 0) {
        PENC_SANDBOX_PROCESS entry = EncSandboxFindLocked(startKey);

        if (entry != NULL) {
            if (entry->Generation == generation) {
                decided = TRUE;
                sandboxed = entry->Sandboxed;
                id = entry->SandboxId;
            } else {
                //
                // The verdict was computed under a policy the service has
                // since replaced; the same process must be re-evaluated.
                //
                RtlZeroMemory(entry, sizeof(*entry));
            }
        }
    }

    if (!decided && startKey != 0) {

        for (i = 0; i < ENC_SANDBOX_PROCESS_SLOTS; i++) {
            PENC_SANDBOX_PROCESS entry = &g_EncSandboxProcesses[i];

            if (!entry->Used || entry->Bound || entry->ProcessId != pid) {
                continue;
            }

            if (entry->Generation != generation || !entry->Sandboxed) {
                RtlZeroMemory(entry, sizeof(*entry));
                break;
            }

            //
            // Inherited from the parent: publish it as this instance's verdict
            // so the next lookup takes the fast path.
            //
            id = entry->SandboxId;
            RtlZeroMemory(entry, sizeof(*entry));
            EncSandboxStoreLocked(startKey, pid, TRUE, id, generation);

            decided = TRUE;
            sandboxed = TRUE;
            break;
        }
    }

    KeReleaseSpinLock(&g_EncSandboxProcessLock, oldIrql);

    if (decided) {
        *SandboxId = sandboxed ? id : 0;
        return sandboxed;
    }

    //
    // Querying the process image is a PASSIVE operation. A create/write that
    // arrives above it (paging write-back, kernel requestor) is not a
    // sandboxed caller: the app's own I/O is user mode and arrives at PASSIVE.
    //
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        return FALSE;
    }

    sandboxed = EncSandboxEvaluateCaller(&id);

    if (startKey != 0) {
        KeAcquireSpinLock(&g_EncSandboxProcessLock, &oldIrql);
        EncSandboxStoreLocked(startKey, pid, sandboxed, id, generation);
        KeReleaseSpinLock(&g_EncSandboxProcessLock, oldIrql);
    }

    *SandboxId = sandboxed ? id : 0;

    return sandboxed;
}


BOOLEAN
EncSandboxCallerIsSandboxed(
    VOID
    )
{
    ULONGLONG id = 0;

    return EncSandboxCallerSandboxId(&id);
}


//
// Volume prefix of an NT device path ("\Device\Xxx"). FALSE when the path does
// not have that shape (a DOS path, a relative name).
//
static
BOOLEAN
EncSandboxVolumePrefix(
    _In_ PCUNICODE_STRING Path,
    _Out_ PUNICODE_STRING Volume
    )
{
    static const WCHAR devicePrefix[] = L"\\Device\\";
    ULONG chars = (ULONG)(Path->Length / sizeof(WCHAR));
    ULONG index;

    RtlZeroMemory(Volume, sizeof(*Volume));

    if (Path->Buffer == NULL || chars < 10) {
        return FALSE;
    }

    for (index = 0; index < 8; index++) {
        if (RtlUpcaseUnicodeChar(Path->Buffer[index]) !=
            RtlUpcaseUnicodeChar(devicePrefix[index])) {
            return FALSE;
        }
    }

    for (index = 8; index < chars; index++) {
        if (Path->Buffer[index] == L'\\') {
            Volume->Buffer = Path->Buffer;
            Volume->Length = (USHORT)(index * sizeof(WCHAR));
            Volume->MaximumLength = Volume->Length;
            return TRUE;
        }
    }

    Volume->Buffer = Path->Buffer;
    Volume->Length = Path->Length;
    Volume->MaximumLength = Volume->Length;
    return TRUE;
}


static
BOOLEAN
EncSandboxSameVolume(
    _In_ PCUNICODE_STRING First,
    _In_ PCUNICODE_STRING Second
    )
{
    UNICODE_STRING firstVolume;
    UNICODE_STRING secondVolume;

    if (!EncSandboxVolumePrefix(First, &firstVolume) ||
        !EncSandboxVolumePrefix(Second, &secondVolume)) {

        return FALSE;
    }

    return RtlEqualUnicodeString(&firstVolume, &secondVolume, TRUE);
}


NTSTATUS
EncSandboxBuildOverlayPath(
    _In_ PCUNICODE_STRING OriginalPath,
    _Out_ PUNICODE_STRING OverlayPath
    )
{
    NTSTATUS status;
    UNICODE_STRING root;
    ULONGLONG sandboxId = 0;
    UCHAR digest[32];
    WCHAR idHex[ENC_SANDBOX_ID_CHARS + 1];
    WCHAR hashHex[ENC_SANDBOX_HASH_CHARS + 1];
    static const WCHAR hexDigits[] = L"0123456789abcdef";
    ULONG chars;
    ULONG index;
    ULONG leafStart = 0;
    ULONG leafChars = 0;
    ULONG rootChars;
    ULONG totalChars;
    ULONG offset;
    PWCH buffer;

    RtlZeroMemory(OverlayPath, sizeof(*OverlayPath));

    if (OriginalPath == NULL || OriginalPath->Buffer == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    EncPolicyOverlayRoot(&root);

    if (root.Length == 0) {
        return STATUS_DEVICE_NOT_READY;
    }

    if (!EncSandboxCallerSandboxId(&sandboxId)) {
        return STATUS_ACCESS_DENIED;
    }

    if (!EncSandboxSameVolume(OriginalPath, &root)) {
        //
        // The redirect would name a file on another volume than the one the
        // create's instance belongs to, and the driver's own directory create
        // would use the wrong instance. Cross-volume sandboxing is explicitly
        // out of scope (Doc/10 §1.3), so it fails closed.
        //
        return STATUS_NOT_SAME_DEVICE;
    }

    status = EncFileHashUpcasedPath(OriginalPath, digest);

    if (!NT_SUCCESS(status)) {
        return status;
    }

    for (index = 0; index < ENC_SANDBOX_ID_CHARS / 2; index++) {
        idHex[index * 2] = hexDigits[(sandboxId >> ((7 - index) * 8)) & 0xFull];
        idHex[index * 2 + 1] =
            hexDigits[(sandboxId >> ((7 - index) * 8 + 4)) & 0xFull];
    }
    idHex[ENC_SANDBOX_ID_CHARS] = L'\0';

    for (index = 0; index < 16; index++) {
        hashHex[index * 2] = hexDigits[(digest[index] >> 4) & 0xFu];
        hashHex[index * 2 + 1] = hexDigits[digest[index] & 0xFu];
    }
    hashHex[ENC_SANDBOX_HASH_CHARS] = L'\0';

    chars = OriginalPath->Length / sizeof(WCHAR);
    leafStart = chars;

    for (index = chars; index > 0; index--) {
        if (OriginalPath->Buffer[index - 1] == L'\\') {
            leafStart = index;
            leafChars = chars - index;
            break;
        }
    }

    if (leafChars > ENC_SANDBOX_LEAF_CHARS) {
        leafChars = ENC_SANDBOX_LEAF_CHARS;
    }

    rootChars = root.Length / sizeof(WCHAR);

    totalChars = rootChars + 1 + ENC_SANDBOX_ID_CHARS + 1 +
                 ENC_SANDBOX_HASH_CHARS + 1 + leafChars;

    if (totalChars + 1 > 0x7FFFu) {
        return STATUS_NAME_TOO_LONG;
    }

    buffer = ExAllocatePool2(POOL_FLAG_NON_PAGED,
                             ((SIZE_T)totalChars + 1) * sizeof(WCHAR),
                             ENC_POOL_TAG);

    if (buffer == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    offset = 0;
    RtlCopyMemory(buffer + offset, root.Buffer, root.Length);
    offset += rootChars;

    buffer[offset++] = L'\\';
    RtlCopyMemory(buffer + offset, idHex, ENC_SANDBOX_ID_CHARS * sizeof(WCHAR));
    offset += ENC_SANDBOX_ID_CHARS;

    buffer[offset++] = L'\\';
    RtlCopyMemory(buffer + offset, hashHex, ENC_SANDBOX_HASH_CHARS * sizeof(WCHAR));
    offset += ENC_SANDBOX_HASH_CHARS;

    buffer[offset++] = L'-';
    RtlCopyMemory(buffer + offset,
                  OriginalPath->Buffer + leafStart,
                  leafChars * sizeof(WCHAR));
    offset += leafChars;

    buffer[offset] = L'\0';

    OverlayPath->Buffer = buffer;
    OverlayPath->Length = (USHORT)(offset * sizeof(WCHAR));
    OverlayPath->MaximumLength = (USHORT)((offset + 1) * sizeof(WCHAR));

    //
    // Defensive: the policy parser already refuses an overlay root that lies
    // inside a policy root, but an overlay file that is "in box" would take
    // the A/B path on its next open - never build one.
    //
    if (EncPolicyPathIsInBox(OverlayPath)) {
        EncSandboxFreePath(OverlayPath);
        return STATUS_INVALID_DEVICE_STATE;
    }

    return STATUS_SUCCESS;
}


NTSTATUS
EncSandboxEnsureDirectory(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING OverlayPath
    )
{
    UNICODE_STRING directory;
    ULONG chars;
    ULONG index;

    if (Instance == NULL || OverlayPath == NULL ||
        OverlayPath->Buffer == NULL) {

        return STATUS_INVALID_PARAMETER;
    }

    chars = OverlayPath->Length / sizeof(WCHAR);

    for (index = chars; index > 0; index--) {
        if (OverlayPath->Buffer[index - 1] == L'\\') {
            break;
        }
    }

    if (index <= 1) {
        return STATUS_INVALID_PARAMETER;
    }

    directory.Buffer = OverlayPath->Buffer;
    directory.Length = (USHORT)((index - 1) * sizeof(WCHAR));
    directory.MaximumLength = directory.Length;

    return EncFileCreateHiddenDirectory(Instance, &directory);
}


//
// Copy-up (phase 2, Doc/10 §9): the first WRITE open of an existing real
// out-of-box file by a member of a sandbox group materialises a private copy in
// the overlay. The real file is never modified, and every later open of the
// logical path finds the overlay entry and is redirected to it (the create
// branch redirects whenever the entry exists), so the application still sees
// one stable file.
//
// The 18:48 WPS round is why this exists: the application opened its own
// AppData config/cache/template files for write and every open was denied
// (ten open-denied records, 0xC0000022) - without copy-up a real application
// cannot start at all.
//
// A failure removes the partial copy: a half-written file must never become the
// sandbox's answer to the next open.
//
NTSTATUS
EncSandboxCopyUp(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING SourcePath,
    _In_ PCUNICODE_STRING DestinationPath
    )
{
    NTSTATUS status;
    HANDLE sourceHandle = NULL;
    PFILE_OBJECT sourceObject = NULL;
    HANDLE destinationHandle = NULL;
    PFILE_OBJECT destinationObject = NULL;
    PVOID buffer = NULL;
    LARGE_INTEGER offset = { 0 };
    ULONG length;
    ULONG chunk;
    FILE_BASIC_INFORMATION basic;
    FILE_DISPOSITION_INFORMATION disposition;

    if (Instance == NULL || SourcePath == NULL || DestinationPath == NULL ||
        SourcePath->Buffer == NULL || DestinationPath->Buffer == NULL) {

        return STATUS_INVALID_PARAMETER;
    }

    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        return STATUS_INVALID_DEVICE_STATE;
    }

    //
    // The copy's parent is the per-group directory; copy-up runs before the
    // ordinary create path's own EnsureDirectory call.
    //
    //
    // The 2026-11-23 hang left the ETL with no event at all: the suspect calls
    // in here (FltReadFile/FltWriteFile) are the only driver I/O that can block
    // on a lock the calling application already holds. Log begin/end with the
    // byte count so the next hang names the exact call in the ETL, without a
    // debugger.
    //
    TraceLoggingWrite(g_hEncVaultTraceProvider,
                      "EncSandboxCopy",
                      TraceLoggingLevel(TRACE_LEVEL_INFORMATION),
                      TraceLoggingUInt32(1, "Stage"),
                      TraceLoggingCountedWideString(
                          SourcePath->Buffer,
                          (USHORT)(SourcePath->Length / sizeof(WCHAR)),
                          "Source"),
                      TraceLoggingCountedWideString(
                          DestinationPath->Buffer,
                          (USHORT)(DestinationPath->Length / sizeof(WCHAR)),
                          "Overlay"));

    status = EncSandboxEnsureDirectory(Instance, DestinationPath);

    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = EncFileOpenPath(Instance,
                             SourcePath,
                             FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                             FILE_OPEN,
                             FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT,
                             IO_FORCE_ACCESS_CHECK,
                             FILE_ATTRIBUTE_NORMAL,
                             &sourceHandle,
                             &sourceObject);

    if (!NT_SUCCESS(status)) {
        return status;
    }

    //
    // DELETE is requested only so the failure path can remove the partial copy.
    //
    status = EncFileOpenPath(Instance,
                             DestinationPath,
                             DELETE | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES |
                                 FILE_WRITE_ATTRIBUTES | SYNCHRONIZE,
                             FILE_OVERWRITE_IF,
                             FILE_NON_DIRECTORY_FILE,
                             IO_IGNORE_SHARE_ACCESS_CHECK,
                             FILE_ATTRIBUTE_NORMAL,
                             &destinationHandle,
                             &destinationObject);

    if (!NT_SUCCESS(status)) {
        EncFileCloseHandle(&sourceObject, &sourceHandle);
        return status;
    }

    chunk = 64 * 1024;
    buffer = FltAllocatePoolAlignedWithTag(Instance,
                                           NonPagedPoolNx,
                                           chunk,
                                           ENC_POOL_TAG);

    if (buffer == NULL) {
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto Exit;
    }

    offset.QuadPart = 0;

    for (;;) {
        length = 0;

        status = FltReadFile(Instance,
                             sourceObject,
                             &offset,
                             chunk,
                             buffer,
                             0,
                             &length,
                             NULL,
                             NULL);

        if (status == STATUS_END_OF_FILE) {
            status = STATUS_SUCCESS;
            break;
        }

        if (!NT_SUCCESS(status) || length == 0) {
            break;
        }

        status = FltWriteFile(Instance,
                              destinationObject,
                              &offset,
                              length,
                              buffer,
                              0,
                              NULL,
                              NULL,
                              NULL);

        if (!NT_SUCCESS(status)) {
            break;
        }

        offset.QuadPart += length;
    }

    if (NT_SUCCESS(status)) {
        //
        // Carry the timestamps across so the application's "file is unchanged
        // since I read it" checks still hold, but keep the copy a plain,
        // visible-in-its-own-tree file (the tree is hidden, not each file).
        //
        RtlZeroMemory(&basic, sizeof(basic));

        if (NT_SUCCESS(FltQueryInformationFile(Instance,
                                               sourceObject,
                                               &basic,
                                               sizeof(basic),
                                               FileBasicInformation,
                                               NULL))) {

            basic.FileAttributes &= ~(FILE_ATTRIBUTE_DIRECTORY |
                                      FILE_ATTRIBUTE_REPARSE_POINT |
                                      FILE_ATTRIBUTE_HIDDEN |
                                      FILE_ATTRIBUTE_SYSTEM);
            (VOID)FltSetInformationFile(Instance,
                                        destinationObject,
                                        &basic,
                                        sizeof(basic),
                                        FileBasicInformation);
        }

        //
        // Copy-up is the sandbox's plaintext ingress. The copied bytes must
        // become an overlay EDLP file before the application's redirected
        // create sees it; otherwise an existing AppData/config file would sit
        // in the overlay as plaintext forever (phase B left that to D).
        //
        {
            FLT_RELATED_OBJECTS related = {
                sizeof(FLT_RELATED_OBJECTS), 0, NULL, NULL,
                Instance, destinationObject, NULL
            };

            status = EncConvertSandboxFileInPlace(&related, DestinationPath);
        }
    }

Exit:

    TraceLoggingWrite(g_hEncVaultTraceProvider,
                      "EncSandboxCopy",
                      TraceLoggingLevel(TRACE_LEVEL_INFORMATION),
                      TraceLoggingUInt32(2, "Stage"),
                      TraceLoggingInt32((LONG)status, "Status"),
                      TraceLoggingUInt64((ULONGLONG)offset.QuadPart, "Bytes"),
                      TraceLoggingCountedWideString(
                          SourcePath->Buffer,
                          (USHORT)(SourcePath->Length / sizeof(WCHAR)),
                          "Source"),
                      TraceLoggingCountedWideString(
                          DestinationPath->Buffer,
                          (USHORT)(DestinationPath->Length / sizeof(WCHAR)),
                          "Overlay"));

    if (buffer != NULL) {
        FltFreePoolAlignedWithTag(Instance, buffer, ENC_POOL_TAG);
    }

    if (!NT_SUCCESS(status) && destinationObject != NULL) {
        RtlZeroMemory(&disposition, sizeof(disposition));
        disposition.DeleteFile = TRUE;
        (VOID)FltSetInformationFile(Instance,
                                    destinationObject,
                                    &disposition,
                                    sizeof(disposition),
                                    FileDispositionInformation);
    }

    EncFileCloseHandle(&destinationObject, &destinationHandle);
    EncFileCloseHandle(&sourceObject, &sourceHandle);

    return status;
}


// A catalog entry owns a logical name even when its backing name is empty
// (rename) or its backing file has disappeared (NTFS disposition). In both
// cases no subsequent lookup can fall back to the real file. Backing names
// are stable across rename so existing file objects keep their own data.
typedef struct _ENC_SANDBOX_ENTRY {
    LIST_ENTRY Link;
    UNICODE_STRING Logical;
    UNICODE_STRING Backing;
    BOOLEAN Reserved;
    WCHAR Names[ANYSIZE_ARRAY];
} ENC_SANDBOX_ENTRY, *PENC_SANDBOX_ENTRY;

typedef struct _ENC_SANDBOX_NAMESPACE {
    LIST_ENTRY Link;
    LIST_ENTRY Entries;
    UNICODE_STRING Directory;
} ENC_SANDBOX_NAMESPACE, *PENC_SANDBOX_NAMESPACE;

typedef struct _ENC_SANDBOX_CATALOG_HEADER {
    ULONG Signature;
    ULONG Version;
} ENC_SANDBOX_CATALOG_HEADER;

typedef struct _ENC_SANDBOX_CATALOG_NAME {
    USHORT LogicalLength;
    USHORT BackingLength;
} ENC_SANDBOX_CATALOG_NAME;

#define ENC_SANDBOX_CATALOG_SIGNATURE 0x534E5645u
#define ENC_SANDBOX_CATALOG_LIMIT (4u * 1024u * 1024u)

static const UNICODE_STRING g_EncSandboxCatalog = RTL_CONSTANT_STRING(L".namespace");
static const UNICODE_STRING g_EncSandboxPending = RTL_CONSTANT_STRING(L".namespace.pending");

static BOOLEAN
EncSandboxMissing(_In_ NTSTATUS Status)
{
    return Status == STATUS_OBJECT_NAME_NOT_FOUND ||
           Status == STATUS_OBJECT_PATH_NOT_FOUND ||
           Status == STATUS_NO_SUCH_FILE;
}

static UNICODE_STRING
EncSandboxParent(_In_ PCUNICODE_STRING Path)
{
    UNICODE_STRING parent = *Path;

    while (parent.Length >= sizeof(WCHAR) &&
           parent.Buffer[parent.Length / sizeof(WCHAR) - 1] != L'\\') {
        parent.Length -= sizeof(WCHAR);
    }
    if (parent.Length >= sizeof(WCHAR)) {
        parent.Length -= sizeof(WCHAR);
    }
    parent.MaximumLength = parent.Length;
    return parent;
}

static VOID
EncSandboxTrimDirectoryName(_Inout_ PUNICODE_STRING Name)
{
    while (Name->Length > sizeof(WCHAR) &&
           Name->Buffer[Name->Length / sizeof(WCHAR) - 1] == L'\\') {
        Name->Length -= sizeof(WCHAR);
    }
}

static UNICODE_STRING
EncSandboxLeaf(_In_ PCUNICODE_STRING Path)
{
    UNICODE_STRING parent = EncSandboxParent(Path);
    UNICODE_STRING leaf = *Path;

    if (parent.Length != 0) {
        leaf.Buffer += parent.Length / sizeof(WCHAR) + 1;
        leaf.Length -= parent.Length + sizeof(WCHAR);
        leaf.MaximumLength = leaf.Length;
    }
    return leaf;
}

static NTSTATUS
EncSandboxJoin(
    _In_ PCUNICODE_STRING Parent,
    _In_ PCUNICODE_STRING Leaf,
    _Out_ PUNICODE_STRING Path
    )
{
    ULONG bytes = Parent->Length + Leaf->Length + sizeof(WCHAR);

    RtlZeroMemory(Path, sizeof(*Path));
    if (bytes + sizeof(WCHAR) > MAXUSHORT) {
        return STATUS_NAME_TOO_LONG;
    }
    Path->Buffer = ExAllocatePool2(POOL_FLAG_NON_PAGED, bytes + sizeof(WCHAR),
                                  ENC_POOL_TAG);
    if (Path->Buffer == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlCopyMemory(Path->Buffer, Parent->Buffer, Parent->Length);
    Path->Buffer[Parent->Length / sizeof(WCHAR)] = L'\\';
    RtlCopyMemory((PUCHAR)Path->Buffer + Parent->Length + sizeof(WCHAR),
                  Leaf->Buffer, Leaf->Length);
    Path->Length = (USHORT)bytes;
    Path->MaximumLength = (USHORT)(bytes + sizeof(WCHAR));
    return STATUS_SUCCESS;
}

static NTSTATUS
EncSandboxDuplicate(
    _In_ PCUNICODE_STRING Source,
    _Out_ PUNICODE_STRING Destination
    )
{
    RtlZeroMemory(Destination, sizeof(*Destination));
    if (Source->Length > MAXUSHORT - sizeof(WCHAR)) {
        return STATUS_NAME_TOO_LONG;
    }
    Destination->Buffer = ExAllocatePool2(POOL_FLAG_NON_PAGED,
                                          Source->Length + sizeof(WCHAR),
                                          ENC_POOL_TAG);
    if (Destination->Buffer == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlCopyMemory(Destination->Buffer, Source->Buffer, Source->Length);
    Destination->Length = Source->Length;
    Destination->MaximumLength = Source->Length + sizeof(WCHAR);
    return STATUS_SUCCESS;
}

static BOOLEAN
EncSandboxValidPath(_In_ PCUNICODE_STRING Path)
{
    USHORT start = 1;
    USHORT chars = Path->Length / sizeof(WCHAR);

    if (chars < 2 || Path->Buffer[0] != L'\\') {
        return FALSE;
    }
    for (USHORT index = 1; index <= chars; ++index) {
        WCHAR current = index == chars ? L'\\' : Path->Buffer[index];

        if (current == L':' || current == L'/' || current == L'\0') {
            return FALSE;
        }
        if (current != L'\\') {
            continue;
        }
        if (index == start ||
            (index - start <= 2 && Path->Buffer[start] == L'.' &&
             (index - start == 1 || Path->Buffer[start + 1] == L'.'))) {
            return FALSE;
        }
        start = index + 1;
    }
    return TRUE;
}

static BOOLEAN
EncSandboxValidBacking(_In_ PCUNICODE_STRING Backing)
{
    USHORT chars = Backing->Length / sizeof(WCHAR);

    if (chars == 0) {
        return TRUE; // explicit tombstone
    }
    // A stored name is one basename and cannot address catalog metadata.
    if (chars > 255 || Backing->Buffer[0] == L'.') {
        return FALSE;
    }
    for (USHORT index = 0; index < chars; ++index) {
        WCHAR c = Backing->Buffer[index];

        if (c == L'\\' || c == L'/' || c == L':' || c == L'\0') {
            return FALSE;
        }
    }
    return TRUE;
}

static PENC_SANDBOX_ENTRY
EncSandboxFindEntry(
    _In_ PENC_SANDBOX_NAMESPACE Namespace,
    _In_ PCUNICODE_STRING Name,
    _In_ BOOLEAN ByBacking
    )
{
    for (PLIST_ENTRY link = Namespace->Entries.Flink;
         link != &Namespace->Entries; link = link->Flink) {
        PENC_SANDBOX_ENTRY entry = CONTAINING_RECORD(link, ENC_SANDBOX_ENTRY, Link);
        PCUNICODE_STRING key = ByBacking ? &entry->Backing : &entry->Logical;

        if (RtlEqualUnicodeString(key, Name, TRUE)) {
            return entry;
        }
    }
    return NULL;
}

static PENC_SANDBOX_ENTRY
EncSandboxNewEntry(
    _In_ PCUNICODE_STRING Logical,
    _In_opt_ PCUNICODE_STRING Backing
    )
{
    USHORT backingLength = Backing == NULL ? 0 : Backing->Length;
    PENC_SANDBOX_ENTRY entry = ExAllocatePool2(
        POOL_FLAG_NON_PAGED,
        FIELD_OFFSET(ENC_SANDBOX_ENTRY, Names) + Logical->Length + backingLength,
        ENC_POOL_TAG);

    if (entry != NULL) {
        entry->Logical.Buffer = entry->Names;
        entry->Logical.Length = entry->Logical.MaximumLength = Logical->Length;
        RtlCopyMemory(entry->Names, Logical->Buffer, Logical->Length);
        entry->Backing.Buffer = entry->Names + Logical->Length / sizeof(WCHAR);
        entry->Backing.Length = entry->Backing.MaximumLength = backingLength;
        if (backingLength != 0) {
            RtlCopyMemory(entry->Backing.Buffer, Backing->Buffer, backingLength);
        }
    }
    return entry;
}

static VOID
EncSandboxFreeNamespace(_In_ PENC_SANDBOX_NAMESPACE Namespace)
{
    while (!IsListEmpty(&Namespace->Entries)) {
        PLIST_ENTRY link = RemoveHeadList(&Namespace->Entries);
        ExFreePoolWithTag(CONTAINING_RECORD(link, ENC_SANDBOX_ENTRY, Link),
                         ENC_POOL_TAG);
    }
    EncSandboxFreePath(&Namespace->Directory);
    ExFreePoolWithTag(Namespace, ENC_POOL_TAG);
}

static VOID
EncSandboxFreeNamespaces(VOID)
{
    while (!IsListEmpty(&g_EncSandboxNamespaces)) {
        PLIST_ENTRY link = RemoveHeadList(&g_EncSandboxNamespaces);
        EncSandboxFreeNamespace(CONTAINING_RECORD(link, ENC_SANDBOX_NAMESPACE, Link));
    }
}

static NTSTATUS
EncSandboxLoadCatalog(
    _In_ PFLT_INSTANCE Instance,
    _In_ PENC_SANDBOX_NAMESPACE Namespace
    )
{
    UNICODE_STRING name;
    HANDLE handle = NULL;
    PFILE_OBJECT fileObject = NULL;
    FILE_STANDARD_INFORMATION standard;
    LARGE_INTEGER offset = { 0 };
    PUCHAR bytes = NULL;
    ULONG length = 0;
    NTSTATUS status;

    status = EncSandboxJoin(&Namespace->Directory, &g_EncSandboxCatalog, &name);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = EncFileOpenPath(Instance, &name, FILE_READ_DATA | SYNCHRONIZE,
                             FILE_OPEN, FILE_NON_DIRECTORY_FILE |
                                 FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT,
                             0, FILE_ATTRIBUTE_NORMAL, &handle, &fileObject);
    EncSandboxFreePath(&name);
    if (EncSandboxMissing(status)) {
        return STATUS_SUCCESS;
    }
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = FltQueryInformationFile(Instance, fileObject, &standard,
                                     sizeof(standard), FileStandardInformation, NULL);
    if (!NT_SUCCESS(status)) {
        goto Exit;
    }
    if (standard.EndOfFile.QuadPart < sizeof(ENC_SANDBOX_CATALOG_HEADER) ||
        standard.EndOfFile.QuadPart > ENC_SANDBOX_CATALOG_LIMIT) {
        status = STATUS_FILE_CORRUPT_ERROR;
        goto Exit;
    }
    bytes = ExAllocatePool2(POOL_FLAG_NON_PAGED, standard.EndOfFile.LowPart,
                           ENC_POOL_TAG);
    if (bytes == NULL) {
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto Exit;
    }
    status = FltReadFile(Instance, fileObject, &offset, standard.EndOfFile.LowPart,
                         bytes, 0, &length, NULL, NULL);
    if (!NT_SUCCESS(status)) {
        goto Exit;
    }
    const ENC_SANDBOX_CATALOG_HEADER *header = (PVOID)bytes;
    if (length != standard.EndOfFile.LowPart ||
        header->Signature != ENC_SANDBOX_CATALOG_SIGNATURE ||
        header->Version != 1) {
        status = STATUS_FILE_CORRUPT_ERROR;
        goto Exit;
    }

    ULONG cursor = sizeof(*header);
    while (cursor < length) {
        ENC_SANDBOX_CATALOG_NAME record;
        UNICODE_STRING logical, backing;

        if (length - cursor < sizeof(record)) {
            status = STATUS_FILE_CORRUPT_ERROR;
            goto Exit;
        }
        RtlCopyMemory(&record, bytes + cursor, sizeof(record));
        cursor += sizeof(record);
        if (((record.LogicalLength | record.BackingLength) & 1) != 0 ||
            length - cursor < (ULONG)record.LogicalLength + record.BackingLength) {
            status = STATUS_FILE_CORRUPT_ERROR;
            goto Exit;
        }
        logical.Buffer = (PWCH)(bytes + cursor);
        logical.Length = logical.MaximumLength = record.LogicalLength;
        cursor += logical.Length;
        backing.Buffer = (PWCH)(bytes + cursor);
        backing.Length = backing.MaximumLength = record.BackingLength;
        cursor += backing.Length;
        if (!EncSandboxValidPath(&logical) ||
            !EncSandboxSameVolume(&logical, &Namespace->Directory) ||
            EncPolicyPathIsInBox(&logical) || EncSandboxIsInternalPath(&logical) ||
            !EncSandboxValidBacking(&backing) ||
            EncSandboxFindEntry(Namespace, &logical, FALSE) != NULL ||
            (backing.Length != 0 &&
             EncSandboxFindEntry(Namespace, &backing, TRUE) != NULL)) {
            status = STATUS_FILE_CORRUPT_ERROR;
            goto Exit;
        }
        PENC_SANDBOX_ENTRY entry = EncSandboxNewEntry(&logical, &backing);
        if (entry == NULL) {
            status = STATUS_INSUFFICIENT_RESOURCES;
            goto Exit;
        }
        InsertTailList(&Namespace->Entries, &entry->Link);
    }

Exit:
    if (bytes != NULL) {
        ExFreePoolWithTag(bytes, ENC_POOL_TAG);
    }
    EncFileCloseHandle(&fileObject, &handle);
    return status;
}

static NTSTATUS
EncSandboxGetNamespace(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING Legacy,
    _Outptr_ PENC_SANDBOX_NAMESPACE *Namespace
    )
{
    UNICODE_STRING directory = EncSandboxParent(Legacy);
    PENC_SANDBOX_NAMESPACE group;
    NTSTATUS status;

    *Namespace = NULL;
    for (PLIST_ENTRY link = g_EncSandboxNamespaces.Flink;
         link != &g_EncSandboxNamespaces; link = link->Flink) {
        group = CONTAINING_RECORD(link, ENC_SANDBOX_NAMESPACE, Link);
        if (RtlEqualUnicodeString(&group->Directory, &directory, TRUE)) {
            *Namespace = group;
            return STATUS_SUCCESS;
        }
    }
    group = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*group), ENC_POOL_TAG);
    if (group == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    InitializeListHead(&group->Entries);
    status = EncSandboxDuplicate(&directory, &group->Directory);
    if (NT_SUCCESS(status)) {
        status = EncSandboxLoadCatalog(Instance, group);
    }
    if (!NT_SUCCESS(status)) {
        EncSandboxFreeNamespace(group);
        return status;
    }
    InsertTailList(&g_EncSandboxNamespaces, &group->Link);
    *Namespace = group;
    return STATUS_SUCCESS;
}

static NTSTATUS
EncSandboxWriteCatalog(
    _In_ PFLT_INSTANCE Instance,
    _In_ PENC_SANDBOX_NAMESPACE Namespace
    )
{
    ENC_SANDBOX_CATALOG_HEADER header = { ENC_SANDBOX_CATALOG_SIGNATURE, 1 };
    UNICODE_STRING name = { 0 };
    UNICODE_STRING pending = { 0 };
    HANDLE handle = NULL;
    PFILE_OBJECT fileObject = NULL;
    PUCHAR bytes = NULL;
    PFILE_RENAME_INFORMATION rename = NULL;
    LARGE_INTEGER offset = { 0 };
    ULONG length = sizeof(header);
    ULONG written;
    ULONG renameLength;
    NTSTATUS status;

    for (PLIST_ENTRY link = Namespace->Entries.Flink;
         link != &Namespace->Entries; link = link->Flink) {
        PENC_SANDBOX_ENTRY entry = CONTAINING_RECORD(link, ENC_SANDBOX_ENTRY, Link);
        length += sizeof(ENC_SANDBOX_CATALOG_NAME) +
                  entry->Logical.Length + entry->Backing.Length;
        if (length > ENC_SANDBOX_CATALOG_LIMIT) {
            return STATUS_DISK_FULL;
        }
    }
    bytes = ExAllocatePool2(POOL_FLAG_NON_PAGED, length, ENC_POOL_TAG);
    if (bytes == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlCopyMemory(bytes, &header, sizeof(header));
    PUCHAR cursor = bytes + sizeof(header);

    for (PLIST_ENTRY link = Namespace->Entries.Flink;
         link != &Namespace->Entries; link = link->Flink) {
        PENC_SANDBOX_ENTRY entry = CONTAINING_RECORD(link, ENC_SANDBOX_ENTRY, Link);
        ENC_SANDBOX_CATALOG_NAME record = { entry->Logical.Length, entry->Backing.Length };

        RtlCopyMemory(cursor, &record, sizeof(record));
        cursor += sizeof(record);
        RtlCopyMemory(cursor, entry->Logical.Buffer, record.LogicalLength);
        cursor += record.LogicalLength;
        RtlCopyMemory(cursor, entry->Backing.Buffer, record.BackingLength);
        cursor += record.BackingLength;
    }
    status = EncSandboxJoin(&Namespace->Directory, &g_EncSandboxCatalog, &name);
    if (!NT_SUCCESS(status)) {
        goto Exit;
    }
    status = EncSandboxJoin(&Namespace->Directory, &g_EncSandboxPending, &pending);
    if (!NT_SUCCESS(status)) {
        goto Exit;
    }
    status = EncSandboxEnsureDirectory(Instance, &pending);
    if (!NT_SUCCESS(status)) {
        goto Exit;
    }
    status = EncFileOpenPath(Instance, &pending,
                             FILE_WRITE_DATA | DELETE | SYNCHRONIZE,
                             FILE_OVERWRITE_IF,
                             FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT |
                                 FILE_SYNCHRONOUS_IO_NONALERT | FILE_WRITE_THROUGH,
                             0, FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM,
                             &handle, &fileObject);
    if (!NT_SUCCESS(status)) {
        goto Exit;
    }
    status = FltWriteFile(Instance, fileObject, &offset, length, bytes, 0,
                          &written, NULL, NULL);
    if (NT_SUCCESS(status) && written != length) {
        status = STATUS_DEVICE_DATA_ERROR;
    }
    if (NT_SUCCESS(status)) {
        status = FltFlushBuffers(Instance, fileObject);
    }
    if (!NT_SUCCESS(status)) {
        goto Exit;
    }
    renameLength = FIELD_OFFSET(FILE_RENAME_INFORMATION, FileName) + name.Length;
    rename = ExAllocatePool2(POOL_FLAG_NON_PAGED, renameLength, ENC_POOL_TAG);
    if (rename == NULL) {
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto Exit;
    }
    rename->ReplaceIfExists = TRUE;
    rename->FileNameLength = name.Length;
    RtlCopyMemory(rename->FileName, name.Buffer, name.Length);
    status = FltSetInformationFile(Instance, fileObject, rename,
                                   renameLength, FileRenameInformation);

Exit:
    if (!NT_SUCCESS(status) && fileObject != NULL) {
        FILE_DISPOSITION_INFORMATION disposition = { TRUE };
        (void)FltSetInformationFile(Instance, fileObject, &disposition,
                                    sizeof(disposition), FileDispositionInformation);
    }
    EncFileCloseHandle(&fileObject, &handle);
    if (rename != NULL) {
        ExFreePoolWithTag(rename, ENC_POOL_TAG);
    }
    if (bytes != NULL) {
        ExFreePoolWithTag(bytes, ENC_POOL_TAG);
    }
    EncSandboxFreePath(&pending);
    EncSandboxFreePath(&name);
    return status;
}

// Called with the namespace lock held. Both names become durable together.
static NTSTATUS
EncSandboxCommit(
    _In_ PFLT_INSTANCE Instance,
    _In_ PENC_SANDBOX_NAMESPACE Namespace,
    _In_ PENC_SANDBOX_ENTRY First,
    _In_opt_ PENC_SANDBOX_ENTRY Second
    )
{
    PENC_SANDBOX_ENTRY savedFirst =
        EncSandboxFindEntry(Namespace, &First->Logical, FALSE);
    PENC_SANDBOX_ENTRY savedSecond = Second == NULL ? NULL :
        EncSandboxFindEntry(Namespace, &Second->Logical, FALSE);
    NTSTATUS status;

    if (savedFirst != NULL) {
        RemoveEntryList(&savedFirst->Link);
    }
    if (savedSecond != NULL) {
        RemoveEntryList(&savedSecond->Link);
    }
    InsertTailList(&Namespace->Entries, &First->Link);
    if (Second != NULL) {
        InsertTailList(&Namespace->Entries, &Second->Link);
    }
    status = EncSandboxWriteCatalog(Instance, Namespace);
    if (!NT_SUCCESS(status)) {
        RemoveEntryList(&First->Link);
        if (Second != NULL) {
            RemoveEntryList(&Second->Link);
        }
        if (savedFirst != NULL) {
            InsertTailList(&Namespace->Entries, &savedFirst->Link);
        }
        if (savedSecond != NULL) {
            InsertTailList(&Namespace->Entries, &savedSecond->Link);
        }
        return status;
    }
    InterlockedIncrement(&g_EncSandboxDirectoryGeneration);
    if (savedFirst != NULL) {
        ExFreePoolWithTag(savedFirst, ENC_POOL_TAG);
    }
    if (savedSecond != NULL) {
        ExFreePoolWithTag(savedSecond, ENC_POOL_TAG);
    }
    return status;
}

static NTSTATUS
EncSandboxProbe(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING Path,
    _Out_ PULONG Attributes
    )
{
    NTSTATUS status = EncFileQueryBasicAttributesEx(
        Instance, Path, FILE_OPEN_REPARSE_POINT, Attributes);

    if (NT_SUCCESS(status) && FlagOn(*Attributes, FILE_ATTRIBUTE_REPARSE_POINT)) {
        return STATUS_NOT_SUPPORTED;
    }
    return status;
}

static NTSTATUS
EncSandboxCheckOriginalAccess(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING Path,
    _In_ ACCESS_MASK Access,
    _In_ ULONG Options
    )
{
    PFILE_OBJECT fileObject = NULL;
    HANDLE handle = NULL;
    NTSTATUS status;

    // Original authorization must execute in the submitting thread. The
    // access check retains its effective token, including impersonation.
    status = EncFileOpenPath(Instance, Path, Access, FILE_OPEN,
                             Options | FILE_OPEN_REPARSE_POINT,
                             IO_FORCE_ACCESS_CHECK, FILE_ATTRIBUTE_NORMAL,
                             &handle, &fileObject);
    EncFileCloseHandle(&fileObject, &handle);
    return status;
}

static NTSTATUS
EncSandboxCheckOriginalParent(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING Path,
    _In_ ACCESS_MASK Access
    )
{
    UNICODE_STRING parent = EncSandboxParent(Path);
    UNICODE_STRING volume;

    if (EncSandboxVolumePrefix(Path, &volume) &&
        RtlEqualUnicodeString(&parent, &volume, TRUE)) {
        // The following separator is still in Path's buffer.
        parent.Length += sizeof(WCHAR);
        parent.MaximumLength = parent.Length;
    }
    return EncSandboxCheckOriginalAccess(Instance, &parent, Access,
                                         FILE_DIRECTORY_FILE);
}

static NTSTATUS
EncSandboxBackingPath(
    _In_ PENC_SANDBOX_NAMESPACE Namespace,
    _In_ PENC_SANDBOX_ENTRY Entry,
    _Out_ PUNICODE_STRING Path
    )
{
    if (Entry->Backing.Length == 0) {
        RtlZeroMemory(Path, sizeof(*Path));
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }
    return EncSandboxJoin(&Namespace->Directory, &Entry->Backing, Path);
}

static BOOLEAN
EncSandboxDescendant(
    _In_ PCUNICODE_STRING Parent,
    _In_ PCUNICODE_STRING Child
    )
{
    return Child->Length > Parent->Length &&
           Child->Buffer[Parent->Length / sizeof(WCHAR)] == L'\\' &&
           RtlPrefixUnicodeString(Parent, Child, TRUE);
}



static VOID
EncSandboxNotifyFreeNames(
    _Inout_ PLIST_ENTRY Names
    )
{
    while (!IsListEmpty(Names)) {
        PENC_SANDBOX_NOTIFY_NAME name =
            CONTAINING_RECORD(RemoveHeadList(Names),
                              ENC_SANDBOX_NOTIFY_NAME, Link);
        EncSandboxFreePath(&name->Name);
        ExFreePoolWithTag(name, ENC_POOL_TAG);
    }
}

static
VOID
EncSandboxNotifyMoveNames(
    _Inout_ PLIST_ENTRY Destination,
    _Inout_ PLIST_ENTRY Source
    )
{
    while (!IsListEmpty(Source)) {
        InsertTailList(Destination, RemoveHeadList(Source));
    }
}

static
NTSTATUS
EncSandboxNotifyReadRealNames(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING Directory,
    _Inout_ PLIST_ENTRY Names
    )
{
    HANDLE handle = NULL;
    PFILE_OBJECT fileObject = NULL;
    PVOID buffer = NULL;
    const ULONG capacity = 16384;
    BOOLEAN restart = TRUE;
    NTSTATUS status;

    status = EncFileOpenPath(Instance,
                             Directory,
                             FILE_LIST_DIRECTORY | SYNCHRONIZE,
                             FILE_OPEN,
                             FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT |
                                 FILE_SYNCHRONOUS_IO_NONALERT,
                             IO_IGNORE_SHARE_ACCESS_CHECK,
                             FILE_ATTRIBUTE_NORMAL,
                             &handle,
                             &fileObject);
    if (EncSandboxMissing(status)) {
        return STATUS_SUCCESS;
    }
    if (!NT_SUCCESS(status)) {
        return status;
    }

    buffer = ExAllocatePool2(POOL_FLAG_NON_PAGED, capacity, ENC_POOL_TAG);
    if (buffer == NULL) {
        EncFileCloseHandle(&fileObject, &handle);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    for (;;) {
        ULONG received = 0;

        status = FltQueryDirectoryFile(Instance, fileObject, buffer, capacity,
                                       FileIdExtdBothDirectoryInformation,
                                       FALSE, NULL, restart, &received);
        restart = FALSE;
        if (status == STATUS_NO_MORE_FILES || status == STATUS_NO_SUCH_FILE) {
            status = STATUS_SUCCESS;
            break;
        }
        if (!NT_SUCCESS(status) || received == 0) {
            break;
        }
        for (ULONG offset = 0; offset < received;) {
            const FILE_ID_EXTD_BOTH_DIR_INFORMATION *info =
                Add2Ptr(buffer, offset);
            const ULONG prefix =
                FIELD_OFFSET(FILE_ID_EXTD_BOTH_DIR_INFORMATION, FileName);
            UNICODE_STRING name;

            if (received - offset < prefix ||
                info->FileNameLength > min(510u, received - offset - prefix) ||
                (info->FileNameLength & 1) != 0) {
                status = STATUS_FILE_CORRUPT_ERROR;
                goto Exit;
            }
            name.Buffer = (PWCH)info->FileName;
            name.Length = name.MaximumLength = (USHORT)info->FileNameLength;
            if (name.Length != 0 &&
                !(name.Length == sizeof(WCHAR) && name.Buffer[0] == L'.') &&
                !(name.Length == 2 * sizeof(WCHAR) && name.Buffer[0] == L'.' &&
                  name.Buffer[1] == L'.')) {
                PENC_SANDBOX_NOTIFY_NAME item =
                    ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*item),
                                    ENC_POOL_TAG);
                if (item == NULL) {
                    status = STATUS_INSUFFICIENT_RESOURCES;
                    goto Exit;
                }
                RtlZeroMemory(item, sizeof(*item));
                if (!NT_SUCCESS(EncSandboxDuplicate(&name, &item->Name))) {
                    ExFreePoolWithTag(item, ENC_POOL_TAG);
                    status = STATUS_INSUFFICIENT_RESOURCES;
                    goto Exit;
                }
                InsertTailList(Names, &item->Link);
            }
            if (info->NextEntryOffset == 0) {
                break;
            }
            offset += info->NextEntryOffset;
        }
    }

Exit:
    ExFreePoolWithTag(buffer, ENC_POOL_TAG);
    EncFileCloseHandle(&fileObject, &handle);
    if (!NT_SUCCESS(status)) {
        EncSandboxNotifyFreeNames(Names);
    }
    return status;
}

static
PENC_SANDBOX_NOTIFY_EVENT
EncSandboxNotifyNativeDiff(
    _In_ PENC_SANDBOX_NOTIFY_WAIT Wait,
    _In_ PFLT_INSTANCE Instance
    )
{
    LIST_ENTRY current;
    PENC_SANDBOX_NOTIFY_NAME changed = NULL;
    PENC_SANDBOX_NOTIFY_EVENT event = NULL;
    BOOLEAN added = FALSE;
    PLIST_ENTRY link;

    if (!Wait->RealNamesReady) {
        return NULL;
    }
    InitializeListHead(&current);
    if (!NT_SUCCESS(EncSandboxNotifyReadRealNames(Instance,
                                                  &Wait->Directory,
                                                  &current))) {
        return NULL;
    }

    for (link = current.Flink; link != &current; link = link->Flink) {
        PENC_SANDBOX_NOTIFY_NAME candidate =
            CONTAINING_RECORD(link, ENC_SANDBOX_NOTIFY_NAME, Link);
        BOOLEAN found = FALSE;

        for (PLIST_ENTRY old = Wait->RealNames.Flink;
             old != &Wait->RealNames; old = old->Flink) {
            PENC_SANDBOX_NOTIFY_NAME previous =
                CONTAINING_RECORD(old, ENC_SANDBOX_NOTIFY_NAME, Link);
            if (RtlEqualUnicodeString(&candidate->Name, &previous->Name, TRUE)) {
                found = TRUE;
                break;
            }
        }
        if (!found) {
            changed = candidate;
            added = TRUE;
            break;
        }
    }
    if (changed == NULL) {
        for (link = Wait->RealNames.Flink; link != &Wait->RealNames;
             link = link->Flink) {
            PENC_SANDBOX_NOTIFY_NAME previous =
                CONTAINING_RECORD(link, ENC_SANDBOX_NOTIFY_NAME, Link);
            BOOLEAN found = FALSE;

            for (PLIST_ENTRY now = current.Flink; now != &current;
                 now = now->Flink) {
                PENC_SANDBOX_NOTIFY_NAME candidate =
                    CONTAINING_RECORD(now, ENC_SANDBOX_NOTIFY_NAME, Link);
                if (RtlEqualUnicodeString(&candidate->Name, &previous->Name,
                                          TRUE)) {
                    found = TRUE;
                    break;
                }
            }
            if (!found) {
                changed = previous;
                break;
            }
        }
    }

    if (changed != NULL) {
        event = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*event),
                                ENC_POOL_TAG);
        if (event != NULL) {
            RtlZeroMemory(event, sizeof(*event));
            event->SandboxId = Wait->SandboxId;
            event->Action = added ? FILE_ACTION_ADDED : FILE_ACTION_REMOVED;
            if (!NT_SUCCESS(EncSandboxDuplicate(&Wait->Directory,
                                                &event->Directory)) ||
                !NT_SUCCESS(EncSandboxDuplicate(&changed->Name,
                                                &event->Name))) {
                EncSandboxFreePath(&event->Directory);
                EncSandboxFreePath(&event->Name);
                ExFreePoolWithTag(event, ENC_POOL_TAG);
                event = NULL;
            }
        }
    }

    //
    // Do not copy a LIST_ENTRY head: its nodes point at the head address.
    // Splice the nodes onto the waiter's own head instead.
    //
    EncSandboxNotifyFreeNames(&Wait->RealNames);
    InitializeListHead(&Wait->RealNames);
    EncSandboxNotifyMoveNames(&Wait->RealNames, &current);
    EncSandboxNotifyFreeNames(&current);
    return event;
}

static BOOLEAN
EncSandboxNotifyMatches(
    _In_ PENC_SANDBOX_NOTIFY_WAIT Wait,
    _In_ PENC_SANDBOX_NOTIFY_EVENT Event
    )
{
    if (Wait->SandboxId != Event->SandboxId) {
        return FALSE;
    }
    if (!RtlEqualUnicodeString(&Wait->Directory, &Event->Directory, TRUE)) {
        if (!Wait->WatchTree ||
            !EncSandboxDescendant(&Wait->Directory, &Event->Directory)) {
            return FALSE;
        }
    }
    if (Event->Action == FILE_ACTION_MODIFIED) {
        return BooleanFlagOn(Wait->CompletionFilter,
                             FILE_NOTIFY_CHANGE_SIZE |
                             FILE_NOTIFY_CHANGE_LAST_WRITE |
                             FILE_NOTIFY_CHANGE_LAST_ACCESS |
                             FILE_NOTIFY_CHANGE_ATTRIBUTES |
                             FILE_NOTIFY_CHANGE_SECURITY |
                             FILE_NOTIFY_CHANGE_CREATION);
    }
    return BooleanFlagOn(Wait->CompletionFilter,
                         FILE_NOTIFY_CHANGE_FILE_NAME |
                         FILE_NOTIFY_CHANGE_DIR_NAME);
}

static VOID
EncSandboxNotifyComplete(
    _In_ PENC_SANDBOX_NOTIFY_WAIT Wait,
    _In_opt_ PENC_SANDBOX_NOTIFY_EVENT Event,
    _In_ NTSTATUS EmptyStatus
    )
{
    PFLT_CALLBACK_DATA data = Wait->Data;
    NTSTATUS status = STATUS_SUCCESS;
    ULONG information = 0;

    if (Event != NULL) {
        ULONG length =
            data->Iopb->Parameters.DirectoryControl.NotifyDirectory.Length;
        PMDL mdl =
            data->Iopb->Parameters.DirectoryControl.NotifyDirectory.MdlAddress;
        PUCHAR output;
        ULONG required = FIELD_OFFSET(FILE_NOTIFY_INFORMATION, FileName) +
                         Event->Name.Length;

        if (mdl == NULL) {
            status = STATUS_INVALID_PARAMETER;
        } else if ((output = MmGetSystemAddressForMdlSafe(
                        mdl, NormalPagePriority | MdlMappingNoExecute)) == NULL) {
            status = STATUS_INSUFFICIENT_RESOURCES;
        } else if (length < required ||
                   Event->Name.Length > MAXUSHORT - FIELD_OFFSET(
                       FILE_NOTIFY_INFORMATION, FileName)) {
            status = STATUS_BUFFER_OVERFLOW;
        } else {
            PFILE_NOTIFY_INFORMATION notify = (PFILE_NOTIFY_INFORMATION)output;

            RtlZeroMemory(output, required);
            notify->NextEntryOffset = 0;
            notify->Action = Event->Action;
            notify->FileNameLength = Event->Name.Length;
            RtlCopyMemory(notify->FileName, Event->Name.Buffer,
                          Event->Name.Length);
            information = required;
        }
    } else {
        status = EmptyStatus;
    }

    TraceLoggingWrite(g_hEncVaultTraceProvider,
                      "EncSandboxNotifyComplete",
                      TraceLoggingLevel(TRACE_LEVEL_INFORMATION),
                      TraceLoggingInt32((LONG)status, "Status"),
                      TraceLoggingUInt32(information, "Information"),
                      TraceLoggingUInt32(Event == NULL ? 0 : Event->Action,
                                         "Action"));
    data->IoStatus.Status = status;
    data->IoStatus.Information = information;
    FltCompletePendedPreOperation(data, FLT_PREOP_COMPLETE, NULL);
}

static VOID
EncSandboxNotifyWorker(
    _In_ PVOID Context
    )
{
    UNREFERENCED_PARAMETER(Context);

    for (;;) {
        PENC_SANDBOX_NOTIFY_WAIT wait = NULL;
        PENC_SANDBOX_NOTIFY_EVENT event = NULL;
        PLIST_ENTRY waitLink;
        PLIST_ENTRY eventLink;
        LARGE_INTEGER interval;
        ULONGLONG now;
        NTSTATUS emptyStatus = STATUS_TIMEOUT;

        //
        // The timeout keeps a watcher from blocking forever when no overlay
        // event arrives (for example a native change to a real directory in
        // this first slice). It also lets process termination cancel a
        // pending notify instead of waiting on the driver indefinitely.
        //
        interval.QuadPart = -1000000; // 100 ms
        KeWaitForSingleObject(&g_EncSandboxNotifyWake, Executive, KernelMode,
                              FALSE, &interval);
        if (InterlockedCompareExchange(&g_EncSandboxNotifyStop, 0, 0) != 0) {
            break;
        }

        for (;;) {
            KIRQL oldIrql;

            wait = NULL;
            event = NULL;
            now = KeQueryInterruptTime();
            KeAcquireSpinLock(&g_EncSandboxNotifyLock, &oldIrql);
            for (waitLink = g_EncSandboxNotifyWaits.Flink;
                 waitLink != &g_EncSandboxNotifyWaits && wait == NULL;
                 waitLink = waitLink->Flink) {
                PENC_SANDBOX_NOTIFY_WAIT candidate =
                    CONTAINING_RECORD(waitLink, ENC_SANDBOX_NOTIFY_WAIT, Link);

                for (eventLink = g_EncSandboxNotifyEvents.Flink;
                     eventLink != &g_EncSandboxNotifyEvents;
                     eventLink = eventLink->Flink) {
                    PENC_SANDBOX_NOTIFY_EVENT candidateEvent =
                        CONTAINING_RECORD(eventLink,
                                          ENC_SANDBOX_NOTIFY_EVENT, Link);

                    if (EncSandboxNotifyMatches(candidate, candidateEvent)) {
                        wait = candidate;
                        event = candidateEvent;
                        break;
                    }
                }
                if (wait == NULL && now >= (ULONGLONG)candidate->Deadline.QuadPart) {
                    wait = candidate;
                    emptyStatus = STATUS_TIMEOUT;
                }
            }
            if (wait != NULL) {
                RemoveEntryList(&wait->Link);
                if (event != NULL) {
                    RemoveEntryList(&event->Link);
                }
            }
            KeReleaseSpinLock(&g_EncSandboxNotifyLock, oldIrql);

            if (wait == NULL) {
                break;
            }
            if (event == NULL) {
                event = EncSandboxNotifyNativeDiff(wait, wait->Instance);
                if (event != NULL) {
                    emptyStatus = STATUS_SUCCESS;
                }
            }
            EncSandboxNotifyComplete(wait,
                                     event,
                                     event == NULL ? emptyStatus : STATUS_SUCCESS);
            EncSandboxFreePath(&wait->Directory);
            EncSandboxNotifyFreeNames(&wait->RealNames);
            ExFreePoolWithTag(wait, ENC_POOL_TAG);
            if (event != NULL) {
                EncSandboxFreePath(&event->Directory);
                EncSandboxFreePath(&event->Name);
                ExFreePoolWithTag(event, ENC_POOL_TAG);
            }
        }
    }

    PsTerminateSystemThread(STATUS_SUCCESS);
}

static VOID
EncSandboxNotifyCancelAll(
    VOID
    )
{
    for (;;) {
        KIRQL oldIrql;
        PENC_SANDBOX_NOTIFY_WAIT wait = NULL;

        KeAcquireSpinLock(&g_EncSandboxNotifyLock, &oldIrql);
        if (!IsListEmpty(&g_EncSandboxNotifyWaits)) {
            wait = CONTAINING_RECORD(RemoveHeadList(&g_EncSandboxNotifyWaits),
                                     ENC_SANDBOX_NOTIFY_WAIT, Link);
        }
        KeReleaseSpinLock(&g_EncSandboxNotifyLock, oldIrql);

        if (wait == NULL) {
            break;
        }
        EncSandboxNotifyComplete(wait, NULL, STATUS_CANCELLED);
        EncSandboxFreePath(&wait->Directory);
        EncSandboxNotifyFreeNames(&wait->RealNames);
        ExFreePoolWithTag(wait, ENC_POOL_TAG);
    }

    for (;;) {
        KIRQL oldIrql;
        PENC_SANDBOX_NOTIFY_EVENT event = NULL;

        KeAcquireSpinLock(&g_EncSandboxNotifyLock, &oldIrql);
        if (!IsListEmpty(&g_EncSandboxNotifyEvents)) {
            event = CONTAINING_RECORD(RemoveHeadList(&g_EncSandboxNotifyEvents),
                                      ENC_SANDBOX_NOTIFY_EVENT, Link);
        }
        KeReleaseSpinLock(&g_EncSandboxNotifyLock, oldIrql);

        if (event == NULL) {
            break;
        }
        EncSandboxFreePath(&event->Directory);
        EncSandboxFreePath(&event->Name);
        ExFreePoolWithTag(event, ENC_POOL_TAG);
    }
}

static VOID
EncSandboxNotifyPublish(
    _In_ ULONG64 SandboxId,
    _In_ PCUNICODE_STRING Logical,
    _In_ ULONG Action
    )
{
    PENC_SANDBOX_NOTIFY_EVENT event;
    PENC_SANDBOX_NOTIFY_EVENT dropped = NULL;
    UNICODE_STRING parent;
    UNICODE_STRING leaf;
    KIRQL oldIrql;
    ULONG count = 0;
    PLIST_ENTRY link;

    if (Logical == NULL || Logical->Buffer == NULL || SandboxId == 0) {
        return;
    }

    event = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*event), ENC_POOL_TAG);
    if (event == NULL) {
        return;
    }
    RtlZeroMemory(event, sizeof(*event));
    parent = EncSandboxParent(Logical);
    leaf = EncSandboxLeaf(Logical);
    if (!NT_SUCCESS(EncSandboxDuplicate(&parent, &event->Directory)) ||
        !NT_SUCCESS(EncSandboxDuplicate(&leaf, &event->Name))) {
        EncSandboxFreePath(&event->Directory);
        EncSandboxFreePath(&event->Name);
        ExFreePoolWithTag(event, ENC_POOL_TAG);
        return;
    }
    event->SandboxId = SandboxId;
    event->Action = Action;

    KeAcquireSpinLock(&g_EncSandboxNotifyLock, &oldIrql);
    InsertTailList(&g_EncSandboxNotifyEvents, &event->Link);
    for (link = g_EncSandboxNotifyEvents.Flink;
         link != &g_EncSandboxNotifyEvents; link = link->Flink) {
        ++count;
    }
    if (count > ENC_SANDBOX_NOTIFY_EVENT_LIMIT) {
        dropped = CONTAINING_RECORD(RemoveHeadList(&g_EncSandboxNotifyEvents),
                                    ENC_SANDBOX_NOTIFY_EVENT, Link);
    }
    KeReleaseSpinLock(&g_EncSandboxNotifyLock, oldIrql);

    if (dropped != NULL) {
        EncSandboxFreePath(&dropped->Directory);
        EncSandboxFreePath(&dropped->Name);
        ExFreePoolWithTag(dropped, ENC_POOL_TAG);
    }
    TraceLoggingWrite(g_hEncVaultTraceProvider,
                      "EncSandboxNotifyPublish",
                      TraceLoggingLevel(TRACE_LEVEL_INFORMATION),
                      TraceLoggingUInt64(SandboxId, "SandboxId"),
                      TraceLoggingCountedWideString(
                          Logical->Buffer,
                          (USHORT)(Logical->Length / sizeof(WCHAR)),
                          "Path"),
                      TraceLoggingUInt32(Action, "Action"));
    KeSetEvent(&g_EncSandboxNotifyWake, IO_NO_INCREMENT, FALSE);
}


static BOOLEAN
EncSandboxNotifyDirectoryHasOverlay(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING Logical
    )
{
    UNICODE_STRING overlay = { 0 };
    PENC_SANDBOX_NAMESPACE group;
    BOOLEAN found = FALSE;
    NTSTATUS status;

    status = EncSandboxBuildOverlayPath(Logical, &overlay);
    if (!NT_SUCCESS(status)) {
        return FALSE;
    }

    KeWaitForSingleObject(&g_EncSandboxNamespaceLock, Executive, KernelMode,
                          FALSE, NULL);
    status = EncSandboxGetNamespace(Instance, &overlay, &group);
    if (NT_SUCCESS(status)) {
        for (PLIST_ENTRY link = group->Entries.Flink;
             link != &group->Entries; link = link->Flink) {
            PENC_SANDBOX_ENTRY entry =
                CONTAINING_RECORD(link, ENC_SANDBOX_ENTRY, Link);

            if (RtlEqualUnicodeString(Logical, &entry->Logical, TRUE) ||
                EncSandboxDescendant(Logical, &entry->Logical)) {
                found = TRUE;
                break;
            }
        }
    }
    KeReleaseMutex(&g_EncSandboxNamespaceLock, FALSE);
    EncSandboxFreePath(&overlay);
    return found;
}

BOOLEAN
EncSandboxNotifyPrepare(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects
    )
{
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    PENC_SANDBOX_NOTIFY_WAIT wait;
    UNICODE_STRING overlay = { 0 };
    UNICODE_STRING logical = { 0 };
    UNICODE_STRING directory;
    ULONGLONG sandboxId = 0;
    KIRQL oldIrql;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(FltObjects);

    if (Data->RequestorMode != UserMode || KeGetCurrentIrql() != PASSIVE_LEVEL ||
        Data->Iopb == NULL ||
        Data->Iopb->Parameters.DirectoryControl.NotifyDirectory.Length == 0 ||
        !EncSandboxCallerSandboxId(&sandboxId) ||
        sandboxId == 0) {
        return FALSE;
    }

    status = FltGetFileNameInformation(Data, FLT_FILE_NAME_OPENED |
                                       FLT_FILE_NAME_QUERY_DEFAULT, &nameInfo);
    if (!NT_SUCCESS(status)) {
        return FALSE;
    }
    if (EncScratchIsPath(&nameInfo->Name) ||
        EncPolicyPathIsInBox(&nameInfo->Name)) {
        ENC_RELEASE_NAME_INFO(nameInfo);
        return FALSE;
    }
    status = EncSandboxLogicalPath(FltObjects->Instance, &nameInfo->Name,
                                   &logical);
    if (!NT_SUCCESS(status)) {
        ENC_RELEASE_NAME_INFO(nameInfo);
        return FALSE;
    }
    directory = logical;
    status = EncSandboxBuildOverlayPath(&directory, &overlay);
    EncSandboxFreePath(&overlay);
    if (!NT_SUCCESS(status) ||
        !EncSandboxNotifyDirectoryHasOverlay(FltObjects->Instance, &directory)) {
        EncSandboxFreePath(&logical);
        ENC_RELEASE_NAME_INFO(nameInfo);
        return FALSE;
    }

    if (!NT_SUCCESS(FltLockUserBuffer(Data))) {
        EncSandboxFreePath(&logical);
        ENC_RELEASE_NAME_INFO(nameInfo);
        return FALSE;
    }

    wait = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*wait), ENC_POOL_TAG);
    if (wait == NULL) {
        EncSandboxFreePath(&logical);
        ENC_RELEASE_NAME_INFO(nameInfo);
        return FALSE;
    }
    RtlZeroMemory(wait, sizeof(*wait));
    if (!NT_SUCCESS(EncSandboxDuplicate(&directory, &wait->Directory))) {
        ExFreePoolWithTag(wait, ENC_POOL_TAG);
        EncSandboxFreePath(&logical);
        ENC_RELEASE_NAME_INFO(nameInfo);
        return FALSE;
    }
    wait->Data = Data;
    wait->Instance = FltObjects->Instance;
    wait->SandboxId = sandboxId;
    InitializeListHead(&wait->RealNames);
    wait->RealNamesReady =
        NT_SUCCESS(EncSandboxNotifyReadRealNames(FltObjects->Instance,
                                                 &wait->Directory,
                                                 &wait->RealNames));
    wait->CompletionFilter =
        Data->Iopb->Parameters.DirectoryControl.NotifyDirectory.CompletionFilter;
    wait->WatchTree = BooleanFlagOn(Data->Iopb->OperationFlags, SL_WATCH_TREE);
    wait->Deadline.QuadPart = (LONGLONG)(KeQueryInterruptTime() + 10000000ull);

    KeAcquireSpinLock(&g_EncSandboxNotifyLock, &oldIrql);
    InsertTailList(&g_EncSandboxNotifyWaits, &wait->Link);
    KeReleaseSpinLock(&g_EncSandboxNotifyLock, oldIrql);

    //
    // Trace before the logical path is freed: "directory" is a shallow copy of
    // it, so the ETW string would read the freed buffer (bugcheck 0x50 in
    // EtwpEventWriteFull, 2026-12-06 Verifier round).
    //
    ENC_RELEASE_NAME_INFO(nameInfo);
    TraceLoggingWrite(g_hEncVaultTraceProvider,
                      "EncSandboxNotifyWait",
                      TraceLoggingLevel(TRACE_LEVEL_INFORMATION),
                      TraceLoggingCountedWideString(
                          directory.Buffer,
                          (USHORT)(directory.Length / sizeof(WCHAR)),
                          "Path"),
                      TraceLoggingUInt64(sandboxId, "SandboxId"));
    EncSandboxFreePath(&logical);
    return TRUE;
}


static VOID
EncSandboxFreeEntries(_Inout_ PLIST_ENTRY Entries)
{
    while (!IsListEmpty(Entries)) {
        PLIST_ENTRY link = RemoveHeadList(Entries);
        ExFreePoolWithTag(CONTAINING_RECORD(link, ENC_SANDBOX_ENTRY, Link),
                         ENC_POOL_TAG);
    }
}

static NTSTATUS
EncSandboxMoveDirectory(
    _In_ PFLT_INSTANCE Instance,
    _In_ PENC_SANDBOX_NAMESPACE Group,
    _In_ PCUNICODE_STRING Source,
    _In_ PCUNICODE_STRING Destination,
    _In_ BOOLEAN SameName
    )
{
    ENC_SANDBOX_NAMESPACE staged;
    NTSTATUS status = STATUS_SUCCESS;

    if (!SameName && (EncSandboxDescendant(Source, Destination) ||
                      EncSandboxDescendant(Destination, Source))) {
        return STATUS_INVALID_PARAMETER;
    }
    InitializeListHead(&staged.Entries);
    staged.Directory = Group->Directory;
    for (PLIST_ENTRY link = Group->Entries.Flink;
         link != &Group->Entries; link = link->Flink) {
        PENC_SANDBOX_ENTRY entry = CONTAINING_RECORD(link, ENC_SANDBOX_ENTRY, Link);
        PENC_SANDBOX_ENTRY item;
        UNICODE_STRING logical = entry->Logical;
        UNICODE_STRING moved = { 0 };
        BOOLEAN sourceName = RtlEqualUnicodeString(Source, &logical, TRUE);

        if (sourceName) {
            logical = *Destination;
        } else if (EncSandboxDescendant(Source, &logical)) {
            UNICODE_STRING relative;

            if (entry->Reserved) {
                status = STATUS_SHARING_VIOLATION;
                break;
            }
            relative.Buffer = logical.Buffer + Source->Length / sizeof(WCHAR) + 1;
            relative.Length = relative.MaximumLength =
                logical.Length - Source->Length - sizeof(WCHAR);
            status = EncSandboxJoin(Destination, &relative, &moved);
            if (!NT_SUCCESS(status)) {
                break;
            }
            logical = moved;
        } else if (!SameName &&
                   (RtlEqualUnicodeString(Destination, &logical, TRUE) ||
                    EncSandboxDescendant(Destination, &logical))) {
            // The destination root has already been checked as missing.
            // Its old catalog records are hidden by that tombstone.
            continue;
        }
        item = EncSandboxNewEntry(&logical, &entry->Backing);
        EncSandboxFreePath(&moved);
        if (item == NULL) {
            status = STATUS_INSUFFICIENT_RESOURCES;
            break;
        }
        item->Reserved = entry->Reserved;
        InsertTailList(&staged.Entries, &item->Link);
    }
    if (NT_SUCCESS(status) && !SameName) {
        PENC_SANDBOX_ENTRY tombstone = EncSandboxNewEntry(Source, NULL);

        if (tombstone == NULL) {
            status = STATUS_INSUFFICIENT_RESOURCES;
        } else {
            InsertTailList(&staged.Entries, &tombstone->Link);
        }
    }
    if (NT_SUCCESS(status)) {
        status = EncSandboxWriteCatalog(Instance, &staged);
    }
    if (NT_SUCCESS(status)) {
        EncSandboxFreeEntries(&Group->Entries);
        while (!IsListEmpty(&staged.Entries)) {
            InsertTailList(&Group->Entries, RemoveHeadList(&staged.Entries));
        }
    }
    EncSandboxFreeEntries(&staged.Entries);
    return status;
}

static NTSTATUS
EncSandboxNewBacking(
    _In_ PENC_SANDBOX_NAMESPACE Namespace,
    _In_ PCUNICODE_STRING Logical,
    _Out_ PUNICODE_STRING Path
    )
{
    GUID id;
    NTSTATUS status = ExUuidCreate(&id);
    UNICODE_STRING name;
    UNICODE_STRING leaf = EncSandboxLeaf(Logical);
    WCHAR buffer[33 + ENC_SANDBOX_LEAF_CHARS];
    static const WCHAR digits[] = L"0123456789abcdef";
    const UCHAR *bytes = (const UCHAR *)&id;
    USHORT prefixLength = 33 * sizeof(WCHAR);

    if (!NT_SUCCESS(status)) {
        return status;
    }
    for (ULONG index = 0; index < sizeof(id); ++index) {
        buffer[index * 2] = digits[bytes[index] >> 4];
        buffer[index * 2 + 1] = digits[bytes[index] & 15];
    }
    buffer[32] = L'-';
    leaf.Length = min(leaf.Length, ENC_SANDBOX_LEAF_CHARS * sizeof(WCHAR));
    RtlCopyMemory(buffer + 33, leaf.Buffer, leaf.Length);
    name.Buffer = buffer;
    name.Length = name.MaximumLength = prefixLength + leaf.Length;
    return EncSandboxJoin(&Namespace->Directory, &name, Path);
}

static NTSTATUS
EncSandboxCheckParents(
    _In_ PFLT_INSTANCE Instance,
    _In_ PENC_SANDBOX_NAMESPACE Namespace,
    _In_ PCUNICODE_STRING Logical,
    _Out_ PUNICODE_STRING VirtualParent
    )
{
    UNICODE_STRING parent = EncSandboxParent(Logical);
    UNICODE_STRING volume;
    BOOLEAN immediate = TRUE;
    ULONG attributes = 0;
    NTSTATUS status;

    RtlZeroMemory(VirtualParent, sizeof(*VirtualParent));
    if (!EncSandboxVolumePrefix(Logical, &volume)) {
        return STATUS_NOT_SUPPORTED;
    }
    // Check every explicit ancestor. A deleted virtual directory must not
    // expose any descendants that the real filesystem acquires afterward.
    for (; parent.Length >= volume.Length; parent = EncSandboxParent(&parent)) {
        PENC_SANDBOX_ENTRY entry = EncSandboxFindEntry(Namespace, &parent, FALSE);
        UNICODE_STRING backing;

        if (entry == NULL) {
            if (immediate) {
                UNICODE_STRING directory = parent;
                if (RtlEqualUnicodeString(&parent, &volume, TRUE)) {
                    directory.Length += sizeof(WCHAR);
                    directory.MaximumLength = directory.Length;
                }
                status = EncSandboxProbe(Instance, &directory, &attributes);
                if (!NT_SUCCESS(status)) {
                    return EncSandboxMissing(status) ? STATUS_OBJECT_PATH_NOT_FOUND : status;
                }
                if (!FlagOn(attributes, FILE_ATTRIBUTE_DIRECTORY)) {
                    return STATUS_NOT_A_DIRECTORY;
                }
            }
        } else {
            status = EncSandboxBackingPath(Namespace, entry, &backing);
            if (NT_SUCCESS(status)) {
                status = EncSandboxProbe(Instance, &backing, &attributes);
            }
            if (!NT_SUCCESS(status) || !FlagOn(attributes, FILE_ATTRIBUTE_DIRECTORY)) {
                EncSandboxFreePath(&backing);
                return EncSandboxMissing(status) ? STATUS_OBJECT_PATH_NOT_FOUND :
                       NT_SUCCESS(status) ? STATUS_NOT_A_DIRECTORY : status;
            }
            if (immediate) {
                *VirtualParent = backing;
            } else {
                EncSandboxFreePath(&backing);
            }
        }
        immediate = FALSE;
    }
    return STATUS_SUCCESS;
}

NTSTATUS
EncSandboxLogicalPath(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING Physical,
    _Out_ PUNICODE_STRING Logical
    )
{
    UNICODE_STRING groupPath = { 0 };
    UNICODE_STRING physicalParent;
    UNICODE_STRING physicalName;
    PENC_SANDBOX_NAMESPACE group;
    PENC_SANDBOX_ENTRY entry;
    NTSTATUS status;

    RtlZeroMemory(Logical, sizeof(*Logical));
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        return STATUS_INVALID_DEVICE_STATE;
    }
    if (!EncSandboxIsInternalPath(Physical)) {
        return EncSandboxDuplicate(Physical, Logical);
    }
    status = EncSandboxBuildOverlayPath(Physical, &groupPath);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    physicalParent = EncSandboxParent(Physical);
    physicalName = EncSandboxLeaf(Physical);
    KeWaitForSingleObject(&g_EncSandboxNamespaceLock, Executive, KernelMode, FALSE, NULL);
    status = EncSandboxGetNamespace(Instance, &groupPath, &group);
    if (NT_SUCCESS(status)) {
        status = STATUS_ACCESS_DENIED;
        if (RtlEqualUnicodeString(&group->Directory, &physicalParent, TRUE)) {
            entry = EncSandboxFindEntry(group, &physicalName, TRUE);
            status = entry == NULL ? STATUS_FILE_DELETED :
                EncSandboxDuplicate(&entry->Logical, Logical);
        }
    }
    KeReleaseMutex(&g_EncSandboxNamespaceLock, FALSE);
    EncSandboxFreePath(&groupPath);
    return status;
}

NTSTATUS
EncSandboxResolveCreate(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PCUNICODE_STRING Requested,
    _In_ ULONG Disposition,
    _In_ ULONG Options,
    _In_ ACCESS_MASK DesiredAccess,
    _In_ BOOLEAN Writes,
    _In_ BOOLEAN OpensTargetDirectory,
    _Out_ PUNICODE_STRING Backing,
    _Out_ PBOOLEAN Existed,
    _Out_ PBOOLEAN Directory
    )
{
    PFLT_INSTANCE instance = FltObjects->Instance;
    UNICODE_STRING canonical = *Requested;
    PCUNICODE_STRING Logical = &canonical;
    UNICODE_STRING legacy = { 0 };
    UNICODE_STRING parent = { 0 };
    PENC_SANDBOX_NAMESPACE group;
    PENC_SANDBOX_ENTRY entry;
    PENC_SANDBOX_ENTRY newEntry = NULL;
    ULONG attributes = 0;
    BOOLEAN createCapable = Disposition == FILE_CREATE ||
                            Disposition == FILE_OPEN_IF ||
                            Disposition == FILE_OVERWRITE_IF ||
                            Disposition == FILE_SUPERSEDE;
    BOOLEAN original = FALSE;
    BOOLEAN publish = FALSE;
    ULONGLONG sandboxId = 0;
    NTSTATUS status;

    RtlZeroMemory(Backing, sizeof(*Backing));
    *Existed = FALSE;
    *Directory = BooleanFlagOn(Options, FILE_DIRECTORY_FILE);
    EncSandboxTrimDirectoryName(&canonical);
    if (KeGetCurrentIrql() != PASSIVE_LEVEL || !EncSandboxValidPath(Logical)) {
        return STATUS_NOT_SUPPORTED;
    }
    UNICODE_STRING volume;
    if (EncSandboxVolumePrefix(Logical, &volume) &&
        RtlEqualUnicodeString(Logical, &volume, TRUE)) {
        return BooleanFlagOn(Options, FILE_DELETE_ON_CLOSE) ?
            STATUS_NOT_SUPPORTED : STATUS_SUCCESS;
    }
    status = EncSandboxBuildOverlayPath(Logical, &legacy);
    if (!NT_SUCCESS(status)) {
        // The overlay only supports same-volume writes. Existing data on
        // other volumes is still readable through the ordinary router.
        return status == STATUS_NOT_SAME_DEVICE && !Writes && !OpensTargetDirectory ?
            STATUS_SUCCESS : status;
    }
    KeWaitForSingleObject(&g_EncSandboxNamespaceLock, Executive, KernelMode, FALSE, NULL);
    status = EncSandboxGetNamespace(instance, &legacy, &group);
    if (!NT_SUCCESS(status)) {
        goto Exit;
    }
    status = EncSandboxCheckParents(instance, group, Logical, &parent);
    if (!NT_SUCCESS(status)) {
        goto Exit;
    }
    if (OpensTargetDirectory) {
        if (parent.Buffer != NULL) {
            UNICODE_STRING leaf = EncSandboxLeaf(Logical);
            status = EncSandboxJoin(&parent, &leaf, Backing);
        }
        goto Exit;
    }

    entry = EncSandboxFindEntry(group, Logical, FALSE);
    if (entry != NULL) {
        status = EncSandboxBackingPath(group, entry, Backing);
        if (NT_SUCCESS(status)) {
            status = EncSandboxProbe(instance, Backing, &attributes);
        }
    } else {
        // The old layout did not store the parent path. Only claim a legacy
        // backing when the exact logical path produced its deterministic key.
        status = EncSandboxProbe(instance, &legacy, &attributes);
        if (NT_SUCCESS(status)) {
            status = EncSandboxDuplicate(&legacy, Backing);
            publish = NT_SUCCESS(status);
        }
    }
    if (NT_SUCCESS(status)) {
        *Existed = TRUE;
        *Directory = BooleanFlagOn(attributes, FILE_ATTRIBUTE_DIRECTORY);
        if (*Directory && BooleanFlagOn(Options, FILE_DELETE_ON_CLOSE)) {
            status = STATUS_NOT_SUPPORTED;
            goto Exit;
        }
        if (Writes && !*Directory) {
            //
            // The lazy in-place EDLP conversion of an overlay backing is
            // WITHDRAWN (2026-12-08). Converting while the application may
            // still hold another handle to the same backing rewrote the file
            // underneath that handle: the handle's plaintext writes then
            // landed on top of the fresh EDLP container, the next run's opens
            // failed the GCM check (BlockAuthTagMismatch) and Edge's second
            // round after a reboot died with 0xC00000A2. Overlay backings stay
            // plaintext at rest (the phase-2 layout) until a conversion
            // protocol that runs before the first application handle exists
            // (copy-up time) is implemented. See Doc/10 §13.44.
            //
        }
    } else if (EncSandboxMissing(status)) {
        if (entry != NULL && entry->Reserved && createCapable) {
            // A prior reparse has reserved this name and NTFS has yet to
            // finish the open. Competing dispositions must see one slot.
            status = STATUS_SUCCESS;
            goto Exit;
        }
        EncSandboxFreePath(Backing);
        if (entry == NULL && parent.Buffer == NULL) {
            status = EncSandboxProbe(instance, Logical, &attributes);
            if (!NT_SUCCESS(status) && !EncSandboxMissing(status)) {
                goto Exit;
            }
            original = NT_SUCCESS(status);
        }

        if (original) {
            *Existed = TRUE;
            *Directory = BooleanFlagOn(attributes, FILE_ATTRIBUTE_DIRECTORY);
            if (*Directory) {
                status = BooleanFlagOn(Options, FILE_DELETE_ON_CLOSE) ?
                    STATUS_NOT_SUPPORTED : STATUS_SUCCESS;
                goto Exit;
            }
            if (Disposition == FILE_CREATE) {
                status = STATUS_OBJECT_NAME_COLLISION;
                goto Exit;
            }
            if (!Writes) {
                status = STATUS_SUCCESS;
                goto Exit;
            }
            status = EncSandboxCheckOriginalAccess(
                instance, Logical, DesiredAccess | FILE_READ_DATA,
                FILE_NON_DIRECTORY_FILE);
            if (!NT_SUCCESS(status)) {
                goto Exit;
            }
        } else if (!createCapable) {
            status = STATUS_OBJECT_NAME_NOT_FOUND;
            goto Exit;
        }
        if (!original && entry == NULL && parent.Buffer == NULL) {
            status = EncSandboxCheckOriginalParent(
                instance, Logical, *Directory ? FILE_ADD_SUBDIRECTORY : FILE_ADD_FILE);
            if (!NT_SUCCESS(status)) {
                goto Exit;
            }
        }

        status = EncSandboxNewBacking(group, Logical, Backing);
        if (NT_SUCCESS(status) && original) {
            status = EncSandboxCopyUp(instance, Logical, Backing);
        }
        if (!NT_SUCCESS(status)) {
            goto Exit;
        }
        publish = TRUE;
    } else {
        goto Exit;
    }

    if (publish) {
        UNICODE_STRING leaf = EncSandboxLeaf(Backing);

        newEntry = EncSandboxNewEntry(Logical, &leaf);
        if (newEntry == NULL) {
            status = STATUS_INSUFFICIENT_RESOURCES;
            goto Exit;
        }
        newEntry->Reserved = !*Existed;
        status = EncSandboxCommit(instance, group, newEntry, NULL);
        if (NT_SUCCESS(status)) {
            newEntry = NULL;
            if (!*Existed && EncSandboxCallerSandboxId(&sandboxId)) {
                EncSandboxNotifyPublish(sandboxId, Logical,
                                        FILE_ACTION_ADDED);
            }
        }
    }

Exit:
    if (newEntry != NULL) {
        ExFreePoolWithTag(newEntry, ENC_POOL_TAG);
    }
    if (!NT_SUCCESS(status)) {
        EncSandboxFreePath(Backing);
    }
    EncSandboxFreePath(&parent);
    KeReleaseMutex(&g_EncSandboxNamespaceLock, FALSE);
    EncSandboxFreePath(&legacy);
    return status;
}

VOID
EncSandboxOpenedBacking(
    _In_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects
    )
{
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    UNICODE_STRING legacy = { 0 };
    UNICODE_STRING logical = { 0 };
    PENC_SANDBOX_NAMESPACE group;
    ULONGLONG sandboxId;

    if (KeGetCurrentIrql() != PASSIVE_LEVEL ||
        !EncSandboxCallerSandboxId(&sandboxId) ||
        !NT_SUCCESS(FltGetFileNameInformation(Data,
                     FLT_FILE_NAME_OPENED | FLT_FILE_NAME_QUERY_DEFAULT, &nameInfo)) ||
        !NT_SUCCESS(EncSandboxBuildOverlayPath(&nameInfo->Name, &legacy))) {
        goto Exit;
    }

    KeWaitForSingleObject(&g_EncSandboxNamespaceLock, Executive, KernelMode, FALSE, NULL);
    if (NT_SUCCESS(EncSandboxGetNamespace(FltObjects->Instance, &legacy, &group))) {
        UNICODE_STRING parent = EncSandboxParent(&nameInfo->Name);
        UNICODE_STRING leaf = EncSandboxLeaf(&nameInfo->Name);

        if (RtlEqualUnicodeString(&parent, &group->Directory, TRUE)) {
            PENC_SANDBOX_ENTRY entry = EncSandboxFindEntry(group, &leaf, TRUE);
            if (entry != NULL) {
                entry->Reserved = FALSE;
                (void)EncSandboxDuplicate(&entry->Logical, &logical);
            }
        }
    }
    KeReleaseMutex(&g_EncSandboxNamespaceLock, FALSE);
    if (logical.Buffer != NULL) {
        PEPROCESS requestor = FltGetRequestorProcess(Data);
        PENC_SANDBOX_HANDLE_CONTEXT opened = NULL;
        FILE_STANDARD_INFORMATION standard = { 0 };
        BOOLEAN directory = BooleanFlagOn(Data->Iopb->Parameters.Create.Options,
                                          FILE_DIRECTORY_FILE);

        if (NT_SUCCESS(FltQueryInformationFile(
                FltObjects->Instance, FltObjects->FileObject, &standard,
                sizeof(standard), FileStandardInformation, NULL))) {
            directory = standard.Directory;
        }
        TraceLoggingWrite(g_hEncVaultTraceProvider,
            "EncSandboxOpenCompleted", TraceLoggingLevel(TRACE_LEVEL_INFORMATION),
            TraceLoggingCountedWideString(logical.Buffer,
                logical.Length / sizeof(WCHAR), "OriginalPath"),
            TraceLoggingCountedWideString(nameInfo->Name.Buffer,
                nameInfo->Name.Length / sizeof(WCHAR), "OverlayPath"),
            TraceLoggingUInt32(FltGetRequestorProcessId(Data), "RequestorPid"),
            TraceLoggingUInt64(requestor == NULL ? 0 :
                PsGetProcessStartKey(requestor), "ProcessStartKey"),
            TraceLoggingUInt64(sandboxId, "SandboxId"),
            TraceLoggingUInt32((ULONG)(FltObjects->FileObject->WriteAccess ||
                Data->IoStatus.Information == FILE_OVERWRITTEN ||
                Data->IoStatus.Information == FILE_SUPERSEDED), "WriteAccess"),
            TraceLoggingUInt32((ULONG)directory, "Directory"),
            TraceLoggingInt32(Data->IoStatus.Status, "Status"));
        if (NT_SUCCESS(EncSandboxDirectoryContext(FltObjects, &opened))) {
            KeWaitForSingleObject(&opened->Lock, Executive, KernelMode, FALSE, NULL);
            EncSandboxFreePath(&opened->OpenedLogical);
            opened->OpenedLogical = logical;
            opened->OpenedSandboxId = sandboxId;
            RtlZeroMemory(&logical, sizeof(logical));
            KeReleaseMutex(&opened->Lock, FALSE);
            FltReleaseContext(opened);
        }
    }

Exit:
    EncSandboxFreePath(&logical);
    EncSandboxFreePath(&legacy);
    ENC_RELEASE_NAME_INFO(nameInfo);
}

VOID
EncSandboxNoteRedirect(
    _In_ PFLT_CALLBACK_DATA Data,
    _In_ PCUNICODE_STRING OverlayPath
    )
{
    ULONG64 startKey;
    ULONG64 pathHash;
    KIRQL oldIrql;
    ULONG slot;

    startKey = (ULONG64)PsGetProcessStartKey(PsGetCurrentProcess());

    if (startKey == 0 || OverlayPath == NULL) {
        return;
    }

    //
    // Hash before the spinlock. EncSandboxHashPath calls the pageable
    // RtlUpcaseUnicodeChar; inside this lock the IRQL is DISPATCH_LEVEL and a
    // paged-out page faults (bugcheck 0xA on 2026-12-06).
    //
    pathHash = EncSandboxHashPath(OverlayPath);

    KeAcquireSpinLock(&g_EncSandboxRedirectLock, &oldIrql);

    slot = (g_EncSandboxRedirectNext++) & (ENC_SANDBOX_REDIRECT_SLOTS - 1u);

    g_EncSandboxRedirects[slot].StartKey = startKey;
    g_EncSandboxRedirects[slot].Thread = Data->Thread;
    g_EncSandboxRedirects[slot].PathHash = pathHash;
    g_EncSandboxRedirects[slot].Tick = KeQueryInterruptTime();
    InterlockedExchange(&g_EncSandboxRedirects[slot].Armed, 1);

    KeReleaseSpinLock(&g_EncSandboxRedirectLock, oldIrql);
}


BOOLEAN
EncSandboxConsumeRedirect(
    _In_ PFLT_CALLBACK_DATA Data,
    _In_ PCUNICODE_STRING NormalizedPath
    )
{
    ULONG64 startKey;
    ULONG64 pathHash;
    ULONG64 now;
    KIRQL oldIrql;
    ULONG i;
    BOOLEAN found = FALSE;

    if (!EncSandboxActive() || NormalizedPath == NULL) {
        return FALSE;
    }

    if (!EncSandboxCallerIsSandboxed()) {
        return FALSE;
    }

    startKey = (ULONG64)PsGetProcessStartKey(PsGetCurrentProcess());

    if (startKey == 0) {
        return FALSE;
    }

    pathHash = EncSandboxHashPath(NormalizedPath);
    now = KeQueryInterruptTime();

    KeAcquireSpinLock(&g_EncSandboxRedirectLock, &oldIrql);

    for (i = 0; i < ENC_SANDBOX_REDIRECT_SLOTS; i++) {
        PENC_SANDBOX_REDIRECT grant = &g_EncSandboxRedirects[i];

        if (InterlockedCompareExchange(&grant->Armed, 1, 1) != 1) {
            continue;
        }

        if (grant->StartKey != startKey || grant->Thread != Data->Thread ||
            grant->PathHash != pathHash) {
            continue;
        }

        InterlockedExchange(&grant->Armed, 0);

        //
        // An old grant is spent either way; it only authorizes the create
        // that followed its redirect, not a later open of the same path.
        //
        if (now - grant->Tick <= ENC_SANDBOX_REDIRECT_WINDOW) {
            found = TRUE;
        }

        break;
    }

    KeReleaseSpinLock(&g_EncSandboxRedirectLock, oldIrql);

    return found;
}


//
// The common preamble of the three data-path gates: a user-mode operation from
// a process that is a member of a sandbox group.
//
static
BOOLEAN
EncSandboxGateApplies(
    _In_ PFLT_CALLBACK_DATA Data
    )
{
    if (Data->RequestorMode != UserMode || !EncSandboxActive()) {
        return FALSE;
    }

    return EncSandboxCallerIsSandboxed();
}


BOOLEAN
EncSandboxWriteGate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects
    )
{
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    NTSTATUS status;

    if (!EncSandboxGateApplies(Data)) {
        return FALSE;
    }

    status = FltGetFileNameInformation(Data,
                                       FLT_FILE_NAME_NORMALIZED |
                                           FLT_FILE_NAME_QUERY_DEFAULT,
                                       &nameInfo);

    if (!NT_SUCCESS(status) || nameInfo == NULL) {
        //
        // Cannot classify the target: a sandboxed process must not be handed
        // an unclassified write, because the target may be a real out-of-box
        // file.
        //
        ENC_TRACE_WARNING("write:sandbox-no-name", STATUS_ACCESS_DENIED);
        EncServiceRecordEvent(ENC_EVENT_OPEN_DENIED, STATUS_ACCESS_DENIED, NULL);
        EncCompleteRequest(Data, STATUS_ACCESS_DENIED, 0);
        return TRUE;
    }

    if (EncScratchIsPath(&nameInfo->Name)) {
        ENC_RELEASE_NAME_INFO(nameInfo);
        return FALSE;
    }

    if (!EncPolicyPathIsInBox(&nameInfo->Name) &&
        !EncSandboxIsInternalPath(&nameInfo->Name)) {

        ENC_TRACE_WARNING("write:sandbox-outside", STATUS_ACCESS_DENIED);
        EncServiceRecordEvent(ENC_EVENT_OPEN_DENIED,
                              STATUS_ACCESS_DENIED,
                              &nameInfo->Name);
        EncRecordFileOp(ENC_FILE_OP_WRITE,
                        ENC_FILE_OP_DENY,
                        ENC_FILE_OP_PLAINTEXT,
                        STATUS_ACCESS_DENIED,
                        Data,
                        FltObjects,
                        &nameInfo->Name,
                        NULL,
                        FALSE);

        EncCompleteRequest(Data, STATUS_ACCESS_DENIED, 0);
        ENC_RELEASE_NAME_INFO(nameInfo);
        return TRUE;
    }

    ENC_RELEASE_NAME_INFO(nameInfo);

    return FALSE;
}


static NTSTATUS
EncSandboxRenameDestination(
    _In_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PCUNICODE_STRING Source,
    _Out_ PUNICODE_STRING Destination,
    _Out_ PULONG Flags
    )
{
    const FILE_RENAME_INFORMATION *rename =
        Data->Iopb->Parameters.SetFileInformation.InfoBuffer;
    ULONG length = Data->Iopb->Parameters.SetFileInformation.Length;
    BOOLEAN extended =
        Data->Iopb->Parameters.SetFileInformation.FileInformationClass ==
        FileRenameInformationEx ||
        Data->Iopb->Parameters.SetFileInformation.FileInformationClass ==
        FileRenameInformationExBypassAccessCheck;
    PFLT_FILE_NAME_INFORMATION targetInfo = NULL;
    UNICODE_STRING name;
    HANDLE root;
    NTSTATUS status;
    ULONG nameOffset = FIELD_OFFSET(FILE_RENAME_INFORMATION, FileName);

    RtlZeroMemory(Destination, sizeof(*Destination));
    if (rename == NULL || length < nameOffset) {
        return STATUS_INVALID_PARAMETER;
    }
    __try {
        if (!FlagOn(Data->Flags, FLTFL_CALLBACK_DATA_SYSTEM_BUFFER)) {
            ProbeForRead((PVOID)rename, length, sizeof(UCHAR));
        }
        if (rename->FileNameLength == 0 ||
            rename->FileNameLength > min(length - nameOffset, MAXUSHORT) ||
            (rename->FileNameLength & 1) != 0) {
            return STATUS_INVALID_PARAMETER;
        }
        name.Buffer = (PWCH)rename->FileName;
        name.Length = name.MaximumLength = (USHORT)rename->FileNameLength;
        root = rename->RootDirectory;
        *Flags = extended ? rename->Flags :
            (rename->ReplaceIfExists ? FILE_RENAME_REPLACE_IF_EXISTS : 0);
        if (root == NULL && name.Buffer[0] != L'\\') {
            UNICODE_STRING parent = EncSandboxParent(Source);
            return EncSandboxJoin(&parent, &name, Destination);
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return GetExceptionCode();
    }
    if (FlagOn(*Flags, ~(FILE_RENAME_REPLACE_IF_EXISTS |
                         FILE_RENAME_POSIX_SEMANTICS |
                         FILE_RENAME_IGNORE_READONLY_ATTRIBUTE))) {
        return STATUS_NOT_SUPPORTED;
    }
    status = FltGetDestinationFileNameInformation(
        FltObjects->Instance, FltObjects->FileObject, root,
        name.Buffer, name.Length, FLT_FILE_NAME_NORMALIZED |
        FLT_FILE_NAME_QUERY_DEFAULT, &targetInfo);
    if (EncSandboxMissing(status)) {
        status = FltGetDestinationFileNameInformation(
            FltObjects->Instance, FltObjects->FileObject, root,
            name.Buffer, name.Length, FLT_FILE_NAME_OPENED |
            FLT_FILE_NAME_QUERY_DEFAULT, &targetInfo);
    }
    if (!NT_SUCCESS(status)) {
        return status;
    }
    if (EncSandboxIsInternalPath(&targetInfo->Name)) {
        // The I/O manager can resolve a RootDirectory to an overlay folder.
        // Its backing name must map to a current, owned logical directory.
        UNICODE_STRING parent = EncSandboxParent(&targetInfo->Name);
        UNICODE_STRING logicalParent = { 0 };
        UNICODE_STRING leaf = EncSandboxLeaf(&targetInfo->Name);

        status = EncSandboxLogicalPath(FltObjects->Instance, &parent, &logicalParent);
        if (NT_SUCCESS(status)) {
            status = EncSandboxJoin(&logicalParent, &leaf, Destination);
            EncSandboxFreePath(&logicalParent);
        }
    } else {
        status = EncSandboxDuplicate(&targetInfo->Name, Destination);
    }
    ENC_RELEASE_NAME_INFO(targetInfo);
    return status;
}

//
// Raw 4 KB header I/O for the commit. The rename handle that reaches the
// set-information gate is a data-less DELETE open, so it normally carries no
// stream context (EncCreateSandboxBacking only allocates one for data opens).
// The header conversion therefore cannot depend on the caller's context and
// works through the driver's own handle instead; the context-based path stays
// for the data-open shape.
//
static NTSTATUS
EncSandboxWriteRawHeader(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING Path,
    _In_reads_bytes_(ENC_HEADER_SIZE) const VOID *Header
    )
{
    HANDLE handle = NULL;
    PFILE_OBJECT fileObject = NULL;
    LARGE_INTEGER offset;
    ULONG written = 0;
    NTSTATUS status;

    offset.QuadPart = 0;
    status = EncFileOpenPath(Instance, (PCUNICODE_STRING)Path,
                             FILE_WRITE_DATA | SYNCHRONIZE, FILE_OPEN,
                             FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT,
                             IO_IGNORE_SHARE_ACCESS_CHECK, FILE_ATTRIBUTE_NORMAL,
                             &handle, &fileObject);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = FltWriteFile(Instance, fileObject, &offset, ENC_HEADER_SIZE,
                          (PVOID)Header,
                          FLTFL_IO_OPERATION_NON_CACHED |
                              FLTFL_IO_OPERATION_DO_NOT_UPDATE_BYTE_OFFSET,
                          &written, NULL, NULL);
    EncFileCloseHandle(&fileObject, &handle);

    if (NT_SUCCESS(status) && written != ENC_HEADER_SIZE) {
        status = STATUS_DATA_ERROR;
    }
    return status;
}

//
// Reads the overlay header, validates it, settles a stale PlainSize against the
// actual physical length, and publishes the same header with the overlay flag
// cleared. OriginalHeader receives the pre-conversion image (with the length
// the commit publishes) so a failed rename can put it back.
//
static NTSTATUS
EncSandboxConvertOverlayHeader(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING Path,
    _Out_writes_bytes_(ENC_HEADER_SIZE) PVOID OriginalHeader,
    _Out_ PULONG CommittedPlainSize
    )
{
    HANDLE handle = NULL;
    PFILE_OBJECT fileObject = NULL;
    PENC_FILE_HEADER work;
    PENC_FILE_HEADER original = (PENC_FILE_HEADER)OriginalHeader;
    FILE_STANDARD_INFORMATION standard;
    LARGE_INTEGER offset;
    ULONG bytes = 0;
    ULONGLONG expected;
    NTSTATUS status;

    *CommittedPlainSize = 0;

    work = FltAllocatePoolAlignedWithTag(Instance, NonPagedPoolNx,
                                         ENC_HEADER_SIZE, ENC_POOL_TAG);
    if (work == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    offset.QuadPart = 0;
    status = EncFileOpenPath(Instance, (PCUNICODE_STRING)Path,
                             FILE_READ_DATA | FILE_WRITE_DATA | SYNCHRONIZE,
                             FILE_OPEN,
                             FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT,
                             IO_IGNORE_SHARE_ACCESS_CHECK, FILE_ATTRIBUTE_NORMAL,
                             &handle, &fileObject);
    if (!NT_SUCCESS(status)) {
        goto Exit;
    }

    status = FltReadFile(Instance, fileObject, &offset, ENC_HEADER_SIZE, work,
                         FLTFL_IO_OPERATION_NON_CACHED |
                             FLTFL_IO_OPERATION_DO_NOT_UPDATE_BYTE_OFFSET,
                         &bytes, NULL, NULL);
    if (!NT_SUCCESS(status)) {
        goto Exit;
    }
    if (bytes != ENC_HEADER_SIZE) {
        status = STATUS_FILE_CORRUPT_ERROR;
        goto Exit;
    }

    status = EncValidateFileHeaderBuffer(work);
    if (!NT_SUCCESS(status)) {
        goto Exit;
    }

    //
    // Only an overlay GCM container is commitable: a legacy plaintext overlay
    // file or a foreign header is refused, exactly like the context path.
    //
    if (!FlagOn(work->Flags, ENC_HEADER_FLAG_OVERLAY) ||
        work->Algorithm != ENC_ALGORITHM_GCM) {

        status = STATUS_FILE_CORRUPT_ERROR;
        goto Exit;
    }

    RtlZeroMemory(&standard, sizeof(standard));
    status = FltQueryInformationFile(Instance, fileObject, &standard,
                                     sizeof(standard), FileStandardInformation,
                                     NULL);
    if (!NT_SUCCESS(status)) {
        goto Exit;
    }

    expected = EncPhysicalSizeForPlainSize(work->PlainSize);

    if (standard.EndOfFile.QuadPart < (LONGLONG)expected) {
        //
        // A truncating create zeroed the physical file after the last header
        // publication; the commit publishes the empty file it is. A partial
        // truncate is corruption, not an empty file.
        //
        if (standard.EndOfFile.QuadPart > (LONGLONG)ENC_HEADER_SIZE) {
            status = STATUS_FILE_CORRUPT_ERROR;
            goto Exit;
        }
        work->PlainSize = 0;

    } else if (standard.EndOfFile.QuadPart >
               (LONGLONG)(expected + ENC_PHYSICAL_PAD_MAX)) {

        status = STATUS_FILE_CORRUPT_ERROR;
        goto Exit;
    }

    *CommittedPlainSize = work->PlainSize;

    RtlCopyMemory(original, work, ENC_HEADER_SIZE);
    original->PlainSize = work->PlainSize;

    EncFileCloseHandle(&fileObject, &handle);

    work->Flags &= ~ENC_HEADER_FLAG_OVERLAY;
    status = EncSandboxWriteRawHeader(Instance, Path, work);

Exit:
    EncFileCloseHandle(&fileObject, &handle);
    FltFreePoolAlignedWithTag(Instance, work, ENC_POOL_TAG);
    return status;
}

//
// Sandbox commit: a sandboxed process renames its own overlay temp over an
// existing in-box document. This is the Doc/10 §8.1 cross-boundary path and
// the sandbox twin of the scratch commit (Scratch.c): the file system still
// performs the rename, so the replacement is atomic and the failure status is
// the file system's, but the source has to become a valid IN-BOX container
// first.
//
// An overlay EDLP file differs from an in-box one only in ENC_HEADER_FLAG_OVERLAY
// (the per-block GCM records carry no AAD and the key material is the same
// KEK/DEK scheme), so the conversion is a header rewrite, not a re-encryption.
// The header is published before the rename and restored if the rename fails,
// which keeps the failure direction safe: the overlay temp may become
// unreadable, the document never does.
//
// Called with the set-information pre-op's name information still valid.
//
static NTSTATUS
EncSandboxCommitToBox(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PCUNICODE_STRING Physical,
    _In_ PCUNICODE_STRING Source,
    _In_ PCUNICODE_STRING Destination,
    _In_ ULONG RenameFlags
    )
{
    PFLT_INSTANCE instance = FltObjects->Instance;
    PENC_STREAM_CONTEXT context = NULL;
    PFILE_OBJECT dataFileObject = NULL;
    HANDLE dataHandle = NULL;
    UNICODE_STRING overlayRoot = { 0 };
    UNICODE_STRING destRoot = { 0 };
    UNICODE_STRING destRelative = { 0 };
    UNICODE_STRING legacy = { 0 };
    PENC_SANDBOX_NAMESPACE group = NULL;
    PENC_SANDBOX_ENTRY entry;
    PENC_SANDBOX_ENTRY tombstone = NULL;
    PFILE_RENAME_INFORMATION rename = NULL;
    PUCHAR originalHeader = NULL;
    ULONG renameLength;
    FILE_STANDARD_INFORMATION standard;
    ULONG attributes = 0;
    ULONG mask = 0;
    ULONG committedPlainSize = 0;
    ULONGLONG sourceFileId = 0;
    ULONGLONG replaceFileId = 0;
    ULONGLONG sandboxId = 0;
    BOOLEAN managed = FALSE;
    BOOLEAN headerConverted = FALSE;
    BOOLEAN usedContext = FALSE;
    NTSTATUS status;

    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        return STATUS_INVALID_DEVICE_STATE;
    }

    //
    // Same rule as an overlay rename: the caller's handle must carry DELETE,
    // which is what a rename handle is opened with.
    //
    if (!FltObjects->FileObject->DeleteAccess) {
        return STATUS_ACCESS_DENIED;
    }

    //
    // A commit replaces an existing name; it never creates one. The strict
    // no-new-in-box-name rule stays absolute.
    //
    if (!FlagOn(RenameFlags, FILE_RENAME_REPLACE_IF_EXISTS) ||
        !EncSandboxValidPath(Destination) ||
        EncSandboxIsInternalPath(Destination) ||
        EncViewIsShadowPath(Destination)) {

        ENC_TRACE_WARNING("set-info:sandbox-commit-target", STATUS_ACCESS_DENIED);
        return STATUS_ACCESS_DENIED;
    }

    //
    // The physical move is same-volume only: the overlay root lives on one
    // volume and the redirect (Doc/10 §1.3) is explicitly single-volume.
    //
    EncPolicyOverlayRoot(&overlayRoot);
    if (overlayRoot.Length == 0 ||
        !EncSandboxSameVolume(Destination, &overlayRoot)) {

        ENC_TRACE_WARNING("set-info:sandbox-commit-volume",
                          STATUS_NOT_SAME_DEVICE);
        return STATUS_NOT_SAME_DEVICE;
    }

    status = EncSandboxProbe(instance, Destination, &attributes);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    if (FlagOn(attributes, FILE_ATTRIBUTE_DIRECTORY)) {
        return STATUS_FILE_IS_A_DIRECTORY;
    }
    if (FlagOn(attributes, FILE_ATTRIBUTE_READONLY) &&
        !FlagOn(RenameFlags, FILE_RENAME_IGNORE_READONLY_ATTRIBUTE)) {

        ENC_TRACE_WARNING("set-info:sandbox-commit-readonly",
                          STATUS_ACCESS_DENIED);
        return STATUS_ACCESS_DENIED;
    }

    //
    // The commit right is the TARGET's WRITE bit (Doc/01 O-1). A target with
    // no permission entry is an unmanaged in-box file and follows the same
    // rule as the in-box draft commit; an entry that exists must grant WRITE,
    // so a read-only delivery stays unmodifiable.
    //
    if (EncFilePermissionQueryPath(Destination, &mask)) {
        managed = TRUE;
        if ((mask & ENC_PERM_WRITE) == 0) {
            ENC_TRACE_WARNING("set-info:sandbox-commit-permission",
                              STATUS_ACCESS_DENIED);
            return STATUS_ACCESS_DENIED;
        }
    }

    //
    // The normal rename handle is a data-less DELETE open and has no stream
    // context; the header is then converted through the driver's own handle
    // (see EncSandboxConvertOverlayHeader). A data-open shape keeps the
    // context path, which also settles a pending truncate in memory.
    //
    if (!NT_SUCCESS(FltGetStreamContext(instance, FltObjects->FileObject,
                                        &context)) ||
        context == NULL) {

        context = NULL;

    } else if (context->ViewKind != EncViewKindSandbox ||
               !context->IsEncrypted ||
               context->AdoptPending) {

        ENC_TRACE_WARNING("set-info:sandbox-commit-image", STATUS_NOT_SUPPORTED);
        status = STATUS_NOT_SUPPORTED;
        goto Exit;
    }

    status = FltQueryInformationFile(instance,
                                     FltObjects->FileObject,
                                     &standard,
                                     sizeof(standard),
                                     FileStandardInformation,
                                     NULL);
    if (!NT_SUCCESS(status)) {
        goto Exit;
    }
    if (standard.Directory) {
        status = STATUS_FILE_IS_A_DIRECTORY;
        goto Exit;
    }

    //
    // The source must be the caller's OWN overlay entry: the hashed backing
    // stored in the namespace catalog has to be exactly the name the create
    // router produced for this logical path. This is what stops a sandbox from
    // committing a file it did not create through the redirect.
    //
    status = EncSandboxBuildOverlayPath(Source, &legacy);
    if (!NT_SUCCESS(status)) {
        goto Exit;
    }
    KeWaitForSingleObject(&g_EncSandboxNamespaceLock, Executive, KernelMode,
                          FALSE, NULL);
    status = EncSandboxGetNamespace(instance, &legacy, &group);
    if (NT_SUCCESS(status)) {
        UNICODE_STRING backing = EncSandboxLeaf(Physical);

        entry = EncSandboxFindEntry(group, Source, FALSE);
        if (entry == NULL ||
            entry->Backing.Length == 0 ||
            entry->Reserved ||
            !RtlEqualUnicodeString(&entry->Backing, &backing, TRUE)) {

            status = STATUS_ACCESS_DENIED;
        }
    }
    KeReleaseMutex(&g_EncSandboxNamespaceLock, FALSE);
    if (!NT_SUCCESS(status)) {
        ENC_TRACE_WARNING("set-info:sandbox-commit-source", status);
        goto Exit;
    }

    //
    // Both ids are needed: the replaced target's for the open-handle remap,
    // the source's for the surviving file's permission entry. A rename keeps
    // the file id, so the pre-rename value is the post-rename one.
    //
    status = EncFileQueryFileId(instance, FltObjects->FileObject, &sourceFileId);
    if (!NT_SUCCESS(status) || sourceFileId == 0) {
        status = STATUS_FILE_INVALID;
        goto Exit;
    }
    status = EncViewQueryFileIdByPath(instance, Destination, &replaceFileId);
    if (!NT_SUCCESS(status) || replaceFileId == 0) {
        status = STATUS_FILE_INVALID;
        goto Exit;
    }

    //
    // Everything the application wrote is already ciphertext, but a dirty
    // cache may still hold pages that our write path has not encrypted yet.
    // Flush them through it before the header advertises their length.
    //
    status = FltFlushBuffers(instance, FltObjects->FileObject);
    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("sandbox:commit-flush", status);
        goto Exit;
    }

    if (context != NULL) {

        status = EncOpenDataFile(instance, FltObjects->FileObject, context,
                                 &dataFileObject, &dataHandle);
        if (!NT_SUCCESS(status)) {
            goto Exit;
        }

        status = EncSandboxWriteInBoxHeader(instance, FltObjects->FileObject,
                                            context, dataFileObject);
        if (!NT_SUCCESS(status)) {
            ENC_TRACE_ERROR("sandbox:commit-header", status);
            goto Exit;
        }

        committedPlainSize = (ULONG)context->PlainSize;
        usedContext = TRUE;

    } else {

        originalHeader = FltAllocatePoolAlignedWithTag(instance,
                                                       NonPagedPoolNx,
                                                       ENC_HEADER_SIZE,
                                                       ENC_POOL_TAG);
        if (originalHeader == NULL) {
            status = STATUS_INSUFFICIENT_RESOURCES;
            goto Exit;
        }

        status = EncSandboxConvertOverlayHeader(instance, Physical,
                                                originalHeader,
                                                &committedPlainSize);
        if (!NT_SUCCESS(status)) {
            ENC_TRACE_ERROR("sandbox:commit-header", status);
            goto Exit;
        }
    }
    headerConverted = TRUE;

    //
    // The physical replacement. Built here rather than reusing the
    // application's buffer: that buffer may be a user-mode pointer and its
    // RootDirectory is resolved in the requesting process.
    //
    renameLength = FIELD_OFFSET(FILE_RENAME_INFORMATION, FileName) +
                   Destination->Length;
    rename = ExAllocatePool2(POOL_FLAG_NON_PAGED, renameLength, ENC_POOL_TAG);
    if (rename == NULL) {
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto RestoreHeader;
    }
    RtlZeroMemory(rename, renameLength);

    //
    // The extended class carries the POSIX / IGNORE_READONLY flags at the
    // same offset the classic class uses for ReplaceIfExists; preserve the
    // caller's class so those semantics survive.
    //
    if (Data->Iopb->Parameters.SetFileInformation.FileInformationClass ==
            FileRenameInformationEx ||
        Data->Iopb->Parameters.SetFileInformation.FileInformationClass ==
            FileRenameInformationExBypassAccessCheck) {

        rename->Flags = RenameFlags;
    } else {
        rename->ReplaceIfExists = TRUE;
    }
    rename->RootDirectory = NULL;
    rename->FileNameLength = Destination->Length;
    RtlCopyMemory(rename->FileName, Destination->Buffer, Destination->Length);

    status = FltSetInformationFile(instance,
                                   FltObjects->FileObject,
                                   rename,
                                   renameLength,
                                   Data->Iopb->Parameters.SetFileInformation.
                                       FileInformationClass);

    if (!NT_SUCCESS(status)) {
        //
        // The document is untouched; put the overlay marker back so the
        // application can retry with the same temp file.
        //
        ENC_TRACE_WARNING("set-info:sandbox-commit-rename", status);
        goto RestoreHeader;
    }

    //
    // The name now lives in the box. Retire the replaced target's B images:
    // any handle still open on the document is following the new O, and the
    // old shadow is unreferenced. A remap failure keeps the old shadow (the
    // orphan sweep is the backstop) instead of unlinking the only B copy.
    //
    if (EncPolicyFindRoot(Destination, &destRoot, &destRelative)) {
        NTSTATUS remap = EncContextRemapRenameOver(instance,
                                                   &destRoot,
                                                   &destRelative,
                                                   replaceFileId,
                                                   sourceFileId);
        if (remap == STATUS_NOT_FOUND || NT_SUCCESS(remap)) {
            (VOID)EncViewDeleteShadowTree(instance, &destRoot, &destRelative,
                                          replaceFileId);
        } else {
            ENC_TRACE_ERROR("sandbox:commit-remap", remap);
        }
    }

    //
    // The surviving file inherits the target's mask. When the target was
    // unmanaged there is no entry, so there is nothing to re-key.
    //
    if (managed) {
        NTSTATUS permStatus = EncFilePermissionSetByFileId(sourceFileId,
                                                           Destination,
                                                           mask);
        if (!NT_SUCCESS(permStatus)) {
            ENC_TRACE_ERROR("sandbox:commit-permission", permStatus);
        }
    }

    EncDirCacheFlush();

    //
    // The application's temp name is gone from its view. The tombstone also
    // hides the (now missing) backing from a later directory projection.
    //
    tombstone = EncSandboxNewEntry(Source, NULL);
    if (tombstone != NULL) {
        NTSTATUS catalogStatus;

        KeWaitForSingleObject(&g_EncSandboxNamespaceLock, Executive, KernelMode,
                              FALSE, NULL);
        catalogStatus = EncSandboxGetNamespace(instance, &legacy, &group);
        if (NT_SUCCESS(catalogStatus)) {
            catalogStatus = EncSandboxCommit(instance, group, tombstone, NULL);
        }
        KeReleaseMutex(&g_EncSandboxNamespaceLock, FALSE);
        if (NT_SUCCESS(catalogStatus)) {
            tombstone = NULL;
        } else {
            ENC_TRACE_ERROR("sandbox:commit-catalog", catalogStatus);
        }
    }

    if (EncSandboxCallerSandboxId(&sandboxId)) {
        EncSandboxNotifyPublish(sandboxId, Source, FILE_ACTION_REMOVED);
    }

    EncRecordSetInfoFileOp(Data, FltObjects, ENC_FILE_OP_ALLOW);

    TraceLoggingWrite(g_hEncVaultTraceProvider,
                      "EncSandboxCommit",
                      TraceLoggingLevel(TRACE_LEVEL_INFORMATION),
                      TraceLoggingInt32((LONG)STATUS_SUCCESS, "Status"),
                      TraceLoggingUInt32(managed ? 1u : 0u, "Managed"),
                      TraceLoggingUInt32(committedPlainSize, "PlainSize"),
                      TraceLoggingCountedWideString(
                          Source->Buffer,
                          (USHORT)(Source->Length / sizeof(WCHAR)), "Source"),
                      TraceLoggingCountedWideString(
                          Destination->Buffer,
                          (USHORT)(Destination->Length / sizeof(WCHAR)),
                          "Destination"));

    status = STATUS_SUCCESS;
    goto Exit;

RestoreHeader:
    if (headerConverted) {
        NTSTATUS restore;

        if (usedContext) {
            restore = EncWriteFileHeader(
                          instance,
                          FltObjects->FileObject,
                          context,
                          context->NeedsReset ? 0 : (ULONG)context->PlainSize,
                          dataFileObject);
        } else {
            restore = EncSandboxWriteRawHeader(instance, Physical,
                                               originalHeader);
        }

        if (!NT_SUCCESS(restore)) {
            //
            // The temp file keeps an in-box header inside the overlay root:
            // the overlay create gate rejects it, so the file is unusable but
            // no plaintext and no box state are at risk.
            //
            ENC_TRACE_ERROR("sandbox:commit-restore", restore);
        }
    }

Exit:
    EncCloseDataFile(context, dataFileObject, dataHandle);
    if (rename != NULL) {
        ExFreePoolWithTag(rename, ENC_POOL_TAG);
    }
    if (originalHeader != NULL) {
        FltFreePoolAlignedWithTag(instance, originalHeader, ENC_POOL_TAG);
    }
    if (tombstone != NULL) {
        ExFreePoolWithTag(tombstone, ENC_POOL_TAG);
    }
    EncSandboxFreePath(&legacy);
    if (context != NULL) {
        FltReleaseContext(context);
    }
    return status;
}

static NTSTATUS
EncSandboxRenameOverlay(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PCUNICODE_STRING LogicalSource,
    _In_ PCUNICODE_STRING LogicalDestination,
    _In_ ULONG RenameFlags,
    _In_ PCUNICODE_STRING Physical
    )
{
    PFLT_INSTANCE instance = FltObjects->Instance;
    UNICODE_STRING source = *LogicalSource;
    UNICODE_STRING destination = *LogicalDestination;
    UNICODE_STRING legacy = { 0 };
    UNICODE_STRING parent = { 0 };
    UNICODE_STRING targetBacking = { 0 };
    UNICODE_STRING physicalLeaf = EncSandboxLeaf(Physical);
    PENC_SANDBOX_NAMESPACE group;
    PENC_SANDBOX_ENTRY sourceEntry;
    PENC_SANDBOX_ENTRY targetEntry;
    PENC_SANDBOX_ENTRY tombstone = NULL;
    PENC_SANDBOX_ENTRY replacement = NULL;
    HANDLE targetHandle = NULL;
    PFILE_OBJECT targetObject = NULL;
    ULONG flags = 0;
    ULONG attributes = 0;
    ULONGLONG sandboxId = 0;
    NTSTATUS status;
    BOOLEAN same;
    BOOLEAN sourceDirectory;

    if (!FltObjects->FileObject->DeleteAccess) {
        return STATUS_ACCESS_DENIED;
    }
    flags = RenameFlags;
    if (FlagOn(flags, ~(FILE_RENAME_REPLACE_IF_EXISTS |
                        FILE_RENAME_POSIX_SEMANTICS |
                        FILE_RENAME_IGNORE_READONLY_ATTRIBUTE)) ||
        !EncSandboxValidPath(&destination)) {
        status = STATUS_NOT_SUPPORTED;
        goto Exit;
    }
    if (EncSandboxIsInternalPath(&destination) || EncPolicyPathIsInBox(&destination)) {
        status = STATUS_ACCESS_DENIED;
        goto Exit;
    }
    status = EncSandboxBuildOverlayPath(&destination, &legacy);
    if (!NT_SUCCESS(status)) {
        goto Exit;
    }

    KeWaitForSingleObject(&g_EncSandboxNamespaceLock, Executive, KernelMode, FALSE, NULL);
    status = EncSandboxGetNamespace(instance, &legacy, &group);
    if (!NT_SUCCESS(status)) {
        goto Unlock;
    }
    sourceEntry = EncSandboxFindEntry(group, &source, FALSE);
    if (sourceEntry == NULL ||
        !RtlEqualUnicodeString(&sourceEntry->Backing, &physicalLeaf, TRUE)) {
        status = STATUS_FILE_RENAMED;
        goto Unlock;
    }
    status = EncSandboxProbe(instance, Physical, &attributes);
    if (!NT_SUCCESS(status)) {
        goto Unlock;
    }
    sourceDirectory = BooleanFlagOn(attributes, FILE_ATTRIBUTE_DIRECTORY);
    status = EncSandboxCheckParents(instance, group, &destination, &parent);
    if (!NT_SUCCESS(status)) {
        goto Unlock;
    }
    same = RtlEqualUnicodeString(&source, &destination, TRUE);
    if (!same) {
        if (parent.Buffer == NULL) {
            status = EncSandboxCheckOriginalParent(
                instance, &destination,
                sourceDirectory ? FILE_ADD_SUBDIRECTORY : FILE_ADD_FILE);
            if (!NT_SUCCESS(status)) {
                goto Unlock;
            }
        }
        targetEntry = EncSandboxFindEntry(group, &destination, FALSE);
        if (targetEntry != NULL) {
            if (targetEntry->Reserved) {
                status = STATUS_SHARING_VIOLATION;
                goto Unlock;
            }
            status = EncSandboxBackingPath(group, targetEntry, &targetBacking);
        } else {
            status = EncSandboxDuplicate(&legacy, &targetBacking);
        }
        if (NT_SUCCESS(status)) {
            status = EncSandboxProbe(instance, &targetBacking, &attributes);
        }
        if (EncSandboxMissing(status)) {
            EncSandboxFreePath(&targetBacking);
            if (targetEntry == NULL && parent.Buffer == NULL) {
                status = EncSandboxProbe(instance, &destination, &attributes);
            }
        }
        if (NT_SUCCESS(status)) {
            if (!FlagOn(flags, FILE_RENAME_REPLACE_IF_EXISTS)) {
                status = STATUS_OBJECT_NAME_COLLISION;
                goto Unlock;
            }
            if (sourceDirectory || FlagOn(attributes, FILE_ATTRIBUTE_DIRECTORY)) {
                status = sourceDirectory ? STATUS_OBJECT_NAME_COLLISION :
                    STATUS_FILE_IS_A_DIRECTORY;
                goto Unlock;
            }
            if (FlagOn(attributes, FILE_ATTRIBUTE_READONLY) &&
                !FlagOn(flags, FILE_RENAME_IGNORE_READONLY_ATTRIBUTE)) {
                status = STATUS_ACCESS_DENIED;
                goto Unlock;
            }
            if (targetBacking.Buffer != NULL) {
                // A classic rename cannot replace an open target that
                // denied delete sharing. A POSIX replacement can retire the
                // name even while the old target object is still open.
                status = EncFileOpenPath(instance, &targetBacking,
                    DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE, FILE_OPEN,
                    FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT,
                    0, FILE_ATTRIBUTE_NORMAL, &targetHandle, &targetObject);
                if (!NT_SUCCESS(status) &&
                    !(status == STATUS_SHARING_VIOLATION &&
                      FlagOn(flags, FILE_RENAME_POSIX_SEMANTICS))) {
                    goto Unlock;
                }
            } else {
                status = EncSandboxCheckOriginalAccess(instance, &destination,
                                                       DELETE, FILE_NON_DIRECTORY_FILE);
                if (status == STATUS_ACCESS_DENIED) {
                    status = EncSandboxCheckOriginalParent(instance, &destination,
                                                           FILE_DELETE_CHILD);
                }
                if (!NT_SUCCESS(status)) {
                    goto Unlock;
                }
            }
        } else if (!EncSandboxMissing(status)) {
            goto Unlock;
        }
        if (sourceDirectory) {
            status = EncSandboxMoveDirectory(instance, group, &source, &destination, FALSE);
            if (NT_SUCCESS(status) && EncSandboxCallerSandboxId(&sandboxId)) {
                EncSandboxNotifyPublish(sandboxId, &source,
                                        FILE_ACTION_RENAMED_OLD_NAME);
                EncSandboxNotifyPublish(sandboxId, &destination,
                                        FILE_ACTION_RENAMED_NEW_NAME);
            }
            goto Unlock;
        }
        tombstone = EncSandboxNewEntry(&source, NULL);
        if (tombstone == NULL) {
            status = STATUS_INSUFFICIENT_RESOURCES;
            goto Unlock;
        }
    }
    if (sourceDirectory) {
        status = EncSandboxMoveDirectory(instance, group, &source, &destination, TRUE);
        if (NT_SUCCESS(status) && EncSandboxCallerSandboxId(&sandboxId)) {
            EncSandboxNotifyPublish(sandboxId, &source,
                                    FILE_ACTION_RENAMED_OLD_NAME);
            EncSandboxNotifyPublish(sandboxId, &destination,
                                    FILE_ACTION_RENAMED_NEW_NAME);
        }
        goto Unlock;
    }
    replacement = EncSandboxNewEntry(&destination, &sourceEntry->Backing);
    if (replacement == NULL) {
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto Unlock;
    }
    status = same ? EncSandboxCommit(instance, group, replacement, NULL) :
        EncSandboxCommit(instance, group, tombstone, replacement);
    if (NT_SUCCESS(status)) {
        tombstone = NULL;
        replacement = NULL;
        if (!same && EncSandboxCallerSandboxId(&sandboxId)) {
            EncSandboxNotifyPublish(sandboxId, &source,
                                    FILE_ACTION_RENAMED_OLD_NAME);
            EncSandboxNotifyPublish(sandboxId, &destination,
                                    FILE_ACTION_RENAMED_NEW_NAME);
        }
        //
        // Keep the replaced physical target alive. An application may still
        // hold the old target handle and read it after the rename; deleting
        // the backing here made that handle's path delete-pending and the
        // EDLP read path could no longer open it. The namespace already maps
        // the logical name to the new backing, so this file is unreachable by
        // path and is left for the janitor.
        //
        UNREFERENCED_PARAMETER(targetObject);
    }

Unlock:
    EncFileCloseHandle(&targetObject, &targetHandle);
    KeReleaseMutex(&g_EncSandboxNamespaceLock, FALSE);

Exit:
    TraceLoggingWrite(g_hEncVaultTraceProvider, "EncSandboxRename",
                      TraceLoggingLevel(TRACE_LEVEL_INFORMATION),
                      TraceLoggingInt32((LONG)status, "Status"),
                      TraceLoggingCountedWideString(source.Buffer,
                          source.Length / sizeof(WCHAR), "Source"),
                      TraceLoggingCountedWideString(destination.Buffer,
                          destination.Length / sizeof(WCHAR), "Target"));
    if (replacement != NULL) {
        ExFreePoolWithTag(replacement, ENC_POOL_TAG);
    }
    if (tombstone != NULL) {
        ExFreePoolWithTag(tombstone, ENC_POOL_TAG);
    }
    EncSandboxFreePath(&targetBacking);
    EncSandboxFreePath(&parent);
    EncSandboxFreePath(&legacy);
    return status;
}

static NTSTATUS
EncSandboxDeleteDirectory(
    _In_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS Objects,
    _In_ PCUNICODE_STRING Physical,
    _In_ FILE_INFORMATION_CLASS Class
    )
{
    UNICODE_STRING legacy = { 0 };
    UNICODE_STRING logical = { 0 };
    UNICODE_STRING parent = EncSandboxParent(Physical);
    UNICODE_STRING leaf = EncSandboxLeaf(Physical);
    PENC_SANDBOX_NAMESPACE group;
    PENC_SANDBOX_ENTRY source;
    PENC_SANDBOX_ENTRY tombstone = NULL;
    ULONG bytes = Data->Iopb->Parameters.SetFileInformation.Length;
    PVOID buffer = Data->Iopb->Parameters.SetFileInformation.InfoBuffer;
    ULONGLONG sandboxId = 0;
    ULONGLONG notifySandboxId = 0;
    BOOLEAN notify = FALSE;
    NTSTATUS status;

    if (!Objects->FileObject->DeleteAccess) {
        return STATUS_ACCESS_DENIED;
    }
    if (buffer == NULL || bytes < (Class == FileDispositionInformation ?
        sizeof(FILE_DISPOSITION_INFORMATION) : sizeof(FILE_DISPOSITION_INFORMATION_EX))) {
        return STATUS_INVALID_PARAMETER;
    }
    __try {
        if (!FlagOn(Data->Flags, FLTFL_CALLBACK_DATA_SYSTEM_BUFFER)) {
            ProbeForRead(buffer, bytes, sizeof(UCHAR));
        }
        if (Class == FileDispositionInformation &&
            !((PFILE_DISPOSITION_INFORMATION)buffer)->DeleteFile) {
            return STATUS_SUCCESS;
        }
        if (Class == FileDispositionInformationEx) {
            ULONG flags = ((PFILE_DISPOSITION_INFORMATION_EX)buffer)->Flags;

            if (flags == 0) {
                return STATUS_SUCCESS;
            }
            if (flags != (FILE_DISPOSITION_DELETE | FILE_DISPOSITION_POSIX_SEMANTICS)) {
                return STATUS_NOT_SUPPORTED;
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return GetExceptionCode();
    }
    status = EncSandboxBuildOverlayPath(Physical, &legacy);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    KeWaitForSingleObject(&g_EncSandboxNamespaceLock, Executive, KernelMode, FALSE, NULL);
    status = EncSandboxGetNamespace(Objects->Instance, &legacy, &group);
    if (!NT_SUCCESS(status)) {
        goto Exit;
    }
    if (!RtlEqualUnicodeString(&group->Directory, &parent, TRUE)) {
        status = STATUS_ACCESS_DENIED;
        goto Exit;
    }
    source = EncSandboxFindEntry(group, &leaf, TRUE);
    if (source == NULL) {
        status = STATUS_FILE_DELETED;
        goto Exit;
    }
    for (PLIST_ENTRY link = group->Entries.Flink;
         link != &group->Entries; link = link->Flink) {
        PENC_SANDBOX_ENTRY entry = CONTAINING_RECORD(link, ENC_SANDBOX_ENTRY, Link);
        UNICODE_STRING backing;
        ULONG attributes = 0;

        if (!EncSandboxDescendant(&source->Logical, &entry->Logical) ||
            entry->Backing.Length == 0) {
            continue;
        }
        status = EncSandboxBackingPath(group, entry, &backing);
        if (NT_SUCCESS(status)) {
            status = EncSandboxProbe(Objects->Instance, &backing, &attributes);
            EncSandboxFreePath(&backing);
        }
        if (NT_SUCCESS(status) || entry->Reserved || status == STATUS_DELETE_PENDING) {
            status = STATUS_DIRECTORY_NOT_EMPTY;
            goto Exit;
        }
        if (!EncSandboxMissing(status)) {
            goto Exit;
        }
    }
    tombstone = EncSandboxNewEntry(&source->Logical, NULL);
    if (tombstone == NULL) {
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto Exit;
    }

    //
    // EncSandboxCommit frees the replaced entry, so take the notification's
    // path before the commit: publishing with &source->Logical afterwards read
    // freed nonpaged pool (bugcheck 0x50, 2026-12-06 Verifier round).
    //
    status = EncSandboxDuplicate(&source->Logical, &logical);
    if (!NT_SUCCESS(status)) {
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto Exit;
    }
    status = EncSandboxCommit(Objects->Instance, group, tombstone, NULL);
    if (NT_SUCCESS(status)) {
        FILE_DISPOSITION_INFORMATION disposition = { TRUE };
        if (EncSandboxCallerSandboxId(&sandboxId)) {
            notify = TRUE;
            notifySandboxId = sandboxId;
        }
        tombstone = NULL;
        (void)FltSetInformationFile(Objects->Instance, Objects->FileObject,
                                    &disposition, sizeof(disposition),
                                    FileDispositionInformation);
    }

Exit:
    if (tombstone != NULL) {
        ExFreePoolWithTag(tombstone, ENC_POOL_TAG);
    }
    KeReleaseMutex(&g_EncSandboxNamespaceLock, FALSE);
    EncSandboxFreePath(&legacy);
    if (notify) {
        EncSandboxNotifyPublish(notifySandboxId, &logical, FILE_ACTION_REMOVED);
    }
    EncSandboxFreePath(&logical);
    return status;
}

BOOLEAN
EncSandboxSetInfoGate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ FILE_INFORMATION_CLASS InfoClass
    )
{
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    NTSTATUS status;

    if (!EncSandboxGateApplies(Data)) {
        return FALSE;
    }
    status = FltGetFileNameInformation(
        Data, FLT_FILE_NAME_OPENED | FLT_FILE_NAME_QUERY_DEFAULT, &nameInfo);
    if (!NT_SUCCESS(status)) {
        status = STATUS_ACCESS_DENIED;
    } else if (EncScratchIsPath(&nameInfo->Name)) {
        ENC_RELEASE_NAME_INFO(nameInfo);
        return FALSE;
    } else if (EncPolicyPathIsInBox(&nameInfo->Name)) {
        ENC_RELEASE_NAME_INFO(nameInfo);
        return FALSE;
    } else if (!EncSandboxIsInternalPath(&nameInfo->Name)) {
        status = STATUS_ACCESS_DENIED;
    } else if (EncIsRenameInformationClass(InfoClass)) {
        //
        // Resolve the logical source and the requested destination once, then
        // pick the side: a destination inside the box is a commit (Doc/10
        // §8.1), anything else is an overlay-internal rename.
        //
        UNICODE_STRING logical = { 0 };
        UNICODE_STRING destination = { 0 };
        ULONG renameFlags = 0;

        status = EncSandboxLogicalPath(FltObjects->Instance, &nameInfo->Name,
                                       &logical);
        if (NT_SUCCESS(status)) {
            status = EncSandboxRenameDestination(Data, FltObjects, &logical,
                                                 &destination, &renameFlags);
        }
        if (NT_SUCCESS(status)) {
            if (EncPolicyPathIsInBox(&destination)) {
                status = EncSandboxCommitToBox(Data, FltObjects, &nameInfo->Name,
                                               &logical, &destination,
                                               renameFlags);
            } else {
                status = EncSandboxRenameOverlay(FltObjects, &logical,
                                                 &destination, renameFlags,
                                                 &nameInfo->Name);
            }
        }
        EncSandboxFreePath(&destination);
        EncSandboxFreePath(&logical);
    } else if (InfoClass == FileLinkInformation ||
               InfoClass == FileLinkInformationBypassAccessCheck ||
               InfoClass == FileLinkInformationEx ||
               InfoClass == FileLinkInformationExBypassAccessCheck ||
               InfoClass == FileShortNameInformation ||
               InfoClass == FileCaseSensitiveInformation ||
               InfoClass == FileCaseSensitiveInformationForceAccessCheck) {
        status = STATUS_NOT_SUPPORTED;
    } else if (InfoClass == FileDispositionInformation ||
               InfoClass == FileDispositionInformationEx) {
        FILE_STANDARD_INFORMATION standard;
        BOOLEAN directory = BooleanFlagOn(
            Data->Iopb->Parameters.Create.Options, FILE_DIRECTORY_FILE);

        //
        // Decide from the already-open handle instead of a second path open.
        // The old probe could race a just-deleted/recreated backing and return
        // STATUS_OBJECT_NAME_COLLISION (0xC0000035) before NTFS ever saw the
        // disposition request. A file disposition is safe here because the
        // opened name is already proved internal; only directories need the
        // virtual namespace delete.
        //
        RtlZeroMemory(&standard, sizeof(standard));
        if (NT_SUCCESS(FltQueryInformationFile(FltObjects->Instance,
                                               FltObjects->FileObject,
                                               &standard,
                                               sizeof(standard),
                                               FileStandardInformation,
                                               NULL))) {
            directory = standard.Directory;
        }

        if (!directory) {
            // NTFS handles share modes, delete-pending, cancellation and
            // POSIX unlink. The catalog entry remains to hide the real name.
            {
                ULONGLONG sandboxId = 0;
                UNICODE_STRING logical = { 0 };

                if (EncSandboxCallerSandboxId(&sandboxId) &&
                    NT_SUCCESS(EncSandboxLogicalPath(FltObjects->Instance,
                                                     &nameInfo->Name,
                                                     &logical))) {
                    EncSandboxNotifyPublish(sandboxId, &logical,
                                            FILE_ACTION_REMOVED);
                    EncSandboxFreePath(&logical);
                }
            }
            ENC_RELEASE_NAME_INFO(nameInfo);
            return FALSE;
        }

        status = EncSandboxDeleteDirectory(Data, FltObjects, &nameInfo->Name,
                                            InfoClass);
    } else {
        ENC_RELEASE_NAME_INFO(nameInfo);
        return FALSE;
    }

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_WARNING("set-info:sandbox-denied", status);
        EncServiceRecordEvent(ENC_EVENT_SETINFO_DENIED, status,
                              nameInfo == NULL ? NULL : &nameInfo->Name);
        EncRecordSetInfoFileOp(Data, FltObjects, ENC_FILE_OP_DENY);
    }
    ENC_RELEASE_NAME_INFO(nameInfo);
    EncCompleteRequest(Data, status, 0);
    return TRUE;
}

typedef struct _ENC_SANDBOX_DIR_ENTRY {
    LIST_ENTRY Link;
    FILE_ID_EXTD_BOTH_DIR_INFORMATION Info;
    WCHAR Name[255];
} ENC_SANDBOX_DIR_ENTRY, *PENC_SANDBOX_DIR_ENTRY;

static VOID
EncSandboxResetDirectory(_Inout_ PENC_SANDBOX_HANDLE_CONTEXT Context)
{
    PLIST_ENTRY entries = Context->Entries;

    if (entries != NULL) {
        while (!IsListEmpty(entries)) {
            PLIST_ENTRY link = RemoveHeadList(entries);
            ExFreePoolWithTag(CONTAINING_RECORD(link, ENC_SANDBOX_DIR_ENTRY, Link),
                             ENC_POOL_TAG);
        }
        ExFreePoolWithTag(entries, ENC_POOL_TAG);
        Context->Entries = NULL;
    }
    Context->Count = Context->Cursor = 0;
    Context->DirectoryGeneration = 0;
    Context->SnapshotReady = FALSE;
}

VOID
EncSandboxCleanupHandleContext(
    _In_ PFLT_CONTEXT Context,
    _In_ FLT_CONTEXT_TYPE ContextType
    )
{
    PENC_SANDBOX_HANDLE_CONTEXT handle = Context;

    UNREFERENCED_PARAMETER(ContextType);
    EncSandboxResetDirectory(handle);
    EncSandboxFreePath(&handle->Pattern);
    EncSandboxFreePath(&handle->OpenedLogical);
}

static NTSTATUS
EncSandboxDirectoryContext(
    _In_ PCFLT_RELATED_OBJECTS Objects,
    _Outptr_ PENC_SANDBOX_HANDLE_CONTEXT *Context
    )
{
    PENC_SANDBOX_HANDLE_CONTEXT allocated;
    NTSTATUS status = FltGetStreamHandleContext(
        Objects->Instance, Objects->FileObject, (PFLT_CONTEXT *)Context);

    if (status != STATUS_NOT_FOUND) {
        return status;
    }
    status = FltAllocateContext(g_EncFilter, FLT_STREAMHANDLE_CONTEXT,
                                sizeof(*allocated), NonPagedPoolNx,
                                (PFLT_CONTEXT *)&allocated);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    RtlZeroMemory(allocated, sizeof(*allocated));
    KeInitializeMutex(&allocated->Lock, 0);
    status = FltSetStreamHandleContext(
        Objects->Instance, Objects->FileObject, FLT_SET_CONTEXT_KEEP_IF_EXISTS,
        allocated, (PFLT_CONTEXT *)Context);
    if (status == STATUS_FLT_CONTEXT_ALREADY_DEFINED) {
        FltReleaseContext(allocated);
        return STATUS_SUCCESS;
    }
    if (NT_SUCCESS(status)) {
        *Context = allocated;
    } else {
        FltReleaseContext(allocated);
    }
    return status;
}

static NTSTATUS
EncSandboxQueryLogicalPath(
    _In_ PCFLT_RELATED_OBJECTS Objects,
    _In_ PCUNICODE_STRING Physical,
    _Out_ PUNICODE_STRING Logical
    )
{
    NTSTATUS status = EncSandboxLogicalPath(Objects->Instance, Physical, Logical);
    PENC_SANDBOX_HANDLE_CONTEXT context = NULL;
    ULONGLONG sandboxId;

    // A replaced or unlinked handle still owns its file object. Its original
    // logical open name is useful even after the backing loses a catalog key.
    if (status != STATUS_FILE_DELETED || !EncSandboxCallerSandboxId(&sandboxId)) {
        return status;
    }
    if (NT_SUCCESS(FltGetStreamHandleContext(
            Objects->Instance, Objects->FileObject, (PFLT_CONTEXT *)&context))) {
        KeWaitForSingleObject(&context->Lock, Executive, KernelMode, FALSE, NULL);
        if (context->OpenedSandboxId == sandboxId && context->OpenedLogical.Length != 0) {
            status = EncSandboxDuplicate(&context->OpenedLogical, Logical);
        }
        KeReleaseMutex(&context->Lock, FALSE);
        FltReleaseContext(context);
    }
    return status;
}

BOOLEAN
EncSandboxQueryName(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects
    )
{
    FILE_INFORMATION_CLASS infoClass =
        Data->Iopb->Parameters.QueryFileInformation.FileInformationClass;
    PFLT_FILE_NAME_INFORMATION physical = NULL;
    UNICODE_STRING logical = { 0 };
    UNICODE_STRING volume;
    PUCHAR output = Data->Iopb->Parameters.QueryFileInformation.InfoBuffer;
    ULONG size = Data->Iopb->Parameters.QueryFileInformation.Length;
    ULONG offset = 0;
    ULONG returned = 0;
    ULONG nameBytes;
    ULONG copied;
    NTSTATUS status;

    if (Data->RequestorMode != UserMode || KeGetCurrentIrql() != PASSIVE_LEVEL ||
        !EncSandboxCallerIsSandboxed()) {
        return FALSE;
    }
    switch (infoClass) {
    case FileAllInformation:
        offset = FIELD_OFFSET(FILE_ALL_INFORMATION, NameInformation);
        break;
    case FileNameInformation:
    case FileNormalizedNameInformation:
    case FileNetworkPhysicalNameInformation:
        break;
    default:
        return FALSE;
    }
    status = FltGetFileNameInformation(
        Data, FLT_FILE_NAME_OPENED | FLT_FILE_NAME_QUERY_DEFAULT, &physical);
    if (!NT_SUCCESS(status) || !EncSandboxIsInternalPath(&physical->Name)) {
        ENC_RELEASE_NAME_INFO(physical);
        return FALSE;
    }
    status = EncSandboxQueryLogicalPath(FltObjects, &physical->Name, &logical);
    ENC_RELEASE_NAME_INFO(physical);
    if (!NT_SUCCESS(status)) {
        goto Exit;
    }
    if (!EncSandboxVolumePrefix(&logical, &volume) || volume.Length >= logical.Length) {
        status = STATUS_OBJECT_PATH_INVALID;
        goto Exit;
    }
    if (output == NULL || size < offset + sizeof(ULONG)) {
        status = STATUS_INFO_LENGTH_MISMATCH;
        goto Exit;
    }
    if (infoClass == FileAllInformation) {
        // Query the original file object for fixed metadata. Using a new
        // handle here would expose its access/position/mode to the caller.
        status = FltQueryInformationFile(FltObjects->Instance,
            FltObjects->FileObject, output, size, infoClass, &returned);
        if ((!NT_SUCCESS(status) && status != STATUS_BUFFER_OVERFLOW) ||
            returned < offset) {
            returned = 0;
            goto Exit;
        }
    }
    nameBytes = logical.Length - volume.Length;
    copied = min(nameBytes, size - offset - sizeof(ULONG)) & ~1u;
    __try {
        RtlCopyMemory(output + offset, &nameBytes, sizeof(nameBytes));
        RtlCopyMemory(output + offset + sizeof(ULONG),
                      (PUCHAR)logical.Buffer + volume.Length, copied);
        returned = offset + sizeof(ULONG) + copied;
        status = copied == nameBytes ? STATUS_SUCCESS : STATUS_BUFFER_OVERFLOW;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        status = GetExceptionCode();
        returned = 0;
    }

Exit:
    EncSandboxFreePath(&logical);
    EncCompleteRequest(Data, status, returned);
    return TRUE;
}

static NTSTATUS
EncSandboxAppendDirectory(
    _Inout_ PENC_SANDBOX_HANDLE_CONTEXT Context,
    _In_ const FILE_ID_EXTD_BOTH_DIR_INFORMATION *Info,
    _In_ PCUNICODE_STRING Name
    )
{
    PENC_SANDBOX_DIR_ENTRY entry;

    if (Context->Pattern.Length != 0) {
        BOOLEAN matches;
        __try {
            matches = FsRtlIsNameInExpression(&Context->Pattern,
                                               (PUNICODE_STRING)Name, TRUE, NULL);
            if (!matches && Info->ShortNameLength > 0 &&
                Info->ShortNameLength <= (CCHAR)sizeof(Info->ShortName)) {
                UNICODE_STRING shortName;
                shortName.Buffer = (PWCH)Info->ShortName;
                shortName.Length = shortName.MaximumLength = Info->ShortNameLength;
                matches = FsRtlIsNameInExpression(&Context->Pattern, &shortName, TRUE, NULL);
            }
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            return GetExceptionCode();
        }
        if (!matches) {
            return STATUS_SUCCESS;
        }
    }
    if (Name->Length > sizeof(entry->Name) || Context->Count >= 16384u) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    entry = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*entry), ENC_POOL_TAG);
    if (entry == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlCopyMemory(&entry->Info, Info,
                  FIELD_OFFSET(FILE_ID_EXTD_BOTH_DIR_INFORMATION, FileName));
    RtlCopyMemory(entry->Name, Name->Buffer, Name->Length);
    entry->Info.FileNameLength = Name->Length;
    InsertTailList(Context->Entries, &entry->Link);
    ++Context->Count;
    return STATUS_SUCCESS;
}

static NTSTATUS
EncSandboxReadRealDirectory(
    _In_ PFLT_INSTANCE Instance,
    _In_ PENC_SANDBOX_NAMESPACE Namespace,
    _In_ PCUNICODE_STRING Logical,
    _In_ PCUNICODE_STRING Physical,
    _Inout_ PENC_SANDBOX_HANDLE_CONTEXT Context
    )
{
    const ULONG capacity = 16384;
    HANDLE handle = NULL;
    PFILE_OBJECT object = NULL;
    PVOID buffer = NULL;
    BOOLEAN restart = TRUE;
    NTSTATUS status;

    status = EncFileOpenPath(Instance, Physical, FILE_LIST_DIRECTORY | SYNCHRONIZE,
                             FILE_OPEN, FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT |
                                FILE_SYNCHRONOUS_IO_NONALERT,
                             IO_FORCE_ACCESS_CHECK, FILE_ATTRIBUTE_NORMAL, &handle, &object);
    if (EncSandboxMissing(status)) {
        //
        // The logical directory exists only in the overlay (an application
        // created it there). The real directory has no entries, but the
        // overlay walk below still has to run; returning NOT_FOUND here made
        // WPS's backup/temp directory enumeration fail before it could see
        // its own files (VM 2026-12-02).
        //
        return STATUS_SUCCESS;
    }
    if (!NT_SUCCESS(status)) {
        return status;
    }
    buffer = ExAllocatePool2(POOL_FLAG_NON_PAGED, capacity, ENC_POOL_TAG);
    if (buffer == NULL) {
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto Exit;
    }
    for (;;) {
        ULONG received = 0;
        status = FltQueryDirectoryFile(Instance, object, buffer, capacity,
                                       FileIdExtdBothDirectoryInformation, FALSE,
                                       NULL, restart, &received);
        restart = FALSE;
        if (status == STATUS_NO_MORE_FILES || status == STATUS_NO_SUCH_FILE) {
            status = STATUS_SUCCESS;
            break;
        }
        if (!NT_SUCCESS(status) || received == 0) {
            break;
        }
        for (ULONG offset = 0; offset < received;) {
            const FILE_ID_EXTD_BOTH_DIR_INFORMATION *info = Add2Ptr(buffer, offset);
            const ULONG prefix = FIELD_OFFSET(FILE_ID_EXTD_BOTH_DIR_INFORMATION, FileName);
            UNICODE_STRING name;
            UNICODE_STRING child;

            if (received - offset < prefix ||
                info->FileNameLength > min(510u, received - offset - prefix) ||
                (info->FileNameLength & 1) != 0) {
                status = STATUS_FILE_CORRUPT_ERROR;
                goto Exit;
            }
            name.Buffer = (PWCH)info->FileName;
            name.Length = name.MaximumLength = (USHORT)info->FileNameLength;
            status = EncSandboxJoin(Logical, &name, &child);
            if (!NT_SUCCESS(status)) {
                goto Exit;
            }
            if (!EncSandboxIsInternalPath(&child) &&
                !EncIsInternalImageDirName(name.Buffer, name.Length) &&
                EncSandboxFindEntry(Namespace, &child, FALSE) == NULL) {
                status = EncSandboxAppendDirectory(Context, info, &name);
            }
            EncSandboxFreePath(&child);
            if (!NT_SUCCESS(status)) {
                goto Exit;
            }
            if (info->NextEntryOffset == 0) {
                break;
            }
            if (info->NextEntryOffset < prefix + info->FileNameLength ||
                info->NextEntryOffset > received - offset ||
                (info->NextEntryOffset % sizeof(ULONG64)) != 0) {
                status = STATUS_FILE_CORRUPT_ERROR;
                goto Exit;
            }
            offset += info->NextEntryOffset;
        }
    }

Exit:
    if (buffer != NULL) {
        ExFreePoolWithTag(buffer, ENC_POOL_TAG);
    }
    EncFileCloseHandle(&object, &handle);
    return status;
}

static NTSTATUS
EncSandboxReadOverlayDirectory(
    _In_ PFLT_INSTANCE Instance,
    _In_ PENC_SANDBOX_NAMESPACE Namespace,
    _In_ PCUNICODE_STRING Logical,
    _Inout_ PENC_SANDBOX_HANDLE_CONTEXT Context
    )
{
    for (PLIST_ENTRY link = Namespace->Entries.Flink;
         link != &Namespace->Entries; link = link->Flink) {
        PENC_SANDBOX_ENTRY entry = CONTAINING_RECORD(link, ENC_SANDBOX_ENTRY, Link);
        UNICODE_STRING parent = EncSandboxParent(&entry->Logical);
        UNICODE_STRING leaf = EncSandboxLeaf(&entry->Logical);
        UNICODE_STRING backing;
        FILE_NETWORK_OPEN_INFORMATION data = { 0 };
        FILE_ID_INFORMATION id = { 0 };
        FILE_ID_EXTD_BOTH_DIR_INFORMATION info;
        HANDLE handle = NULL;
        PFILE_OBJECT object = NULL;
        NTSTATUS status;

        if (entry->Backing.Length == 0 || !RtlEqualUnicodeString(&parent, Logical, TRUE)) {
            continue;
        }
        status = EncSandboxBackingPath(Namespace, entry, &backing);
        if (!NT_SUCCESS(status)) {
            return status;
        }
        status = EncFileOpenPath(Instance, &backing,
            FILE_READ_ATTRIBUTES | SYNCHRONIZE, FILE_OPEN,
            FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
            IO_IGNORE_SHARE_ACCESS_CHECK, FILE_ATTRIBUTE_NORMAL, &handle, &object);
        EncSandboxFreePath(&backing);
        if (EncSandboxMissing(status) || status == STATUS_DELETE_PENDING) {
            continue;
        }
        if (!NT_SUCCESS(status)) {
            return status;
        }
        status = FltQueryInformationFile(Instance, object, &data, sizeof(data),
                                         FileNetworkOpenInformation, NULL);
        if (NT_SUCCESS(status)) {
            status = FltQueryInformationFile(Instance, object, &id, sizeof(id),
                                             FileIdInformation, NULL);
        }
        EncFileCloseHandle(&object, &handle);
        if (!NT_SUCCESS(status)) {
            return status;
        }
        if (FlagOn(data.FileAttributes, FILE_ATTRIBUTE_REPARSE_POINT)) {
            return STATUS_NOT_SUPPORTED;
        }
        RtlZeroMemory(&info, sizeof(info));
        info.CreationTime = data.CreationTime;
        info.LastAccessTime = data.LastAccessTime;
        info.LastWriteTime = data.LastWriteTime;
        info.ChangeTime = data.ChangeTime;
        info.EndOfFile = data.EndOfFile;
        info.AllocationSize = data.AllocationSize;
        info.FileAttributes = data.FileAttributes;
        info.FileId = id.FileId;
        status = EncSandboxAppendDirectory(Context, &info, &leaf);
        if (!NT_SUCCESS(status)) {
            return status;
        }
    }
    return STATUS_SUCCESS;
}

static NTSTATUS
EncSandboxDirectorySnapshot(
    _In_ PCFLT_RELATED_OBJECTS Objects,
    _In_ PCUNICODE_STRING Physical,
    _Inout_ PENC_SANDBOX_HANDLE_CONTEXT Context
    )
{
    UNICODE_STRING logical = { 0 };
    UNICODE_STRING legacy = { 0 };
    PENC_SANDBOX_NAMESPACE group;
    PLIST_ENTRY entries;
    NTSTATUS status = EncSandboxLogicalPath(Objects->Instance, Physical, &logical);

    if (!NT_SUCCESS(status)) {
        return status;
    }
    EncSandboxTrimDirectoryName(&logical);
    status = EncSandboxBuildOverlayPath(&logical, &legacy);
    if (!NT_SUCCESS(status)) {
        goto Exit;
    }
    entries = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(LIST_ENTRY), ENC_POOL_TAG);
    if (entries == NULL) {
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto Exit;
    }
    InitializeListHead(entries);
    Context->Entries = entries;
    KeWaitForSingleObject(&g_EncSandboxNamespaceLock, Executive, KernelMode, FALSE, NULL);
    status = EncSandboxGetNamespace(Objects->Instance, &legacy, &group);
    if (NT_SUCCESS(status) && !EncSandboxIsInternalPath(Physical)) {
        status = Objects->FileObject->ReadAccess ?
            EncSandboxReadRealDirectory(Objects->Instance, group, &logical, Physical,
                                        Context) :
            STATUS_ACCESS_DENIED;
    }
    if (NT_SUCCESS(status)) {
        status = EncSandboxReadOverlayDirectory(Objects->Instance, group, &logical, Context);
    }
    KeReleaseMutex(&g_EncSandboxNamespaceLock, FALSE);
    if (NT_SUCCESS(status)) {
        Context->SnapshotReady = TRUE;
    } else {
        EncSandboxResetDirectory(Context);
    }

Exit:
    EncSandboxFreePath(&legacy);
    EncSandboxFreePath(&logical);
    return status;
}

typedef struct _ENC_SANDBOX_DIR_LAYOUT {
    ULONG Name;
    ULONG Length;
    ULONG Ea;
    ULONG Tag;
    ULONG Id;
    ULONG Short;
    BOOLEAN WideId;
} ENC_SANDBOX_DIR_LAYOUT;

#define ENC_DIR_ABSENT MAXULONG
#define ENC_DIR_OFFSET(Type, Field) FIELD_OFFSET(Type, Field)
#define ENC_DIR_LAYOUT(Type, Ea, Tag, Id, Short, Wide) \
    { ENC_DIR_OFFSET(Type, FileName), ENC_DIR_OFFSET(Type, FileNameLength), \
      Ea, Tag, Id, Short, Wide }

static const ENC_SANDBOX_DIR_LAYOUT*
EncSandboxDirectoryLayout(_In_ FILE_INFORMATION_CLASS Class)
{
    static const ENC_SANDBOX_DIR_LAYOUT names =
        ENC_DIR_LAYOUT(FILE_NAMES_INFORMATION, ENC_DIR_ABSENT, ENC_DIR_ABSENT,
                       ENC_DIR_ABSENT, ENC_DIR_ABSENT, FALSE);
    static const ENC_SANDBOX_DIR_LAYOUT directory =
        ENC_DIR_LAYOUT(FILE_DIRECTORY_INFORMATION, ENC_DIR_ABSENT, ENC_DIR_ABSENT,
                       ENC_DIR_ABSENT, ENC_DIR_ABSENT, FALSE);
    static const ENC_SANDBOX_DIR_LAYOUT full =
        ENC_DIR_LAYOUT(FILE_FULL_DIR_INFORMATION,
                       ENC_DIR_OFFSET(FILE_FULL_DIR_INFORMATION, EaSize),
                       ENC_DIR_ABSENT, ENC_DIR_ABSENT, ENC_DIR_ABSENT, FALSE);
    static const ENC_SANDBOX_DIR_LAYOUT both =
        ENC_DIR_LAYOUT(FILE_BOTH_DIR_INFORMATION,
                       ENC_DIR_OFFSET(FILE_BOTH_DIR_INFORMATION, EaSize),
                       ENC_DIR_ABSENT, ENC_DIR_ABSENT,
                       ENC_DIR_OFFSET(FILE_BOTH_DIR_INFORMATION, ShortNameLength), FALSE);
    static const ENC_SANDBOX_DIR_LAYOUT idFull =
        ENC_DIR_LAYOUT(FILE_ID_FULL_DIR_INFORMATION,
                       ENC_DIR_OFFSET(FILE_ID_FULL_DIR_INFORMATION, EaSize),
                       ENC_DIR_ABSENT, ENC_DIR_OFFSET(FILE_ID_FULL_DIR_INFORMATION, FileId),
                       ENC_DIR_ABSENT, FALSE);
    static const ENC_SANDBOX_DIR_LAYOUT idBoth =
        ENC_DIR_LAYOUT(FILE_ID_BOTH_DIR_INFORMATION,
                       ENC_DIR_OFFSET(FILE_ID_BOTH_DIR_INFORMATION, EaSize),
                       ENC_DIR_ABSENT, ENC_DIR_OFFSET(FILE_ID_BOTH_DIR_INFORMATION, FileId),
                       ENC_DIR_OFFSET(FILE_ID_BOTH_DIR_INFORMATION, ShortNameLength), FALSE);
    static const ENC_SANDBOX_DIR_LAYOUT idExtended =
        ENC_DIR_LAYOUT(FILE_ID_EXTD_DIR_INFORMATION,
                       ENC_DIR_OFFSET(FILE_ID_EXTD_DIR_INFORMATION, EaSize),
                       ENC_DIR_OFFSET(FILE_ID_EXTD_DIR_INFORMATION, ReparsePointTag),
                       ENC_DIR_OFFSET(FILE_ID_EXTD_DIR_INFORMATION, FileId),
                       ENC_DIR_ABSENT, TRUE);
    static const ENC_SANDBOX_DIR_LAYOUT idExtendedBoth =
        ENC_DIR_LAYOUT(FILE_ID_EXTD_BOTH_DIR_INFORMATION,
                       ENC_DIR_OFFSET(FILE_ID_EXTD_BOTH_DIR_INFORMATION, EaSize),
                       ENC_DIR_OFFSET(FILE_ID_EXTD_BOTH_DIR_INFORMATION, ReparsePointTag),
                       ENC_DIR_OFFSET(FILE_ID_EXTD_BOTH_DIR_INFORMATION, FileId),
                       ENC_DIR_OFFSET(FILE_ID_EXTD_BOTH_DIR_INFORMATION, ShortNameLength), TRUE);

    switch (Class) {
    case FileNamesInformation: return &names;
    case FileDirectoryInformation: return &directory;
    case FileFullDirectoryInformation: return &full;
    case FileBothDirectoryInformation: return &both;
    case FileIdFullDirectoryInformation: return &idFull;
    case FileIdBothDirectoryInformation: return &idBoth;
    case FileIdExtdDirectoryInformation: return &idExtended;
    case FileIdExtdBothDirectoryInformation: return &idExtendedBoth;
    default: return NULL;
    }
}

#undef ENC_DIR_LAYOUT
#undef ENC_DIR_OFFSET

static ULONG
EncSandboxFormatDirectoryEntry(
    _In_ const ENC_SANDBOX_DIR_ENTRY *Entry,
    _In_ const ENC_SANDBOX_DIR_LAYOUT *Layout,
    _Out_writes_bytes_(Capacity) PUCHAR Buffer,
    _In_ ULONG Capacity
    )
{
    const FILE_ID_EXTD_BOTH_DIR_INFORMATION *info = &Entry->Info;
    ULONG nameLength = min(Capacity - Layout->Name, info->FileNameLength) & ~1u;
    ULONG size = Layout->Name + nameLength;
    const ULONG times = FIELD_OFFSET(FILE_DIRECTORY_INFORMATION, CreationTime);

    RtlZeroMemory(Buffer, size);
    if (Layout->Length > (ULONG)FIELD_OFFSET(FILE_NAMES_INFORMATION, FileNameLength)) {
        RtlCopyMemory(Buffer + times, &info->CreationTime,
                      FIELD_OFFSET(FILE_DIRECTORY_INFORMATION, FileNameLength) - times);
    }
    RtlCopyMemory(Buffer + Layout->Length, &info->FileNameLength, sizeof(ULONG));
    if (Layout->Ea != ENC_DIR_ABSENT) {
        RtlCopyMemory(Buffer + Layout->Ea, &info->EaSize, sizeof(ULONG));
    }
    if (Layout->Tag != ENC_DIR_ABSENT) {
        RtlCopyMemory(Buffer + Layout->Tag, &info->ReparsePointTag, sizeof(ULONG));
    }
    if (Layout->Id != ENC_DIR_ABSENT) {
        RtlCopyMemory(Buffer + Layout->Id, &info->FileId,
                      Layout->WideId ? sizeof(info->FileId) : sizeof(ULONG64));
    }
    if (Layout->Short != ENC_DIR_ABSENT) {
        Buffer[Layout->Short] = (UCHAR)info->ShortNameLength;
        RtlCopyMemory(Buffer + Layout->Short + sizeof(WCHAR), info->ShortName,
                      sizeof(info->ShortName));
    }
    RtlCopyMemory(Buffer + Layout->Name, Entry->Name, nameLength);
    return size;
}

static NTSTATUS
EncSandboxReturnDirectory(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _Inout_ PENC_SANDBOX_HANDLE_CONTEXT Context,
    _In_ const ENC_SANDBOX_DIR_LAYOUT *Layout,
    _Out_ PULONG Returned
    )
{
    ULONG length = Data->Iopb->Parameters.DirectoryControl.QueryDirectory.Length;
    ULONG flags = Data->Iopb->OperationFlags;
    ULONG cursor = FlagOn(flags, SL_NO_CURSOR_UPDATE) ? 0 : Context->Cursor;
    ULONG previous = 0;
    PUCHAR output;
    PMDL mdl = Data->Iopb->Parameters.DirectoryControl.QueryDirectory.MdlAddress;
    NTSTATUS status = STATUS_SUCCESS;
    PLIST_ENTRY entries = Context->Entries;
    PLIST_ENTRY link = entries->Flink;

    *Returned = 0;
    if (cursor >= Context->Count) {
        return Context->Started ? STATUS_NO_MORE_FILES : STATUS_NO_SUCH_FILE;
    }
    if (length < Layout->Name) {
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    if (mdl == NULL && !FlagOn(Data->Flags, FLTFL_CALLBACK_DATA_SYSTEM_BUFFER)) {
        status = FltLockUserBuffer(Data);
        if (!NT_SUCCESS(status)) {
            return status;
        }
        mdl = Data->Iopb->Parameters.DirectoryControl.QueryDirectory.MdlAddress;
    }
    output = mdl == NULL ?
        Data->Iopb->Parameters.DirectoryControl.QueryDirectory.DirectoryBuffer :
        MmGetSystemAddressForMdlSafe(mdl, NormalPagePriority | MdlMappingNoExecute);
    if (output == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    for (ULONG index = 0; index < cursor; ++index) {
        link = link->Flink;
    }
    for (; link != entries; link = link->Flink, ++cursor) {
        PENC_SANDBOX_DIR_ENTRY entry = CONTAINING_RECORD(link, ENC_SANDBOX_DIR_ENTRY, Link);
        ULONG size = Layout->Name + entry->Info.FileNameLength;
        ULONG next = (*Returned + sizeof(ULONG64) - 1) & ~(sizeof(ULONG64) - 1);

        if (next > length || size > length - next) {
            if (*Returned == 0) {
                status = Context->Started ? STATUS_SUCCESS : STATUS_BUFFER_OVERFLOW;
                if (status == STATUS_BUFFER_OVERFLOW) {
                    *Returned = EncSandboxFormatDirectoryEntry(entry, Layout, output, length);
                }
            }
            break;
        }
        RtlZeroMemory(output + *Returned, next - *Returned);
        if (*Returned != 0) {
            ULONG nextEntryOffset = next - previous;
            RtlCopyMemory(output + previous, &nextEntryOffset, sizeof(nextEntryOffset));
        }
        previous = next;
        *Returned = next + EncSandboxFormatDirectoryEntry(entry, Layout,
                                                          output + next, length - next);
        if (FlagOn(flags, SL_RETURN_SINGLE_ENTRY)) {
            ++cursor;
            break;
        }
    }
    if (!FlagOn(flags, SL_NO_CURSOR_UPDATE)) {
        Context->Cursor = cursor;
    }
    return status;
}

BOOLEAN
EncSandboxQueryDirectory(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects
    )
{
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    PENC_SANDBOX_HANDLE_CONTEXT context = NULL;
    const ENC_SANDBOX_DIR_LAYOUT *layout;
    UNICODE_STRING legacy;
    ULONGLONG sandboxId;
    ULONG returned = 0;
    NTSTATUS status;
    BOOLEAN handled = FALSE;

    if (Data->RequestorMode != UserMode || KeGetCurrentIrql() != PASSIVE_LEVEL ||
        !EncSandboxCallerSandboxId(&sandboxId)) {
        return FALSE;
    }
    status = FltGetFileNameInformation(Data, FLT_FILE_NAME_OPENED |
                                       FLT_FILE_NAME_QUERY_DEFAULT, &nameInfo);
    if (!NT_SUCCESS(status)) {
        return FALSE;
    }
    if (EncScratchIsPath(&nameInfo->Name)) {
        goto Exit;
    }
    if (EncPolicyPathIsInBox(&nameInfo->Name)) {
        goto Exit;
    }
    status = EncSandboxBuildOverlayPath(&nameInfo->Name, &legacy);
    EncSandboxFreePath(&legacy);
    if (status == STATUS_NOT_SAME_DEVICE) {
        goto Exit;
    }
    handled = TRUE;
    if (!NT_SUCCESS(status)) {
        goto Exit;
    }
    if (Data->Iopb->MinorFunction != IRP_MN_QUERY_DIRECTORY) {
        status = STATUS_NOT_SUPPORTED;
        goto Exit;
    }
    layout = EncSandboxDirectoryLayout(
        Data->Iopb->Parameters.DirectoryControl.QueryDirectory.FileInformationClass);
    if (layout == NULL ||
        FlagOn(Data->Iopb->OperationFlags, SL_INDEX_SPECIFIED | SL_RETURN_ON_DISK_ENTRIES_ONLY)) {
        status = STATUS_NOT_SUPPORTED;
        goto Exit;
    }
    status = EncSandboxDirectoryContext(FltObjects, &context);
    if (!NT_SUCCESS(status)) {
        goto Exit;
    }
    KeWaitForSingleObject(&context->Lock, Executive, KernelMode, FALSE, NULL);
    if (context->SandboxId != sandboxId) {
        EncSandboxResetDirectory(context);
        EncSandboxFreePath(&context->Pattern);
        context->SandboxId = sandboxId;
        context->Started = FALSE;
    }
    if (!context->Started &&
        Data->Iopb->Parameters.DirectoryControl.QueryDirectory.FileName != NULL &&
        context->Pattern.Buffer == NULL) {
        PUNICODE_STRING expression =
            Data->Iopb->Parameters.DirectoryControl.QueryDirectory.FileName;
        status = EncSandboxDuplicate(expression, &context->Pattern);
        if (!NT_SUCCESS(status)) {
            goto Unlock;
        }
        for (USHORT index = 0; index < context->Pattern.Length / sizeof(WCHAR); ++index) {
            context->Pattern.Buffer[index] = RtlUpcaseUnicodeChar(context->Pattern.Buffer[index]);
        }
    }
    {
        ULONG generation =
            (ULONG)InterlockedCompareExchange(
                (volatile LONG *)&g_EncSandboxDirectoryGeneration, 0, 0);

        if (context->SnapshotReady &&
            context->DirectoryGeneration != generation) {
            //
            // The application created/renamed/deleted a sibling after this
            // directory handle took its snapshot. WPS opens its backup
            // directory, writes a temp file, then enumerates it; a cached
            // snapshot would hide the new entry.
            //
            EncSandboxResetDirectory(context);
        }

        if (FlagOn(Data->Iopb->OperationFlags, SL_RESTART_SCAN)) {
            EncSandboxResetDirectory(context);
        }
        if (!context->SnapshotReady) {
            status = EncSandboxDirectorySnapshot(FltObjects, &nameInfo->Name, context);
            if (!NT_SUCCESS(status)) {
                goto Unlock;
            }
            context->DirectoryGeneration = generation;
        }
    }
    status = EncSandboxReturnDirectory(Data, context, layout, &returned);
    if (!FlagOn(Data->Iopb->OperationFlags, SL_NO_CURSOR_UPDATE) &&
        (NT_SUCCESS(status) || status == STATUS_NO_SUCH_FILE ||
         status == STATUS_NO_MORE_FILES || status == STATUS_BUFFER_OVERFLOW)) {
        context->Started = TRUE;
    }

    TraceLoggingWrite(g_hEncVaultTraceProvider,
        "EncSandboxDirectory",
        TraceLoggingLevel(TRACE_LEVEL_INFORMATION),
        TraceLoggingCountedWideString(nameInfo->Name.Buffer,
            nameInfo->Name.Length / sizeof(WCHAR), "Path"),
        TraceLoggingUInt64(sandboxId, "SandboxId"),
        TraceLoggingUInt32((ULONG)Data->Iopb->Parameters.DirectoryControl.QueryDirectory.FileInformationClass,
            "InfoClass"),
        TraceLoggingUInt32(context->Count, "Entries"),
        TraceLoggingUInt32(returned, "Returned"),
        TraceLoggingInt32(status, "Status"));

Unlock:
    KeReleaseMutex(&context->Lock, FALSE);
    FltReleaseContext(context);

Exit:
    ENC_RELEASE_NAME_INFO(nameInfo);
    if (handled) {
        EncCompleteRequest(Data, status, returned);
    }
    return handled;
}

BOOLEAN
EncSandboxSectionDenied(
    _In_ PFLT_CALLBACK_DATA Data,
    _In_ PCUNICODE_STRING NormalizedPath
    )
{
    ULONG protection;

    if (!EncSandboxGateApplies(Data)) {
        return FALSE;
    }

    if (EncPolicyPathIsInBox(NormalizedPath) ||
        EncSandboxIsInternalPath(NormalizedPath) ||
        EncScratchIsPath(NormalizedPath)) {

        return FALSE;
    }

    protection =
        Data->Iopb->Parameters.AcquireForSectionSynchronization.PageProtection;

    if ((protection & (PAGE_READWRITE |
                       PAGE_WRITECOPY |
                       PAGE_EXECUTE_READWRITE |
                       PAGE_EXECUTE_WRITECOPY)) == 0) {

        //
        // A read-only mapping of the original file is a read; only a writable
        // one would change the real file behind the sandbox's back.
        //
        return FALSE;
    }

    return TRUE;
}
