/*++

Module Name:

    Policy.c

Abstract:

    See Policy.h. The roots and trusted-process lists arrive from
    EncService.exe through the communication port: EncServiceMessageNotify
    validates the message and calls EncPolicyUpdate, which parses both lists
    into a fresh, immutable set and publishes that set with a single
    interlocked store.

    Readers never take a lock on a policy set. They read the current
    generation index (an atomic LONG) and then use that set, whose contents
    are never modified after publication; a set is freed only by
    EncPolicyUninitialize, which runs after FltUnregisterFilter, when no
    callback can still be inside one.

    The per-process trusted verdict cache at the bottom of this file is the
    one exception to the no-lock rule, and it is deliberately narrow: the spin
    lock guards only a static non-paged array of {start key, generation,
    verdict} entries - never a policy set - so a reader at any IRQL can never
    be handed memory that is being torn down.

Environment:

    Kernel mode (file system minifilter)

--*/

#include "Driver.h"

//
// How many policy generations may be published before the driver refuses
// further updates. Slots are never reused - that is what makes the readers
// lock-free - so this is a memory bound (a few hundred bytes each) as well as
// a hard stop: an update past it is refused, with the previous policy left in
// force, which takes that many policy edits without a driver reload.
//
#define ENC_POLICY_MAX_GENERATIONS 64

typedef struct _ENC_POLICY_SET {

    //
    // Slot index, also stamped into the process cache below, so a cached
    // verdict can never be applied to a policy it was not computed under.
    //
    LONG Generation;

    PUNICODE_STRING Roots;
    ULONG RootCount;

    PUNICODE_STRING Trusted;
    ULONG TrustedCount;

    //
    // v14 sandbox profiles (Doc/10): the exact process images whose out-of-box
    // writes are redirected, and the one overlay root they share. The root is
    // owned by this set (its own buffer); Sandbox.c reads it through
    // EncPolicyOverlayRoot and never frees it.
    //
    PUNICODE_STRING SandboxImages;
    ULONG SandboxImageCount;
    UNICODE_STRING OverlayRoot;

} ENC_POLICY_SET, *PENC_POLICY_SET;

static ENC_POLICY_SET g_EncPolicySets[ENC_POLICY_MAX_GENERATIONS];

//
// Index of the published set, -1 while none has been delivered. Only ever
// changed by EncPolicyUpdate, under g_EncPolicyUpdateLock, and published with
// InterlockedExchange so a reader cannot see a half-filled slot.
//
static volatile LONG g_EncPolicyCurrent = -1;
static LONG g_EncPolicyNext = 0;

//
// Serializes updates. Readers do not take it.
//
static ERESOURCE g_EncPolicyUpdateLock;
static BOOLEAN g_EncPolicyUpdateLockReady = FALSE;

//
// Per-process-instance verdict cache for EncPolicyIsCallerTrusted. The
// predicate runs on hot paths - every create, and every read/write/query/set
// once the view gate consults it - and the honest answer costs a process-image
// query, so it is cached. The key is PsGetProcessStartKey, which is unique per
// process *instance*: a recycled PID or a recycled EPROCESS can therefore
// never inherit someone else's verdict (the failure mode a PID-keyed cache
// would have). Direct-mapped, replace-on-fill - a collision just re-evaluates.
//
// Each entry also carries the policy generation it was computed under, and a
// hit requires both to match: a verdict about the old trusted list is not an
// answer about the new one, and an update in flight must not be able to hand
// one out. (The update clears the cache as well, but that is only to keep it
// from filling with dead entries.)
//
#define ENC_POLICY_PROC_CACHE_SIZE 64

typedef struct _ENC_POLICY_PROC_CACHE_ENTRY {
    ULONG64 StartKey;
    LONG Generation;
    BOOLEAN Trusted;

    //
    // Multi-image stage 3: the ImageId of the trusted image this verdict was
    // computed for (0 when untrusted). It is the FNV-1a hash of the exact
    // trusted image path, so every distinct trusted executable gets its own
    // B image (the "multi-B" model) while instances of the same executable
    // share one.
    //
    ULONGLONG ImageId;
} ENC_POLICY_PROC_CACHE_ENTRY;

static ENC_POLICY_PROC_CACHE_ENTRY g_EncPolicyProcCache[ENC_POLICY_PROC_CACHE_SIZE];
static KSPIN_LOCK g_EncPolicyProcCacheLock;

static
VOID
EncPolicyFreeEntries(
    _Inout_updates_(Count) PUNICODE_STRING Entries,
    _In_ ULONG Count
    )
{
    ULONG i;

    if (Entries == NULL) {
        return;
    }

    for (i = 0; i < Count; i++) {
        if (Entries[i].Buffer != NULL) {
            ExFreePoolWithTag(Entries[i].Buffer, ENC_POOL_TAG);
        }
    }

    ExFreePoolWithTag(Entries, ENC_POOL_TAG);
}


//
// Length of a NUL-terminated string that may not be, bounded by the end of
// the buffer it arrived in. (wcslen on a hostile buffer is a latency bug; this
// cannot overrun.)
//
static
size_t
EncPolicyBoundedLen(
    _In_reads_bytes_(End - Start) PWCHAR Start,
    _In_ PWCHAR End
    )
{
    PWCHAR p = Start;

    while (p < End && *p != L'\0') {
        p++;
    }

    return (size_t)(p - Start);
}

//
// Parses one REG_MULTI_SZ-shaped list into a freshly allocated array of
// UNICODE_STRINGs (each with its own buffer). Trailing '\' is trimmed so
// prefix matching treats "...\test\" and "...\test" alike, and an entry that
// duplicates an earlier one (case-insensitive, after the trim) is dropped, so
// a policy file listing the same path twice still costs one comparison and
// one allocation. An empty or absent list is a normal outcome - "no roots
// configured" or "nobody trusted" - not an error.
//
static
NTSTATUS
EncPolicyParseMultiSz(
    _In_reads_bytes_opt_(Bytes) const WCHAR *Data,
    _In_ ULONG Bytes,
    _Outptr_result_buffer_maybenull_(*Count) PUNICODE_STRING *Entries,
    _Out_ PULONG Count
    )
{
    PWCHAR cursor;
    PWCHAR end;
    PUNICODE_STRING entries = NULL;
    ULONG strings = 0;
    ULONG i;
    BOOLEAN terminated = FALSE;

    *Entries = NULL;
    *Count = 0;

    if (Data == NULL || Bytes < sizeof(WCHAR)) {
        return STATUS_SUCCESS;
    }

    if (Bytes % sizeof(WCHAR) != 0) {
        return STATUS_INVALID_PARAMETER;
    }

    cursor = (PWCHAR)Data;
    end = (PWCHAR)((PUCHAR)Data + Bytes);

    //
    // First pass: how many non-empty strings. The final terminator (the extra
    // NUL after the last string) shows up as a zero length and ends the scan.
    //
    while (cursor < end) {
        size_t len = EncPolicyBoundedLen(cursor, end);

        if (len == 0) {
            terminated = TRUE;
            break;
        }

        if ((len + 1) * sizeof(WCHAR) > 0xFFFFu) {
            //
            // A UNICODE_STRING cannot describe it (Length and the extra
            // terminator would not both fit in USHORT); the service cannot
            // have built one either. Fail closed instead of truncating.
            //
            return STATUS_INVALID_PARAMETER;
        }

        strings++;
        cursor += len + 1;
    }

    //
    // The list must be properly terminated inside the message: a string that
    // runs to the very end of the buffer (no NUL, hence no extra terminator)
    // is malformed and must fail the whole update, not be accepted as if the
    // scan had ended at a terminator.
    //
    if (strings > 0 && !terminated) {
        return STATUS_INVALID_PARAMETER;
    }

    if (strings == 0) {
        return STATUS_SUCCESS;
    }

    entries = ExAllocatePool2(POOL_FLAG_NON_PAGED,
                              strings * sizeof(UNICODE_STRING),
                              ENC_POOL_TAG);

    if (entries == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    RtlZeroMemory(entries, strings * sizeof(UNICODE_STRING));

    //
    // Second pass: copy each string out, trimming trailing backslashes and
    // skipping duplicates. The array is sized for the un-deduplicated count;
    // slots left unused are zeroed, so the free helper walks only buffers that
    // were actually filled.
    //
    cursor = (PWCHAR)Data;
    i = 0;

    while (cursor < end && i < strings) {
        size_t raw = EncPolicyBoundedLen(cursor, end);
        size_t len = raw;
        PWCHAR copy;

        if (raw == 0) {
            break;
        }

        while (len > 0 && cursor[len - 1] == L'\\') {
            len--;
        }

        if (len > 0) {
            UNICODE_STRING candidate;
            ULONG existing;
            BOOLEAN duplicate = FALSE;

            candidate.Buffer = cursor;
            candidate.Length = (USHORT)(len * sizeof(WCHAR));
            candidate.MaximumLength = candidate.Length;

            for (existing = 0; existing < i; existing++) {
                if (RtlEqualUnicodeString(&candidate, &entries[existing], TRUE)) {
                    duplicate = TRUE;
                    break;
                }
            }

            if (!duplicate) {
                copy = ExAllocatePool2(POOL_FLAG_NON_PAGED,
                                       (len + 1) * sizeof(WCHAR),
                                       ENC_POOL_TAG);

                if (copy == NULL) {
                    EncPolicyFreeEntries(entries, strings);
                    return STATUS_INSUFFICIENT_RESOURCES;
                }

                RtlCopyMemory(copy, cursor, len * sizeof(WCHAR));
                copy[len] = L'\0';

                entries[i].Buffer = copy;
                entries[i].Length = (USHORT)(len * sizeof(WCHAR));
                entries[i].MaximumLength = (USHORT)((len + 1) * sizeof(WCHAR));
                i++;
            }
        }

        cursor += raw + 1;
    }

    if (i == 0) {
        EncPolicyFreeEntries(entries, strings);
        return STATUS_SUCCESS;
    }

    *Entries = entries;
    *Count = i;

    return STATUS_SUCCESS;
}

//
// TRUE when Path begins with "\Device\" and carries a volume component after
// it ("\Device\HarddiskVolume3"). IoReplaceFileObjectName only accepts a
// full NT device path, so the service's overlay root is validated when the
// policy arrives instead of failing every redirect later.
//
static
BOOLEAN
EncPolicyIsAbsoluteDevicePath(
    _In_ PCUNICODE_STRING Path
    )
{
    static const WCHAR devicePrefix[] = L"\\Device\\";
    ULONG chars;
    ULONG index;

    if (Path == NULL || Path->Buffer == NULL) {
        return FALSE;
    }

    chars = Path->Length / sizeof(WCHAR);

    if (chars < 10) {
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
            return TRUE;
        }
    }

    return FALSE;
}


//
// Splits one sandbox profile record - "<NT image path>|sandbox|<NT root>" -
// into views on the record's own buffer. The image path is everything before
// the first '|' and the root everything after the last one, so the mode token
// is the only field allowed in between (an NTFS name cannot contain '|').
//
static
NTSTATUS
EncPolicySplitProfile(
    _In_ PCUNICODE_STRING Record,
    _Out_ PUNICODE_STRING Image,
    _Out_ PUNICODE_STRING Mode,
    _Out_ PUNICODE_STRING Root
    )
{
    USHORT chars;
    USHORT index;
    USHORT first = 0;
    USHORT last = 0;
    BOOLEAN haveFirst = FALSE;

    RtlZeroMemory(Image, sizeof(*Image));
    RtlZeroMemory(Mode, sizeof(*Mode));
    RtlZeroMemory(Root, sizeof(*Root));

    chars = (USHORT)(Record->Length / sizeof(WCHAR));

    for (index = 0; index < chars; index++) {
        if (Record->Buffer[index] == L'|') {
            if (!haveFirst) {
                first = index;
                haveFirst = TRUE;
            }
            last = index;
        }
    }

    if (!haveFirst ||
        last <= first + 1 ||
        first == 0 ||
        last + 1 >= chars) {
        return STATUS_INVALID_PARAMETER;
    }

    Image->Buffer = Record->Buffer;
    Image->Length = (USHORT)(first * sizeof(WCHAR));
    Image->MaximumLength = Image->Length;

    Mode->Buffer = Record->Buffer + first + 1;
    Mode->Length = (USHORT)((last - first - 1) * sizeof(WCHAR));
    Mode->MaximumLength = Mode->Length;

    Root->Buffer = Record->Buffer + last + 1;
    Root->Length = (USHORT)((chars - last - 1) * sizeof(WCHAR));
    Root->MaximumLength = Root->Length;

    return STATUS_SUCCESS;
}


//
// Parses the v14 profile list into the sandbox image set and the one overlay
// root every record must share. Fail closed on anything ambiguous: an unknown
// mode, a missing/relative root, disagreeing roots, or a root that overlaps a
// policy root (the redirect target would be an in-box path).
//
static
NTSTATUS
EncPolicyParseProfiles(
    _In_reads_bytes_opt_(Bytes) const WCHAR *Data,
    _In_ ULONG Bytes,
    _In_reads_(RootCount) PUNICODE_STRING Roots,
    _In_ ULONG RootCount,
    _Outptr_result_buffer_maybenull_(*ImageCount) PUNICODE_STRING *Images,
    _Out_ PULONG ImageCount,
    _Out_ PUNICODE_STRING OverlayRoot
    )
{
    NTSTATUS status;
    PUNICODE_STRING records = NULL;
    ULONG recordCount = 0;
    PUNICODE_STRING images = NULL;
    ULONG imageCount = 0;
    UNICODE_STRING root;
    UNICODE_STRING sandboxMode;
    ULONG i;

    *Images = NULL;
    *ImageCount = 0;
    RtlZeroMemory(OverlayRoot, sizeof(*OverlayRoot));
    RtlZeroMemory(&root, sizeof(root));
    RtlInitUnicodeString(&sandboxMode, L"sandbox");

    status = EncPolicyParseMultiSz(Data, Bytes, &records, &recordCount);

    if (!NT_SUCCESS(status)) {
        return status;
    }

    if (recordCount == 0) {
        return STATUS_SUCCESS;
    }

    images = ExAllocatePool2(POOL_FLAG_NON_PAGED,
                             recordCount * sizeof(UNICODE_STRING),
                             ENC_POOL_TAG);

    if (images == NULL) {
        EncPolicyFreeEntries(records, recordCount);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    RtlZeroMemory(images, recordCount * sizeof(UNICODE_STRING));

    for (i = 0; i < recordCount; i++) {

        UNICODE_STRING image;
        UNICODE_STRING mode;
        UNICODE_STRING candidate;
        ULONG existing;
        BOOLEAN duplicate = FALSE;

        status = EncPolicySplitProfile(&records[i],
                                       &image,
                                       &mode,
                                       &candidate);

        if (!NT_SUCCESS(status)) {
            goto Fail;
        }

        if (!RtlEqualUnicodeString(&mode, &sandboxMode, TRUE) ||
            image.Length == 0 ||
            !EncPolicyIsAbsoluteDevicePath(&candidate)) {

            status = STATUS_INVALID_PARAMETER;
            goto Fail;
        }

        if (root.Length == 0) {
            USHORT chars = (USHORT)(candidate.Length / sizeof(WCHAR));

            root.Buffer = ExAllocatePool2(POOL_FLAG_NON_PAGED,
                                          ((SIZE_T)chars + 1) * sizeof(WCHAR),
                                          ENC_POOL_TAG);

            if (root.Buffer == NULL) {
                status = STATUS_INSUFFICIENT_RESOURCES;
                goto Fail;
            }

            RtlCopyMemory(root.Buffer, candidate.Buffer, candidate.Length);
            root.Buffer[chars] = L'\0';
            root.Length = candidate.Length;
            root.MaximumLength = (USHORT)((chars + 1) * sizeof(WCHAR));
        } else if (!RtlEqualUnicodeString(&root, &candidate, TRUE)) {
            //
            // One sandbox area per machine in this phase: two different roots
            // would make "the overlay root" ambiguous for every later path
            // check, so the update is refused instead of picking one.
            //
            status = STATUS_INVALID_PARAMETER;
            goto Fail;
        }

        for (existing = 0; existing < imageCount; existing++) {
            if (RtlEqualUnicodeString(&image, &images[existing], TRUE)) {
                duplicate = TRUE;
                break;
            }
        }

        if (!duplicate) {
            PWCHAR copy = ExAllocatePool2(
                              POOL_FLAG_NON_PAGED,
                              (SIZE_T)(image.Length / sizeof(WCHAR) + 1) *
                                  sizeof(WCHAR),
                              ENC_POOL_TAG);

            if (copy == NULL) {
                status = STATUS_INSUFFICIENT_RESOURCES;
                goto Fail;
            }

            RtlCopyMemory(copy, image.Buffer, image.Length);
            copy[image.Length / sizeof(WCHAR)] = L'\0';

            images[imageCount].Buffer = copy;
            images[imageCount].Length = image.Length;
            images[imageCount].MaximumLength =
                (USHORT)(image.Length + sizeof(WCHAR));
            imageCount++;
        }
    }

    //
    // The overlay root may not overlap a policy root in either direction: a
    // root inside the overlay would make overlay files "in box" (the redirect
    // target would take the A/B path), and an overlay inside a root would be
    // redirected onto itself.
    //
    for (i = 0; i < RootCount; i++) {
        if (EncPolicyPathHasPrefix(&Roots[i], &root) ||
            EncPolicyPathHasPrefix(&root, &Roots[i])) {

            status = STATUS_INVALID_PARAMETER;
            goto Fail;
        }
    }

    *Images = images;
    *ImageCount = imageCount;
    *OverlayRoot = root;

    EncPolicyFreeEntries(records, recordCount);

    return STATUS_SUCCESS;

Fail:

    if (root.Buffer != NULL) {
        ExFreePoolWithTag(root.Buffer, ENC_POOL_TAG);
    }

    EncPolicyFreeEntries(images, recordCount);
    EncPolicyFreeEntries(records, recordCount);

    return status;
}


VOID
EncPolicyInitialize(
    VOID
    )
{
    NTSTATUS status;

    KeInitializeSpinLock(&g_EncPolicyProcCacheLock);
    RtlZeroMemory(g_EncPolicyProcCache, sizeof(g_EncPolicyProcCache));

    RtlZeroMemory(g_EncPolicySets, sizeof(g_EncPolicySets));
    g_EncPolicyCurrent = -1;
    g_EncPolicyNext = 0;

    status = ExInitializeResourceLite(&g_EncPolicyUpdateLock);

    if (NT_SUCCESS(status)) {
        g_EncPolicyUpdateLockReady = TRUE;
    } else {
        //
        // Cannot happen for a static resource with paged pool available; if it
        // ever did, the only sound state is "no policy at all", which is what
        // the zeroed globals already say.
        //
        ENC_DBG("policy: no update lock (0x%08X), policy stays off\n", status);
        return;
    }

    ENC_DBG("policy: waiting for the key service to deliver one\n");
}

VOID
EncPolicyUninitialize(
    VOID
    )
{
    LONG i;

    for (i = 0; i < ENC_POLICY_MAX_GENERATIONS; i++) {
        EncPolicyFreeEntries(g_EncPolicySets[i].Roots,
                             g_EncPolicySets[i].RootCount);
        EncPolicyFreeEntries(g_EncPolicySets[i].Trusted,
                             g_EncPolicySets[i].TrustedCount);
        EncPolicyFreeEntries(g_EncPolicySets[i].SandboxImages,
                             g_EncPolicySets[i].SandboxImageCount);

        if (g_EncPolicySets[i].OverlayRoot.Buffer != NULL) {
            ExFreePoolWithTag(g_EncPolicySets[i].OverlayRoot.Buffer,
                              ENC_POOL_TAG);
        }

        g_EncPolicySets[i].Roots = NULL;
        g_EncPolicySets[i].RootCount = 0;
        g_EncPolicySets[i].Trusted = NULL;
        g_EncPolicySets[i].TrustedCount = 0;
        g_EncPolicySets[i].SandboxImages = NULL;
        g_EncPolicySets[i].SandboxImageCount = 0;
        RtlZeroMemory(&g_EncPolicySets[i].OverlayRoot,
                      sizeof(g_EncPolicySets[i].OverlayRoot));
    }

    g_EncPolicyCurrent = -1;

    //
    // Must unlink it from the kernel's global resource list before the image
    // goes away - an ERESOURCE left linked across an unload corrupts that list
    // (0x139 CORRUPT_LIST_ENTRY in whatever component deletes a resource next).
    // See EncServiceDeleteLock in Service.c for the full story.
    //
    if (g_EncPolicyUpdateLockReady) {
        ExDeleteResourceLite(&g_EncPolicyUpdateLock);
        g_EncPolicyUpdateLockReady = FALSE;
    }
}

NTSTATUS
EncPolicyUpdate(
    _In_reads_bytes_opt_(RootsBytes) const WCHAR *Roots,
    _In_ ULONG RootsBytes,
    _In_reads_bytes_opt_(TrustedBytes) const WCHAR *Trusted,
    _In_ ULONG TrustedBytes,
    _In_reads_bytes_opt_(ProfilesBytes) const WCHAR *Profiles,
    _In_ ULONG ProfilesBytes,
    _Out_ PULONG RootCount,
    _Out_ PULONG TrustedCount,
    _Out_ PULONG ProfileCount
    )
{
    NTSTATUS status;
    PUNICODE_STRING roots = NULL;
    PUNICODE_STRING trusted = NULL;
    PUNICODE_STRING sandboxImages = NULL;
    UNICODE_STRING overlayRoot;
    ULONG rootCount = 0;
    ULONG trustedCount = 0;
    ULONG profileCount = 0;
    ULONG i;
    LONG slot;
    KIRQL oldIrql;

    *RootCount = 0;
    *TrustedCount = 0;
    *ProfileCount = 0;
    RtlZeroMemory(&overlayRoot, sizeof(overlayRoot));

    //
    // Defensive bound: EncServiceMessageNotify already rejected an oversized
    // message, but EncPolicyUpdate is also the natural place to keep the
    // parser from trusting a raw byte count.
    //
    if (RootsBytes > ENC_POLICY_MAX_BYTES ||
        TrustedBytes > ENC_POLICY_MAX_BYTES ||
        ProfilesBytes > ENC_POLICY_MAX_BYTES) {

        ENC_TRACE_WARNING("EncPolicyUpdate:bytes", STATUS_INVALID_PARAMETER);
        return STATUS_INVALID_PARAMETER;
    }

    //
    // Every list is parsed before anything is published, so a malformed
    // trusted list cannot leave a half-applied policy behind.
    //
    status = EncPolicyParseMultiSz(Roots,
                                   RootsBytes,
                                   &roots,
                                   &rootCount);

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_WARNING("EncPolicyUpdate:roots", status);
        return status;
    }

    status = EncPolicyParseMultiSz(Trusted,
                                   TrustedBytes,
                                   &trusted,
                                   &trustedCount);

    if (!NT_SUCCESS(status)) {
        EncPolicyFreeEntries(roots, rootCount);
        ENC_TRACE_WARNING("EncPolicyUpdate:trusted", status);
        return status;
    }

    //
    // Profiles are parsed last: the overlap check needs the parsed roots.
    //
    status = EncPolicyParseProfiles(Profiles,
                                    ProfilesBytes,
                                    roots,
                                    rootCount,
                                    &sandboxImages,
                                    &profileCount,
                                    &overlayRoot);

    if (!NT_SUCCESS(status)) {
        EncPolicyFreeEntries(roots, rootCount);
        EncPolicyFreeEntries(trusted, trustedCount);
        ENC_TRACE_WARNING("EncPolicyUpdate:profiles", status);
        return status;
    }


    //
    // If the update lock could not be initialized, acquiring it would touch
    // uninitialized memory. The only sound answer is to refuse the update and
    // leave the running policy in force (fail closed).
    //
    if (!g_EncPolicyUpdateLockReady) {
        EncPolicyFreeEntries(roots, rootCount);
        EncPolicyFreeEntries(trusted, trustedCount);
        EncPolicyFreeEntries(sandboxImages, profileCount);

        if (overlayRoot.Buffer != NULL) {
            ExFreePoolWithTag(overlayRoot.Buffer, ENC_POOL_TAG);
        }

        ENC_TRACE_WARNING("EncPolicyUpdate:no-lock", STATUS_DEVICE_NOT_READY);
        return STATUS_DEVICE_NOT_READY;
    }

    ExAcquireResourceExclusiveLite(&g_EncPolicyUpdateLock, TRUE);

    if (g_EncPolicyNext >= ENC_POLICY_MAX_GENERATIONS) {
        //
        // Every slot is in use. Refusing keeps readers safe; the previous
        // policy stays in force.
        //
        ExReleaseResourceLite(&g_EncPolicyUpdateLock);

        EncPolicyFreeEntries(roots, rootCount);
        EncPolicyFreeEntries(trusted, trustedCount);
        EncPolicyFreeEntries(sandboxImages, profileCount);

        if (overlayRoot.Buffer != NULL) {
            ExFreePoolWithTag(overlayRoot.Buffer, ENC_POOL_TAG);
        }

        ENC_TRACE_WARNING("EncPolicyUpdate:generations", STATUS_QUOTA_EXCEEDED);
        return STATUS_QUOTA_EXCEEDED;
    }

    slot = g_EncPolicyNext++;

    g_EncPolicySets[slot].Generation = slot;
    g_EncPolicySets[slot].Roots = roots;
    g_EncPolicySets[slot].RootCount = rootCount;
    g_EncPolicySets[slot].Trusted = trusted;
    g_EncPolicySets[slot].TrustedCount = trustedCount;
    g_EncPolicySets[slot].SandboxImages = sandboxImages;
    g_EncPolicySets[slot].SandboxImageCount = profileCount;
    g_EncPolicySets[slot].OverlayRoot = overlayRoot;

    InterlockedExchange(&g_EncPolicyCurrent, slot);

    //
    // A policy change must not leave export guards from the previous
    // generation blocking writes forever.
    //
    EncExportGuardReset();

    ExReleaseResourceLite(&g_EncPolicyUpdateLock);

    //
    // Verdicts cached under the previous lists are answers to a question that
    // is no longer being asked.
    //
    KeAcquireSpinLock(&g_EncPolicyProcCacheLock, &oldIrql);
    RtlZeroMemory(g_EncPolicyProcCache, sizeof(g_EncPolicyProcCache));
    KeReleaseSpinLock(&g_EncPolicyProcCacheLock, oldIrql);

    *RootCount = rootCount;
    *TrustedCount = trustedCount;
    *ProfileCount = profileCount;

    if (rootCount == 0) {
        ENC_DBG("policy: updated - no roots, policy off; %u trusted image(s) ignored, %u sandbox profile(s)\n",
                trustedCount,
                profileCount);
    } else {
        ENC_DBG("policy: updated - %u root(s), %u trusted process image(s), %u sandbox profile(s)\n",
                rootCount,
                trustedCount,
                profileCount);
    }

    for (i = 0; i < rootCount; i++) {
        ENC_DBG_LVL(DPFLTR_TRACE_LEVEL,
                    "policy root: %wZ\n",
                    &roots[i]);
    }

    for (i = 0; i < trustedCount; i++) {
        ENC_DBG_LVL(DPFLTR_TRACE_LEVEL,
                    "policy trusted: %wZ\n",
                    &trusted[i]);
    }

    for (i = 0; i < profileCount; i++) {
        ENC_DBG_LVL(DPFLTR_TRACE_LEVEL,
                    "policy sandbox: %wZ -> %wZ\n",
                    &sandboxImages[i],
                    &overlayRoot);
    }

    return STATUS_SUCCESS;
}

//
// The published set, or NULL while none has arrived. Never holds a reference:
// sets live until unload (see the file header).
//
static
PENC_POLICY_SET
EncPolicyCurrentSet(
    VOID
    )
{
    LONG index = g_EncPolicyCurrent;

    if (index < 0 || index >= ENC_POLICY_MAX_GENERATIONS) {
        return NULL;
    }

    return &g_EncPolicySets[index];
}

BOOLEAN
EncPolicyIsActive(
    VOID
    )
{
    PENC_POLICY_SET set = EncPolicyCurrentSet();

    return set != NULL && set->RootCount != 0;
}

LONG
EncPolicyGeneration(
    VOID
    )
{
    PENC_POLICY_SET set = EncPolicyCurrentSet();

    return set != NULL ? set->Generation : -1;
}

BOOLEAN
EncPolicySandboxActive(
    VOID
    )
{
    PENC_POLICY_SET set = EncPolicyCurrentSet();

    return set != NULL &&
           set->SandboxImageCount != 0 &&
           set->OverlayRoot.Length != 0;
}

VOID
EncPolicyOverlayRoot(
    _Out_ PUNICODE_STRING Root
    )
{
    PENC_POLICY_SET set = EncPolicyCurrentSet();

    RtlZeroMemory(Root, sizeof(*Root));

    if (set != NULL) {
        *Root = set->OverlayRoot;
    }
}

BOOLEAN
EncPolicyImageIsSandboxed(
    _In_ PCUNICODE_STRING ImagePath
    )
/*++

Routine Description:

    Exact (case-insensitive) match of the caller's image path against the
    sandbox profile images. The trusted-list rule and this one are the same
    comparison, deliberately: a profile that is not an exact image path would
    otherwise let a renamed copy of an application inherit its sandbox.

--*/
{
    PENC_POLICY_SET set = EncPolicyCurrentSet();
    ULONG i;

    if (set == NULL || ImagePath == NULL ||
        ImagePath->Buffer == NULL || set->SandboxImageCount == 0) {

        return FALSE;
    }

    for (i = 0; i < set->SandboxImageCount; i++) {
        if (RtlEqualUnicodeString(ImagePath, &set->SandboxImages[i], TRUE)) {
            return TRUE;
        }
    }

    return FALSE;
}

BOOLEAN
EncPolicyPathHasPrefix(
    _In_ PCUNICODE_STRING Prefix,
    _In_ PCUNICODE_STRING Path
    )
{
    USHORT i;
    USHORT chars;

    if (Prefix == NULL || Path == NULL ||
        Prefix->Buffer == NULL || Path->Buffer == NULL ||
        Path->Length < Prefix->Length) {

        return FALSE;
    }

    chars = Prefix->Length / sizeof(WCHAR);

    for (i = 0; i < chars; i++) {
        if (RtlUpcaseUnicodeChar(Path->Buffer[i]) !=
            RtlUpcaseUnicodeChar(Prefix->Buffer[i])) {
            return FALSE;
        }
    }

    if (Path->Length == Prefix->Length) {
        return TRUE;
    }

    //
    // Whole-component boundary: the root "...\test" must not match
    // "...\testing".
    //
    return Path->Buffer[chars] == L'\\';
}

BOOLEAN
EncPolicyFindRoot(
    _In_ PCUNICODE_STRING NormalizedPath,
    _Out_opt_ PUNICODE_STRING Root,
    _Out_opt_ PUNICODE_STRING Relative
    )
{
    PENC_POLICY_SET set = EncPolicyCurrentSet();
    ULONG i;

    if (Root != NULL) {
        RtlZeroMemory(Root, sizeof(*Root));
    }

    if (Relative != NULL) {
        RtlZeroMemory(Relative, sizeof(*Relative));
    }

    if (set == NULL || NormalizedPath == NULL || NormalizedPath->Buffer == NULL) {
        return FALSE;
    }

    for (i = 0; i < set->RootCount; i++) {
        USHORT rootBytes = set->Roots[i].Length;

        if (!EncPolicyPathHasPrefix(&set->Roots[i], NormalizedPath)) {
            continue;
        }

        if (Root != NULL) {
            Root->Buffer = NormalizedPath->Buffer;
            Root->Length = rootBytes;
            Root->MaximumLength = rootBytes;
        }

        if (Relative != NULL && NormalizedPath->Length > rootBytes) {
            //
            // EncPolicyPrefixMatch accepted a longer path only because the
            // next character is the component separator, so this view starts
            // exactly on that '\\'.
            //
            Relative->Buffer = NormalizedPath->Buffer +
                               (rootBytes / sizeof(WCHAR));
            Relative->Length = (USHORT)(NormalizedPath->Length - rootBytes);
            Relative->MaximumLength = Relative->Length;
        }

        return TRUE;
    }

    return FALSE;
}

#define ENC_POLICY_ROOT_HASH_OFFSET 1469598103934665603ULL
#define ENC_POLICY_ROOT_HASH_PRIME  1099511628211ULL

ULONGLONG
EncPolicyHashRoot(
    _In_ PCUNICODE_STRING Root
    )
{
    ULONGLONG hash = ENC_POLICY_ROOT_HASH_OFFSET;
    ULONG chars;
    ULONG i;

    if (Root == NULL || Root->Buffer == NULL || Root->Length == 0) {
        return 0;
    }

    chars = Root->Length / sizeof(WCHAR);

    for (i = 0; i < chars; i++) {
        WCHAR c = RtlUpcaseUnicodeChar(Root->Buffer[i]);
        hash ^= (ULONGLONG)c;
        hash *= ENC_POLICY_ROOT_HASH_PRIME;
    }

    return hash;
}


BOOLEAN
EncPolicyFindRootByHash(
    _In_ ULONGLONG Hash,
    _Out_ PUNICODE_STRING Root
    )
{
    PENC_POLICY_SET set = EncPolicyCurrentSet();
    ULONG i;

    if (Root != NULL) {
        RtlZeroMemory(Root, sizeof(*Root));
    }

    if (set == NULL || Root == NULL) {
        return FALSE;
    }

    for (i = 0; i < set->RootCount; i++) {
        if (EncPolicyHashRoot(&set->Roots[i]) == Hash) {
            *Root = set->Roots[i];
            return TRUE;
        }
    }

    return FALSE;
}


BOOLEAN
EncPolicyPathIsInBox(
    _In_ PCUNICODE_STRING NormalizedPath
    )
{
    return EncPolicyFindRoot(NormalizedPath, NULL, NULL);
}

//
// ImageId for multi-B: FNV-1a over the up-cased trusted image path. Stable for
// a given executable path (so app restarts reuse their B image) and distinct
// between different trusted programs. 0 means "no ImageId".
//
#define ENC_POLICY_IMAGE_ID_OFFSET 1469598103934665603ULL
#define ENC_POLICY_IMAGE_ID_PRIME  1099511628211ULL

static
ULONGLONG
EncPolicyHashImagePath(
    _In_ PCUNICODE_STRING ImagePath
    )
{
    ULONGLONG hash = ENC_POLICY_IMAGE_ID_OFFSET;
    ULONG chars = ImagePath->Length / sizeof(WCHAR);
    ULONG i;

    for (i = 0; i < chars; i++) {
        WCHAR c = RtlUpcaseUnicodeChar(ImagePath->Buffer[i]);

        hash ^= (ULONGLONG)(USHORT)c;
        hash *= ENC_POLICY_IMAGE_ID_PRIME;
    }

    if (hash == 0) {
        hash = 1;
    }

    return hash;
}

static
BOOLEAN
EncPolicyEvaluateCaller(
    _Out_ PBOOLEAN Trusted,
    _Out_opt_ PULONGLONG ImageId
    )
/*++

Routine Description:

    The one implementation behind EncPolicyIsCallerTrusted and
    EncPolicyGetCallerTrustedImageId: resolve the calling process against the
    current trusted list, using the per-process cache, and optionally return
    the ImageId of the matched trusted image.

--*/
{
    PEPROCESS process;
    ULONG64 startKey;
    ULONG index = 0;
    KIRQL oldIrql;
    BOOLEAN cached = FALSE;
    BOOLEAN trusted = FALSE;
    ULONGLONG imageId = 0;
    PUNICODE_STRING imagePath = NULL;
    PENC_POLICY_SET set;
    ULONG i;

    *Trusted = FALSE;

    if (ImageId != NULL) {
        *ImageId = 0;
    }

    //
    // One snapshot for the whole lookup: a cached verdict must have been
    // computed against the same lists this call is asking about.
    //
    set = EncPolicyCurrentSet();

    if (set == NULL || set->TrustedCount == 0) {
        //
        // An empty trusted list is not "trust everybody" - it is "nobody".
        // The box stays readable only through the raw view until an entry is
        // configured, which is the safe reading of an empty security list.
        //
        return FALSE;
    }

    process = PsGetCurrentProcess();
    startKey = PsGetProcessStartKey(process);

    if (startKey != 0) {
        //
        // Cache hit serves any IRQL (a spin lock and one compare); the
        // expensive path below needs PASSIVE_LEVEL.
        //
        index = (ULONG)((startKey * 0x9E3779B97F4A7C15ULL) >> 58) &
                (ENC_POLICY_PROC_CACHE_SIZE - 1);

        KeAcquireSpinLock(&g_EncPolicyProcCacheLock, &oldIrql);
        if (g_EncPolicyProcCache[index].StartKey == startKey &&
            g_EncPolicyProcCache[index].Generation == set->Generation) {

            trusted = g_EncPolicyProcCache[index].Trusted;
            imageId = g_EncPolicyProcCache[index].ImageId;
            cached = TRUE;
        }
        KeReleaseSpinLock(&g_EncPolicyProcCacheLock, oldIrql);

        if (cached) {
            *Trusted = trusted;

            if (ImageId != NULL && trusted) {
                *ImageId = imageId;
            }

            return TRUE;
        }
    }

    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        //
        // Cannot query the process image here - answer conservatively (the
        // raw view).
        //
        return FALSE;
    }

    //
    // The full NT image path ("\Device\HarddiskVolumeN\..."), kernel
    // allocated - free with ExFreePool. Matching is by exact process image
 // path for now; the signature check slots in above
    // this predicate without changing its callers.
    //
    if (!NT_SUCCESS(SeLocateProcessImageName(process, &imagePath)) ||
        imagePath == NULL) {
        return FALSE;
    }

    for (i = 0; i < set->TrustedCount; i++) {
        if (RtlEqualUnicodeString(imagePath, &set->Trusted[i], TRUE)) {
            trusted = TRUE;
            imageId = EncPolicyHashImagePath(imagePath);
            break;
        }
    }

    ExFreePool(imagePath);

    if (startKey != 0) {
        KeAcquireSpinLock(&g_EncPolicyProcCacheLock, &oldIrql);
        g_EncPolicyProcCache[index].StartKey = startKey;
        g_EncPolicyProcCache[index].Generation = set->Generation;
        g_EncPolicyProcCache[index].Trusted = trusted;
        g_EncPolicyProcCache[index].ImageId = imageId;
        KeReleaseSpinLock(&g_EncPolicyProcCacheLock, oldIrql);
    }

    *Trusted = trusted;

    if (ImageId != NULL && trusted) {
        *ImageId = imageId;
    }

    return TRUE;
}

BOOLEAN
EncPolicyIsCallerTrusted(
    VOID
    )
{
    BOOLEAN trusted = FALSE;

    EncPolicyEvaluateCaller(&trusted, NULL);

    return trusted;
}

//
// The key service and the client Agent are management processes, not user
// content producers. EncService appends its own image path to the trusted
// list; both are recognized (and only they) by leaf image name while they are
// trusted, so the management-only rules do not depend on the caller-side
// allowlist. Replaced by signed identity in B18.
//
static
BOOLEAN
EncPolicyImageLeafMatches(
    _In_ PCUNICODE_STRING ImagePath,
    _In_ PCWSTR LeafName
    )
{
    USHORT chars;
    USHORT start;
    USHORT leafChars = 0;
    USHORT i;

    if (ImagePath == NULL || ImagePath->Buffer == NULL || LeafName == NULL) {
        return FALSE;
    }

    chars = (USHORT)(ImagePath->Length / sizeof(WCHAR));

    while (LeafName[leafChars] != L'\0') {
        leafChars++;
    }

    if (leafChars == 0 || leafChars > chars) {
        return FALSE;
    }

    start = (USHORT)(chars - leafChars);

    for (i = 0; i < leafChars; i++) {

        if (RtlUpcaseUnicodeChar(ImagePath->Buffer[start + i]) !=
            RtlUpcaseUnicodeChar(LeafName[i])) {
            return FALSE;
        }
    }

    return TRUE;
}

BOOLEAN
EncPolicyIsCallerManagementImage(
    VOID
    )
{
    PEPROCESS process;
    PUNICODE_STRING imagePath = NULL;
    BOOLEAN management = FALSE;

    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        return FALSE;
    }

    //
    // Only a trusted caller can be a management image; an untrusted process
    // named EncService.exe must not gain any exemption.
    //
    if (!EncPolicyIsCallerTrusted()) {
        return FALSE;
    }

    process = PsGetCurrentProcess();

    if (!NT_SUCCESS(SeLocateProcessImageName(process, &imagePath)) ||
        imagePath == NULL) {
        return FALSE;
    }

    if (EncPolicyImageLeafMatches(imagePath, L"EncService.exe") ||
        EncPolicyImageLeafMatches(imagePath, L"EncClicent.Agent.exe") ||
        EncPolicyImageLeafMatches(imagePath, L"EncClicent.Agent")) {
        management = TRUE;
    }

    ExFreePool(imagePath);

    return management;
}

BOOLEAN
EncPolicyGetCallerTrustedImageId(
    _Out_ PULONGLONG ImageId
    )
/*++

Routine Description:

    Returns TRUE when the caller is trusted and writes that trusted image's
    ImageId (multi-B identity). FALSE means not trusted (ImageId untouched/0).

--*/
{
    BOOLEAN trusted = FALSE;
    ULONGLONG imageId = 0;

    if (ImageId == NULL) {
        return FALSE;
    }

    if (!EncPolicyEvaluateCaller(&trusted, &imageId)) {
        *ImageId = 0;
        return FALSE;
    }

    *ImageId = imageId;

    return trusted;
}
