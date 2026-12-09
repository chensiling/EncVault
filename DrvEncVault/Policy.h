/*++

Module Name:

    Policy.h

Abstract:

 Phase 5's "box" plus the process control the policy requires
    (2026-10-19 goal, protocol v3):

        plaintext view  <=>  UserMode  AND  path inside a policy root  AND
                             the caller is on the trusted-process list

    Two independently configured lists, both delivered by EncService.exe over
    the communication port:

      roots   - NT device directories that make up the box. Recursive: a path
                is in the box when a root is a whole-component prefix of it.
                No roots means the box is off.
      trusted - exact process image paths (NT device form) allowed the
                plaintext view. A caller not on the list gets the raw view (the
                A image: ciphertext at the physical size). An empty trusted
                list trusts nobody - an empty security list is never "allow
 everybody".

    Position alone is not authority any more: the plaintext view also needs a
    trusted caller, so a file inside the box is ciphertext to every process
    not on the list, and a trusted process loses the view the moment the file
 is moved outside the roots.

    The predicate is evaluated per operation: on the plaintext side the driver
    probes the file, attaches the stream context and decrypts for trusted
    callers; on the raw side no probe is run and no stream context is ever
    attached, so reads hand back exactly what is on disk and every size
    translation, which is driven by the stream context, simply does not run.
    An EDLP file outside the box is therefore "locked" for everyone.

    Source of truth: the key service, over the communication port (phase 4) -
    EncServiceMessageNotify hands EncPolicyUpdate the roots and trusted images
    that EncService.exe read from its policy file. Until the first update
    arrives the policy is off, which is the same state as an unconfigured box;
    with the service absent nothing encrypted can be decrypted anyway (Service.c
    fails closed), so the window only ever exposes *plaintext* files that
    were already sitting in the box.

    Updates are live - no driver reload - and lock-free for the readers of the
    policy sets: each update parses into a fresh set and publishes it with one
    interlocked store. Old sets are freed only by EncPolicyUninitialize, after
    the filter is unregistered and no callback can still be reading one. The
    per-process trusted-verdict cache is the one piece with a lock of its own;
    it guards only a static non-paged array of verdicts, never a policy set, so
    a reader of the policy proper still never takes a lock.

Environment:

    Kernel mode (file system minifilter)

--*/

#ifndef _ENC_POLICY_H_
#define _ENC_POLICY_H_

#include <fltKernel.h>

//
// Initializes the lookup state and the per-process verdict cache. The policy
// itself arrives later, from the service; until then the box is empty and
// EncPolicyIsActive returns FALSE. Called from DriverEntry before
// FltStartFiltering.
//
VOID
EncPolicyInitialize(
    VOID
    );

//
// Frees every policy set ever published. Called from the unload callback
// after FltUnregisterFilter, when no callback can still reference one.
//
VOID
EncPolicyUninitialize(
    VOID
    );

//
// Replaces the policy with the three lists the service sent. Each list is
// REG_MULTI_SZ-shaped - UTF-16, NUL-terminated strings, an extra NUL at the
// end - carrying NT device paths. Trailing backslashes are trimmed and
// duplicate entries (case-insensitive) are dropped, so "C:\test" and
// "C:\test\" configure the same root once. Either list may be empty: no
// roots means the box is off, no trusted entries means nobody is trusted.
//
// Profiles (v14, Doc/10) are sandbox records of the form
// "<NT image path>|sandbox|<NT overlay root>". They are parsed as a set: a
// record with an unknown mode, a missing overlay root, a root outside
// "\Device\", or a root that does not agree with the other records fails the
// whole update. So does an overlay root inside a policy root (the redirect
// target would itself be an in-box file).
//
// Every list is parsed before anything is published, so a malformed list
// fails the whole update and leaves the running policy untouched (fail
// closed: a broken update must not silently unlock the box).
//
// Called from EncServiceMessageNotify, which is PASSIVE_LEVEL.
//
// The counts are diagnostic - the number of entries actually applied after the
// trim/dedup pass.
//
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
    );

//
// TRUE when at least one policy root is configured.
//
BOOLEAN
EncPolicyIsActive(
    VOID
    );

//
// Generation of the published set (a small non-negative number, -1 while none
// has arrived). Sandbox membership entries remember the generation they were
// bound under, so a policy update re-evaluates every process.
//
LONG
EncPolicyGeneration(
    VOID
    );

//
// Whole-component, case-insensitive prefix match: Prefix "\...\test" matches
// Path "\...\test" and "\...\test\a", but not "\...\testing". The
// sandbox namespace test (Sandbox.c) and EncPolicyFindRoot share this one
// comparison rule.
//
BOOLEAN
EncPolicyPathHasPrefix(
    _In_ PCUNICODE_STRING Prefix,
    _In_ PCUNICODE_STRING Path
    );

//
// Locates the policy root that contains NormalizedPath (FLT_FILE_NAME_NORMALIZED
// form, "\Device\HarddiskVolumeN\..."). Case-insensitive whole-component
// prefix match: root "\...\test" matches "\...\test\a.enc" and the root
// directory itself, but not "\...\testing".
//
// On TRUE the two outputs are views INTO NormalizedPath's buffer - no
// allocation, and the caller must not free either Buffer:
//
//   Root     - the matched prefix as it appears in NormalizedPath:
//              Buffer = NormalizedPath->Buffer, Length = matched root length
//              in bytes, MaximumLength = Length (read-only view).
//   Relative - the remainder after the root. Buffer points at the '\\' that
//              separates them (the leading backslash is included) and Length
//              is the remaining byte count. For the root itself Length is 0
//              and Buffer is NULL.
//
// Either output may be NULL when the caller does not need it. On FALSE both
// are zeroed.
//
BOOLEAN
EncPolicyFindRoot(
    _In_ PCUNICODE_STRING NormalizedPath,
    _Out_opt_ PUNICODE_STRING Root,
    _Out_opt_ PUNICODE_STRING Relative
    );

//
// 64-bit FNV-1a of an up-cased policy root. Used only to name the work-views
// directory; the reverse lookup iterates the current policy set, so a stale
// hash cannot silently resolve to a different root.
//
ULONGLONG
EncPolicyHashRoot(
    _In_ PCUNICODE_STRING Root
    );

//
// Returns a view into the current policy set for the root whose hash matches.
// The caller must not free Root; it is valid for the lifetime of the set (a
// policy update publishes a new set, it does not modify this one).
//
BOOLEAN
EncPolicyFindRootByHash(
    _In_ ULONGLONG Hash,
    _Out_ PUNICODE_STRING Root
    );

//
// TRUE when NormalizedPath lies inside a policy root - the position half of
// the predicate only, with no process check (see EncPolicyFindRoot for the
// matching rule).
//
BOOLEAN
EncPolicyPathIsInBox(
    _In_ PCUNICODE_STRING NormalizedPath
    );


//
// TRUE when the calling process's image path is on the trusted list - the
// process half of the predicate. Evaluated per process *instance*
// (PsGetProcessStartKey, so a recycled PID can never inherit a verdict) and
// cached together with the policy generation it was computed under, so a
// policy update invalidates every old answer. Above PASSIVE_LEVEL only a
// cache hit can answer; a miss answers FALSE (the raw view), the fail-closed
// direction. An empty trusted list trusts nobody.
//
BOOLEAN
EncPolicyIsCallerTrusted(
    VOID
    );

//
// TRUE when the calling process is trusted *and* its image leaf name is one of
// the management components (EncService.exe, EncClicent.Agent.exe). The
// management image has its own rules in the create/ingest/ACL paths (it may
// inspect an encrypted file as the raw A image and is exempt from the ordinary
// box-create denial); an untrusted process cannot obtain the exemption by
// using the same file name. PASSIVE_LEVEL only (queries the process image
// name); above PASSIVE it answers FALSE (fail closed for the exemption).
//
BOOLEAN
EncPolicyIsCallerManagementImage(
    VOID
    );

//
// Multi-image stage 3 (multi-B): when the caller is trusted, writes the
// ImageId of the matched trusted image (FNV-1a of its exact image path) and
// returns TRUE. Different trusted executables get different ImageIds (each
// owns one B image); app restarts reuse the same id. Returns FALSE when the
// caller is not trusted; *ImageId is then 0.
//
BOOLEAN
EncPolicyGetCallerTrustedImageId(
    _Out_ PULONGLONG ImageId
    );

//
// Sandbox profiles (v14, Doc/10).
//
// TRUE when the published policy carries at least one sandbox profile and an
// overlay root. Independent of EncPolicyIsActive: the sandbox is about writes
// outside the box and works with no roots configured at all.
//
BOOLEAN
EncPolicySandboxActive(
    VOID
    );

//
// The overlay root in force, or a zero-length string when there is none. The
// returned view belongs to the published policy set: no allocation, no free,
// valid until the driver unloads (a later update publishes another set and
// leaves this one intact - that is what makes readers lock-free).
//
VOID
EncPolicyOverlayRoot(
    _Out_ PUNICODE_STRING Root
    );

//
// TRUE when ImagePath is one of the sandbox profile images. Exact
// case-insensitive match, the same rule the trusted list uses.
//
BOOLEAN
EncPolicyImageIsSandboxed(
    _In_ PCUNICODE_STRING ImagePath
    );

#endif // _ENC_POLICY_H_
