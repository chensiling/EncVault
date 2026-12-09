/*++

Module Name:

    Scratch.c

Abstract:

    Out-of-box scratch area for trusted save temp files (2026-11-20).

    WPS Presentation saves by writing a temp file in the box and then memory-
    mapping it writable. The driver's A-image model cannot serve that mapping:
    a writable section of a not-yet-adopted in-box file is refused (it would
    bypass adoption and leave plaintext in the box), and once the temp has been
    adopted the A handle maps ciphertext. Result: PPT save fails with
    0x80004005 while Writer/Spreadsheet (which do not map the temp) work.

    This file implements the "scratch outside the box" answer:

      * a trusted process's NEW in-box file (target does not exist) is
        redirected to C:\ProgramData\EncVault\scratch\<hash>-<leaf> via
        IoReplaceFileObjectName + STATUS_REPARSE. The file is outside every
        policy root, so it is an ordinary plaintext file: writes, deletes and
        writable memory mappings all work without touching the encryption
        path;
      * a later open of the original (in-box) temp path, which never exists in
        the box, is redirected to the same deterministic scratch path;
      * the commit is a rename of the scratch file over an existing managed
        box file with the WRITE bit: EncScratchCommitPrepare converts the
        scratch in place to EDLP (EncConvertFileByPathEx with RequireInBox =
        FALSE), then lets the file system perform the rename. The rename
        post-op sees an already-encrypted file and skips the move-in
        conversion; the lifecycle sync re-keys the target's permission mask.

    The scratch root is still opt-in in this slice: if
    C:\ProgramData\EncVault\scratch does not exist, the legacy in-box
    draft/adoption behavior is unchanged. The target design makes it required
    and denies the create; that switch must land together with the checkout
    redirect, otherwise the legacy acceptance (which removes the scratch root
    to exercise the draft path) breaks. The VM test wrapper creates the
    directory; the product installer must provision it (with an ACL for the
    local user). Each logon session gets a distinct name prefix so two sessions
    cannot reuse each other's temp file.

    Residual risk (deliberate, option 2): the temp is plaintext outside the
    box while the save runs. A crash can leave it there until the janitor
    removes it; local processes of the same user can read it if they find the
    path. The box itself never holds the plaintext.

Environment:

    Kernel mode (file system minifilter); PASSIVE_LEVEL for every path/open.

--*/

#include "Driver.h"
#include "CallbacksPrivate.h"
#include "Checkout.h"
#include "EncFileOps.h"
#include "FilePermissions.h"
#include "Policy.h"
#include "Service.h"
#include "View.h"

#define ENC_SCRATCH_TAG 'hcrS'

//
// The deterministic name is SHA-256(upcased original path), first 16 bytes as
// 32 hex chars, then '-' and the original leaf.
//
static const WCHAR g_EncScratchMarker[] = L"\\ProgramData\\EncVault\\scratch\\";
static const WCHAR g_EncScratchWorkMarker[] = L"\\ProgramData\\EncVault\\work\\sessions\\";


static
VOID
EncScratchFreePath(
    _Inout_ PUNICODE_STRING Path
    )
{
    if (Path->Buffer != NULL) {
        ExFreePoolWithTag(Path->Buffer, ENC_SCRATCH_TAG);
    }

    RtlZeroMemory(Path, sizeof(*Path));
}


static
BOOLEAN
EncScratchVolumePrefix(
    _In_ PCUNICODE_STRING Root,
    _Out_ PUNICODE_STRING Volume
    )
{
    static const WCHAR devicePrefix[] = L"\\Device\\";
    USHORT chars = (USHORT)(Root->Length / sizeof(WCHAR));
    USHORT index;

    RtlZeroMemory(Volume, sizeof(*Volume));

    if (chars < 9) {
        return FALSE;
    }

    for (index = 0; index < 8; index++) {
        if (Root->Buffer[index] != devicePrefix[index]) {
            return FALSE;
        }
    }

    for (index = 8; index < chars; index++) {
        if (Root->Buffer[index] == L'\\') {
            break;
        }
    }

    if (index >= chars) {
        return FALSE;
    }

    Volume->Buffer = Root->Buffer;
    Volume->Length = (USHORT)(index * sizeof(WCHAR));
    Volume->MaximumLength = Volume->Length;
    return TRUE;
}


static
NTSTATUS
EncScratchBuildRoot(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING Original,
    _Out_ PUNICODE_STRING Root,
    _Out_ PBOOLEAN Available
    )
{
    UNICODE_STRING policyRoot;
    UNICODE_STRING volume;
    UNICODE_STRING suffix;
    USHORT totalChars;
    PWCH buffer;
    ULONG attributes = 0;
    NTSTATUS status;

    RtlZeroMemory(Root, sizeof(*Root));
    *Available = FALSE;

    if (!EncPolicyFindRoot(Original, &policyRoot, NULL)) {
        return STATUS_NOT_FOUND;
    }

    if (!EncScratchVolumePrefix(&policyRoot, &volume)) {
        return STATUS_NOT_SUPPORTED;
    }

    RtlInitUnicodeString(&suffix, L"\\ProgramData\\EncVault\\scratch");

    totalChars = (USHORT)((volume.Length + suffix.Length) / sizeof(WCHAR));
    buffer = ExAllocatePool2(POOL_FLAG_NON_PAGED,
                                   (SIZE_T)(totalChars + 1) * sizeof(WCHAR),
                                   ENC_SCRATCH_TAG);

    if (buffer == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    RtlCopyMemory(buffer, volume.Buffer, volume.Length);
    RtlCopyMemory((PUCHAR)buffer + volume.Length, suffix.Buffer, suffix.Length);
    buffer[totalChars] = L'\0';

    Root->Buffer = buffer;
    Root->Length = (USHORT)(totalChars * sizeof(WCHAR));
    Root->MaximumLength = (USHORT)((totalChars + 1) * sizeof(WCHAR));

    //
    // The root is a directory; EncFileQueryBasicAttributesEx retries with
    // FILE_DIRECTORY_FILE for a directory when FILE_OPEN_REPARSE_POINT is set.
    //
    status = EncFileQueryBasicAttributesEx(Instance,
                                           Root,
                                           FILE_OPEN_REPARSE_POINT,
                                           &attributes);

    if (NT_SUCCESS(status) && (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        *Available = TRUE;
        return STATUS_SUCCESS;
    }

    EncScratchFreePath(Root);

    if (NT_SUCCESS(status)) {
        return STATUS_NOT_A_DIRECTORY;
    }

    return status;
}


static
NTSTATUS
EncScratchBuildWorkRoot(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING Original,
    _In_ PCWSTR Session,
    _Out_ PUNICODE_STRING Root,
    _Out_ PBOOLEAN Available
    )
/*++

Routine Description:

    Builds <volume>\ProgramData\EncVault\work\sessions\<session 16 hex>\
    checkout and reports whether it exists as a directory. This is the phase-1
    work namespace: a session-level checkout directory, outside every policy
    root. The legacy \ProgramData\EncVault\scratch root remains the fallback
    until the installer provisions work for every session.

--*/
{
    UNICODE_STRING policyRoot;
    UNICODE_STRING volume;
    UNICODE_STRING prefix;
    UNICODE_STRING suffix;
    USHORT totalChars;
    PWCH buffer;
    ULONG attributes = 0;
    NTSTATUS status;

    RtlZeroMemory(Root, sizeof(*Root));
    *Available = FALSE;

    if (Session == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    if (!EncPolicyFindRoot(Original, &policyRoot, NULL)) {
        return STATUS_NOT_FOUND;
    }

    if (!EncScratchVolumePrefix(&policyRoot, &volume)) {
        return STATUS_NOT_SUPPORTED;
    }

    RtlInitUnicodeString(&prefix, L"\\ProgramData\\EncVault\\work\\sessions\\");
    RtlInitUnicodeString(&suffix, L"\\checkout");

    totalChars = (USHORT)((volume.Length + prefix.Length + suffix.Length) /
                          sizeof(WCHAR) + 16);

    buffer = ExAllocatePool2(POOL_FLAG_NON_PAGED,
                             (SIZE_T)(totalChars + 1) * sizeof(WCHAR),
                             ENC_SCRATCH_TAG);

    if (buffer == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    RtlCopyMemory(buffer, volume.Buffer, volume.Length);
    RtlCopyMemory((PUCHAR)buffer + volume.Length, prefix.Buffer, prefix.Length);
    RtlCopyMemory((PUCHAR)buffer + volume.Length + prefix.Length,
                  Session,
                  16 * sizeof(WCHAR));
    RtlCopyMemory((PUCHAR)buffer + volume.Length + prefix.Length + 16 * sizeof(WCHAR),
                  suffix.Buffer,
                  suffix.Length);
    buffer[totalChars] = L'\0';

    Root->Buffer = buffer;
    Root->Length = (USHORT)(totalChars * sizeof(WCHAR));
    Root->MaximumLength = (USHORT)((totalChars + 1) * sizeof(WCHAR));

    status = EncFileQueryBasicAttributesEx(Instance,
                                           Root,
                                           FILE_OPEN_REPARSE_POINT,
                                           &attributes);

    if (NT_SUCCESS(status) && (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        *Available = TRUE;
        return STATUS_SUCCESS;
    }

    EncScratchFreePath(Root);

    if (NT_SUCCESS(status)) {
        return STATUS_NOT_A_DIRECTORY;
    }

    return status;
}


static
BOOLEAN
EncScratchSessionId(
    _Out_writes_(17) PWCHAR Buffer
    )
/*++

Routine Description:

    Formats the caller's logon session id as 16 lower-case hex characters.
    The scratch name is prefixed with it so two logon sessions (same user or
    different users) never share a temp file for the same box path.

--*/
{
    PACCESS_TOKEN token;
    LUID authenticationId;
    static const WCHAR hexDigits[] = L"0123456789abcdef";
    ULONG low;
    ULONG high;
    ULONG index;

    RtlZeroMemory(Buffer, 17 * sizeof(WCHAR));
    RtlZeroMemory(&authenticationId, sizeof(authenticationId));

    token = PsReferencePrimaryToken(PsGetCurrentProcess());

    if (token == NULL) {
        return FALSE;
    }

    if (!NT_SUCCESS(SeQueryAuthenticationIdToken(token, &authenticationId))) {
        PsDereferencePrimaryToken(token);
        return FALSE;
    }

    PsDereferencePrimaryToken(token);

    low = (ULONG)authenticationId.LowPart;
    high = (ULONG)authenticationId.HighPart;

    for (index = 0; index < 8; index++) {
        Buffer[index] = hexDigits[(low >> ((7 - index) * 4)) & 0xF];
        Buffer[8 + index] = hexDigits[(high >> ((7 - index) * 4)) & 0xF];
    }

    Buffer[16] = L'\0';
    return TRUE;
}


static
NTSTATUS
EncScratchPathForOriginal(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING Original,
    _Out_ PUNICODE_STRING Scratch
    )
{
    UNICODE_STRING root;
    BOOLEAN available = FALSE;
    BOOLEAN usingWork = FALSE;
    UCHAR digest[32];
    WCHAR hex[33];
    WCHAR session[17];
    static const WCHAR hexDigits[] = L"0123456789abcdef";
    USHORT chars;
    USHORT index;
    USHORT leafStart;
    USHORT leafChars;
    USHORT totalChars;
    USHORT offset;
    PWCH buffer;
    NTSTATUS status;

    RtlZeroMemory(Scratch, sizeof(*Scratch));

    //
    // Phase 1a: prefer the session-level work checkout when the installer (or
    // the probe) provisioned it. The legacy scratch root stays the fallback so
    // the current acceptance, which deliberately removes it to exercise the
    // in-box draft path, keeps its meaning.
    //
    (VOID)EncScratchSessionId(session);

    status = EncScratchBuildWorkRoot(Instance, Original, session, &root, &available);

    if (available) {
        usingWork = TRUE;
    } else {
        if (status != STATUS_OBJECT_NAME_NOT_FOUND &&
            status != STATUS_OBJECT_PATH_NOT_FOUND) {
            return status;
        }

        status = EncScratchBuildRoot(Instance, Original, &root, &available);

        if (!available) {
            return NT_SUCCESS(status) ? STATUS_NOT_FOUND : status;
        }
    }

    status = EncFileHashUpcasedPath(Original, digest);

    if (!NT_SUCCESS(status)) {
        EncScratchFreePath(&root);
        return status;
    }

    for (index = 0; index < 16; index++) {
        hex[index * 2] = hexDigits[(digest[index] >> 4) & 0xF];
        hex[index * 2 + 1] = hexDigits[digest[index] & 0xF];
    }
    hex[32] = L'\0';

    chars = (USHORT)(Original->Length / sizeof(WCHAR));
    leafStart = chars;
    leafChars = 0;

    for (index = chars; index > 0; index--) {
        if (Original->Buffer[index - 1] == L'\\') {
            leafStart = index;
            leafChars = (USHORT)(chars - index);
            break;
        }
    }

    if (leafChars > 96) {
        leafChars = 96;
    }

    totalChars = (USHORT)((root.Length / sizeof(WCHAR)) +
                          1 + (usingWork ? 0 : 17) + 32 + 1 + leafChars);

    buffer = ExAllocatePool2(POOL_FLAG_NON_PAGED,
                                   (SIZE_T)(totalChars + 1) * sizeof(WCHAR),
                                   ENC_SCRATCH_TAG);

    if (buffer == NULL) {
        EncScratchFreePath(&root);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    RtlCopyMemory(buffer, root.Buffer, root.Length);
    offset = (USHORT)(root.Length / sizeof(WCHAR));
    buffer[offset++] = L'\\';

    if (!usingWork) {
        RtlCopyMemory(&buffer[offset], session, 16 * sizeof(WCHAR));
        offset = (USHORT)(offset + 16);
        buffer[offset++] = L'-';
    }

    RtlCopyMemory(&buffer[offset], hex, 32 * sizeof(WCHAR));
    offset = (USHORT)(offset + 32);
    buffer[offset++] = L'-';

    if (leafChars != 0) {
        RtlCopyMemory(&buffer[offset],
                      &Original->Buffer[leafStart],
                      leafChars * sizeof(WCHAR));
        offset = (USHORT)(offset + leafChars);
    }

    buffer[offset] = L'\0';
    Scratch->Buffer = buffer;
    Scratch->Length = (USHORT)(offset * sizeof(WCHAR));
    Scratch->MaximumLength = (USHORT)((offset + 1) * sizeof(WCHAR));

    EncScratchFreePath(&root);

    if (EncPolicyPathIsInBox(Scratch)) {
        EncScratchFreePath(Scratch);
        return STATUS_INVALID_DEVICE_STATE;
    }

    return STATUS_SUCCESS;
}


static
BOOLEAN
EncScratchContainsMarker(
    _In_ PCUNICODE_STRING Path,
    _In_ PCWSTR Marker,
    _In_ USHORT MarkerChars
    )
{
    USHORT chars = (USHORT)(Path->Length / sizeof(WCHAR));
    USHORT index;
    USHORT markerIndex;

    if (chars < MarkerChars) {
        return FALSE;
    }

    for (index = 0; index + MarkerChars <= chars; index++) {

        for (markerIndex = 0; markerIndex < MarkerChars; markerIndex++) {

            if (RtlUpcaseUnicodeChar(Path->Buffer[index + markerIndex]) !=
                RtlUpcaseUnicodeChar(Marker[markerIndex])) {
                break;
            }
        }

        if (markerIndex == MarkerChars) {
            return TRUE;
        }
    }

    return FALSE;
}


BOOLEAN
EncScratchIsPath(
    _In_ PCUNICODE_STRING Path
    )
{
    if (Path == NULL || Path->Buffer == NULL || Path->Length == 0) {
        return FALSE;
    }

    return EncScratchContainsMarker(
               Path,
               g_EncScratchMarker,
               (USHORT)((sizeof(g_EncScratchMarker) / sizeof(WCHAR)) - 1)) ||
           EncScratchContainsMarker(
               Path,
               g_EncScratchWorkMarker,
               (USHORT)((sizeof(g_EncScratchWorkMarker) / sizeof(WCHAR)) - 1));
}


NTSTATUS
EncScratchRedirectCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PFLT_FILE_NAME_INFORMATION NameInfo,
    _In_ ULONG Disposition
    )
/*++

Routine Description:

    Redirect a trusted new in-box file to the scratch area. Called after the
    permission check and before the B21/A4 gates; returns STATUS_REPARSE when
    the create was redirected, STATUS_SUCCESS (or an error) to let the normal
    create path run.

    The target must not exist in the box: a managed document open/replace is
    not a save temp. The scratch path is deterministic, so a later open of the
    original temp path finds the same file.

--*/
{
    NTSTATUS status;
    ULONG attributes = 0;
    UNICODE_STRING scratch;
    BOOLEAN scratchExists = FALSE;
    BOOLEAN canCreate;

    if (FlagOn(Data->Iopb->Parameters.Create.Options, FILE_DIRECTORY_FILE)) {
        return STATUS_SUCCESS;
    }

    //
    // An alternate data stream is not a new file: querying the stream name
    // returns NAME_NOT_FOUND when the stream does not exist yet, which would
    // misclassify it as a save temp and redirect it to scratch (bypassing the
    // A4 ADS refusal and the B21 guard). Let the A4/WPS gate own streams.
    //
    if (BooleanFlagOn(NameInfo->NamesParsed, FLTFL_FILE_NAME_PARSED_STREAM) &&
        NameInfo->Stream.Length != 0) {
        return STATUS_SUCCESS;
    }

    TraceLoggingWrite(g_hEncVaultTraceProvider,
        "EncScratchProbe",
        TraceLoggingLevel(TRACE_LEVEL_INFORMATION),
        TraceLoggingCountedWideString(NameInfo->Name.Buffer,
            NameInfo->Name.Length / sizeof(WCHAR), "Name"),
        TraceLoggingUInt32(Disposition, "Disposition"),
        TraceLoggingUInt32(Data->Iopb->Parameters.Create.SecurityContext != NULL
            ? Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess : 0,
            "Access"));

    status = EncFileQueryBasicAttributes(FltObjects->Instance,
                                         &NameInfo->Name,
                                         &attributes);

    if (NT_SUCCESS(status)) {
        return STATUS_SUCCESS;
    }

    //
    // Explorer/PowerShell enumerate a directory without FILE_DIRECTORY_FILE.
    // The attribute probe above uses FILE_NON_DIRECTORY_FILE, so a directory
    // arrives here as STATUS_FILE_IS_A_DIRECTORY. It is not a new file and must
    // keep its ordinary pass-through; only a real missing target or a probe
    // failure is fail-closed.
    //
    if (status == STATUS_FILE_IS_A_DIRECTORY) {
        return STATUS_SUCCESS;
    }

    if (status != STATUS_OBJECT_NAME_NOT_FOUND &&
        status != STATUS_OBJECT_PATH_NOT_FOUND) {
        return status;
    }

    status = EncScratchPathForOriginal(FltObjects->Instance,
                                       &NameInfo->Name,
                                       &scratch);

    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = EncFileQueryBasicAttributes(FltObjects->Instance,
                                         &scratch,
                                         &attributes);

    if (NT_SUCCESS(status)) {
        scratchExists = TRUE;
    } else if (status != STATUS_OBJECT_NAME_NOT_FOUND &&
               status != STATUS_OBJECT_PATH_NOT_FOUND) {
        EncScratchFreePath(&scratch);
        return status;
    }

    canCreate = (Disposition == FILE_SUPERSEDE ||
                 Disposition == FILE_CREATE ||
                 Disposition == FILE_OPEN_IF ||
                 Disposition == FILE_OVERWRITE_IF);

    //
    // A read-only open of a path that never existed is not a save temp. But a
    // create-capable disposition is a new in-box file even when the caller
    // writes zero bytes or only metadata: redirect it as well. The previous
    // content-write requirement let a trusted process leave a 0-byte box
    // entry (and bypassed the no-new-in-box-file invariant).
    //
    if (!scratchExists && !canCreate) {
        EncScratchFreePath(&scratch);
        return STATUS_SUCCESS;
    }

    //
    // Phase 2a: the first write open owns the checkout temp. A second process
    // may still open it read-only; its write open is refused below. A same-
    // process helper is allowed (the lease is per process instance).
    //
    if (EncCreateWantsContentWrite(Data)) {
        status = EncCheckoutLeaseAcquire(&scratch);

        if (!NT_SUCCESS(status)) {
            EncScratchFreePath(&scratch);
            return status;
        }
    }

    status = IoReplaceFileObjectName(FltObjects->FileObject,
                                     scratch.Buffer,
                                     scratch.Length);

    if (NT_SUCCESS(status)) {
        ENC_DBG("scratch: redirect %wZ -> %wZ exists=%u\n",
                &NameInfo->Name,
                &scratch,
                (ULONG)scratchExists);
    } else {
        ENC_TRACE_ERROR("scratch:replace", status);
        EncCheckoutLeaseRelease(&scratch);
    }

    TraceLoggingWrite(g_hEncVaultTraceProvider,
        "EncScratchRedirect",
        TraceLoggingLevel(TRACE_LEVEL_INFORMATION),
        TraceLoggingCountedWideString(NameInfo->Name.Buffer,
            NameInfo->Name.Length / sizeof(WCHAR), "Name"),
        TraceLoggingCountedWideString(scratch.Buffer,
            scratch.Length / sizeof(WCHAR), "Scratch"),
        TraceLoggingUInt32((ULONG)scratchExists, "Exists"),
        TraceLoggingUInt32(Disposition, "Disposition"),
        TraceLoggingInt32(status, "Status"));

    EncScratchFreePath(&scratch);
    return NT_SUCCESS(status) ? STATUS_REPARSE : status;
}


ENC_SCRATCH_DECISION
EncScratchCommitPrepare(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects
    )
/*++

Routine Description:

    Called from the rename pre-op for every user-mode rename. Returns
    EncScratchNotHandled for a non-scratch source; for a scratch source it
    either converts the scratch to EDLP and allows the rename over an existing
    managed target (EncScratchHandledAllow) or completes the request with
    ACCESS_DENIED (EncScratchHandledDeny).

    Conversion happens BEFORE the rename, so a failure cannot leave plaintext
    at the destination. The file system then moves the already-encrypted file;
    the post-op's move-in conversion probes it and skips.

--*/
{
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    PFLT_FILE_NAME_INFORMATION destInfo = NULL;
    ULONG attributes = 0;
    ULONG mask = 0;
    ULONGLONG fileId = 0;
    NTSTATUS status;
    ENC_SCRATCH_DECISION decision = EncScratchNotHandled;

    if (KeGetCurrentIrql() != PASSIVE_LEVEL || !EncPolicyIsActive()) {
        return EncScratchNotHandled;
    }

    if (!NT_SUCCESS(FltGetFileNameInformation(
                        Data,
                        FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
                        &nameInfo)) ||
        nameInfo == NULL) {
        return EncScratchNotHandled;
    }

    if (!EncScratchIsPath(&nameInfo->Name)) {
        goto Exit;
    }

    decision = EncScratchHandledDeny;

    if (!EncPolicyIsCallerTrusted()) {
        goto Exit;
    }

    if (!NT_SUCCESS(EncGetRenameDestinationInfo(Data, FltObjects, &destInfo)) ||
        destInfo == NULL) {
        goto Exit;
    }

    if (!EncPolicyPathIsInBox(&destInfo->Name)) {
        goto Exit;
    }

    if (!NT_SUCCESS(EncFileQueryBasicAttributes(FltObjects->Instance,
                                                &destInfo->Name,
                                                &attributes)) ||
        !EncFilePermissionQueryPath(&destInfo->Name, &mask) ||
        (mask & ENC_PERM_WRITE) == 0) {
        goto Exit;
    }

    status = EncConvertFileByPathEx(FltObjects->Instance,
                                    &nameInfo->Name,
                                    FALSE,
                                    FALSE);

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("scratch:commit-convert", status);
        goto Exit;
    }

    //
    // Store the destination's mask against the scratch FileId and the
    // SCRATCH path. The rename post-op calls
    // EncFilePermissionRefreshPathForFileObject, which moves the entry to the
    // destination path after a successful rename (with a path fallback for
    // DELETE-only rename handles). On a failed rename the old destination's
    // entry is untouched and the scratch keeps a harmless mask entry.
    //
    status = EncViewQueryFileIdByPath(FltObjects->Instance,
                                      &nameInfo->Name,
                                      &fileId);

    if (!NT_SUCCESS(status) || fileId == 0) {
        ENC_TRACE_ERROR("scratch:commit-id", status);
        goto Exit;
    }

    status = EncFilePermissionSetByFileId(fileId, &nameInfo->Name, mask);

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("scratch:commit-mask", status);
        goto Exit;
    }

    EncCheckoutLeaseRelease(&nameInfo->Name);
    decision = EncScratchHandledAllow;

    ENC_DBG("scratch: commit %wZ -> %wZ (mask 0x%X)\n",
            &nameInfo->Name,
            &destInfo->Name,
            mask);

Exit:
    if (decision == EncScratchHandledDeny) {
        ENC_TRACE_WARNING("set-info:scratch-commit-denied", STATUS_ACCESS_DENIED);
        EncServiceRecordEvent(ENC_EVENT_SETINFO_DENIED,
                              STATUS_ACCESS_DENIED,
                              destInfo != NULL ? &destInfo->Name
                                               : &nameInfo->Name);
        EncCompleteRequest(Data, STATUS_ACCESS_DENIED, 0);
    }

    if (destInfo != NULL) {
        ENC_RELEASE_NAME_INFO(destInfo);
    }

    if (nameInfo != NULL) {
        ENC_RELEASE_NAME_INFO(nameInfo);
    }

    return decision;
}