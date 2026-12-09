/*++

Module Name:

    FilePermissions.c

Abstract:

    Fixed-size FileId -> permission-mask table plus the three enforcement
    helpers used by the read/write/set-information pre-operations.

    The table is intentionally small and allocation-free in the hot path: a
    lookup is a spin-locked linear scan (bounded by ENC_FILE_PERMISSION_SLOTS
    and only touched when a mask was set). Setting a mask opens the target file
    once (PASSIVE) to resolve its NTFS file id.

Environment:

    Kernel mode (file system minifilter)

--*/

#include "Driver.h"
#include "CallbacksPrivate.h"
#include "EncFileOps.h"
#include "FilePermissions.h"
#include "Service.h"
#include "View.h"

//
// Bounded: the first slice is a test/demo surface; ingest will register the
// delivered files and can grow this. A full table fails the SET (fail-closed
// for the server's intent) rather than silently dropping a mask.
//
#define ENC_FILE_PERMISSION_SLOTS 128u

//
// 260 WCHARs keeps the path bounded and allocation-free; a longer path is
// refused by SET (fail-closed for the server's intent) rather than silently
// dropping the create-gate key.
//
#define ENC_FILE_PERMISSION_PATH_CHARS 260u

typedef struct _ENC_FILE_PERMISSION_ENTRY {
    ULONGLONG FileId;
    ULONG Mask;
    USHORT PathChars;
    WCHAR Path[ENC_FILE_PERMISSION_PATH_CHARS];
    BOOLEAN Used;
} ENC_FILE_PERMISSION_ENTRY;

static ENC_FILE_PERMISSION_ENTRY g_EncFilePermissions[ENC_FILE_PERMISSION_SLOTS];
static ERESOURCE g_EncFilePermissionLock;
static BOOLEAN g_EncFilePermissionLockReady = FALSE;
static BOOLEAN g_EncFilePermissionReady = FALSE;

//
// A caller's UNICODE_STRING (FltGetFileNameInformation's name buffer, an IRP
// path, a control reply path, ...) and RtlEqualUnicodeString itself can be
// paged. The previous KSPIN_LOCK raised IRQL to DISPATCH_LEVEL and faulted
// with 0xA when either page was not resident. The table is therefore guarded
// by an ERESOURCE (PASSIVE); the caller path is still snapshotted to a stack
// buffer before the lock so the locked region only touches nonpaged memory.
//
static
BOOLEAN
EncFilePermissionSnapshotPath(
    _In_opt_ PCUNICODE_STRING Path,
    _Out_writes_(ENC_FILE_PERMISSION_PATH_CHARS) PWCHAR Buffer,
    _Out_ PUNICODE_STRING Snapshot
    )
{
    USHORT chars;

    if (Path == NULL ||
        Path->Buffer == NULL ||
        Path->Length == 0 ||
        (Path->Length % sizeof(WCHAR)) != 0 ||
        Path->Length > (ENC_FILE_PERMISSION_PATH_CHARS - 1) * sizeof(WCHAR)) {
        return FALSE;
    }

    chars = (USHORT)(Path->Length / sizeof(WCHAR));
    RtlCopyMemory(Buffer, Path->Buffer, Path->Length);
    Buffer[chars] = L'\0';

    Snapshot->Buffer = Buffer;
    Snapshot->Length = Path->Length;
    Snapshot->MaximumLength = (USHORT)(Path->Length + sizeof(WCHAR));
    return TRUE;
}

//
// Draft table (Doc/06 §4.3): file ids created through the create gate in
// this driver session. Small and fixed; an entry is dropped on commit/delete
// and the whole table is reset on load. When full, the oldest slot is reused
// (a forgotten draft then behaves like a pre-existing file; the sweep/janitor
// is the real cleanup, so this stays bounded and allocation-free).
//
#define ENC_DRAFT_SLOTS 512u

typedef struct _ENC_DRAFT_ENTRY {
    ULONGLONG FileId;
    BOOLEAN Used;
} ENC_DRAFT_ENTRY;

static ENC_DRAFT_ENTRY g_EncDrafts[ENC_DRAFT_SLOTS];
static KSPIN_LOCK g_EncDraftLock;
static BOOLEAN g_EncDraftReady = FALSE;
static ULONG g_EncDraftVictim = 0;

VOID
EncFilePermissionInitialize(
    VOID
    )
{
    RtlZeroMemory(g_EncFilePermissions, sizeof(g_EncFilePermissions));
    g_EncFilePermissionReady = FALSE;

    if (NT_SUCCESS(ExInitializeResourceLite(&g_EncFilePermissionLock))) {
        g_EncFilePermissionLockReady = TRUE;
        g_EncFilePermissionReady = TRUE;
    } else {
        ENC_DBG("perm: resource init failed\n");
    }

    KeInitializeSpinLock(&g_EncDraftLock);
    RtlZeroMemory(g_EncDrafts, sizeof(g_EncDrafts));
    g_EncDraftVictim = 0;
    g_EncDraftReady = TRUE;
}

VOID
EncFilePermissionUninitialize(
    VOID
    )
{
    g_EncFilePermissionReady = FALSE;

    if (g_EncFilePermissionLockReady) {
        ExDeleteResourceLite(&g_EncFilePermissionLock);
        g_EncFilePermissionLockReady = FALSE;
    }

    RtlZeroMemory(g_EncFilePermissions, sizeof(g_EncFilePermissions));

    g_EncDraftReady = FALSE;
    RtlZeroMemory(g_EncDrafts, sizeof(g_EncDrafts));
}

VOID
EncDraftMark(
    _In_ ULONGLONG FileId
    )
{
    KIRQL oldIrql;
    ULONG index;
    ULONG freeSlot = ENC_DRAFT_SLOTS;

    if (FileId == 0 || !g_EncDraftReady) {
        return;
    }

    KeAcquireSpinLock(&g_EncDraftLock, &oldIrql);

    for (index = 0; index < ENC_DRAFT_SLOTS; index++) {

        if (g_EncDrafts[index].Used &&
            g_EncDrafts[index].FileId == FileId) {

            KeReleaseSpinLock(&g_EncDraftLock, oldIrql);
            return;
        }

        if (!g_EncDrafts[index].Used && freeSlot == ENC_DRAFT_SLOTS) {
            freeSlot = index;
        }
    }

    if (freeSlot == ENC_DRAFT_SLOTS) {
        //
        // Bounded table: reuse a slot round-robin. The forgotten id then
        // behaves like a pre-existing file; the box sweep is the backstop.
        //
        freeSlot = g_EncDraftVictim % ENC_DRAFT_SLOTS;
        g_EncDraftVictim = (g_EncDraftVictim + 1) % ENC_DRAFT_SLOTS;
    }

    g_EncDrafts[freeSlot].FileId = FileId;
    g_EncDrafts[freeSlot].Used = TRUE;

    KeReleaseSpinLock(&g_EncDraftLock, oldIrql);
}

VOID
EncDraftClear(
    _In_ ULONGLONG FileId
    )
{
    KIRQL oldIrql;
    ULONG index;

    if (FileId == 0 || !g_EncDraftReady) {
        return;
    }

    KeAcquireSpinLock(&g_EncDraftLock, &oldIrql);

    for (index = 0; index < ENC_DRAFT_SLOTS; index++) {

        if (g_EncDrafts[index].Used &&
            g_EncDrafts[index].FileId == FileId) {

            RtlZeroMemory(&g_EncDrafts[index], sizeof(g_EncDrafts[index]));
            break;
        }
    }

    KeReleaseSpinLock(&g_EncDraftLock, oldIrql);
}

BOOLEAN
EncDraftIsDraft(
    _In_ ULONGLONG FileId
    )
{
    KIRQL oldIrql;
    ULONG index;
    BOOLEAN found = FALSE;

    if (FileId == 0 || !g_EncDraftReady) {
        return FALSE;
    }

    KeAcquireSpinLock(&g_EncDraftLock, &oldIrql);

    for (index = 0; index < ENC_DRAFT_SLOTS; index++) {

        if (g_EncDrafts[index].Used &&
            g_EncDrafts[index].FileId == FileId) {

            found = TRUE;
            break;
        }
    }

    KeReleaseSpinLock(&g_EncDraftLock, oldIrql);

    return found;
}

static
NTSTATUS
EncFilePermissionStore(
    _In_ ULONGLONG FileId,
    _In_ PCUNICODE_STRING NtPath,
    _In_ ULONG Mask
    )
{
    ULONG index;
    ULONG freeIndex = ENC_FILE_PERMISSION_SLOTS;
    WCHAR pathBuffer[ENC_FILE_PERMISSION_PATH_CHARS];
    UNICODE_STRING path;

    if (NtPath == NULL ||
        NtPath->Buffer == NULL ||
        NtPath->Length == 0 ||
        NtPath->Length > sizeof(g_EncFilePermissions[0].Path) - sizeof(WCHAR)) {
        return STATUS_INVALID_PARAMETER;
    }

    if (!g_EncFilePermissionReady) {
        return STATUS_DEVICE_NOT_READY;
    }

    if (!EncFilePermissionSnapshotPath(NtPath, pathBuffer, &path)) {
        return STATUS_INVALID_PARAMETER;
    }

    ExAcquireResourceExclusiveLite(&g_EncFilePermissionLock, TRUE);

    if (!g_EncFilePermissionReady) {
        ExReleaseResourceLite(&g_EncFilePermissionLock);
        return STATUS_DEVICE_NOT_READY;
    }

    for (index = 0; index < ENC_FILE_PERMISSION_SLOTS; index++) {

        if (g_EncFilePermissions[index].Used &&
            g_EncFilePermissions[index].FileId == FileId) {
            g_EncFilePermissions[index].Mask = Mask;
            g_EncFilePermissions[index].PathChars =
                (USHORT)(path.Length / sizeof(WCHAR));
            RtlCopyMemory(g_EncFilePermissions[index].Path,
                          path.Buffer,
                          path.Length);
            ExReleaseResourceLite(&g_EncFilePermissionLock);
            return STATUS_SUCCESS;
        }

        //
        // Same path, different file id: a stale entry (the file was deleted
        // and the id reused, or a rename-replace left it behind). The path
        // belongs to this file now; drop the old entry so the path-only
        // create gate cannot apply the wrong mask.
        //
        if (g_EncFilePermissions[index].Used &&
            g_EncFilePermissions[index].FileId != FileId &&
            g_EncFilePermissions[index].PathChars != 0) {

            UNICODE_STRING entryPath;

            entryPath.Buffer = g_EncFilePermissions[index].Path;
            entryPath.Length =
                (USHORT)(g_EncFilePermissions[index].PathChars * sizeof(WCHAR));
            entryPath.MaximumLength = entryPath.Length;

            if (RtlEqualUnicodeString(&entryPath, &path, TRUE)) {
                RtlZeroMemory(&g_EncFilePermissions[index],
                              sizeof(g_EncFilePermissions[index]));
            }
        }

        if (!g_EncFilePermissions[index].Used &&
            freeIndex == ENC_FILE_PERMISSION_SLOTS) {
            freeIndex = index;
        }
    }

    if (freeIndex == ENC_FILE_PERMISSION_SLOTS) {
        ExReleaseResourceLite(&g_EncFilePermissionLock);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    g_EncFilePermissions[freeIndex].FileId = FileId;
    g_EncFilePermissions[freeIndex].Mask = Mask;
    g_EncFilePermissions[freeIndex].PathChars =
        (USHORT)(path.Length / sizeof(WCHAR));
    RtlCopyMemory(g_EncFilePermissions[freeIndex].Path,
                  path.Buffer,
                  path.Length);
    g_EncFilePermissions[freeIndex].Used = TRUE;

    ExReleaseResourceLite(&g_EncFilePermissionLock);

    ENC_DBG("perm: fileid 0x%llX mask 0x%X\n", FileId, Mask);
    return STATUS_SUCCESS;
}

NTSTATUS
EncFilePermissionSetByPath(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING NtPath,
    _In_ ULONG Mask
    )
{
    HANDLE handle = NULL;
    PFILE_OBJECT fileObject = NULL;
    ULONGLONG fileId = 0;
    NTSTATUS status;

    status = EncFileOpenPath(Instance,
                             NtPath,
                             FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                             FILE_OPEN,
                             FILE_NON_DIRECTORY_FILE,
                             IO_IGNORE_SHARE_ACCESS_CHECK,
                             FILE_ATTRIBUTE_NORMAL,
                             &handle,
                             &fileObject);

    if (status == STATUS_FILE_IS_A_DIRECTORY) {
        //
        // Server-delivered directories get the same permission entry shape
        // as files; open the directory itself so its FileId can be stored.
        //
        status = EncFileOpenPath(Instance,
                                 NtPath,
                                 FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                                 FILE_OPEN,
                                 FILE_DIRECTORY_FILE,
                                 IO_IGNORE_SHARE_ACCESS_CHECK,
                                 FILE_ATTRIBUTE_NORMAL,
                                 &handle,
                                 &fileObject);
    }

    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = EncFileQueryFileId(Instance, fileObject, &fileId);
    EncFileCloseHandle(&fileObject, &handle);

    if (!NT_SUCCESS(status)) {
        return status;
    }

    return EncFilePermissionStore(fileId, NtPath, Mask);
}

NTSTATUS
EncFilePermissionSetByFileId(
    _In_ ULONGLONG FileId,
    _In_ PCUNICODE_STRING NtPath,
    _In_ ULONG Mask
    )
{
    return EncFilePermissionStore(FileId, NtPath, Mask);
}

static
VOID
EncFilePermissionRecordDenied(
    _Inout_ PFLT_CALLBACK_DATA Data
    )
{
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;

    if (NT_SUCCESS(FltGetFileNameInformation(
                       Data,
                       FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
                       &nameInfo)) &&
        nameInfo != NULL) {

        EncServiceRecordEvent(ENC_EVENT_PERMISSION_DENIED,
                              STATUS_ACCESS_DENIED,
                              &nameInfo->Name);
        FltReleaseFileNameInformation(nameInfo);
    } else {
        EncServiceRecordEvent(ENC_EVENT_PERMISSION_DENIED,
                              STATUS_ACCESS_DENIED,
                              NULL);
    }
}

BOOLEAN
EncFilePermissionQuery(
    _In_ ULONGLONG FileId,
    _In_opt_ PCUNICODE_STRING NtPath,
    _Out_ PULONG Mask
    )
{
    ULONG index;
    BOOLEAN found = FALSE;
    BOOLEAN pathGiven = (NtPath != NULL &&
                         NtPath->Buffer != NULL &&
                         NtPath->Length != 0);
    WCHAR pathBuffer[ENC_FILE_PERMISSION_PATH_CHARS];
    UNICODE_STRING path;

    *Mask = 0;

    if (FileId == 0 || !g_EncFilePermissionReady) {
        return FALSE;
    }

    if (pathGiven &&
        !EncFilePermissionSnapshotPath(NtPath, pathBuffer, &path)) {
        return FALSE;
    }

    ExAcquireResourceExclusiveLite(&g_EncFilePermissionLock, TRUE);

    for (index = 0; index < ENC_FILE_PERMISSION_SLOTS; index++) {

        UNICODE_STRING entryPath;

        if (!g_EncFilePermissions[index].Used ||
            g_EncFilePermissions[index].FileId != FileId) {
            continue;
        }

        if (pathGiven && g_EncFilePermissions[index].PathChars != 0) {

            entryPath.Buffer = g_EncFilePermissions[index].Path;
            entryPath.Length =
                (USHORT)(g_EncFilePermissions[index].PathChars * sizeof(WCHAR));
            entryPath.MaximumLength = entryPath.Length;

            if (!RtlEqualUnicodeString(&entryPath, &path, TRUE)) {
                continue;
            }
        }

        *Mask = g_EncFilePermissions[index].Mask;
        found = TRUE;
        break;
    }

    ExReleaseResourceLite(&g_EncFilePermissionLock);

    return found;
}

BOOLEAN
EncFilePermissionQueryPath(
    _In_ PCUNICODE_STRING NtPath,
    _Out_ PULONG Mask
    )
{
    ULONG index;
    BOOLEAN found = FALSE;
    WCHAR pathBuffer[ENC_FILE_PERMISSION_PATH_CHARS];
    UNICODE_STRING path;

    *Mask = 0;

    if (NtPath == NULL ||
        NtPath->Buffer == NULL ||
        NtPath->Length == 0 ||
        !g_EncFilePermissionReady) {
        return FALSE;
    }

    if (!EncFilePermissionSnapshotPath(NtPath, pathBuffer, &path)) {
        return FALSE;
    }

    ExAcquireResourceExclusiveLite(&g_EncFilePermissionLock, TRUE);

    for (index = 0; index < ENC_FILE_PERMISSION_SLOTS; index++) {

        UNICODE_STRING entryPath;

        if (!g_EncFilePermissions[index].Used ||
            g_EncFilePermissions[index].PathChars == 0) {
            continue;
        }

        entryPath.Buffer = g_EncFilePermissions[index].Path;
        entryPath.Length =
            (USHORT)(g_EncFilePermissions[index].PathChars * sizeof(WCHAR));
        entryPath.MaximumLength = entryPath.Length;

        if (RtlEqualUnicodeString(&entryPath, &path, TRUE)) {
            *Mask = g_EncFilePermissions[index].Mask;
            found = TRUE;
            break;
        }
    }

    ExReleaseResourceLite(&g_EncFilePermissionLock);

    return found;
}

BOOLEAN
EncFilePermissionCheck(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ ULONG RequiredBit
    )
{
    ULONGLONG fileId = 0;
    ULONG mask = 0;
    BOOLEAN found = FALSE;
    BOOLEAN allowed = TRUE;
    BOOLEAN hasContext = FALSE;
    PENC_STREAM_CONTEXT context = NULL;

    //
    // Paging/section I/O can run below PASSIVE; the FileId query below needs
    // PASSIVE. Those paths keep the pre-permission behavior in this slice.
    //
    if (KeGetCurrentIrql() != PASSIVE_LEVEL ||
        !g_EncFilePermissionReady ||
        FltObjects->FileObject == NULL) {
        return TRUE;
    }

    //
    // A trusted B-image open is redirected to the shadow file: the target
    // FileObject's FileId is the shadow's, while the permission entry is keyed
    // by the original file's FileId. The context already carries the original
    // id (ShadowFileId is the <OFileId> component of the shadow path), so use
    // it before querying the FileObject.
    //
    {
        WCHAR pathBuffer[ENC_FILE_PERMISSION_PATH_CHARS] = {};
        USHORT pathChars = 0;

        if (NT_SUCCESS(FltGetStreamContext(FltObjects->Instance,
                                           FltObjects->FileObject,
                                           &context)) &&
            context != NULL) {

            hasContext = TRUE;

            if (context->ViewKind == EncViewKindShadow &&
                context->ShadowFileId != 0) {
                fileId = context->ShadowFileId;
            }

            //
            // The permission entry is keyed by the ORIGINAL file id and path
            // (the shadow path is a different file). Copy the original path
            // before releasing the context, so a reused file id can be
            // disambiguated below.
            //
            PCUNICODE_STRING original = EncContextOriginalPath(context);
            if (original->Length > 0 &&
                original->Length <= sizeof(pathBuffer) - sizeof(WCHAR)) {
                RtlCopyMemory(pathBuffer,
                              original->Buffer,
                              original->Length);
                pathChars = (USHORT)(original->Length / sizeof(WCHAR));
            }

            FltReleaseContext(context);
            context = NULL;
        }

        if (fileId == 0 &&
            !NT_SUCCESS(EncFileQueryFileId(FltObjects->Instance,
                                           FltObjects->FileObject,
                                           &fileId))) {
            return TRUE;
        }

        if (pathChars == 0) {

            PFLT_FILE_NAME_INFORMATION nameInfo = NULL;

            if (NT_SUCCESS(FltGetFileNameInformation(
                               Data,
                               FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
                               &nameInfo)) &&
                nameInfo != NULL) {

                if (nameInfo->Name.Length <= sizeof(pathBuffer) - sizeof(WCHAR)) {
                    RtlCopyMemory(pathBuffer,
                                  nameInfo->Name.Buffer,
                                  nameInfo->Name.Length);
                    pathChars = (USHORT)(nameInfo->Name.Length / sizeof(WCHAR));
                }

                FltReleaseFileNameInformation(nameInfo);
            }
        }

        UNREFERENCED_PARAMETER(hasContext);

        //
        // Stale-entry protection: the table is keyed by file id, and NTFS
        // reuses an id after a delete. A matching id whose stored path is a
        // different file is NOT this file's permission entry - ignore it
        // rather than denying an unrelated new file.
        //
        {
            UNICODE_STRING effectivePath;
            BOOLEAN havePath = pathChars != 0;

            effectivePath.Buffer = pathBuffer;
            effectivePath.Length = (USHORT)(pathChars * sizeof(WCHAR));
            effectivePath.MaximumLength = effectivePath.Length;

            found = EncFilePermissionQuery(fileId,
                                           havePath ? &effectivePath : NULL,
                                           &mask);
        }
    }

    if (found && (mask & RequiredBit) == 0) {
        allowed = FALSE;
        EncFilePermissionRecordDenied(Data);
    }

    return allowed;
}

BOOLEAN
EncFilePermissionCheckPath(
    _In_ PCUNICODE_STRING NtPath,
    _In_ ULONG RequiredMask
    )
{
    ULONG index;
    WCHAR pathBuffer[ENC_FILE_PERMISSION_PATH_CHARS];
    UNICODE_STRING path;

    if (NtPath == NULL ||
        NtPath->Buffer == NULL ||
        NtPath->Length == 0 ||
        RequiredMask == 0 ||
        !g_EncFilePermissionReady) {
        return TRUE;
    }

    if (!EncFilePermissionSnapshotPath(NtPath, pathBuffer, &path)) {
        return TRUE;
    }

    ExAcquireResourceExclusiveLite(&g_EncFilePermissionLock, TRUE);

    for (index = 0; index < ENC_FILE_PERMISSION_SLOTS; index++) {

        UNICODE_STRING entryPath;

        if (!g_EncFilePermissions[index].Used) {
            continue;
        }

        entryPath.Buffer = g_EncFilePermissions[index].Path;
        entryPath.Length = g_EncFilePermissions[index].PathChars * sizeof(WCHAR);
        entryPath.MaximumLength = entryPath.Length;

        if (RtlEqualUnicodeString(&entryPath, &path, TRUE)) {
            BOOLEAN allowed =
                (g_EncFilePermissions[index].Mask & RequiredMask) == RequiredMask;
            ExReleaseResourceLite(&g_EncFilePermissionLock);
            return allowed;
        }
    }

    ExReleaseResourceLite(&g_EncFilePermissionLock);
    return TRUE;
}

VOID
EncFilePermissionRefreshPathForFileObject(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT FileObject,
    _In_ PCUNICODE_STRING NewPath
    )
{
    ULONGLONG fileId = 0;
    ULONG index;
    WCHAR pathBuffer[ENC_FILE_PERMISSION_PATH_CHARS];
    UNICODE_STRING path;

    if (NewPath == NULL ||
        NewPath->Buffer == NULL ||
        NewPath->Length == 0 ||
        NewPath->Length > sizeof(g_EncFilePermissions[0].Path) - sizeof(WCHAR) ||
        !g_EncFilePermissionReady) {
        return;
    }

    if (!EncFilePermissionSnapshotPath(NewPath, pathBuffer, &path)) {
        return;
    }

    if (!NT_SUCCESS(EncFileQueryFileId(Instance, FileObject, &fileId)) ||
        fileId == 0) {
        //
        // A rename handle is often opened with DELETE only; FileInternalInformation
        // then fails. The new path exists after a successful rename, so resolve
        // the id through the driver's own attributes-capable open.
        //
        if (!NT_SUCCESS(EncViewQueryFileIdByPath(Instance, NewPath, &fileId)) ||
            fileId == 0) {
            return;
        }
    }

    ExAcquireResourceExclusiveLite(&g_EncFilePermissionLock, TRUE);

    for (index = 0; index < ENC_FILE_PERMISSION_SLOTS; index++) {

        if (g_EncFilePermissions[index].Used &&
            g_EncFilePermissions[index].FileId == fileId) {

            g_EncFilePermissions[index].PathChars =
                (USHORT)(path.Length / sizeof(WCHAR));
            RtlCopyMemory(g_EncFilePermissions[index].Path,
                          path.Buffer,
                          path.Length);
            break;
        }
    }

    ExReleaseResourceLite(&g_EncFilePermissionLock);
}

VOID
EncFilePermissionRemoveByFileId(
    _In_ ULONGLONG FileId
    )
{
    ULONG index;

    if (!g_EncFilePermissionReady) {
        return;
    }

    ExAcquireResourceExclusiveLite(&g_EncFilePermissionLock, TRUE);

    for (index = 0; index < ENC_FILE_PERMISSION_SLOTS; index++) {

        if (g_EncFilePermissions[index].Used &&
            g_EncFilePermissions[index].FileId == FileId) {
            RtlZeroMemory(&g_EncFilePermissions[index],
                          sizeof(g_EncFilePermissions[index]));
            break;
        }
    }

    ExReleaseResourceLite(&g_EncFilePermissionLock);
}

VOID
EncFilePermissionRemoveByPath(
    _In_ PCUNICODE_STRING NtPath
    )
{
    ULONG index;
    WCHAR pathBuffer[ENC_FILE_PERMISSION_PATH_CHARS];
    UNICODE_STRING path;

    if (NtPath == NULL || NtPath->Buffer == NULL || NtPath->Length == 0 ||
        !g_EncFilePermissionReady) {
        return;
    }

    if (!EncFilePermissionSnapshotPath(NtPath, pathBuffer, &path)) {
        return;
    }

    ExAcquireResourceExclusiveLite(&g_EncFilePermissionLock, TRUE);

    for (index = 0; index < ENC_FILE_PERMISSION_SLOTS; index++) {

        UNICODE_STRING entryPath;

        if (!g_EncFilePermissions[index].Used ||
            g_EncFilePermissions[index].PathChars == 0) {
            continue;
        }

        entryPath.Buffer = g_EncFilePermissions[index].Path;
        entryPath.Length =
            (USHORT)(g_EncFilePermissions[index].PathChars * sizeof(WCHAR));
        entryPath.MaximumLength = entryPath.Length;

        if (RtlEqualUnicodeString(&entryPath, &path, TRUE)) {
            RtlZeroMemory(&g_EncFilePermissions[index],
                          sizeof(g_EncFilePermissions[index]));
        }
    }

    ExReleaseResourceLite(&g_EncFilePermissionLock);
}