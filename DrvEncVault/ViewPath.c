/*++

Module Name:

    ViewPath.c

Abstract:

    Shadow-path construction and parsing: <root>\__@BFiles\<FileId>\IMG-<ImageId>\<relative>
    and its inverse, plus the file-id/image-id identity extraction.

    Part of the View.c split (2026-11-01). The public contract, the shadow
    model and the path layout stay in View.h; helpers shared across the split
    files and the path-layout constants are declared in ViewPrivate.h.

Environment:

    Kernel mode (file system minifilter)

--*/

#include "Driver.h"
#include "EncFileOps.h"
#include "ViewPrivate.h"

//
// Path construction and the shadow directory tree
//

static
BOOLEAN
EncViewVolumePrefix(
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
EncViewBuildWorkViewsRoot(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING Root,
    _Out_ PUNICODE_STRING WorkRoot,
    _Out_ PBOOLEAN Available
    )
/*++

Routine Description:

    Builds <volume>\ProgramData\EncVault\work\views and reports whether it
    exists as a directory. The directory is deliberately opt-in: when it is
    absent the caller keeps the legacy <box>\__@BFiles layout, so the current
    acceptance baseline remains meaningful during the migration.

--*/
{
    UNICODE_STRING volume;
    UNICODE_STRING suffix;
    ULONG totalChars;
    PWCH buffer;
    ULONG attributes = 0;
    NTSTATUS status;

    RtlZeroMemory(WorkRoot, sizeof(*WorkRoot));
    *Available = FALSE;

    if (Instance == NULL || Root == NULL || Root->Buffer == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    if (!EncViewVolumePrefix(Root, &volume)) {
        return STATUS_NOT_SUPPORTED;
    }

    RtlInitUnicodeString(&suffix, ENC_VIEW_WORK_VIEWS_SUFFIX);
    totalChars = (volume.Length + suffix.Length) / sizeof(WCHAR);

    if (totalChars > ENC_VIEW_MAX_PATH_CHARS) {
        return STATUS_NAME_TOO_LONG;
    }

    buffer = ExAllocatePool2(POOL_FLAG_NON_PAGED,
                             (SIZE_T)(totalChars + 1) * sizeof(WCHAR),
                             ENC_POOL_TAG);

    if (buffer == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    RtlCopyMemory(buffer, volume.Buffer, volume.Length);
    RtlCopyMemory((PUCHAR)buffer + volume.Length,
                  suffix.Buffer,
                  suffix.Length);
    buffer[totalChars] = L'\0';

    WorkRoot->Buffer = buffer;
    WorkRoot->Length = (USHORT)(totalChars * sizeof(WCHAR));
    WorkRoot->MaximumLength = (USHORT)((totalChars + 1) * sizeof(WCHAR));

    status = EncFileQueryBasicAttributesEx(Instance,
                                           WorkRoot,
                                           FILE_OPEN_REPARSE_POINT,
                                           &attributes);

    if (NT_SUCCESS(status) && (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        *Available = TRUE;
        return STATUS_SUCCESS;
    }

    EncViewFreePath(WorkRoot);

    if (NT_SUCCESS(status)) {
        return STATUS_NOT_A_DIRECTORY;
    }

    return status;
}


static
NTSTATUS
EncViewBuildWorkShadowPath(
    _In_ PCUNICODE_STRING WorkRoot,
    _In_ PCUNICODE_STRING Root,
    _In_ PCUNICODE_STRING Relative,
    _In_ ULONGLONG FileId,
    _In_ ULONGLONG ImageId,
    _Out_ PUNICODE_STRING ShadowPath
    )
{
    ULONG workChars;
    ULONG relativeChars;
    ULONG totalChars;
    ULONG cursor;
    ULONG i;
    ULONGLONG rootHash;
    WCHAR fileId[ENC_SHADOW_ID_CHARS];
    WCHAR imageId[ENC_SHADOW_ID_CHARS];
    WCHAR rootHashText[ENC_VIEW_WORK_ROOT_HASH_CHARS];
    PWCHAR buffer;

    RtlZeroMemory(ShadowPath, sizeof(*ShadowPath));

    rootHash = EncPolicyHashRoot(Root);

    if (rootHash == 0) {
        return STATUS_INVALID_PARAMETER;
    }

    workChars = WorkRoot->Length / sizeof(WCHAR);
    relativeChars = (Relative->Length != 0 && Relative->Buffer != NULL)
                        ? Relative->Length / sizeof(WCHAR)
                        : 0;
    totalChars = workChars + ENC_VIEW_WORK_INSERT_CHARS + relativeChars;

    if (totalChars > ENC_VIEW_MAX_PATH_CHARS) {
        return STATUS_NAME_TOO_LONG;
    }

    buffer = ExAllocatePool2(POOL_FLAG_NON_PAGED,
                             (SIZE_T)(totalChars + 1) * sizeof(WCHAR),
                             ENC_POOL_TAG);

    if (buffer == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    cursor = 0;
    RtlCopyMemory(buffer + cursor, WorkRoot->Buffer, WorkRoot->Length);
    cursor += workChars;
    buffer[cursor++] = L'\\';

    EncViewFormatFileId(rootHashText, rootHash);
    RtlCopyMemory(buffer + cursor, rootHashText, sizeof(rootHashText));
    cursor += ENC_VIEW_WORK_ROOT_HASH_CHARS;
    buffer[cursor++] = L'\\';

    EncViewFormatFileId(fileId, FileId);
    RtlCopyMemory(buffer + cursor, fileId, sizeof(fileId));
    cursor += ENC_SHADOW_ID_CHARS;
    buffer[cursor++] = L'\\';

    for (i = 0; i < ENC_SHADOW_IMAGE_PREFIX_CHARS; i++) {
        buffer[cursor++] = ENC_SHADOW_IMAGE_PREFIX[i];
    }

    EncViewFormatFileId(imageId, ImageId);
    RtlCopyMemory(buffer + cursor, imageId, sizeof(imageId));
    cursor += ENC_SHADOW_ID_CHARS;

    if (relativeChars != 0) {
        RtlCopyMemory(buffer + cursor, Relative->Buffer, Relative->Length);
        cursor += relativeChars;
    }

    buffer[cursor] = L'\0';

    ShadowPath->Buffer = buffer;
    ShadowPath->Length = (USHORT)(cursor * sizeof(WCHAR));
    ShadowPath->MaximumLength = (USHORT)((cursor + 1) * sizeof(WCHAR));

    return STATUS_SUCCESS;
}


NTSTATUS
EncViewBuildShadowPath(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING Root,
    _In_ PCUNICODE_STRING Relative,
    _In_ ULONGLONG FileId,
    _In_ ULONGLONG ImageId,
    _Out_ PUNICODE_STRING ShadowPath
    )
/*++

Routine Description:

    Builds <root>\__@BFiles\<FileId 16 upper-case hex>\IMG-<ImageId 16 upper-case
    hex>\<relative> in a fresh non-paged pool buffer (multi-B layout, stage 3).
    Relative is the EncPolicyFindRoot remainder and starts with its separating
    backslash; it is empty only for the root directory itself, which the caller
    rejects before calling this.

Return Value:

    STATUS_SUCCESS, STATUS_NAME_TOO_LONG when the shadow path cannot be a
    UNICODE_STRING, or STATUS_INSUFFICIENT_RESOURCES.

--*/
{
    ULONG rootChars;
    ULONG relativeChars;
    ULONG totalChars;
    ULONG cursor;
    ULONG i;
    PWCHAR buffer;
    WCHAR fileId[ENC_SHADOW_ID_CHARS];
    WCHAR imageId[ENC_SHADOW_ID_CHARS];
    UNICODE_STRING workRoot;
    BOOLEAN workAvailable = FALSE;
    NTSTATUS workStatus;

    RtlZeroMemory(ShadowPath, sizeof(*ShadowPath));
    RtlZeroMemory(&workRoot, sizeof(workRoot));

    if (Instance != NULL) {
        workStatus = EncViewBuildWorkViewsRoot(Instance,
                                               Root,
                                               &workRoot,
                                               &workAvailable);

        if (workAvailable) {
            workStatus = EncViewBuildWorkShadowPath(&workRoot,
                                                    Root,
                                                    Relative,
                                                    FileId,
                                                    ImageId,
                                                    ShadowPath);
            EncViewFreePath(&workRoot);
            return workStatus;
        }

        if (workStatus != STATUS_OBJECT_NAME_NOT_FOUND &&
            workStatus != STATUS_OBJECT_PATH_NOT_FOUND &&
            workStatus != STATUS_NOT_FOUND) {
            return workStatus;
        }
    }

    rootChars = Root->Length / sizeof(WCHAR);
    relativeChars = (Relative->Length != 0 && Relative->Buffer != NULL)
                        ? Relative->Length / sizeof(WCHAR)
                        : 0;

    totalChars = rootChars + ENC_SHADOW_INSERT_CHARS +
                 ENC_SHADOW_IMAGE_INSERT_CHARS + relativeChars;

    if (totalChars > ENC_VIEW_MAX_PATH_CHARS) {
        return STATUS_NAME_TOO_LONG;
    }

    buffer = ExAllocatePool2(POOL_FLAG_NON_PAGED,
                             (totalChars + 1) * sizeof(WCHAR),
                             ENC_POOL_TAG);

    if (buffer == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    cursor = 0;

    RtlCopyMemory(buffer + cursor, Root->Buffer, Root->Length);
    cursor += rootChars;

    buffer[cursor++] = L'\\';

    for (i = 0; i < ENC_SHADOW_DIR_NAME_LENGTH; i++) {
        buffer[cursor++] = ENC_SHADOW_DIR_NAME[i];
    }

    buffer[cursor++] = L'\\';

    EncViewFormatFileId(fileId, FileId);
    RtlCopyMemory(buffer + cursor, fileId, sizeof(fileId));
    cursor += ENC_SHADOW_ID_CHARS;

    //
    // The multi-B ImageId component: "\IMG-" + 16 upper-case hex digits.
    //
    buffer[cursor++] = L'\\';

    for (i = 0; i < ENC_SHADOW_IMAGE_PREFIX_CHARS; i++) {
        buffer[cursor++] = ENC_SHADOW_IMAGE_PREFIX[i];
    }

    EncViewFormatFileId(imageId, ImageId);
    RtlCopyMemory(buffer + cursor, imageId, sizeof(imageId));
    cursor += ENC_SHADOW_ID_CHARS;

    if (relativeChars != 0) {
        RtlCopyMemory(buffer + cursor, Relative->Buffer, Relative->Length);
        cursor += relativeChars;
    }

    buffer[cursor] = L'\0';

    ShadowPath->Buffer = buffer;
    ShadowPath->Length = (USHORT)(totalChars * sizeof(WCHAR));
    ShadowPath->MaximumLength = (USHORT)((totalChars + 1) * sizeof(WCHAR));

    return STATUS_SUCCESS;
}


//
// Public entry points
//

static
BOOLEAN
EncViewFindMarker(
    _In_ PCUNICODE_STRING Path,
    _In_ PCWSTR Marker,
    _In_ USHORT MarkerChars,
    _Out_ PULONG Start
    );


NTSTATUS
EncViewGetShadowLayout(
    _In_ PCUNICODE_STRING ShadowPath,
    _Out_ PULONG ShadowRootChars,
    _Out_ PULONG FileIdEndChars,
    _Out_ PULONG ImageEndChars
    )
/*++

Routine Description:

    Returns the three directory boundaries of a shadow path, for both layouts:

      legacy: <root>\\__@BFiles\\<FileId>\\IMG-<ImageId>\\<relative>
      work:   <volume>\\ProgramData\\EncVault\\work\\views\\<rootHash>\\
              <FileId>\\IMG-<ImageId>\\<relative>

    ShadowRootChars ends at the shadow root (before the FileId separator),
    FileIdEndChars at the end of the 16-hex FileId, ImageEndChars at the end of
    the IMG-<ImageId> component. Callers create those three directories and then
    the intermediate relative directories.

--*/
{
    static const WCHAR legacyMarker[] = L"\\" ENC_SHADOW_DIR_NAME L"\\";
    USHORT markerChars;
    ULONG markerStart = 0;
    ULONG chars;

    if (ShadowPath == NULL || ShadowPath->Buffer == NULL ||
        ShadowRootChars == NULL || FileIdEndChars == NULL ||
        ImageEndChars == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    chars = ShadowPath->Length / sizeof(WCHAR);

    if (EncViewFindMarker(
            ShadowPath,
            ENC_VIEW_WORK_VIEWS_MARKER,
            (USHORT)((sizeof(ENC_VIEW_WORK_VIEWS_MARKER) / sizeof(WCHAR)) - 1),
            &markerStart)) {

        *ShadowRootChars = markerStart +
                           (USHORT)((sizeof(ENC_VIEW_WORK_VIEWS_MARKER) /
                                     sizeof(WCHAR)) - 1) +
                           ENC_VIEW_WORK_ROOT_HASH_CHARS;
        *FileIdEndChars = *ShadowRootChars + 1 + ENC_SHADOW_ID_CHARS;
        *ImageEndChars = *FileIdEndChars + ENC_SHADOW_IMAGE_INSERT_CHARS;
    } else {
        markerChars = (USHORT)((sizeof(legacyMarker) / sizeof(WCHAR)) - 1);

        if (!EncViewFindMarker(ShadowPath, legacyMarker, markerChars, &markerStart)) {
            return STATUS_INVALID_PARAMETER;
        }

        *ShadowRootChars = markerStart + 1 + ENC_SHADOW_DIR_NAME_LENGTH;
        *FileIdEndChars = *ShadowRootChars + 1 + ENC_SHADOW_ID_CHARS;
        *ImageEndChars = *FileIdEndChars + ENC_SHADOW_IMAGE_INSERT_CHARS;
    }

    if (*ImageEndChars > chars) {
        return STATUS_INVALID_PARAMETER;
    }

    return STATUS_SUCCESS;
}


static
BOOLEAN
EncViewContainsMarker(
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


static
BOOLEAN
EncViewFindMarker(
    _In_ PCUNICODE_STRING Path,
    _In_ PCWSTR Marker,
    _In_ USHORT MarkerChars,
    _Out_ PULONG Start
    )
{
    USHORT chars = (USHORT)(Path->Length / sizeof(WCHAR));
    USHORT index;
    USHORT markerIndex;

    *Start = 0;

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
            *Start = index;
            return TRUE;
        }
    }

    return FALSE;
}


BOOLEAN
EncViewIsShadowPath(
    _In_ PCUNICODE_STRING NormalizedPath
    )
/*++

Routine Description:

    TRUE when NormalizedPath is inside a policy root and its first component
    after the root is __@BFiles (case-insensitive, whole component). See
    View.h; the create path uses this to recognize - and keep away from - direct
    opens of the reserved B-image tree.

--*/
{
    UNICODE_STRING root;
    UNICODE_STRING relative;
    ULONG relativeChars;
    ULONG i;

    if (NormalizedPath == NULL || NormalizedPath->Buffer == NULL) {
        return FALSE;
    }

    if (EncViewContainsMarker(
            NormalizedPath,
            ENC_VIEW_WORK_VIEWS_MARKER,
            (USHORT)((sizeof(ENC_VIEW_WORK_VIEWS_MARKER) / sizeof(WCHAR)) - 1))) {
        return TRUE;
    }

    if (!EncPolicyFindRoot(NormalizedPath, &root, &relative)) {
        return FALSE;
    }

    if (relative.Length == 0 || relative.Buffer == NULL) {
        return FALSE;
    }

    relativeChars = relative.Length / sizeof(WCHAR);

    //
    // "\" + "__@BFiles" is the minimum; a further component separator means
    // something under the shadow root (a per-file directory or deeper).
    //
    if (relativeChars < 1 + ENC_SHADOW_DIR_NAME_LENGTH) {
        return FALSE;
    }

    if (relative.Buffer[0] != L'\\') {
        return FALSE;
    }

    for (i = 0; i < ENC_SHADOW_DIR_NAME_LENGTH; i++) {
        if (RtlUpcaseUnicodeChar(relative.Buffer[1 + i]) !=
            RtlUpcaseUnicodeChar(ENC_SHADOW_DIR_NAME[i])) {
            return FALSE;
        }
    }

    return relativeChars == 1 + ENC_SHADOW_DIR_NAME_LENGTH ||
           relative.Buffer[1 + ENC_SHADOW_DIR_NAME_LENGTH] == L'\\';
}


NTSTATUS
EncViewShadowToMainPath(
    _In_ PCUNICODE_STRING ShadowPath,
    _Out_ PUNICODE_STRING MainPath
    )
/*++

Routine Description:

    Maps <root>\__@BFiles\<FileId>\IMG-<ImageId>\<relative> back to
    <root>\<relative>. A path without the IMG- component is not a shadow path
    (the stage 1/2 single-B layout is no longer recognized).

    The mapping is structural, not policy-bound: it finds the first
    "__@BFiles\<16 hex>" component that starts at a path boundary anywhere in
    the name, so a shadow remains mappable after the policy that created it has
    changed (the phase-3 rename/delete sync needs that). Everything before that
    component is the root prefix, everything after the 16 hex digits is the
    relative path; the main image is the two concatenated.

    MainPath receives a fresh pool buffer and is zeroed on failure; the caller
    frees it with EncViewFreePath.

Return Value:

    STATUS_SUCCESS, STATUS_INVALID_PARAMETER when the input has no shadow
    structure, STATUS_NAME_TOO_LONG or STATUS_INSUFFICIENT_RESOURCES.

--*/
{
    ULONG chars;
    ULONG i;
    ULONG idStart = 0;
    ULONG tailStart = 0;
    ULONG prefixChars = 0;
    ULONG tailChars = 0;
    ULONG mainChars = 0;
    ULONG j;
    BOOLEAN found = FALSE;
    PWCHAR buffer;
    ULONG markerStart = 0;
    ULONG hashStart;
    ULONG workFileIdStart;
    ULONG workImageStart;
    ULONG workTailStart;
    ULONGLONG rootHash;
    UNICODE_STRING mainRoot;
    USHORT workMarkerChars;

    if (MainPath == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    RtlZeroMemory(MainPath, sizeof(*MainPath));

    if (ShadowPath == NULL || ShadowPath->Buffer == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    chars = ShadowPath->Length / sizeof(WCHAR);
    workMarkerChars = (USHORT)((sizeof(ENC_VIEW_WORK_VIEWS_MARKER) /
                                sizeof(WCHAR)) - 1);
    RtlZeroMemory(&mainRoot, sizeof(mainRoot));

    //
    // Phase 1b: work views are outside every policy root, so the root is not
    // the prefix of the shadow path. The path carries a 64-bit hash of the
    // policy root; resolve it against the current policy set and rebuild
    // <root><relative>.
    //
    if (EncViewFindMarker(ShadowPath,
                          ENC_VIEW_WORK_VIEWS_MARKER,
                          workMarkerChars,
                          &markerStart)) {

        hashStart = markerStart + workMarkerChars;

        if (hashStart + ENC_VIEW_WORK_ROOT_HASH_CHARS >= chars ||
            ShadowPath->Buffer[hashStart + ENC_VIEW_WORK_ROOT_HASH_CHARS] != L'\\') {
            return STATUS_INVALID_PARAMETER;
        }

        for (j = 0; j < ENC_VIEW_WORK_ROOT_HASH_CHARS; j++) {
            if (!EncViewIsHexDigit(ShadowPath->Buffer[hashStart + j])) {
                return STATUS_INVALID_PARAMETER;
            }
        }

        rootHash = EncViewHexToUlong64(ShadowPath->Buffer + hashStart,
                                       ENC_VIEW_WORK_ROOT_HASH_CHARS);
        workFileIdStart = hashStart + ENC_VIEW_WORK_ROOT_HASH_CHARS + 1;

        if (workFileIdStart + ENC_SHADOW_ID_CHARS >= chars ||
            ShadowPath->Buffer[workFileIdStart + ENC_SHADOW_ID_CHARS] != L'\\') {
            return STATUS_INVALID_PARAMETER;
        }

        for (j = 0; j < ENC_SHADOW_ID_CHARS; j++) {
            if (!EncViewIsHexDigit(ShadowPath->Buffer[workFileIdStart + j])) {
                return STATUS_INVALID_PARAMETER;
            }
        }

        workImageStart = workFileIdStart + ENC_SHADOW_ID_CHARS;

        if (workImageStart + ENC_SHADOW_IMAGE_INSERT_CHARS >= chars ||
            ShadowPath->Buffer[workImageStart] != L'\\' ||
            RtlUpcaseUnicodeChar(ShadowPath->Buffer[workImageStart + 1]) != L'I' ||
            RtlUpcaseUnicodeChar(ShadowPath->Buffer[workImageStart + 2]) != L'M' ||
            RtlUpcaseUnicodeChar(ShadowPath->Buffer[workImageStart + 3]) != L'G' ||
            ShadowPath->Buffer[workImageStart + 4] != L'-') {
            return STATUS_INVALID_PARAMETER;
        }

        for (j = 0; j < ENC_SHADOW_ID_CHARS; j++) {
            if (!EncViewIsHexDigit(
                    ShadowPath->Buffer[workImageStart + 1 +
                                       ENC_SHADOW_IMAGE_PREFIX_CHARS + j])) {
                return STATUS_INVALID_PARAMETER;
            }
        }

        workTailStart = workImageStart + 1 + ENC_SHADOW_IMAGE_PREFIX_CHARS +
                        ENC_SHADOW_ID_CHARS;

        if (workTailStart >= chars || ShadowPath->Buffer[workTailStart] != L'\\') {
            return STATUS_INVALID_PARAMETER;
        }

        if (!EncPolicyFindRootByHash(rootHash, &mainRoot)) {
            return STATUS_INVALID_PARAMETER;
        }

        tailChars = chars - workTailStart;
        mainChars = (mainRoot.Length / sizeof(WCHAR)) + tailChars;

        if (mainChars == 0 || mainChars >= ENC_VIEW_MAX_PATH_CHARS) {
            return STATUS_NAME_TOO_LONG;
        }

        buffer = ExAllocatePool2(POOL_FLAG_NON_PAGED,
                                 (SIZE_T)(mainChars + 1) * sizeof(WCHAR),
                                 ENC_POOL_TAG);

        if (buffer == NULL) {
            return STATUS_INSUFFICIENT_RESOURCES;
        }

        RtlCopyMemory(buffer, mainRoot.Buffer, mainRoot.Length);
        RtlCopyMemory(buffer + (mainRoot.Length / sizeof(WCHAR)),
                      ShadowPath->Buffer + workTailStart,
                      tailChars * sizeof(WCHAR));
        buffer[mainChars] = L'\0';

        MainPath->Buffer = buffer;
        MainPath->Length = (USHORT)(mainChars * sizeof(WCHAR));
        MainPath->MaximumLength = (USHORT)((mainChars + 1) * sizeof(WCHAR));
        return STATUS_SUCCESS;
    }

    //
    // Walk every path-boundary backslash and look for the reserved component
    // followed by exactly 16 hex digits. i is the separator before
    // "__@BFiles", so the root prefix is [0, i) and at least one character of
    // root has to precede it.
    //
    for (i = 1; i + ENC_SHADOW_INSERT_CHARS <= chars; i++) {

        if (ShadowPath->Buffer[i] != L'\\') {
            continue;
        }

        for (j = 0; j < ENC_SHADOW_DIR_NAME_LENGTH; j++) {
            if (RtlUpcaseUnicodeChar(ShadowPath->Buffer[i + 1 + j]) !=
                RtlUpcaseUnicodeChar(ENC_SHADOW_DIR_NAME[j])) {
                break;
            }
        }

        if (j != ENC_SHADOW_DIR_NAME_LENGTH) {
            continue;
        }

        //
        // The name has to be followed by the file-id component: a separator,
        // exactly 16 hex digits, then the end of the path or another
        // separator.
        //
        if (i + 1 + ENC_SHADOW_DIR_NAME_LENGTH >= chars ||
            ShadowPath->Buffer[i + 1 + ENC_SHADOW_DIR_NAME_LENGTH] != L'\\') {
            continue;
        }

        idStart = i + 2 + ENC_SHADOW_DIR_NAME_LENGTH;

        for (j = 0; j < ENC_SHADOW_ID_CHARS; j++) {
            if (!EncViewIsHexDigit(ShadowPath->Buffer[idStart + j])) {
                break;
            }
        }

        if (j != ENC_SHADOW_ID_CHARS) {
            continue;
        }

        tailStart = idStart + ENC_SHADOW_ID_CHARS;

        if (tailStart < chars && ShadowPath->Buffer[tailStart] != L'\\') {
            continue;
        }

        //
        // Multi-B layout: "\IMG-<16 hex>" is part of the identity. A path
        // without it is not a shadow path; the stage 1/2 single-B layout is
        // no longer recognized.
        //
        if (tailStart + 1 + ENC_SHADOW_IMAGE_PREFIX_CHARS >= chars ||
            ShadowPath->Buffer[tailStart] != L'\\' ||
            RtlUpcaseUnicodeChar(ShadowPath->Buffer[tailStart + 1]) != L'I' ||
            RtlUpcaseUnicodeChar(ShadowPath->Buffer[tailStart + 2]) != L'M' ||
            RtlUpcaseUnicodeChar(ShadowPath->Buffer[tailStart + 3]) != L'G' ||
            ShadowPath->Buffer[tailStart + 4] != L'-') {

            continue;
        }

        {
            ULONG imageStart = tailStart + 1 + ENC_SHADOW_IMAGE_PREFIX_CHARS;

            if (imageStart + ENC_SHADOW_ID_CHARS > chars) {
                continue;
            }

            for (j = 0; j < ENC_SHADOW_ID_CHARS; j++) {
                if (!EncViewIsHexDigit(ShadowPath->Buffer[imageStart + j])) {
                    break;
                }
            }

            if (j != ENC_SHADOW_ID_CHARS) {
                continue;
            }

            tailStart = imageStart + ENC_SHADOW_ID_CHARS;

            if (tailStart < chars && ShadowPath->Buffer[tailStart] != L'\\') {
                continue;
            }
        }

        found = TRUE;
        break;
    }

    if (!found) {
        return STATUS_INVALID_PARAMETER;
    }

    prefixChars = i;
    tailChars = chars - tailStart;
    mainChars = prefixChars + tailChars;

    if (mainChars == 0 || mainChars >= ENC_VIEW_MAX_PATH_CHARS) {
        return STATUS_NAME_TOO_LONG;
    }

    buffer = ExAllocatePool2(POOL_FLAG_NON_PAGED,
                             (mainChars + 1) * sizeof(WCHAR),
                             ENC_POOL_TAG);

    if (buffer == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    RtlCopyMemory(buffer,
                  ShadowPath->Buffer,
                  prefixChars * sizeof(WCHAR));

    if (tailChars != 0) {
        RtlCopyMemory(buffer + prefixChars,
                      ShadowPath->Buffer + tailStart,
                      tailChars * sizeof(WCHAR));
    }

    buffer[mainChars] = L'\0';

    MainPath->Buffer = buffer;
    MainPath->Length = (USHORT)(mainChars * sizeof(WCHAR));
    MainPath->MaximumLength = (USHORT)((mainChars + 1) * sizeof(WCHAR));

    return STATUS_SUCCESS;
}


ULONGLONG
EncViewHexToUlong64(
    _In_reads_(Count) const WCHAR *Chars,
    _In_ ULONG Count
    )
{
    ULONGLONG value = 0;
    ULONG i;

    for (i = 0; i < Count; i++) {
        WCHAR c = Chars[i];
        ULONG digit;

        if (c >= L'0' && c <= L'9') {
            digit = (ULONG)(c - L'0');
        } else {
            digit = (ULONG)(RtlUpcaseUnicodeChar(c) - L'A') + 10u;
        }

        value = (value << 4) | digit;
    }

    return value;
}


BOOLEAN
EncViewGetShadowIdentity(
    _In_ PCUNICODE_STRING ShadowPath,
    _Out_ PULONGLONG FileId,
    _Out_ PULONGLONG ImageId
    )
/*++

Routine Description:

    Extracts the multi-B identity of a shadow path:
    <root>\__@BFiles\<FileId 16 hex>\IMG-<ImageId 16 hex>\<relative>. The
    IMG- component is mandatory; the stage 1/2 layout is no longer recognized.

    Returns FALSE (and leaves the outputs untouched) for a path without the
    full structure, so callers can fail closed.

--*/
{
    ULONG chars;
    ULONG i;
    ULONG idStart = 0;
    ULONG tailStart = 0;
    ULONG j;
    BOOLEAN found = FALSE;
    ULONG markerStart = 0;
    ULONG workHashStart;
    ULONG workFileIdStart;
    ULONG workImageStart;
    USHORT workMarkerChars;

    if (ShadowPath == NULL || ShadowPath->Buffer == NULL ||
        FileId == NULL || ImageId == NULL) {
        return FALSE;
    }

    chars = ShadowPath->Length / sizeof(WCHAR);
    workMarkerChars = (USHORT)((sizeof(ENC_VIEW_WORK_VIEWS_MARKER) /
                                sizeof(WCHAR)) - 1);

    if (EncViewFindMarker(ShadowPath,
                          ENC_VIEW_WORK_VIEWS_MARKER,
                          workMarkerChars,
                          &markerStart)) {

        workHashStart = markerStart + workMarkerChars;

        if (workHashStart + ENC_VIEW_WORK_ROOT_HASH_CHARS >= chars ||
            ShadowPath->Buffer[workHashStart + ENC_VIEW_WORK_ROOT_HASH_CHARS] != L'\\') {
            return FALSE;
        }

        for (j = 0; j < ENC_VIEW_WORK_ROOT_HASH_CHARS; j++) {
            if (!EncViewIsHexDigit(ShadowPath->Buffer[workHashStart + j])) {
                return FALSE;
            }
        }

        workFileIdStart = workHashStart + ENC_VIEW_WORK_ROOT_HASH_CHARS + 1;

        if (workFileIdStart + ENC_SHADOW_ID_CHARS >= chars ||
            ShadowPath->Buffer[workFileIdStart + ENC_SHADOW_ID_CHARS] != L'\\') {
            return FALSE;
        }

        for (j = 0; j < ENC_SHADOW_ID_CHARS; j++) {
            if (!EncViewIsHexDigit(ShadowPath->Buffer[workFileIdStart + j])) {
                return FALSE;
            }
        }

        workImageStart = workFileIdStart + ENC_SHADOW_ID_CHARS;

        if (workImageStart + ENC_SHADOW_IMAGE_INSERT_CHARS > chars ||
            ShadowPath->Buffer[workImageStart] != L'\\' ||
            RtlUpcaseUnicodeChar(ShadowPath->Buffer[workImageStart + 1]) != L'I' ||
            RtlUpcaseUnicodeChar(ShadowPath->Buffer[workImageStart + 2]) != L'M' ||
            RtlUpcaseUnicodeChar(ShadowPath->Buffer[workImageStart + 3]) != L'G' ||
            ShadowPath->Buffer[workImageStart + 4] != L'-') {
            return FALSE;
        }

        for (j = 0; j < ENC_SHADOW_ID_CHARS; j++) {
            if (!EncViewIsHexDigit(
                    ShadowPath->Buffer[workImageStart + 1 +
                                       ENC_SHADOW_IMAGE_PREFIX_CHARS + j])) {
                return FALSE;
            }
        }

        *FileId = EncViewHexToUlong64(ShadowPath->Buffer + workFileIdStart,
                                      ENC_SHADOW_ID_CHARS);
        *ImageId = EncViewHexToUlong64(
                       ShadowPath->Buffer + workImageStart + 1 +
                       ENC_SHADOW_IMAGE_PREFIX_CHARS,
                       ENC_SHADOW_ID_CHARS);
        return TRUE;
    }

    for (i = 1; i + ENC_SHADOW_INSERT_CHARS <= chars; i++) {

        if (ShadowPath->Buffer[i] != L'\\') {
            continue;
        }

        for (j = 0; j < ENC_SHADOW_DIR_NAME_LENGTH; j++) {
            if (RtlUpcaseUnicodeChar(ShadowPath->Buffer[i + 1 + j]) !=
                RtlUpcaseUnicodeChar(ENC_SHADOW_DIR_NAME[j])) {
                break;
            }
        }

        if (j != ENC_SHADOW_DIR_NAME_LENGTH) {
            continue;
        }

        if (i + 1 + ENC_SHADOW_DIR_NAME_LENGTH >= chars ||
            ShadowPath->Buffer[i + 1 + ENC_SHADOW_DIR_NAME_LENGTH] != L'\\') {
            continue;
        }

        idStart = i + 2 + ENC_SHADOW_DIR_NAME_LENGTH;

        for (j = 0; j < ENC_SHADOW_ID_CHARS; j++) {
            if (!EncViewIsHexDigit(ShadowPath->Buffer[idStart + j])) {
                break;
            }
        }

        if (j != ENC_SHADOW_ID_CHARS) {
            continue;
        }

        found = TRUE;
        break;
    }

    if (!found) {
        return FALSE;
    }

    tailStart = idStart + ENC_SHADOW_ID_CHARS;

    if (tailStart + 1 + ENC_SHADOW_IMAGE_PREFIX_CHARS >= chars ||
        ShadowPath->Buffer[tailStart] != L'\\' ||
        RtlUpcaseUnicodeChar(ShadowPath->Buffer[tailStart + 1]) != L'I' ||
        RtlUpcaseUnicodeChar(ShadowPath->Buffer[tailStart + 2]) != L'M' ||
        RtlUpcaseUnicodeChar(ShadowPath->Buffer[tailStart + 3]) != L'G' ||
        ShadowPath->Buffer[tailStart + 4] != L'-') {

        return FALSE;
    }

    {
        ULONG imageStart = tailStart + 1 + ENC_SHADOW_IMAGE_PREFIX_CHARS;

        if (imageStart + ENC_SHADOW_ID_CHARS > chars) {
            return FALSE;
        }

        for (j = 0; j < ENC_SHADOW_ID_CHARS; j++) {
            if (!EncViewIsHexDigit(ShadowPath->Buffer[imageStart + j])) {
                return FALSE;
            }
        }

        *FileId = EncViewHexToUlong64(ShadowPath->Buffer + idStart,
                                      ENC_SHADOW_ID_CHARS);
        *ImageId = EncViewHexToUlong64(ShadowPath->Buffer + imageStart,
                                       ENC_SHADOW_ID_CHARS);
    }

    return TRUE;
}


//
// Multi-image stage 4.1: A/B lifecycle sync helpers (rename / delete)
//


NTSTATUS
EncViewBuildShadowBasePath(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING Root,
    _In_ ULONGLONG FileId,
    _Out_ PUNICODE_STRING BasePath
    )
/*++

Routine Description:

    Builds <root>\__@BFiles\<FileId 16 upper-case hex> - the per-file directory
    that holds every B image of one main image.

--*/
{
    ULONG rootChars;
    ULONG totalChars;
    ULONG cursor;
    ULONG i;
    PWCH buffer;
    WCHAR fileId[ENC_SHADOW_ID_CHARS];
    UNICODE_STRING workRoot;
    BOOLEAN workAvailable = FALSE;
    NTSTATUS workStatus;
    ULONGLONG rootHash;
    WCHAR rootHashText[ENC_VIEW_WORK_ROOT_HASH_CHARS];

    RtlZeroMemory(BasePath, sizeof(*BasePath));
    RtlZeroMemory(&workRoot, sizeof(workRoot));

    if (Instance != NULL) {
        workStatus = EncViewBuildWorkViewsRoot(Instance,
                                               Root,
                                               &workRoot,
                                               &workAvailable);

        if (workAvailable) {
            rootHash = EncPolicyHashRoot(Root);

            if (rootHash == 0) {
                EncViewFreePath(&workRoot);
                return STATUS_INVALID_PARAMETER;
            }

            rootChars = workRoot.Length / sizeof(WCHAR);
            totalChars = rootChars + 1 + ENC_VIEW_WORK_ROOT_HASH_CHARS +
                         1 + ENC_SHADOW_ID_CHARS;

            if (totalChars > ENC_VIEW_MAX_PATH_CHARS) {
                EncViewFreePath(&workRoot);
                return STATUS_NAME_TOO_LONG;
            }

            buffer = ExAllocatePool2(POOL_FLAG_NON_PAGED,
                                     (SIZE_T)(totalChars + 1) * sizeof(WCHAR),
                                     ENC_POOL_TAG);

            if (buffer == NULL) {
                EncViewFreePath(&workRoot);
                return STATUS_INSUFFICIENT_RESOURCES;
            }

            cursor = 0;
            RtlCopyMemory(buffer + cursor, workRoot.Buffer, workRoot.Length);
            cursor += rootChars;
            buffer[cursor++] = L'\\';

            EncViewFormatFileId(rootHashText, rootHash);
            RtlCopyMemory(buffer + cursor, rootHashText, sizeof(rootHashText));
            cursor += ENC_VIEW_WORK_ROOT_HASH_CHARS;
            buffer[cursor++] = L'\\';

            EncViewFormatFileId(fileId, FileId);
            RtlCopyMemory(buffer + cursor, fileId, sizeof(fileId));
            cursor += ENC_SHADOW_ID_CHARS;
            buffer[cursor] = L'\0';

            BasePath->Buffer = buffer;
            BasePath->Length = (USHORT)(cursor * sizeof(WCHAR));
            BasePath->MaximumLength = (USHORT)((cursor + 1) * sizeof(WCHAR));

            EncViewFreePath(&workRoot);
            return STATUS_SUCCESS;
        }

        if (workStatus != STATUS_OBJECT_NAME_NOT_FOUND &&
            workStatus != STATUS_OBJECT_PATH_NOT_FOUND &&
            workStatus != STATUS_NOT_FOUND) {
            return workStatus;
        }
    }

    rootChars = Root->Length / sizeof(WCHAR);
    totalChars = rootChars + ENC_SHADOW_INSERT_CHARS;

    if (totalChars > ENC_VIEW_MAX_PATH_CHARS) {
        return STATUS_NAME_TOO_LONG;
    }

    buffer = ExAllocatePool2(POOL_FLAG_NON_PAGED,
                             (totalChars + 1) * sizeof(WCHAR),
                             ENC_POOL_TAG);

    if (buffer == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    cursor = 0;

    RtlCopyMemory(buffer + cursor, Root->Buffer, Root->Length);
    cursor += rootChars;

    buffer[cursor++] = L'\\';

    for (i = 0; i < ENC_SHADOW_DIR_NAME_LENGTH; i++) {
        buffer[cursor++] = ENC_SHADOW_DIR_NAME[i];
    }

    buffer[cursor++] = L'\\';

    EncViewFormatFileId(fileId, FileId);
    RtlCopyMemory(buffer + cursor, fileId, sizeof(fileId));
    cursor += ENC_SHADOW_ID_CHARS;

    buffer[cursor] = L'\0';

    BasePath->Buffer = buffer;
    BasePath->Length = (USHORT)(totalChars * sizeof(WCHAR));
    BasePath->MaximumLength = (USHORT)((totalChars + 1) * sizeof(WCHAR));

    return STATUS_SUCCESS;
}


//
// Multi-image stage 4.2a: directory lifecycle sync helpers.
//
// A main-image directory owns no FileId of its own, but every encrypted file
// below it has a shadow at
//     <root>\__@BFiles\<FileId>\IMG-<ImageId>\<relative-dir>\...
// so a directory rename is one directory rename per (FileId, ImageId):
//     ...\<relative-dir>  ->  ...\<new-relative-dir>
// A directory delete only has to remove the now-empty shadow directories
// (Windows deletes a directory only when it is empty, and each file delete
// already removed its own shadow file).
//


NTSTATUS
EncViewBuildShadowRootPath(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING Root,
    _Out_ PUNICODE_STRING Path
    )
{
    ULONG rootChars;
    ULONG totalChars;
    ULONG cursor = 0;
    PWCH buffer;
    UNICODE_STRING workRoot;
    BOOLEAN workAvailable = FALSE;
    NTSTATUS workStatus;
    ULONGLONG rootHash;
    WCHAR rootHashText[ENC_VIEW_WORK_ROOT_HASH_CHARS];

    RtlZeroMemory(Path, sizeof(*Path));
    RtlZeroMemory(&workRoot, sizeof(workRoot));

    if (Instance != NULL) {
        workStatus = EncViewBuildWorkViewsRoot(Instance,
                                               Root,
                                               &workRoot,
                                               &workAvailable);

        if (workAvailable) {
            rootHash = EncPolicyHashRoot(Root);

            if (rootHash == 0) {
                EncViewFreePath(&workRoot);
                return STATUS_INVALID_PARAMETER;
            }

            rootChars = workRoot.Length / sizeof(WCHAR);
            totalChars = rootChars + 1 + ENC_VIEW_WORK_ROOT_HASH_CHARS;

            if (totalChars > ENC_VIEW_MAX_PATH_CHARS) {
                EncViewFreePath(&workRoot);
                return STATUS_NAME_TOO_LONG;
            }

            buffer = ExAllocatePool2(POOL_FLAG_NON_PAGED,
                                     (SIZE_T)(totalChars + 1) * sizeof(WCHAR),
                                     ENC_POOL_TAG);

            if (buffer == NULL) {
                EncViewFreePath(&workRoot);
                return STATUS_INSUFFICIENT_RESOURCES;
            }

            RtlCopyMemory(buffer, workRoot.Buffer, workRoot.Length);
            cursor = rootChars;
            buffer[cursor++] = L'\\';

            EncViewFormatFileId(rootHashText, rootHash);
            RtlCopyMemory(buffer + cursor, rootHashText, sizeof(rootHashText));
            cursor += ENC_VIEW_WORK_ROOT_HASH_CHARS;
            buffer[cursor] = L'\0';

            Path->Buffer = buffer;
            Path->Length = (USHORT)(totalChars * sizeof(WCHAR));
            Path->MaximumLength = (USHORT)((totalChars + 1) * sizeof(WCHAR));

            EncViewFreePath(&workRoot);
            return STATUS_SUCCESS;
        }

        if (workStatus != STATUS_OBJECT_NAME_NOT_FOUND &&
            workStatus != STATUS_OBJECT_PATH_NOT_FOUND &&
            workStatus != STATUS_NOT_FOUND) {
            return workStatus;
        }
    }

    rootChars = Root->Length / sizeof(WCHAR);
    totalChars = rootChars + 1 + ENC_SHADOW_DIR_NAME_LENGTH;

    if (totalChars > ENC_VIEW_MAX_PATH_CHARS) {
        return STATUS_NAME_TOO_LONG;
    }

    buffer = ExAllocatePool2(POOL_FLAG_NON_PAGED,
                             (totalChars + 1) * sizeof(WCHAR),
                             ENC_POOL_TAG);

    if (buffer == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    RtlCopyMemory(buffer, Root->Buffer, Root->Length);
    cursor = rootChars;
    buffer[cursor++] = L'\\';
    RtlCopyMemory(buffer + cursor,
                  ENC_SHADOW_DIR_NAME,
                  ENC_SHADOW_DIR_NAME_LENGTH * sizeof(WCHAR));
    cursor += ENC_SHADOW_DIR_NAME_LENGTH;
    buffer[cursor] = L'\0';

    Path->Buffer = buffer;
    Path->Length = (USHORT)(totalChars * sizeof(WCHAR));
    Path->MaximumLength = (USHORT)((totalChars + 1) * sizeof(WCHAR));

    return STATUS_SUCCESS;
}


BOOLEAN
EncViewImageNameToId(
    _In_reads_(NameChars) const WCHAR *Name,
    _In_ ULONG NameChars,
    _Out_ PULONGLONG ImageId
    )
{
    ULONG i;

    *ImageId = 0;

    if (NameChars != ENC_SHADOW_IMAGE_NAME_CHARS) {
        return FALSE;
    }

    if (RtlUpcaseUnicodeChar(Name[0]) != L'I' ||
        RtlUpcaseUnicodeChar(Name[1]) != L'M' ||
        RtlUpcaseUnicodeChar(Name[2]) != L'G' ||
        Name[3] != L'-') {
        return FALSE;
    }

    for (i = 0; i < ENC_SHADOW_ID_CHARS; i++) {
        if (!EncViewIsHexDigit(Name[ENC_SHADOW_IMAGE_PREFIX_CHARS + i])) {
            return FALSE;
        }
    }

    *ImageId = EncViewHexToUlong64(Name + ENC_SHADOW_IMAGE_PREFIX_CHARS,
                                   ENC_SHADOW_ID_CHARS);
    return TRUE;
}
