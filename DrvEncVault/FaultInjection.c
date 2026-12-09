#include "Driver.h"
#include "FaultInjection.h"

#if DBG
// Read once before filtering starts; immutable thereafter except for the CAS.
// No registry I/O, allocation or new locks in the EOF worker.
static WCHAR g_EncFaultTargetBuffer[1024];
static UNICODE_STRING g_EncFaultTarget;
static volatile LONG g_EncFaultRemaining;
static ULONG g_EncFaultStage;

VOID
EncFaultInitialize(_In_ PUNICODE_STRING RegistryPath)
{
    OBJECT_ATTRIBUTES attributes;
    HANDLE key = NULL;
    UNICODE_STRING onceName = RTL_CONSTANT_STRING(L"SaveFaultOnce");
    UNICODE_STRING targetName = RTL_CONSTANT_STRING(L"SaveFaultTarget");
    UNICODE_STRING stageName = RTL_CONSTANT_STRING(L"SaveFaultStage");
    UNICODE_STRING prefix = RTL_CONSTANT_STRING(L"\\Device\\");
    union {
        KEY_VALUE_PARTIAL_INFORMATION Aligned;
        UCHAR Bytes[FIELD_OFFSET(KEY_VALUE_PARTIAL_INFORMATION, Data) +
                    sizeof(g_EncFaultTargetBuffer)];
    } value;
    PKEY_VALUE_PARTIAL_INFORMATION info = &value.Aligned;
    ULONG returned = 0, once = 0, chars, i;
    NTSTATUS status;

    g_EncFaultRemaining = 0;
    RtlZeroMemory(&g_EncFaultTarget, sizeof(g_EncFaultTarget));
    InitializeObjectAttributes(&attributes, RegistryPath,
                               OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
    status = ZwOpenKey(&key, KEY_QUERY_VALUE | KEY_SET_VALUE, &attributes);
    if (!NT_SUCCESS(status)) { return; }
    status = ZwQueryValueKey(key, &onceName, KeyValuePartialInformation,
                            &value, sizeof(value), &returned);
    if (!NT_SUCCESS(status) || info->Type != REG_DWORD || info->DataLength != sizeof(once)) {
        goto Exit;
    }
    RtlCopyMemory(&once, info->Data, sizeof(once));
    // Consume persistent arming BEFORE enabling. Reload/crash must not re-arm.
    status = ZwDeleteValueKey(key, &onceName);
    if (!NT_SUCCESS(status) || once != 1) { goto Exit; }
    g_EncFaultStage = 1;
    status = ZwQueryValueKey(key, &stageName, KeyValuePartialInformation,
                             &value, sizeof(value), &returned);
    if (status != STATUS_OBJECT_NAME_NOT_FOUND) {
        if (!NT_SUCCESS(status) || info->Type != REG_DWORD ||
            info->DataLength != sizeof(g_EncFaultStage)) { goto Exit; }
        RtlCopyMemory(&g_EncFaultStage, info->Data, sizeof(g_EncFaultStage));
        if (g_EncFaultStage != 1 && g_EncFaultStage != 2) { goto Exit; }
    }
    status = ZwQueryValueKey(key, &targetName, KeyValuePartialInformation,
                            &value, sizeof(value), &returned);
    if (!NT_SUCCESS(status) || info->Type != REG_SZ ||
        info->DataLength < 2 * sizeof(WCHAR) ||
        info->DataLength > sizeof(g_EncFaultTargetBuffer) ||
        info->DataLength % sizeof(WCHAR) != 0) { goto Exit; }
    RtlCopyMemory(g_EncFaultTargetBuffer, info->Data, info->DataLength);
    chars = info->DataLength / sizeof(WCHAR);
    if (g_EncFaultTargetBuffer[chars - 1] != L'\0') { goto Exit; }
    for (i = 0; i + 1 < chars; ++i) {
        if (g_EncFaultTargetBuffer[i] == L'\0' ||
            g_EncFaultTargetBuffer[i] == L'*' || g_EncFaultTargetBuffer[i] == L'?') {
            goto Exit;
        }
    }
    g_EncFaultTarget.Buffer = g_EncFaultTargetBuffer;
    g_EncFaultTarget.Length = (USHORT)(info->DataLength - sizeof(WCHAR));
    g_EncFaultTarget.MaximumLength = (USHORT)sizeof(g_EncFaultTargetBuffer);
    if (!RtlPrefixUnicodeString(&prefix, &g_EncFaultTarget, TRUE)) { goto Exit; }
    g_EncFaultRemaining = 1;
    TraceLoggingWrite(g_hEncVaultTraceProvider, "EncSaveFaultArmed",
        TraceLoggingUnicodeString(&g_EncFaultTarget, "Target"),
        TraceLoggingString(g_EncFaultStage == 1 ? "eof-after-shadow-truncate" :
                           "eof-after-original-tail-mirror", "Stage"));
Exit:
    ZwClose(key);
}

static BOOLEAN
EncFaultConsume(_In_ PENC_STREAM_CONTEXT Context, _In_ ULONG NewPlainSize, _In_ ULONG Stage)
{
    if (Context->ViewKind != EncViewKindShadow || Context->PlainSize != 32768 ||
        Stage != g_EncFaultStage || NewPlainSize != (Stage == 1 ? 16384u : 21504u) ||
        EncContextOriginalPath(Context)->Buffer == NULL ||
        g_EncFaultTarget.Buffer == NULL ||
        !RtlEqualUnicodeString(EncContextOriginalPath(Context), &g_EncFaultTarget, TRUE) ||
        InterlockedCompareExchange(&g_EncFaultRemaining, 0, 1) != 1) {
        return FALSE;
    }
    TraceLoggingWrite(g_hEncVaultTraceProvider, "EncSaveFaultFired",
        TraceLoggingUnicodeString(&g_EncFaultTarget, "Target"),
        TraceLoggingString(Stage == 1 ? "eof-after-shadow-truncate" :
                           "eof-after-original-tail-mirror", "Stage"),
        TraceLoggingNTStatus(STATUS_DISK_FULL, "Status"));
    return TRUE;
}
BOOLEAN EncFaultEofAfterShadowTruncate(_In_ PENC_STREAM_CONTEXT Context, _In_ ULONG NewPlainSize)
{
    return EncFaultConsume(Context, NewPlainSize, 1);
}
BOOLEAN EncFaultEofAfterOriginalTailMirror(_In_ PENC_STREAM_CONTEXT Context, _In_ ULONG NewPlainSize)
{
    return EncFaultConsume(Context, NewPlainSize, 2);
}
#else
VOID EncFaultInitialize(_In_ PUNICODE_STRING RegistryPath)
{
    UNREFERENCED_PARAMETER(RegistryPath);
}
BOOLEAN EncFaultEofAfterShadowTruncate(_In_ PENC_STREAM_CONTEXT Context, _In_ ULONG NewPlainSize)
{
    UNREFERENCED_PARAMETER(Context);
    UNREFERENCED_PARAMETER(NewPlainSize);
    return FALSE;
}
BOOLEAN EncFaultEofAfterOriginalTailMirror(_In_ PENC_STREAM_CONTEXT Context, _In_ ULONG NewPlainSize)
{
    UNREFERENCED_PARAMETER(Context);
    UNREFERENCED_PARAMETER(NewPlainSize);
    return FALSE;
}
#endif
