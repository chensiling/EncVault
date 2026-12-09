/*++

Module Name:

    Main.c

Abstract:

    Driver entry point, filter registration and instance/unload handling for
    the DrvEncVault minifilter.

    Load, attach to local disk volumes, unload cleanly (phase 1). DriverEntry
    also brings up the CNG provider (phase 3) and the ETW provider; no key
 material lives here - the master key never enters the kernel.
    The user-mode communication port arrives in phase 4.

Environment:

    Kernel mode (file system minifilter)

--*/

#include "Driver.h"
#include "ViewRecovery.h"
#include "FaultInjection.h"
#include "FilePermissions.h"
#include "ViewPrivate.h"
#include "Checkout.h"
#include "EncFileOps.h"

//
// Set by DriverEntry, cleared by the unload callback.
//
PFLT_FILTER g_EncFilter = NULL;

//
// Prototypes
//

DRIVER_INITIALIZE DriverEntry;

static PCSTR
EncDeviceTypeName(
    _In_ DEVICE_TYPE DeviceType
    );

static PCSTR
EncFilesystemTypeName(
    _In_ FLT_FILESYSTEM_TYPE FilesystemType
    );

NTSTATUS
EncUnload(
    _In_ FLT_FILTER_UNLOAD_FLAGS Flags
    );

static
VOID
EncDriverTeardown(
    VOID
    );

NTSTATUS
EncInstanceSetup(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ FLT_INSTANCE_SETUP_FLAGS Flags,
    _In_ DEVICE_TYPE VolumeDeviceType,
    _In_ FLT_FILESYSTEM_TYPE VolumeFilesystemType
    );

NTSTATUS
EncInstanceQueryTeardown(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ FLT_INSTANCE_QUERY_TEARDOWN_FLAGS Flags
    );

#ifdef ALLOC_PRAGMA
#pragma alloc_text(INIT, DriverEntry)
#pragma alloc_text(PAGE, EncUnload)
#pragma alloc_text(PAGE, EncInstanceSetup)
#pragma alloc_text(PAGE, EncInstanceQueryTeardown)
#endif

//
// Filter registration.
//
// Flags is 0 on purpose: FLTFL_REGISTRATION_DO_NOT_SUPPORT_SERVICE_STOP is
// *not* set, so the filter stays stoppable by the service control manager and
// by "fltmc unload" - which is what the phase-1 acceptance test cycles
////
//
// Name provider (Filter Verifier).
//
// The sandbox and shadow create paths complete IRP_MJ_CREATE with
// STATUS_REPARSE after IoReplaceFileObjectName, so the filter manager needs a
// provider that can answer name queries for the resulting file objects.
//
// Safety rules learned the hard way (2026-12-07, Explorer right-click hung the
// whole system until reboot):
//
//   * A name provider runs with the filter manager's name lock held. The
//     normalized-name query (FLT_FILE_NAME_NORMALIZED) goes back through the
//     name manager and deadlocks there, so GenerateFileName refuses every
//     format except OPENED; FltMgr then re-asks for the opened name and
//     normalizes the components itself (NormalizeNameComponent below).
//   * NormalizeNameComponent must not do any I/O for the same reason; it only
//     copies the component (the driver never renames one).
//
static
NTSTATUS
EncGenerateFileName(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT FileObject,
    _In_opt_ PFLT_CALLBACK_DATA CallbackData,
    _In_ FLT_FILE_NAME_OPTIONS NameOptions,
    _Out_ PBOOLEAN CacheFileNameInformation,
    _Out_ PFLT_NAME_CONTROL FileName
    )
{
    NTSTATUS status;
    PFLT_FILE_NAME_INFORMATION info = NULL;

    UNREFERENCED_PARAMETER(CallbackData);

    *CacheFileNameInformation = FALSE;

    //
    // Only the opened name: see the deadlock note above. Any other format is
    // the filter manager's job to build from it.
    //
    if ((NameOptions & 0x0F) != FLT_FILE_NAME_OPENED) {
        return STATUS_NOT_SUPPORTED;
    }

    status = FltGetFileNameInformationUnsafe(
                 FileObject, Instance,
                 FLT_FILE_NAME_OPENED | FLT_FILE_NAME_QUERY_DEFAULT, &info);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = FltCheckAndGrowNameControl(FileName, info->Name.Length);
    if (NT_SUCCESS(status)) {
        FileName->Name.Length = info->Name.Length;
        RtlCopyMemory(FileName->Name.Buffer, info->Name.Buffer,
                      info->Name.Length);
        *CacheFileNameInformation = TRUE;
    }

    FltReleaseFileNameInformation(info);
    return status;
}

//
// The driver never changes an individual component (a redirect replaces the
// whole file object name), so the expansion is the component itself. The copy
// is NUL-terminated and buffer-bounded; no I/O, no allocations.
//
static
NTSTATUS
EncNormalizeNameComponentInternal(
    _In_ PCUNICODE_STRING Component,
    _Out_writes_bytes_(ExpandComponentNameLength) PFILE_NAMES_INFORMATION ExpandComponentName,
    _In_ ULONG ExpandComponentNameLength
    )
{
    ULONG required;

    if (Component == NULL || ExpandComponentName == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    required = FIELD_OFFSET(FILE_NAMES_INFORMATION, FileName) +
               Component->Length + sizeof(WCHAR);
    if (ExpandComponentNameLength < required) {
        return STATUS_BUFFER_OVERFLOW;
    }

    ExpandComponentName->FileNameLength = Component->Length;
    RtlCopyMemory(ExpandComponentName->FileName, Component->Buffer,
                  Component->Length);
    ExpandComponentName->FileName[Component->Length / sizeof(WCHAR)] = L'\0';
    return STATUS_SUCCESS;
}

static
NTSTATUS
EncNormalizeNameComponent(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING ParentDirectory,
    _In_ USHORT VolumeNameLength,
    _In_ PCUNICODE_STRING Component,
    _Out_writes_bytes_(ExpandComponentNameLength) PFILE_NAMES_INFORMATION ExpandComponentName,
    _In_ ULONG ExpandComponentNameLength,
    _In_ FLT_NORMALIZE_NAME_FLAGS Flags,
    _Inout_ PVOID *NormalizationContext
    )
{
    UNREFERENCED_PARAMETER(Instance);
    UNREFERENCED_PARAMETER(ParentDirectory);
    UNREFERENCED_PARAMETER(VolumeNameLength);
    UNREFERENCED_PARAMETER(Flags);
    UNREFERENCED_PARAMETER(NormalizationContext);

    return EncNormalizeNameComponentInternal(Component, ExpandComponentName,
                                             ExpandComponentNameLength);
}

static
NTSTATUS
EncNormalizeNameComponentEx(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT FileObject,
    _In_ PCUNICODE_STRING ParentDirectory,
    _In_ USHORT VolumeNameLength,
    _In_ PCUNICODE_STRING Component,
    _Out_writes_bytes_(ExpandComponentNameLength) PFILE_NAMES_INFORMATION ExpandComponentName,
    _In_ ULONG ExpandComponentNameLength,
    _In_ FLT_NORMALIZE_NAME_FLAGS Flags,
    _Inout_ PVOID *NormalizationContext
    )
{
    UNREFERENCED_PARAMETER(Instance);
    UNREFERENCED_PARAMETER(FileObject);
    UNREFERENCED_PARAMETER(ParentDirectory);
    UNREFERENCED_PARAMETER(VolumeNameLength);
    UNREFERENCED_PARAMETER(Flags);
    UNREFERENCED_PARAMETER(NormalizationContext);

    return EncNormalizeNameComponentInternal(Component, ExpandComponentName,
                                             ExpandComponentNameLength);
}

static
VOID
EncNormalizeContextCleanup(
    _In_opt_ PVOID *NormalizationContext
    )
{
    UNREFERENCED_PARAMETER(NormalizationContext);
}

CONST FLT_REGISTRATION EncFilterRegistration = {

    sizeof(FLT_REGISTRATION),   // Size
    FLT_REGISTRATION_VERSION,   // Version
    0,                          // Flags

    EncContextRegistration,     // ContextRegistration (stream context)
    EncCallbacks,               // OperationRegistration

    EncUnload,                  // FilterUnloadCallback
    EncInstanceSetup,           // InstanceSetupCallback
    EncInstanceQueryTeardown,   // InstanceQueryTeardownCallback
    NULL,                       // InstanceTeardownStartCallback
    EncRecoveryDetach,          // InstanceTeardownCompleteCallback

    EncGenerateFileName,        // GenerateFileNameCallback
    EncNormalizeNameComponent,  // NormalizeNameComponentCallback
    EncNormalizeContextCleanup, // NormalizeContextCleanupCallback
    NULL,                       // TransactionNotificationCallback
    EncNormalizeNameComponentEx,// NormalizeNameComponentExCallback
    NULL                        // SectionNotificationCallback
};

NTSTATUS
DriverEntry(
    _In_ PDRIVER_OBJECT DriverObject,
    _In_ PUNICODE_STRING RegistryPath
    )
/*++

Routine Description:

    Registers the minifilter with the filter manager and starts filtering.

    Order matters: FltRegisterFilter must be called before any other filter
    operation, and FltStartFiltering only after all global state is ready -
    volumes are attached as soon as it returns.

    Every failure after the first allocation runs through EncDriverTeardown
    below, so all of them release exactly the same resources in the same
    order.

Arguments:

    DriverObject - driver object created by the I/O manager for this driver.
        It must be the same pointer passed to FltRegisterFilter.

    RegistryPath - service key; Debug builds may consume an explicit save fault.

Return Value:

    STATUS_SUCCESS, or the failure that made the load fail. A failure makes
    the I/O manager unload the driver, so the partial initialization must be
    undone before returning.

--*/
{
    NTSTATUS status;
    PFLT_FILTER filter = NULL;

    //
    // Bring up the ETW provider before anything that can fail, so the
    // failures below reach TraceLogging. A failure here only costs the event
    // channel - TraceLoggingWrite degrades to a no-op - so report it on the
    // DbgPrintEx channel and keep going.
    //
    status = EncTracingRegister();

    if (!NT_SUCCESS(status)) {
        ENC_DBG("EncTracingRegister failed 0x%08X - failure events disabled\n",
                status);
    }

    //
    // CNG has to be up before any I/O can be decrypted. Failing here is fatal
    // on purpose: a filter that cannot decrypt must not attach and start
    // handing ciphertext to applications.
    //
    EncFaultInitialize(RegistryPath);
    status = EncCryptoInitialize();

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("EncCryptoInitialize", status);
        goto Exit;
    }

    //
    // The directory-listing verdict cache starts empty; its per-entry probes
    // are what EncPostDirectoryControl pays for. The export guard starts with
    // no recorded reader. Both are static state, so neither needs a teardown.
    //
    EncDirCacheInitialize();
    EncExportGuardInitialize();
    EncFilePermissionInitialize();
    EncContextRegistryInitialize();

    //
    // The box policy is armed only when the key service connects: it arrives
    // over the communication port as the first message after the handshake,
    // so all this does here is prepare the lookup state. Until then the box is
    // off, and with no service nothing encrypted can be read.
    //
    EncPolicyInitialize();

    //
    // Sandbox process-group state: the process table and the create-notify
    // routine used for helper inheritance. Static storage only, so this cannot
    // fail; the notify registration is best effort (EncSandboxInitialize logs
    // when it is unavailable).
    //
    EncSandboxInitialize();

    status = EncViewShadowLockInitialize();

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("EncViewShadowLockInitialize", status);
        goto Exit;
    }

    status = EncCheckoutLeaseInitialize();

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("EncCheckoutLeaseInitialize", status);
        goto Exit;
    }

    status = FltRegisterFilter(DriverObject,
                               &EncFilterRegistration,
                               &filter);

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("FltRegisterFilter", status);
        goto Exit;
    }

    g_EncFilter = filter;

    //
    // Phase 4: the port the key service connects to, created before
    // FltStartFiltering so no I/O can arrive before the driver can take key
    // requests - they fail closed until a service connects.
    //
    status = EncServiceInitialize();

    if (!NT_SUCCESS(status)) {
        //
        // The port routine already reported the failure and released its own
        // partial state; only the shared teardown is left.
        //
        goto Exit;
    }

    status = FltStartFiltering(g_EncFilter);

    if (!NT_SUCCESS(status)) {
        ENC_TRACE_ERROR("FltStartFiltering", status);
        goto Exit;
    }

    ENC_DBG("loaded\n");

Exit:
    if (!NT_SUCCESS(status)) {
        EncDriverTeardown();
    }

    return status;
}

NTSTATUS
EncUnload(
    _In_ FLT_FILTER_UNLOAD_FLAGS Flags
    )
/*++

Routine Description:

    Called by the filter manager when the filter is being unloaded (fltmc
    unload, sc stop/net stop, or driver unload at shutdown). Returning
    STATUS_FLT_DO_NOT_DETACH would refuse a non-mandatory unload; this filter
    always allows the unload - FltUnregisterFilter tears the instances down,
    which is also what wipes any DEK still resident (EncCleanupContext).

    The teardown itself is shared with DriverEntry's failure paths, so the
    unload order cannot drift from the load-failure order.

Arguments:

    Flags - FLTFL_FILTER_UNLOAD_MANDATORY is set when the unload cannot be
        refused (e.g. system shutdown).

Return Value:

    STATUS_SUCCESS.

--*/
{
    UNREFERENCED_PARAMETER(Flags);

    PAGED_CODE();

    ENC_DBG("unload\n");

    EncDriverTeardown();

    return STATUS_SUCCESS;
}

static
VOID
EncDriverTeardown(
    VOID
    )
/*++

Routine Description:

    Releases everything DriverEntry may have brought up. Called from the
    unload callback and from every DriverEntry failure path, which is why it
    lives in a plain, always-resident section: DriverEntry is INIT and the
    unload callback is PAGE, so neither attribute can be used here.

    The sequence below is the contract, not the reverse of the initialization
    order:

      1. close the communication port first, so no new service can connect;
      2. unregister the filter, which waits for instances and callbacks - the
         fence that makes steps 3-5 safe;
      3. free the policy lists;
      4. unlink the two ERESOURCEs from the kernel-wide resource list;
      5. close the CNG provider;
      6. unregister the ETW provider last, before the image can go away.

    Every callee is safe when its initialization never ran and when it is
    called twice; FltUnregisterFilter is the one exception, hence the explicit
    g_EncFilter check. Newly initialized resources must add their release here
    and keep that same "safe on a partial load" property.

--*/
{
    //
    // No new service connection after this; the filter manager tears the
    // existing one down as the instances go.
    //
    EncServiceShutdown();

    //
    // Wait for every instance and callback to come down. Must run even when
    // filtering never started: a failed FltStartFiltering still registered
    // the filter.
    //
    if (g_EncFilter != NULL) {
        FltUnregisterFilter(g_EncFilter);
        g_EncFilter = NULL;
    }

    //
    // Phase 3a: every stream context has been torn down by the unregister;
    // only the (empty) registry head remains.
    //
    EncContextRegistryUninitialize();

    //
    // Sandbox: remove the process-create notification first; it only touches
    // this module's static tables, which EncPolicyUninitialize does not own.
    //
    EncSandboxUninitialize();

    //
    // No callback can reference the policy lists anymore.
    //
    EncPolicyUninitialize();

    //
    // v11 permissions: no callback can reach the table after the filter is
    // unregistered above.
    //
    EncFilePermissionUninitialize();

    //
    // B1: no callback can reach the shadow rebuild path now.
    //
    EncViewShadowLockUninitialize();

    //
    // Phase 2a: no callback can reach the checkout lease table now.
    //
    EncCheckoutLeaseUninitialize();

    //
    // ...which is also the first moment these ERESOURCEs are guaranteed
    // unused. They must be deleted (not merely abandoned) before the image
    // goes away: ExInitializeResourceLite links them into a kernel-wide list,
    // and a dangling entry there corrupts it for every later resource delete.
    //
    EncServiceDeleteLock();

    //
    // No I/O can arrive anymore, so the CNG provider can go. Per-stream key
    // objects are destroyed by the context cleanup callbacks, which run as the
    // instances are torn down.
    //
    EncCryptoUninitialize();

    //
    // Last, and mandatory: ETW holds a callback into this image. Unregister
    // while the code is still mapped, i.e. before this routine returns.
    //
    EncTracingUnregister();
}

//
// Names for the two enums that show up in the attach/skip log, so a debugger
// transcript reads without an enum table at hand. The numeric value stays in
// the message - "attach: disk file system (8), NTFS (2)" - because that is
// what gets compared against !fltkd output and fltmc.
//
static PCSTR
EncDeviceTypeName(
    _In_ DEVICE_TYPE DeviceType
    )
{
    switch (DeviceType) {
    case FILE_DEVICE_DISK_FILE_SYSTEM:    return "disk";
    case FILE_DEVICE_CD_ROM_FILE_SYSTEM:  return "CD-ROM";
    case FILE_DEVICE_NETWORK_FILE_SYSTEM: return "network";
    case FILE_DEVICE_TAPE_FILE_SYSTEM:    return "tape";
    case FILE_DEVICE_VIRTUAL_DISK:        return "virtual disk";
    case FILE_DEVICE_FILE_SYSTEM:         return "file system";
    default:                              return "other";
    }
}

static PCSTR
EncFilesystemTypeName(
    _In_ FLT_FILESYSTEM_TYPE FilesystemType
    )
{
    switch (FilesystemType) {
    case FLT_FSTYPE_UNKNOWN: return "unknown";
    case FLT_FSTYPE_RAW:     return "RAW";
    case FLT_FSTYPE_NTFS:    return "NTFS";
    case FLT_FSTYPE_FAT:     return "FAT";
    case FLT_FSTYPE_CDFS:    return "CDFS";
    case FLT_FSTYPE_UDFS:    return "UDFS";
    case FLT_FSTYPE_EXFAT:   return "exFAT";
    case FLT_FSTYPE_LANMAN:  return "LanMan/SMB";
    case FLT_FSTYPE_WEBDAV:  return "WebDAV";
    case FLT_FSTYPE_RDPDR:   return "RDPDR";
    case FLT_FSTYPE_NFS:     return "NFS";
    case FLT_FSTYPE_REFS:    return "ReFS";
    case FLT_FSTYPE_CSVFS:   return "CSVFS";
    case FLT_FSTYPE_NPFS:    return "NPFS (pipes)";
    case FLT_FSTYPE_MSFS:    return "MSFS (mailslots)";
    default:                 return "other";
    }
}

NTSTATUS
EncInstanceSetup(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ FLT_INSTANCE_SETUP_FLAGS Flags,
    _In_ DEVICE_TYPE VolumeDeviceType,
    _In_ FLT_FILESYSTEM_TYPE VolumeFilesystemType
    )
/*++

Routine Description:

    Called once per volume, when the filter manager offers a new instance.
    Decides which volumes this filter attaches to.

    Phase 1 attaches to local disk volumes formatted with NTFS or ReFS, which
 is the scope the design targets. Network and removable
    volumes are skipped on purpose: a file can be moved to such a volume, but
    the wrapped DEK in its header is still unusable without a KEK from an
 authorized machine, so attaching there would only add
    I/O-path risk without adding protection.

Arguments:

    FltObjects - filter/instance/volume handles for this attach request.

    Flags - reason for the attach request.

    VolumeDeviceType - device type of the volume (FILE_DEVICE_DISK_FILE_SYSTEM
        for local disk volumes).

    VolumeFilesystemType - file system type (FLT_FSTYPE_NTFS, FLT_FSTYPE_REFS).

Return Value:

    STATUS_SUCCESS to attach, STATUS_FLT_DO_NOT_ATTACH to skip the volume.

--*/
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(Flags);

    PAGED_CODE();

    //
    // Skipping a volume is a policy decision, not a failure - normal-path
    // messages, and at TRACE level because they fire for every volume the
    // machine ever mounts.
    //
    if (VolumeDeviceType != FILE_DEVICE_DISK_FILE_SYSTEM) {
        ENC_DBG_LVL(DPFLTR_TRACE_LEVEL, "skip: %s (%u) is not a local disk volume\n",
                    EncDeviceTypeName(VolumeDeviceType), VolumeDeviceType);
        return STATUS_FLT_DO_NOT_ATTACH;
    }

    if (VolumeFilesystemType != FLT_FSTYPE_NTFS &&
        VolumeFilesystemType != FLT_FSTYPE_REFS) {
        ENC_DBG_LVL(DPFLTR_TRACE_LEVEL, "skip: %s (%u) is neither NTFS nor ReFS\n",
                    EncFilesystemTypeName(VolumeFilesystemType), VolumeFilesystemType);
        return STATUS_FLT_DO_NOT_ATTACH;
    }

    ENC_DBG("attach: %s (%u), %s (%u)\n",
            EncDeviceTypeName(VolumeDeviceType), VolumeDeviceType,
            EncFilesystemTypeName(VolumeFilesystemType), VolumeFilesystemType);

    return STATUS_SUCCESS;
}

NTSTATUS
EncInstanceQueryTeardown(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ FLT_INSTANCE_QUERY_TEARDOWN_FLAGS Flags
    )
/*++

Routine Description:

    Called for manual detach requests (fltmc detach, FltDetachVolume). Without
    this callback such requests would always fail; the skeleton has no reason
    to refuse one.

Arguments:

    FltObjects - filter/instance/volume handles of the instance being detached.

    Flags - origin of the detach request.

Return Value:

    STATUS_SUCCESS to allow the detach.

--*/
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(Flags);

    PAGED_CODE();

    return STATUS_SUCCESS;
}
