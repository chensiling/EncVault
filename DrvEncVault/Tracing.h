/*++

Module Name:

    Tracing.h

Abstract:

    Logging for DrvEncVault. Two channels, chosen by whether the message
    describes *normal* progress or a *failure*:

      normal path   ENC_DBG(...)          -> DbgPrintEx(DPFLTR_IHVDRIVER_ID, ...)
                                           read directly from the kernel debugger
                                           (no DbgView / ETW session needed)

      failure path  ENC_TRACE_ERROR(...)  -> TraceLogging / ETW
      warning path  ENC_TRACE_WARNING(...)
                                           survives in an ETW trace without a
                                           debugger attached, and is
                                           self-describing (no manifest, no TMF)

    Rule of thumb: an unexpected NTSTATUS that we reject or propagate is a
    failure -> TraceLogging. A decision we took on purpose (skipping a volume,
    unloading, attaching) is normal progress -> ENC_DBG.

    Seeing the two channels:

      ENC_DBG output - DbgPrintEx honours a per-component mask that is 0x0 for
      IHVDRIVER by default, so nothing appears until it is enabled. Either

        * in WinDbg, once per boot:     ed nt!Kd_IHVDRIVER_Mask 0xf
        * on the target, persistent:    reg add "HKLM\SYSTEM\CurrentControlSet\
                                          Control\Session Manager\Debug Print
                                          Filter" /v IHVDRIVER /t REG_DWORD /d 15
          (0xf enables every level; a reboot is required for the registry form)

      TraceLogging events - capture through the WPR profile, not a plain
      logman session: a kernel-mode provider's self-describing metadata is
      only collected when the profile sets NonPagedMemory="true" (see
      tools\DrvEncVault.wprp for why):

        tools\dev-filter.ps1 trace-start    # wpr -start tools\DrvEncVault.wprp
        ... reproduce the failure ...
        tools\dev-filter.ps1 trace-stop     # wpr -stop tools\enc.etl
        # open enc.etl in TraceView (payload renders as JSON) or WPA (typed,
        # sortable columns). Self-describing: no TMF, no PDB, decodes anywhere.

Environment:

    Kernel mode

--*/

#ifndef _ENC_TRACING_H_
#define _ENC_TRACING_H_

#include <TraceLoggingProvider.h>   // needs wdm.h first - fltKernel.h provides it

//
// {ded73edc-631e-49b2-a8f1-df5d03ecb1e7}
//
TRACELOGGING_DECLARE_PROVIDER(g_hEncVaultTraceProvider);

//
// TRACE_LEVEL_* live in shared\evntrace.h, which wdm.h only pulls in when WPP
// is enabled (RUN_WPP). This driver does not use WPP, so provide the levels
// used here if nothing else has - the values match evntrace.h.
//
#ifndef TRACE_LEVEL_ERROR
#define TRACE_LEVEL_ERROR       2
#define TRACE_LEVEL_WARNING     3
#define TRACE_LEVEL_INFORMATION 4
#define TRACE_LEVEL_VERBOSE     5
#endif

//
// Normal-path message, visible in the kernel debugger, at INFO level. Keep to
// a literal format string:
//     ENC_DBG("attach: %s (%u)\n", EncDeviceTypeName(type), type);
//
#define ENC_DBG(...) \
    ENC_DBG_LVL(DPFLTR_INFO_LEVEL, __VA_ARGS__)

//
// Same, with an explicit level: DPFLTR_ERROR_LEVEL (0), DPFLTR_WARNING_LEVEL
// (1), DPFLTR_TRACE_LEVEL (2), DPFLTR_INFO_LEVEL (3). Use TRACE for
// high-frequency decisions that would otherwise drown the log - every volume
// the filter declines to attach to, for instance. The mask enabled by
// "dbgprint" (0xF) covers every level.
//
#define ENC_DBG_LVL(level, ...) \
    DbgPrintEx(DPFLTR_IHVDRIVER_ID, (level), "DrvEncVault: " __VA_ARGS__)

//
// Failure-path events. Same event name and field set for every failure, with
// the failing operation as a field, so a consumer can filter on either.
//
// Call these with an operation string literal and the NTSTATUS that was
// returned (or the status the request is being failed with):
//
//     ENC_TRACE_ERROR("FltRegisterFilter", status);
//
// Both the operation string and the field names are compile-time constants in
// .rdata, and the event carries no pageable data, so these are safe to call
// from operation callbacks that may run above APC_LEVEL (phase 3+).
//
#define ENC_TRACE_ERROR(operation, status) \
    ENC_TRACE_WRITE(TRACE_LEVEL_ERROR, operation, status)

#define ENC_TRACE_WARNING(operation, status) \
    ENC_TRACE_WRITE(TRACE_LEVEL_WARNING, operation, status)

#define ENC_TRACE_WRITE(level, operation, status)                          \
    TraceLoggingWrite(                                                     \
        g_hEncVaultTraceProvider,                                          \
        "EncFailure",                                                      \
        TraceLoggingLevel(level),                                          \
        TraceLoggingString((operation), "Operation"),                      \
        TraceLoggingUInt32((ULONG)(status), "Status"),                     \
        TraceLoggingUInt32(KeGetCurrentIrql(), "Irql"))

//
// Provider lifetime. Register in DriverEntry *before* the first operation
// that can fail, unregister before the driver image goes away - ETW keeps a
// callback into the driver, so leaving a provider registered across an unload
// (including a failed DriverEntry) crashes the system. Unregistering an
// unregistered handle is a safe no-op.
//
NTSTATUS EncTracingRegister(VOID);
VOID EncTracingUnregister(VOID);

#endif // _ENC_TRACING_H_
