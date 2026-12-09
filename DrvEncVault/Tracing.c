/*++

Module Name:

    Tracing.c

Abstract:

    TraceLogging provider used for failure events (see Tracing.h for the
    normal-path / failure-path split).

Environment:

    Kernel mode

--*/

#include "Driver.h"

//
// Provider definition: name "DrvEncVault", GUID {ded73edc-631e-49b2-a8f1-df5d03ecb1e7}.
// The event metadata this generates is self-describing, so consumers need no
// manifest. The handle lands in .data, which is non-paged in this driver - a
// paged provider handle would be unusable from callbacks above APC_LEVEL.
//
TRACELOGGING_DEFINE_PROVIDER(
    g_hEncVaultTraceProvider,
    "DrvEncVault",
    (0xded73edc, 0x631e, 0x49b2, 0xa8, 0xf1, 0xdf, 0x5d, 0x03, 0xec, 0xb1, 0xe7));

NTSTATUS
EncTracingRegister(
    VOID
    )
/*++

Routine Description:

    Registers the ETW provider. Must run at PASSIVE_LEVEL, which is why it is
    called from DriverEntry.

    A failure is not fatal for the driver: TraceLoggingWrite and
    TraceLoggingUnregister both become safe no-ops, so only the event channel
    is lost (the caller reports that on the DbgPrintEx channel).

Return Value:

    NTSTATUS from EtwRegister.

--*/
{
    return TraceLoggingRegister(g_hEncVaultTraceProvider);
}

VOID
EncTracingUnregister(
    VOID
    )
/*++

Routine Description:

    Unregisters the ETW provider. Call before the driver image can be unloaded
    (unload callback, or the failure path of DriverEntry): ETW holds a callback
    into this driver, and firing it after the image is gone is a bugcheck.
    Unregistering an already-unregistered handle is a no-op, so this can be
    called unconditionally.

--*/
{
    TraceLoggingUnregister(g_hEncVaultTraceProvider);
}
