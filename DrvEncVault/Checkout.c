/*++

Module Name:

    Checkout.c

Abstract:

    Phase 2a single-writer lease for work checkout temp files. It is deliberately
    small: a fixed table keyed by the checkout path, owned by one process
    instance (PID + PsGetProcessStartKey). The first write open wins; another
    process can still open the file read-only but its write open fails with
    STATUS_SHARING_VIOLATION. A lease is released on commit or after the owner
    process exits (a stale entry is purged on the next acquisition).

Environment:

    Kernel mode; acquire/release at PASSIVE_LEVEL.

--*/

#include "Driver.h"
#include "Checkout.h"
#include "EncFileOps.h"

#define ENC_CHECKOUT_LEASE_SLOTS 64

typedef struct _ENC_CHECKOUT_LEASE {

    BOOLEAN Active;
    ULONGLONG PathHash;
    ULONGLONG ProcessStartKey;
    ULONG ProcessId;

} ENC_CHECKOUT_LEASE;

static ENC_CHECKOUT_LEASE g_EncCheckoutLeases[ENC_CHECKOUT_LEASE_SLOTS];
static ERESOURCE g_EncCheckoutLeaseLock;
static BOOLEAN g_EncCheckoutLeaseReady = FALSE;


static
ULONGLONG
EncCheckoutPathHash(
    _In_ PCUNICODE_STRING Path
    )
{
    UCHAR digest[32];
    ULONGLONG hash = 0;

    if (!NT_SUCCESS(EncFileHashUpcasedPath(Path, digest))) {
        return 0;
    }

    RtlCopyMemory(&hash, digest, sizeof(hash));
    return hash;
}


NTSTATUS
EncCheckoutLeaseInitialize(
    VOID
    )
{
    NTSTATUS status;

    if (g_EncCheckoutLeaseReady) {
        return STATUS_SUCCESS;
    }

    RtlZeroMemory(g_EncCheckoutLeases, sizeof(g_EncCheckoutLeases));
    status = ExInitializeResourceLite(&g_EncCheckoutLeaseLock);

    if (NT_SUCCESS(status)) {
        g_EncCheckoutLeaseReady = TRUE;
    }

    return status;
}


VOID
EncCheckoutLeaseUninitialize(
    VOID
    )
{
    if (!g_EncCheckoutLeaseReady) {
        return;
    }

    g_EncCheckoutLeaseReady = FALSE;
    ExDeleteResourceLite(&g_EncCheckoutLeaseLock);
    RtlZeroMemory(g_EncCheckoutLeases, sizeof(g_EncCheckoutLeases));
}


NTSTATUS
EncCheckoutLeaseAcquire(
    _In_ PCUNICODE_STRING CheckoutPath
    )
{
    ULONGLONG hash;
    ULONGLONG startKey;
    ULONG processId;
    ENC_CHECKOUT_LEASE *slot = NULL;
    NTSTATUS status = STATUS_SHARING_VIOLATION;
    ULONG i;

    if (!g_EncCheckoutLeaseReady ||
        KeGetCurrentIrql() != PASSIVE_LEVEL ||
        CheckoutPath == NULL || CheckoutPath->Buffer == NULL) {

        return STATUS_SHARING_VIOLATION;
    }

    hash = EncCheckoutPathHash(CheckoutPath);

    if (hash == 0) {
        return STATUS_SHARING_VIOLATION;
    }

    processId = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
    startKey = PsGetProcessStartKey(PsGetCurrentProcess());

    ExAcquireResourceExclusiveLite(&g_EncCheckoutLeaseLock, TRUE);

    for (i = 0; i < ENC_CHECKOUT_LEASE_SLOTS; i++) {

        ENC_CHECKOUT_LEASE *entry = &g_EncCheckoutLeases[i];

        if (!entry->Active) {
            if (slot == NULL) {
                slot = entry;
            }
            continue;
        }

        if (entry->PathHash != hash) {
            continue;
        }

        if (entry->ProcessId == processId &&
            entry->ProcessStartKey == startKey) {
            status = STATUS_SUCCESS;
            goto Exit;
        }

        //
        // The owner may have exited. Check the PID and start key before
        // treating the lease as live; a recycled PID with a different start
        // key is stale.
        //
        {
            PEPROCESS owner = NULL;

            if (NT_SUCCESS(PsLookupProcessByProcessId(
                               (HANDLE)(ULONG_PTR)entry->ProcessId,
                               &owner))) {

                ULONGLONG ownerStart = PsGetProcessStartKey(owner);
                ObDereferenceObject(owner);

                if (ownerStart == entry->ProcessStartKey) {
                    status = STATUS_SHARING_VIOLATION;
                    goto Exit;
                }
            }

            entry->Active = FALSE;
        }

        if (slot == NULL) {
            slot = entry;
        }
    }

    if (slot == NULL) {
        status = STATUS_SHARING_VIOLATION;
        goto Exit;
    }

    slot->Active = TRUE;
    slot->PathHash = hash;
    slot->ProcessStartKey = startKey;
    slot->ProcessId = processId;
    status = STATUS_SUCCESS;

Exit:
    ExReleaseResourceLite(&g_EncCheckoutLeaseLock);
    return status;
}


VOID
EncCheckoutLeaseRelease(
    _In_ PCUNICODE_STRING CheckoutPath
    )
{
    ULONGLONG hash;
    ULONG i;

    if (!g_EncCheckoutLeaseReady ||
        KeGetCurrentIrql() != PASSIVE_LEVEL ||
        CheckoutPath == NULL || CheckoutPath->Buffer == NULL) {
        return;
    }

    hash = EncCheckoutPathHash(CheckoutPath);

    if (hash == 0) {
        return;
    }

    ExAcquireResourceExclusiveLite(&g_EncCheckoutLeaseLock, TRUE);

    for (i = 0; i < ENC_CHECKOUT_LEASE_SLOTS; i++) {
        if (g_EncCheckoutLeases[i].Active &&
            g_EncCheckoutLeases[i].PathHash == hash) {
            g_EncCheckoutLeases[i].Active = FALSE;
        }
    }

    ExReleaseResourceLite(&g_EncCheckoutLeaseLock);
}
