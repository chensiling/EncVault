#ifndef _ENC_CHECKOUT_H_
#define _ENC_CHECKOUT_H_

#include "Driver.h"

//
// Phase 2a: single-writer lease for work checkout temp files. The lease is
// keyed by the checkout path and owned by one process instance; another
// process may still open the file read-only.
//
NTSTATUS
EncCheckoutLeaseInitialize(
    VOID
    );

VOID
EncCheckoutLeaseUninitialize(
    VOID
    );

NTSTATUS
EncCheckoutLeaseAcquire(
    _In_ PCUNICODE_STRING CheckoutPath
    );

VOID
EncCheckoutLeaseRelease(
    _In_ PCUNICODE_STRING CheckoutPath
    );

#endif // _ENC_CHECKOUT_H_
