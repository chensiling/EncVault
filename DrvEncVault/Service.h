/*++

Module Name:

    Service.h

Abstract:

 The user-mode key service side of the driver.

    The driver never holds or derives key-encryption material. Every DEK it
    uses was unwrapped by EncService.exe, which holds the MK/KEK in user-mode
    memory; the driver only carries the file's WrappedDek to the service and
    the plaintext DEK back (EncProtocol.h). Creating an encrypted file is the
    other direction: the driver mints a random DEK and asks the service to wrap
    it, then stores the returned KeyId in the file header.

    Consequence, and it is the point of the phase: when the service is not
    connected - not started, crashed, restarted - every operation that needs
    the key fails closed (STATUS_DEVICE_NOT_READY). There is no fallback key
    of any kind in this driver.

    Protocol order, enforced here: the service connects, sends a handshake
    (its protocol version) and waits for the reply, and only then pushes the
 policy. Key requests can arrive at any time after the handshake.

Environment:

    Kernel mode (file system minifilter)

--*/

#ifndef _ENC_SERVICE_H_
#define _ENC_SERVICE_H_

#include <fltKernel.h>
#include "../Shared/EncProtocol.h"

//
// Creates the communication port. Called from DriverEntry after
// FltRegisterFilter and before FltStartFiltering; a failure is fatal - a
// filter that cannot talk to its key service must not attach and start
// handing out anything.
//
// The port carries an explicit security descriptor (administrators and SYSTEM
// only, which is what FltBuildDefaultSecurityDescriptor builds) and a maximum
// of one connection, so a local process cannot connect and push keys
////
NTSTATUS
EncServiceInitialize(
    VOID
    );

//
// Closes the server port, so no new connection can be accepted. Called from
// the unload callback *before* FltUnregisterFilter - the filter manager then
// tears the existing connection down, which is what runs the disconnect
// callback.
//
VOID
EncServiceShutdown(
    VOID
    );

//
// B14 control plane: box state. Locked suppresses the plaintext view (B image
// reads/writes and ordinary size translation) without unloading the driver or
// clearing the policy; untrusted raw A-image access is unaffected. Defaults to
// ACTIVE and resets to ACTIVE on every driver load.
//
BOOLEAN
EncServiceBoxIsActive(
    VOID
    );

VOID
EncServiceSetBoxState(
    _In_ ULONG State
    );

//
// v11: apply a lease granted by the service. Once the first lease is seen,
// expiry locks the box; ValidSeconds=0 (called from the disconnect path)
// locks it immediately. Any IRQL.
//
VOID
EncServiceSetLease(
    _In_ ULONG ValidSeconds
    );

//
// B14 control plane: convert one in-box plaintext file through the driver's
// own adoption/conversion path. The service passes a full NT device path; this
// function opens its own handle, validates the policy root, and calls the
// existing EncConvertFileInPlace. Force (B26/v10) skips the "already EDLP"
// probe so the sweep can repair a forged/invalid container by treating every
// current byte as plaintext. Must be called at PASSIVE_LEVEL.
//
NTSTATUS
EncConvertFileByPath(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING FullPath,
    _In_ BOOLEAN Force
    );

//
// Same conversion, but RequireInBox = FALSE lets the scratch commit convert a
// trusted save temp that lives outside the policy roots (Scratch.c). Never
// call this with FALSE for an ordinary box path from the control plane.
//
NTSTATUS
EncConvertFileByPathEx(
    _In_ PFLT_INSTANCE Instance,
    _In_ PCUNICODE_STRING FullPath,
    _In_ BOOLEAN Force,
    _In_ BOOLEAN RequireInBox
    );

//
// B26/v10: the forced-conversion control message arms an exact-path raw A
// open for its own kernel-mode handles (the application handle and the data
// handles EncConvertFileInPlace opens). Ordinary management/trusted opens are
// unaffected, so a write by EncService cannot bypass encryption by accident.
// Callable from the create callback.
//
BOOLEAN
EncServiceIsForceConvertOpen(
    _In_ PCUNICODE_STRING Path
    );

//
// Cheap pre-check for the create path: TRUE only while a forced conversion is
// armed, so the name query is skipped on every other kernel create.
//
BOOLEAN
EncServiceForceConvertArmed(
    VOID
    );

//
// Deletes the lock this module uses for the client-port handoff. Called from
// the unload callback *after* FltUnregisterFilter, when nothing can still be
// holding or waiting on it.
//
// Skipping this is a memory-corruption bug, not a leak: see the note in
// Service.c. Any ERESOURCE this driver initializes must be deleted before the
// image goes away.
//
VOID
EncServiceDeleteLock(
    VOID
    );

//
// Asks the service to unwrap a file's DEK. Returns STATUS_DEVICE_NOT_READY
// when no service is connected and STATUS_IO_TIMEOUT when the connected one
// did not answer in time - both mean "deny this I/O", never "use some other
// key".
//
// Must be called at PASSIVE_LEVEL (FltSendMessage waits).
//
NTSTATUS
EncServiceUnwrapDek(
    _In_reads_bytes_(ENC_KEY_ID_SIZE) const UCHAR *KeyId,
    _In_reads_bytes_(ENC_WRAPPED_DEK_SIZE) const UCHAR *WrappedDek,
    _Out_writes_bytes_(ENC_DEK_SIZE) UCHAR *Dek
    );

//
// Asks the service to wrap a freshly minted DEK and to say which KEK wrapped
// it (the KeyId is stored in the file header and selects the KEK on every
// later open). Same fail-closed contract, same IRQL requirement.
//
NTSTATUS
EncServiceWrapDek(
    _In_reads_bytes_(ENC_DEK_SIZE) const UCHAR *Dek,
    _Out_writes_bytes_(ENC_KEY_ID_SIZE) UCHAR *KeyId,
    _Out_writes_bytes_(ENC_WRAPPED_DEK_SIZE) UCHAR *WrappedDek
    );

//
// TRUE while a key service is connected and has completed the handshake.
//
// The data paths consult this on every operation that needs a DEK, including
// streams whose DEK is already in their context: the service owns the key
// lifecycle, and "service gone" must mean "deny now", not "keep serving with
// the key already in memory". A DEK stays in the context across the outage
// (it is not destroyed here), but no I/O may use it until a service is back.
//
// Any IRQL.
//
BOOLEAN
EncServiceIsAvailable(
    VOID
    );

//
// B14: record one denial/state event in the driver-side ring. Allocation-free
// and safe at APC_LEVEL or below; Path may be NULL (the event still records
// type/status/sequence). The service polls the ring through EncMsgEventPoll;
// nothing is sent on the control port from here, so a hot create/set-info path
// never blocks on the service.
//
VOID
EncServiceRecordEvent(
    _In_ ULONG Type,
    _In_ NTSTATUS Status,
    _In_opt_ PCUNICODE_STRING Path
    );

//
// B22-2c: record one box file-operation event (operation/result/encryption and
// an immutable path snapshot). Separate ring/message from the B14 denial event;
// allocation-free and safe at DISPATCH_LEVEL or below.
//
VOID
EncServiceRecordFileOp(
    _In_ ULONG Operation,
    _In_ ULONG Result,
    _In_ ULONG Encryption,
    _In_ NTSTATUS Status,
    _In_opt_ PCUNICODE_STRING Path,
    _In_opt_ PCUNICODE_STRING PreviousPath
    );

#endif // _ENC_SERVICE_H_
