/*++

Module Name:

    EncKeys.h

Abstract:

    The service's key material and the DEK wrap/unwrap primitives (Doc/02 §3).

    The KEK lives here and nowhere else - it never goes to the driver, which is
    the whole point of the split: the driver carries a file's WrappedDek to this
    process and gets the 32 plaintext DEK bytes back (EncProtocol.h).

    Two modes:

      dev    the fixed phase-3 test KEK ("EncVault-test-KEK-phase3-DEBUG-0",
             KeyId all zero). It is what tools\make-encrypted-file.ps1 wraps
             with, so the whole pre-phase-4 test corpus keeps working - and it
             is the key the fail-closed acceptance round uses.

      normal a random 32-byte KEK with a random 16-byte KeyId, stored
             DPAPI-protected (user scope) in a file this process owns. Honest
             limits of that: DPAPI defends the KEK against other users and
             against offline disk theft, not against an administrator on this
             machine (Doc/02 §3, §13) - TPM/Hello sealing is the documented next
             step and replaces this file without changing the protocol.

Environment:

    User mode.

--*/

#pragma once

#include "Common.h"

#include <string>

struct EncKeyStore {

    //
    // Which KEK this is. The driver copies it into every file header it mints,
    // and hands it back on every unwrap, so a file wrapped by a KEK this
    // service does not hold is refused with a real error instead of a
    // guessed key.
    //
    unsigned char KeyId[ENC_PROTO_KEY_ID_BYTES];

    unsigned char Kek[ENC_PROTO_DEK_BYTES];

    bool DevMode;
};

//
// Loads the key store, creating the DPAPI-protected KEK file on first run.
// On failure the caller must exit: a service without a KEK has nothing to
// offer and must not connect (fail closed).
//
bool
EncKeyStoreLoad(
    _Out_ EncKeyStore &Store,
    _In_ const std::wstring &KekFile,
    _In_ bool DevMode,
    _Out_ std::wstring &Error
    );

//
// Zeros the key material. Called before the process exits.
//
void
EncKeyStoreWipe(
    _Inout_ EncKeyStore &Store
    );

//
// Wraps a DEK under the store's KEK: AES-256-GCM, fresh random 12-byte nonce,
// the layout EncProtocol.h pins (nonce | ciphertext | tag | zero padding). The
// same bytes tools\make-encrypted-file.ps1 produces and the pre-phase-4 driver
// wrote, which is what keeps the test corpus verifiable from both ends.
//
bool
EncWrapDek(
    _In_ const EncKeyStore &Store,
    _In_reads_bytes_(ENC_PROTO_DEK_BYTES) const unsigned char *Dek,
    _Out_writes_bytes_(ENC_PROTO_WRAPPED_DEK_BYTES) unsigned char *Wrapped
    );

//
// The inverse. Returns STATUS_SUCCESS, STATUS_INVALID_PARAMETER (a KeyId this
// service does not hold) or STATUS_AUTH_TAG_MISMATCH (the wrap is corrupt or
// was produced under another KEK).
//
NTSTATUS
EncUnwrapDek(
    _In_ const EncKeyStore &Store,
    _In_reads_bytes_(ENC_PROTO_KEY_ID_BYTES) const unsigned char *KeyId,
    _In_reads_bytes_(ENC_PROTO_WRAPPED_DEK_BYTES) const unsigned char *Wrapped,
    _Out_writes_bytes_(ENC_PROTO_DEK_BYTES) unsigned char *Dek
    );

//
// B13: decrypt one EDLP data block with a file's plaintext DEK. The layout is
// the driver's per-block one (Shared/EncProtocol.h / DrvEncVault/Layout.h):
// 4096-byte ciphertext, a 12-byte per-block random nonce and a 16-byte GCM tag.
// A tag mismatch returns false and writes nothing usable to Plain; the caller
// must fail the whole export, never emit a partial plaintext file.
//
bool
EncDecryptDataBlock(
    _In_reads_bytes_(ENC_PROTO_DEK_BYTES) const unsigned char *Dek,
    _In_reads_bytes_(ENC_WRAP_NONCE_BYTES) const unsigned char *Nonce,
    _In_reads_bytes_(Length) const unsigned char *Ciphertext,
    _In_reads_bytes_(ENC_WRAP_TAG_BYTES) const unsigned char *Tag,
    _Out_writes_bytes_(Length) unsigned char *Plaintext,
    _In_ ULONG Length
    );
