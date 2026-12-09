/*++

Module Name:

    Crypto.h

Abstract:

    Block crypto for DrvEncVault, built on kernel-mode CNG (BCrypt*, provided
    by Ksecdd.sys and linked through cng.lib).

    Key wrapping is deliberately absent: the KEK lives in EncService.exe and
    the wrap/unwrap round trip goes over the communication port (Service.h,
    EncProtocol.h), so nothing in this file ever sees key-encryption material.

 Algorithm: AES-256-GCM, one authentication tag per 4 KB block.
    Each block's 96-bit GCM nonce is 12 random bytes generated anew by every
    write and stored inline right behind the block, ahead of its tag
    (Layout.h); a rewritten block therefore never reuses the (key, nonce)
    pair of its previous version. Nothing here needs sector-aligned offsets,
    because the data path never forwards a rewritten IRP.

    IRQL: every routine here runs at PASSIVE_LEVEL. The provider is opened
    without BCRYPT_PROV_DISPATCH, and the buffers handed to BCrypt* are
    non-paged, so a future phase that needs DISPATCH-level crypto has to
    revisit both that flag and this comment.

Environment:

    Kernel mode (file system minifilter)

--*/

#ifndef _ENC_CRYPTO_H_
#define _ENC_CRYPTO_H_

#include <fltKernel.h>
#include <bcrypt.h>
#include "EncFileHeader.h"

//
// Provider lifetime. EncCryptoInitialize is called from DriverEntry and must
// succeed before any I/O can be decrypted; EncCryptoUninitialize from the
// unload callback.
//
NTSTATUS
EncCryptoInitialize(
    VOID
    );

VOID
EncCryptoUninitialize(
    VOID
    );

//
// Symmetric key object for one data encryption key. Callers hold it in the
// stream context so a file's key is not re-derived on every block.
//
NTSTATUS
EncCryptoOpenKey(
    _In_reads_bytes_(ENC_DEK_SIZE) const UCHAR *Dek,
    _Out_ BCRYPT_KEY_HANDLE *Key
    );

VOID
EncCryptoDestroyKey(
    _In_ BCRYPT_KEY_HANDLE Key
    );

//
// One 4 KB block. Both work in place and are the only place a block's tag is
// produced or checked. EncryptBlock generates this block's nonce itself:
// fresh random bytes, so no two writes of the same block ever share one.
//
NTSTATUS
EncCryptoDecryptBlock(
    _In_ BCRYPT_KEY_HANDLE Key,
    _In_reads_bytes_(ENC_GCM_NONCE_SIZE) const UCHAR *Nonce,
    _In_reads_bytes_(ENC_DATA_BLOCK_SIZE) const UCHAR *Ciphertext,
    _In_reads_bytes_(ENC_GCM_TAG_SIZE) const UCHAR *Tag,
    _Out_writes_bytes_(ENC_DATA_BLOCK_SIZE) UCHAR *Plaintext
    );

NTSTATUS
EncCryptoEncryptBlock(
    _In_ BCRYPT_KEY_HANDLE Key,
    _In_reads_bytes_(ENC_DATA_BLOCK_SIZE) const UCHAR *Plaintext,
    _Out_writes_bytes_(ENC_DATA_BLOCK_SIZE) UCHAR *Ciphertext,
    _Out_writes_bytes_(ENC_GCM_NONCE_SIZE) UCHAR *Nonce,
    _Out_writes_bytes_(ENC_GCM_TAG_SIZE) UCHAR *Tag
    );

//
// Random bytes from the system-preferred RNG. Its one caller outside this
// module is phase 5's adoption path, which mints a fresh header (random DEK
// and FileNonce; block nonces stay inside EncCryptoEncryptBlock).
//
NTSTATUS
EncCryptoRandomBytes(
    _Out_writes_bytes_(Length) PVOID Buffer,
    _In_ ULONG Length
    );

#endif // _ENC_CRYPTO_H_
