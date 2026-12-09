/*++

Module Name:

    Crypto.c

Abstract:

    AES-256-GCM block crypto (see Crypto.h). Key wrapping is not here: since
    phase 4 the DEK is wrapped and unwrapped by EncService.exe, which holds
    the KEK - this driver has no KEK to wrap with (Service.c).

Environment:

    Kernel mode (file system minifilter)

--*/

#include "Driver.h"

//
// AES provider configured for GCM, opened once in DriverEntry. Key objects
// (one per file DEK) are created from it on demand.
//
static BCRYPT_ALG_HANDLE g_EncAesGcmProvider = NULL;

//
// Prototypes
//

static NTSTATUS
EncCryptoGcmCrypt(
    _In_ BCRYPT_KEY_HANDLE Key,
    _In_ BOOLEAN Encrypt,
    _In_reads_bytes_(ENC_GCM_NONCE_SIZE) const UCHAR *Nonce,
    _In_reads_bytes_(Length) const UCHAR *Input,
    _Out_writes_bytes_(Length) UCHAR *Output,
    _Inout_updates_bytes_(ENC_GCM_TAG_SIZE) UCHAR *Tag,
    _In_ ULONG Length
    );

NTSTATUS
EncCryptoInitialize(
    VOID
    )
/*++

Routine Description:

    Opens the AES provider and switches it to GCM. Called from DriverEntry;
    without it nothing can be decrypted, so the caller treats a failure as
    fatal rather than running half configured.

Return Value:

    NTSTATUS from CNG.

--*/
{
    NTSTATUS status;

    status = BCryptOpenAlgorithmProvider(&g_EncAesGcmProvider,
                                         BCRYPT_AES_ALGORITHM,
                                         NULL,
                                         0);

    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = BCryptSetProperty(g_EncAesGcmProvider,
                               BCRYPT_CHAINING_MODE,
                               (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
                               sizeof(BCRYPT_CHAIN_MODE_GCM),
                               0);

    if (!NT_SUCCESS(status)) {
        BCryptCloseAlgorithmProvider(g_EncAesGcmProvider, 0);
        g_EncAesGcmProvider = NULL;
    }

    return status;
}

VOID
EncCryptoUninitialize(
    VOID
    )
{
    if (g_EncAesGcmProvider != NULL) {
        BCryptCloseAlgorithmProvider(g_EncAesGcmProvider, 0);
        g_EncAesGcmProvider = NULL;
    }
}

NTSTATUS
EncCryptoOpenKey(
    _In_reads_bytes_(ENC_DEK_SIZE) const UCHAR *Dek,
    _Out_ BCRYPT_KEY_HANDLE *Key
    )
/*++

Routine Description:

    Creates a symmetric key object for one DEK. Passed NULL for the key object
    buffer so CNG allocates it; the caller destroys the handle (and with it the
    key material) via EncCryptoDestroyKey.

--*/
{
    if (g_EncAesGcmProvider == NULL) {
        return STATUS_DEVICE_NOT_READY;
    }

    return BCryptGenerateSymmetricKey(g_EncAesGcmProvider,
                                      Key,
                                      NULL,
                                      0,
                                      (PUCHAR)Dek,
                                      ENC_DEK_SIZE,
                                      0);
}

VOID
EncCryptoDestroyKey(
    _In_ BCRYPT_KEY_HANDLE Key
    )
{
    if (Key != NULL) {
        BCryptDestroyKey(Key);
    }
}

static NTSTATUS
EncCryptoGcmCrypt(
    _In_ BCRYPT_KEY_HANDLE Key,
    _In_ BOOLEAN Encrypt,
    _In_reads_bytes_(ENC_GCM_NONCE_SIZE) const UCHAR *Nonce,
    _In_reads_bytes_(Length) const UCHAR *Input,
    _Out_writes_bytes_(Length) UCHAR *Output,
    _Inout_updates_bytes_(ENC_GCM_TAG_SIZE) UCHAR *Tag,
    _In_ ULONG Length
    )
/*++

Routine Description:

    One GCM operation. On encrypt, *Tag receives the authentication tag; on
    decrypt, *Tag holds the tag to be verified and CNG returns
    STATUS_AUTH_TAG_MISMATCH if it does not check out - that is the tamper
    detection the per-block tags exist to carry. The tag is never appended to
    the output by CNG; the caller stores it where the layout says.

--*/
{
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;
    ULONG written = 0;
    NTSTATUS status;

    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);
    authInfo.pbNonce = (PUCHAR)Nonce;
    authInfo.cbNonce = ENC_GCM_NONCE_SIZE;
    authInfo.pbAuthData = NULL;          // the block index is already in the nonce
    authInfo.cbAuthData = 0;
    authInfo.pbTag = Tag;
    authInfo.cbTag = ENC_GCM_TAG_SIZE;

    if (Encrypt) {
        status = BCryptEncrypt(Key,
                               (PUCHAR)Input,
                               Length,
                               &authInfo,
                               NULL, 0,             // GCM does not take an IV
                               Output,
                               Length,
                               &written,
                               0);
    } else {
        status = BCryptDecrypt(Key,
                               (PUCHAR)Input,
                               Length,
                               &authInfo,
                               NULL, 0,
                               Output,
                               Length,
                               &written,
                               0);
    }

    if (NT_SUCCESS(status) && written != Length) {
        return STATUS_DATA_ERROR;
    }

    return status;
}

NTSTATUS
EncCryptoDecryptBlock(
    _In_ BCRYPT_KEY_HANDLE Key,
    _In_reads_bytes_(ENC_GCM_NONCE_SIZE) const UCHAR *Nonce,
    _In_reads_bytes_(ENC_DATA_BLOCK_SIZE) const UCHAR *Ciphertext,
    _In_reads_bytes_(ENC_GCM_TAG_SIZE) const UCHAR *Tag,
    _Out_writes_bytes_(ENC_DATA_BLOCK_SIZE) UCHAR *Plaintext
    )
{
    UCHAR tag[ENC_GCM_TAG_SIZE];

    //
    // EncCryptoGcmCrypt updates the tag buffer in place, so the stored tag is
    // copied first - it belongs to the file, not to this call.
    //
    RtlCopyMemory(tag, Tag, ENC_GCM_TAG_SIZE);

    return EncCryptoGcmCrypt(Key, FALSE, Nonce, Ciphertext, Plaintext, tag,
                             ENC_DATA_BLOCK_SIZE);
}

NTSTATUS
EncCryptoEncryptBlock(
    _In_ BCRYPT_KEY_HANDLE Key,
    _In_reads_bytes_(ENC_DATA_BLOCK_SIZE) const UCHAR *Plaintext,
    _Out_writes_bytes_(ENC_DATA_BLOCK_SIZE) UCHAR *Ciphertext,
    _Out_writes_bytes_(ENC_GCM_NONCE_SIZE) UCHAR *Nonce,
    _Out_writes_bytes_(ENC_GCM_TAG_SIZE) UCHAR *Tag
    )
/*++

Routine Description:

    Encrypts one block under a fresh random nonce (stored by the caller next
    to the block). Generating rather than deriving it is what makes rewriting
    a block safe: the (key, nonce) pair a previous version was written under
    is never used again, so GCM's nonce-reuse failure modes cannot arise from
 a rewrite or a read-modify-write.

--*/
{
    NTSTATUS status;

    status = BCryptGenRandom(NULL,
                             Nonce,
                             ENC_GCM_NONCE_SIZE,
                             BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (!NT_SUCCESS(status)) {
        return status;
    }

    return EncCryptoGcmCrypt(Key, TRUE, Nonce, Plaintext, Ciphertext, Tag,
                             ENC_DATA_BLOCK_SIZE);
}

NTSTATUS
EncCryptoRandomBytes(
    _Out_writes_bytes_(Length) PVOID Buffer,
    _In_ ULONG Length
    )
{
    return BCryptGenRandom(NULL,
                           Buffer,
                           Length,
                           BCRYPT_USE_SYSTEM_PREFERRED_RNG);
}
