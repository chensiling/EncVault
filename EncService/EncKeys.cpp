/*++

Module Name:

    EncKeys.cpp

Abstract:

    See EncKeys.h.

Environment:

    User mode.

--*/

#include "EncKeys.h"

#include <bcrypt.h>

#include <vector>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "crypt32.lib")

//
// "EncVault-test-KEK-phase3-DEBUG-0" - byte for byte the key that used to live
// in the driver's Crypto.c (#if DBG) and that tools\make-encrypted-file.ps1
// still uses. Dev mode serves it so existing files and the generator keep
// working across the move of the key from kernel to user mode.
//
static const unsigned char g_EncTestKek[ENC_PROTO_DEK_BYTES] = {
    0x45, 0x6E, 0x63, 0x56, 0x61, 0x75, 0x6C, 0x74,
    0x2D, 0x74, 0x65, 0x73, 0x74, 0x2D, 0x4B, 0x45,
    0x4B, 0x2D, 0x70, 0x68, 0x61, 0x73, 0x65, 0x33,
    0x2D, 0x44, 0x45, 0x42, 0x55, 0x47, 0x2D, 0x30
};

//
// Plaintext layout inside the DPAPI blob, so a file that is not this service's
// (or a corrupted one) is rejected by construction rather than mis-read.
//
static const unsigned char g_EncKekFileMagic[8] = { 'E','N','C','K','E','K','0','1' };
static const DWORD g_EncKekFileVersion = 1;

#pragma pack(push, 1)
typedef struct _ENC_KEK_FILE {
    unsigned char Magic[8];
    DWORD Version;
    unsigned char KeyId[ENC_PROTO_KEY_ID_BYTES];
    unsigned char Kek[ENC_PROTO_DEK_BYTES];
} ENC_KEK_FILE;
#pragma pack(pop)

static_assert(sizeof(ENC_KEK_FILE) == 60, "KEK file layout changed");

//
// One AES provider for the process, switched to GCM. Opened on first use.
//
static BCRYPT_ALG_HANDLE g_EncAesGcm = NULL;

static
BCRYPT_ALG_HANDLE
EncGcmProvider(
    VOID
    )
{
    if (g_EncAesGcm == NULL) {
        BCRYPT_ALG_HANDLE provider = NULL;

        if (BCryptOpenAlgorithmProvider(&provider,
                                        BCRYPT_AES_ALGORITHM,
                                        NULL,
                                        0) < 0) {
            return NULL;
        }

        if (BCryptSetProperty(provider,
                              BCRYPT_CHAINING_MODE,
                              (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
                              sizeof(BCRYPT_CHAIN_MODE_GCM),
                              0) < 0) {
            BCryptCloseAlgorithmProvider(provider, 0);
            return NULL;
        }

        g_EncAesGcm = provider;
    }

    return g_EncAesGcm;
}

static
bool
EncGcmCrypt(
    _In_ bool Encrypt,
    _In_reads_bytes_(ENC_PROTO_DEK_BYTES) const unsigned char *Key,
    _In_reads_bytes_(ENC_WRAP_NONCE_BYTES) const unsigned char *Nonce,
    _In_reads_bytes_(Length) const unsigned char *Input,
    _Out_writes_bytes_(Length) unsigned char *Output,
    _Inout_updates_bytes_(ENC_WRAP_TAG_BYTES) unsigned char *Tag,
    _In_ ULONG Length
    )
/*++

Routine Description:

    One AES-256-GCM operation - the user-mode twin of the driver's
    EncCryptoGcmCrypt, and of what make-encrypted-file.ps1 does through
    bcrypt.dll. On encrypt *Tag receives the tag; on decrypt it holds the tag
    to verify and a mismatch comes back as STATUS_AUTH_TAG_MISMATCH, which is
    exactly the answer a tampered WrappedDek must produce.

--*/
{
    BCRYPT_ALG_HANDLE provider = EncGcmProvider();
    BCRYPT_KEY_HANDLE key = NULL;
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;
    ULONG written = 0;
    bool ok = false;

    if (provider == NULL) {
        return false;
    }

    if (BCryptGenerateSymmetricKey(provider,
                                   &key,
                                   NULL,
                                   0,
                                   (PUCHAR)Key,
                                   ENC_PROTO_DEK_BYTES,
                                   0) < 0) {
        return false;
    }

    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);
    authInfo.pbNonce = (PUCHAR)Nonce;
    authInfo.cbNonce = ENC_WRAP_NONCE_BYTES;
    authInfo.pbAuthData = NULL;
    authInfo.cbAuthData = 0;
    authInfo.pbTag = Tag;
    authInfo.cbTag = ENC_WRAP_TAG_BYTES;

    if (Encrypt) {
        ok = BCryptEncrypt(key, (PUCHAR)Input, Length, &authInfo, NULL, 0,
                           Output, Length, &written, 0) >= 0;
    } else {
        ok = BCryptDecrypt(key, (PUCHAR)Input, Length, &authInfo, NULL, 0,
                           Output, Length, &written, 0) >= 0;
    }

    BCryptDestroyKey(key);

    return ok && written == Length;
}

bool
EncDecryptDataBlock(
    _In_reads_bytes_(ENC_PROTO_DEK_BYTES) const unsigned char *Dek,
    _In_reads_bytes_(ENC_WRAP_NONCE_BYTES) const unsigned char *Nonce,
    _In_reads_bytes_(Length) const unsigned char *Ciphertext,
    _In_reads_bytes_(ENC_WRAP_TAG_BYTES) const unsigned char *Tag,
    _Out_writes_bytes_(Length) unsigned char *Plaintext,
    _In_ ULONG Length
    )
/*++

Routine Description:

    B13: decrypt one EDLP data block. The tag is copied because
    EncGcmCrypt's auth-mode descriptor takes a mutable pointer (BCrypt uses it
    as both input tag and, on encrypt, output), and a caller's header buffer
    must stay read-only.

--*/
{
    unsigned char tag[ENC_WRAP_TAG_BYTES];

    if (Dek == NULL || Nonce == NULL || Ciphertext == NULL ||
        Tag == NULL || Plaintext == NULL || Length == 0) {
        return false;
    }

    CopyMemory(tag, Tag, sizeof(tag));

    return EncGcmCrypt(false,
                       Dek,
                       Nonce,
                       Ciphertext,
                       Plaintext,
                       tag,
                       Length);
}

static
bool
EncProtectBlob(
    _In_reads_bytes_(PlainLength) const unsigned char *Plain,
    _In_ DWORD PlainLength,
    _Out_ std::vector<unsigned char> &Blob
    )
/*++

Routine Description:

    CryptProtectData with the user scope, no UI. What this buys and what it
    does not is documented in EncKeys.h.

--*/
{
    DATA_BLOB in;
    DATA_BLOB out;

    in.pbData = (BYTE *)Plain;
    in.cbData = PlainLength;
    out.pbData = NULL;
    out.cbData = 0;

    if (!CryptProtectData(&in,
                          L"EncVault KEK",
                          NULL,               // no secondary entropy
                          NULL,
                          NULL,
                          CRYPTPROTECT_UI_FORBIDDEN,
                          &out)) {
        return false;
    }

    Blob.assign(out.pbData, out.pbData + out.cbData);
    LocalFree(out.pbData);

    return true;
}

static
bool
EncUnprotectBlob(
    _In_reads_bytes_(BlobLength) const unsigned char *Blob,
    _In_ DWORD BlobLength,
    _Out_ std::vector<unsigned char> &Plain
    )
{
    DATA_BLOB in;
    DATA_BLOB out;

    in.pbData = (BYTE *)Blob;
    in.cbData = BlobLength;
    out.pbData = NULL;
    out.cbData = 0;

    if (!CryptUnprotectData(&in, NULL, NULL, NULL, NULL,
                            CRYPTPROTECT_UI_FORBIDDEN, &out)) {
        return false;
    }

    Plain.assign(out.pbData, out.pbData + out.cbData);
    LocalFree(out.pbData);

    return true;
}

static
bool
EncReadFileBytes(
    _In_ const std::wstring &Path,
    _Out_ std::vector<unsigned char> &Bytes
    )
{
    HANDLE file = CreateFileW(Path.c_str(), GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                              OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD size;
    DWORD read = 0;

    if (file == INVALID_HANDLE_VALUE) {
        return false;
    }

    size = GetFileSize(file, NULL);

    if (size == INVALID_FILE_SIZE) {
        CloseHandle(file);
        return false;
    }

    Bytes.resize(size);

    if (size != 0 && !ReadFile(file, Bytes.data(), size, &read, NULL)) {
        CloseHandle(file);
        return false;
    }

    CloseHandle(file);

    return read == size;
}

//
// Creates the folder the KEK file lives in (%ProgramData%\EncVault by
// default). Nothing else guarantees it exists - dev-filter.ps1 creates it when
// a policy is written, but a machine that never had a policy written has no
// such directory, and the first DPAPI-mode start would then fail with a bare
// "cannot write" (2026-10-15).
//
static
void
EncEnsureParentDirectory(
    _In_ const std::wstring &Path
    )
{
    size_t slash = Path.find_last_of(L'\\');

    if (slash == std::wstring::npos || slash == 0) {
        return;
    }

    CreateDirectoryW(Path.substr(0, slash).c_str(), NULL);
}

static
bool
EncWriteFileBytes(
    _In_ const std::wstring &Path,
    _In_reads_bytes_(Length) const unsigned char *Bytes,
    _In_ DWORD Length
    )
{
    DWORD written = 0;
    HANDLE file = CreateFileW(Path.c_str(), GENERIC_WRITE, 0, NULL,
                              CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);

    if (file == INVALID_HANDLE_VALUE) {
        return false;
    }

    if (!WriteFile(file, Bytes, Length, &written, NULL)) {
        CloseHandle(file);
        return false;
    }

    CloseHandle(file);

    return written == Length;
}

bool
EncKeyStoreLoad(
    _Out_ EncKeyStore &Store,
    _In_ const std::wstring &KekFile,
    _In_ bool DevMode,
    _Out_ std::wstring &Error
    )
{
    ENC_KEK_FILE kekFile;
    std::vector<unsigned char> blob;
    std::vector<unsigned char> plain;

    ZeroMemory(&Store, sizeof(Store));
    Store.DevMode = DevMode;

    if (DevMode) {
        //
        // KeyId stays all zero - that is the identifier the existing test
        // files carry, and make-encrypted-file.ps1 knows nothing else.
        //
        CopyMemory(Store.Kek, g_EncTestKek, sizeof(Store.Kek));
        return true;
    }

    if (EncReadFileBytes(KekFile, blob)) {

        if (!EncUnprotectBlob(blob.data(), (DWORD)blob.size(), plain) ||
            plain.size() != sizeof(kekFile)) {

            Error = L"cannot unprotect the KEK file (different user, copied "
                    L"from another machine, or corrupt)";
            return false;
        }

        CopyMemory(&kekFile, plain.data(), sizeof(kekFile));

        if (memcmp(kekFile.Magic, g_EncKekFileMagic, sizeof(kekFile.Magic)) != 0 ||
            kekFile.Version != g_EncKekFileVersion) {

            Error = L"the KEK file is not in this service's format";
            return false;
        }

        CopyMemory(Store.KeyId, kekFile.KeyId, sizeof(Store.KeyId));
        CopyMemory(Store.Kek, kekFile.Kek, sizeof(Store.Kek));

        SecureZeroMemory(plain.data(), plain.size());
        return true;
    }

    //
    // First run: mint a KEK and its KeyId, protect, store, and only then
    // report success - a KEK that failed to persist must not be used (files
    // wrapped with it would be unreadable after a restart).
    //
    ZeroMemory(&kekFile, sizeof(kekFile));
    CopyMemory(kekFile.Magic, g_EncKekFileMagic, sizeof(kekFile.Magic));
    kekFile.Version = g_EncKekFileVersion;

    if (BCryptGenRandom(NULL,
                        kekFile.KeyId,
                        sizeof(kekFile.KeyId),
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0 ||
        BCryptGenRandom(NULL,
                        kekFile.Kek,
                        sizeof(kekFile.Kek),
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) {

        Error = L"BCryptGenRandom failed";
        return false;
    }

    if (!EncProtectBlob((const unsigned char *)&kekFile,
                        (DWORD)sizeof(kekFile),
                        blob)) {

        Error = L"CryptProtectData failed";
        return false;
    }

    EncEnsureParentDirectory(KekFile);

    if (!EncWriteFileBytes(KekFile, blob.data(), (DWORD)blob.size())) {
        Error = L"cannot write " + KekFile + L" (is the directory writable?)";
        return false;
    }

    CopyMemory(Store.KeyId, kekFile.KeyId, sizeof(Store.KeyId));
    CopyMemory(Store.Kek, kekFile.Kek, sizeof(Store.Kek));

    SecureZeroMemory(&kekFile, sizeof(kekFile));

    return true;
}

void
EncKeyStoreWipe(
    _Inout_ EncKeyStore &Store
    )
{
    SecureZeroMemory(&Store, sizeof(Store));
}

bool
EncWrapDek(
    _In_ const EncKeyStore &Store,
    _In_reads_bytes_(ENC_PROTO_DEK_BYTES) const unsigned char *Dek,
    _Out_writes_bytes_(ENC_PROTO_WRAPPED_DEK_BYTES) unsigned char *Wrapped
    )
{
    ZeroMemory(Wrapped, ENC_PROTO_WRAPPED_DEK_BYTES);

    if (BCryptGenRandom(NULL,
                        Wrapped + ENC_WRAP_NONCE_OFFSET,
                        ENC_WRAP_NONCE_BYTES,
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) {
        return false;
    }

    return EncGcmCrypt(true,
                       Store.Kek,
                       Wrapped + ENC_WRAP_NONCE_OFFSET,
                       Dek,
                       Wrapped + ENC_WRAP_CT_OFFSET,
                       Wrapped + ENC_WRAP_TAG_OFFSET,
                       ENC_PROTO_DEK_BYTES);
}

NTSTATUS
EncUnwrapDek(
    _In_ const EncKeyStore &Store,
    _In_reads_bytes_(ENC_PROTO_KEY_ID_BYTES) const unsigned char *KeyId,
    _In_reads_bytes_(ENC_PROTO_WRAPPED_DEK_BYTES) const unsigned char *Wrapped,
    _Out_writes_bytes_(ENC_PROTO_DEK_BYTES) unsigned char *Dek
    )
{
    unsigned char tag[ENC_WRAP_TAG_BYTES];

    if (KeyId == NULL ||
        memcmp(KeyId, Store.KeyId, ENC_PROTO_KEY_ID_BYTES) != 0) {
        //
        // Wrapped by a KEK this service does not hold (another user's box, a
        // rekeyed file, or a dev-mode file in normal mode). Not an error in
        // the file - just not ours to open.
        //
        return STATUS_INVALID_PARAMETER;
    }

    //
    // BCryptDecrypt updates the tag buffer in place, so verify against a copy:
    // the stored tag belongs to the file, not to this call.
    //
    CopyMemory(tag, Wrapped + ENC_WRAP_TAG_OFFSET, sizeof(tag));

    if (!EncGcmCrypt(false,
                     Store.Kek,
                     Wrapped + ENC_WRAP_NONCE_OFFSET,
                     Wrapped + ENC_WRAP_CT_OFFSET,
                     Dek,
                     tag,
                     ENC_PROTO_DEK_BYTES)) {

        SecureZeroMemory(Dek, ENC_PROTO_DEK_BYTES);
        return STATUS_AUTH_TAG_MISMATCH;
    }

    return STATUS_SUCCESS;
}
