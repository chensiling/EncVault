/*++

Module Name:

    DeviceKey.cpp

Abstract:

    See DeviceKey.h.

Environment:

    User mode.

--*/

#include "Common.h"
#include "DeviceKey.h"
#include "EncKeys.h"

#include <bcrypt.h>
#include <cryptuiapi.h>
#include <wincrypt.h>

#include <vector>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "crypt32.lib")

static const wchar_t *g_EncDevicePrivateName = L"device-key.dpapi";
static const wchar_t *g_EncDevicePublicName = L"device-key.pub";
static const wchar_t *g_EncDevicePublicXmlName = L"device-key.pub.xml";
static const wchar_t *g_EncDeviceIdName = L"device-key.id";

static
std::wstring
EncDeviceJoin(
    _In_ const std::wstring &Directory,
    _In_ const wchar_t *Name
    )
{
    if (Directory.empty()) {
        return Name;
    }

    if (Directory.back() == L'\\' || Directory.back() == L'/') {
        return Directory + Name;
    }

    return Directory + L"\\" + Name;
}

static
bool
EncDeviceCreateDirectoryTree(
    _In_ const std::wstring &Path
    )
{
    DWORD attributes;

    if (Path.empty()) {
        return false;
    }

    attributes = GetFileAttributesW(Path.c_str());

    if (attributes != INVALID_FILE_ATTRIBUTES &&
        (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        return true;
    }

    {
        size_t separator = Path.find_last_of(L"\\/");

        if (separator != std::wstring::npos && separator > 2) {
            if (!EncDeviceCreateDirectoryTree(Path.substr(0, separator))) {
                return false;
            }
        }
    }

    if (CreateDirectoryW(Path.c_str(), NULL)) {
        return true;
    }

    return GetLastError() == ERROR_ALREADY_EXISTS;
}

std::wstring
EncDeviceKeyDefaultDirectory(
    VOID
    )
{
    wchar_t buffer[MAX_PATH];
    DWORD length = GetEnvironmentVariableW(L"ProgramData", buffer, MAX_PATH);

    if (length == 0 || length >= MAX_PATH) {
        return L"C:\\ProgramData\\EncVault\\device";
    }

    std::wstring base(buffer, length);

    while (!base.empty() && (base.back() == L'\\' || base.back() == L'/')) {
        base.pop_back();
    }

    return base + L"\\EncVault\\device";
}

bool
EncDeviceKeyEnsureDirectory(
    _In_ const std::wstring &Directory,
    _Out_ std::wstring &Error
    )
{
    if (Directory.empty()) {
        Error = L"the device key directory is empty";
        return false;
    }

    if (!EncDeviceCreateDirectoryTree(Directory)) {
        Error = L"cannot create the device key directory " + Directory;
        return false;
    }

    return true;
}

static
bool
EncDeviceReadFile(
    _In_ const std::wstring &Path,
    _Out_ std::vector<unsigned char> &Bytes
    )
{
    HANDLE file;
    LARGE_INTEGER size;
    DWORD read = 0;

    Bytes.clear();

    file = CreateFileW(Path.c_str(),
                       GENERIC_READ,
                       FILE_SHARE_READ,
                       NULL,
                       OPEN_EXISTING,
                       FILE_ATTRIBUTE_NORMAL,
                       NULL);

    if (file == INVALID_HANDLE_VALUE) {
        return false;
    }

    if (!GetFileSizeEx(file, &size) ||
        size.QuadPart <= 0 ||
        size.QuadPart > 16 * 1024 * 1024) {
        CloseHandle(file);
        return false;
    }

    Bytes.resize((size_t)size.QuadPart);

    if (!ReadFile(file, Bytes.data(), (DWORD)Bytes.size(), &read, NULL) ||
        read != Bytes.size()) {
        Bytes.clear();
        CloseHandle(file);
        return false;
    }

    CloseHandle(file);
    return true;
}

static
bool
EncDeviceWriteFile(
    _In_ const std::wstring &Path,
    _In_reads_bytes_(Length) const void *Data,
    _In_ DWORD Length
    )
{
    HANDLE file;
    DWORD written = 0;
    bool ok;

    file = CreateFileW(Path.c_str(),
                       GENERIC_WRITE,
                       0,
                       NULL,
                       CREATE_ALWAYS,
                       FILE_ATTRIBUTE_NORMAL,
                       NULL);

    if (file == INVALID_HANDLE_VALUE) {
        return false;
    }

    ok = WriteFile(file, Data, Length, &written, NULL) &&
         written == Length &&
         FlushFileBuffers(file);

    CloseHandle(file);
    return ok;
}

static
std::string
EncDeviceBase64Encode(
    _In_reads_bytes_(Length) const unsigned char *Bytes,
    _In_ DWORD Length
    )
{
    DWORD chars = 0;
    std::string text;
    bool ok;

    if (Length == 0) {
        return text;
    }

    if (!CryptBinaryToStringA(Bytes,
                              Length,
                              CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF,
                              NULL,
                              &chars)) {
        return text;
    }

    text.resize(chars);

    ok = CryptBinaryToStringA(Bytes,
                              Length,
                              CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF,
                              &text[0],
                              &chars);

    if (!ok) {
        text.clear();
        return text;
    }

    text.resize(chars);

    while (!text.empty() && (text.back() == '\r' || text.back() == '\n')) {
        text.pop_back();
    }

    return text;
}

static
bool
EncDeviceBase64Decode(
    _In_ const std::string &Text,
    _Out_ std::vector<unsigned char> &Bytes
    )
{
    DWORD bytes = 0;

    Bytes.clear();

    if (Text.empty()) {
        return false;
    }

    if (!CryptStringToBinaryA(Text.c_str(),
                              (DWORD)Text.size(),
                              CRYPT_STRING_BASE64,
                              NULL,
                              &bytes,
                              NULL,
                              NULL)) {
        return false;
    }

    Bytes.resize(bytes);

    if (!CryptStringToBinaryA(Text.c_str(),
                              (DWORD)Text.size(),
                              CRYPT_STRING_BASE64,
                              Bytes.data(),
                              &bytes,
                              NULL,
                              NULL)) {
        Bytes.clear();
        return false;
    }

    Bytes.resize(bytes);
    return true;
}

static
BCRYPT_ALG_HANDLE
EncDeviceRsaProvider(
    VOID
    )
{
    BCRYPT_ALG_HANDLE algorithm = NULL;

    if (BCryptOpenAlgorithmProvider(&algorithm,
                                    BCRYPT_RSA_ALGORITHM,
                                    NULL,
                                    0) < 0) {
        return NULL;
    }

    return algorithm;
}

static
bool
EncDeviceWritePublicXml(
    _In_ const std::vector<unsigned char> &PublicBlob,
    _In_ const std::wstring &XmlPath,
    _Out_ std::wstring &Error
    )
{
    const BCRYPT_RSAKEY_BLOB *header =
        (const BCRYPT_RSAKEY_BLOB *)PublicBlob.data();
    size_t minimum = sizeof(BCRYPT_RSAKEY_BLOB);
    const unsigned char *exponent;
    const unsigned char *modulus;
    std::string exponent64;
    std::string modulus64;
    std::string xml;

    if (PublicBlob.size() < minimum) {
        Error = L"the public key blob is too small";
        return false;
    }

    exponent = PublicBlob.data() + sizeof(BCRYPT_RSAKEY_BLOB);

    if (header->cbPublicExp == 0 ||
        header->cbModulus == 0 ||
        PublicBlob.size() < sizeof(BCRYPT_RSAKEY_BLOB) +
                            header->cbPublicExp +
                            header->cbModulus) {

        Error = L"the public key blob layout is not RSA";
        return false;
    }

    modulus = exponent + header->cbPublicExp;

    exponent64 = EncDeviceBase64Encode(exponent, header->cbPublicExp);
    modulus64 = EncDeviceBase64Encode(modulus, header->cbModulus);

    if (exponent64.empty() || modulus64.empty()) {
        Error = L"cannot base64-encode the public key";
        return false;
    }

    xml = "<RSAKeyValue><Modulus>" + modulus64 +
          "</Modulus><Exponent>" + exponent64 +
          "</Exponent></RSAKeyValue>";

    if (!EncDeviceWriteFile(XmlPath,
                            xml.data(),
                            (DWORD)xml.size())) {
        Error = L"cannot write " + XmlPath;
        return false;
    }

    return true;
}

static
std::string
EncDeviceSha256HexPrefix(
    _In_reads_bytes_(Length) const unsigned char *Bytes,
    _In_ DWORD Length
    )
{
    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_HASH_HANDLE hash = NULL;
    unsigned char digest[32] = {};
    char text[17] = {};
    static const char hex[] = "0123456789abcdef";
    std::string result;
    bool ok = false;

    if (BCryptOpenAlgorithmProvider(&algorithm,
                                    BCRYPT_SHA256_ALGORITHM,
                                    NULL,
                                    0) < 0) {
        return result;
    }

    if (BCryptCreateHash(algorithm, &hash, NULL, 0, NULL, 0, 0) >= 0 &&
        BCryptHashData(hash, (PUCHAR)Bytes, Length, 0) >= 0 &&
        BCryptFinishHash(hash, digest, sizeof(digest), 0) >= 0) {
        ok = true;
    }

    if (hash != NULL) {
        BCryptDestroyHash(hash);
    }

    BCryptCloseAlgorithmProvider(algorithm, 0);

    if (!ok) {
        return result;
    }

    for (int i = 0; i < 8; i++) {
        text[i * 2] = hex[digest[i] >> 4];
        text[i * 2 + 1] = hex[digest[i] & 0x0F];
    }

    result.assign(text, 16);
    return result;
}

bool
EncDeviceKeyGenerate(
    _In_ const std::wstring &Directory,
    _Out_ std::wstring &KeyId,
    _Out_ std::wstring &Error
    )
{
    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_KEY_HANDLE key = NULL;
    std::vector<unsigned char> privateBlob;
    std::vector<unsigned char> publicBlob;
    std::vector<unsigned char> protectedBlob;
    ULONG needed = 0;
    std::string keyId;
    std::wstring privatePath = EncDeviceJoin(Directory, g_EncDevicePrivateName);
    std::wstring publicPath = EncDeviceJoin(Directory, g_EncDevicePublicName);
    std::wstring xmlPath = EncDeviceJoin(Directory, g_EncDevicePublicXmlName);
    std::wstring idPath = EncDeviceJoin(Directory, g_EncDeviceIdName);
    DATA_BLOB in = {};
    DATA_BLOB out = {};
    bool ok = false;

    KeyId.clear();
    Error.clear();

    if (!EncDeviceKeyEnsureDirectory(Directory, Error)) {
        return false;
    }

    algorithm = EncDeviceRsaProvider();

    if (algorithm == NULL) {
        Error = L"cannot open the RSA provider";
        return false;
    }

    if (BCryptGenerateKeyPair(algorithm, &key, 2048, 0) < 0 ||
        BCryptFinalizeKeyPair(key, 0) < 0) {
        Error = L"cannot generate the RSA-2048 key pair";
        goto Exit;
    }

    if (BCryptExportKey(key,
                        NULL,
                        BCRYPT_RSAPRIVATE_BLOB,
                        NULL,
                        0,
                        &needed,
                        0) < 0) {
        Error = L"cannot size the private key blob";
        goto Exit;
    }

    privateBlob.resize(needed);

    if (BCryptExportKey(key,
                        NULL,
                        BCRYPT_RSAPRIVATE_BLOB,
                        privateBlob.data(),
                        (ULONG)privateBlob.size(),
                        &needed,
                        0) < 0) {
        Error = L"cannot export the private key blob";
        goto Exit;
    }

    privateBlob.resize(needed);

    if (BCryptExportKey(key,
                        NULL,
                        BCRYPT_RSAPUBLIC_BLOB,
                        NULL,
                        0,
                        &needed,
                        0) < 0) {
        Error = L"cannot size the public key blob";
        goto Exit;
    }

    publicBlob.resize(needed);

    if (BCryptExportKey(key,
                        NULL,
                        BCRYPT_RSAPUBLIC_BLOB,
                        publicBlob.data(),
                        (ULONG)publicBlob.size(),
                        &needed,
                        0) < 0) {
        Error = L"cannot export the public key blob";
        goto Exit;
    }

    publicBlob.resize(needed);

    keyId = EncDeviceSha256HexPrefix(publicBlob.data(),
                                     (DWORD)publicBlob.size());

    if (keyId.empty()) {
        Error = L"cannot compute the device key id";
        goto Exit;
    }

    in.cbData = (DWORD)privateBlob.size();
    in.pbData = privateBlob.data();

    if (!CryptProtectData(&in,
                          L"EncVault device private key",
                          NULL,
                          NULL,
                          NULL,
                          CRYPTPROTECT_LOCAL_MACHINE,
                          &out)) {
        Error = L"cannot DPAPI-protect the device private key";
        goto Exit;
    }

    protectedBlob.assign(out.pbData, out.pbData + out.cbData);

    if (!EncDeviceWriteFile(privatePath,
                            protectedBlob.data(),
                            (DWORD)protectedBlob.size()) ||
        !EncDeviceWriteFile(publicPath,
                            publicBlob.data(),
                            (DWORD)publicBlob.size())) {
        Error = L"cannot write the device key files";
        goto Exit;
    }

    if (!EncDeviceWritePublicXml(publicBlob, xmlPath, Error)) {
        goto Exit;
    }

    //
    // ASCII, not UTF-16: the test tooling reads this file with Get-Content -Raw
    // and embeds it in JSON, and a UTF-16 file would leak NUL characters.
    //
    if (!EncDeviceWriteFile(idPath,
                            keyId.data(),
                            (DWORD)keyId.size())) {
        Error = L"cannot write the device key id";
        goto Exit;
    }

    KeyId.assign(keyId.begin(), keyId.end());
    ok = true;

Exit:

    if (out.pbData != NULL) {
        LocalFree(out.pbData);
    }

    if (key != NULL) {
        BCryptDestroyKey(key);
    }

    if (algorithm != NULL) {
        BCryptCloseAlgorithmProvider(algorithm, 0);
    }

    SecureZeroMemory(privateBlob.data(), privateBlob.size());

    return ok;
}

bool
EncDeviceKeyEnsureLoaded(
    _Inout_ EncDeviceKeyState &State,
    _In_ const std::wstring &Directory,
    _Out_ std::wstring &Error
    )
{
    std::vector<unsigned char> protectedBlob;
    std::vector<unsigned char> privateBlob;
    std::wstring privatePath;
    std::wstring idPath;
    std::vector<unsigned char> idBytes;
    DATA_BLOB in = {};
    DATA_BLOB out = {};
    bool ok = false;

    if (State.Loaded) {
        return true;
    }

    State.Directory = Directory;
    Error.clear();

    if (!EncDeviceKeyEnsureDirectory(Directory, Error)) {
        return false;
    }

    privatePath = EncDeviceJoin(Directory, g_EncDevicePrivateName);
    idPath = EncDeviceJoin(Directory, g_EncDeviceIdName);

    if (!EncDeviceReadFile(privatePath, protectedBlob)) {
        Error = L"the device key is missing (run EncService --init-device-key)";
        return false;
    }

    in.cbData = (DWORD)protectedBlob.size();
    in.pbData = protectedBlob.data();

    if (!CryptUnprotectData(&in,
                            NULL,
                            NULL,
                            NULL,
                            NULL,
                            CRYPTPROTECT_LOCAL_MACHINE,
                            &out)) {
        Error = L"cannot DPAPI-unprotect the device private key";
        return false;
    }

    privateBlob.assign(out.pbData, out.pbData + out.cbData);
    LocalFree(out.pbData);
    out.pbData = NULL;

    State.Algorithm = EncDeviceRsaProvider();

    if (State.Algorithm == NULL) {
        Error = L"cannot open the RSA provider";
        goto Exit;
    }

    if (BCryptImportKeyPair(State.Algorithm,
                            NULL,
                            BCRYPT_RSAPRIVATE_BLOB,
                            &State.Key,
                            privateBlob.data(),
                            (ULONG)privateBlob.size(),
                            0) < 0) {
        Error = L"cannot import the device private key";
        goto Exit;
    }

    if (EncDeviceReadFile(idPath, idBytes) &&
        idBytes.size() >= sizeof(wchar_t) &&
        idBytes.size() % sizeof(wchar_t) == 0) {

        bool utf16 = idBytes.size() >= 2 &&
                     idBytes.size() % 2 == 0 &&
                     idBytes[1] == 0;

        if (utf16) {
            State.KeyId.assign((const wchar_t *)idBytes.data(),
                               idBytes.size() / sizeof(wchar_t));
        } else {
            State.KeyId.assign(idBytes.begin(), idBytes.end());
        }

        while (!State.KeyId.empty() &&
               (State.KeyId.back() == L'\0' ||
                State.KeyId.back() == L'\r' ||
                State.KeyId.back() == L'\n')) {
            State.KeyId.pop_back();
        }
    }

    State.Loaded = true;
    ok = true;

Exit:

    if (out.pbData != NULL) {
        LocalFree(out.pbData);
    }

    SecureZeroMemory(privateBlob.data(), privateBlob.size());

    if (!ok) {
        EncDeviceKeyUnload(State);
    }

    return ok;
}

void
EncDeviceKeyUnload(
    _Inout_ EncDeviceKeyState &State
    )
{
    if (State.Key != NULL) {
        BCryptDestroyKey(State.Key);
        State.Key = NULL;
    }

    if (State.Algorithm != NULL) {
        BCryptCloseAlgorithmProvider(State.Algorithm, 0);
        State.Algorithm = NULL;
    }

    State.KeyId.clear();
    State.Loaded = false;
}

bool
EncDeviceKeyWrapDek(
    _In_ const std::wstring &Directory,
    _In_reads_bytes_(ENC_PROTO_DEK_BYTES) const unsigned char *Dek,
    _Out_ std::string &WrappedBase64,
    _Out_ std::wstring &Error
    )
{
    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_KEY_HANDLE key = NULL;
    BCRYPT_OAEP_PADDING_INFO padding;
    std::vector<unsigned char> publicBlob;
    std::vector<unsigned char> cipher;
    ULONG needed = 0;
    std::wstring publicPath = EncDeviceJoin(Directory, g_EncDevicePublicName);
    bool ok = false;

    WrappedBase64.clear();
    Error.clear();

    if (!EncDeviceReadFile(publicPath, publicBlob)) {
        Error = L"the device public key is missing";
        return false;
    }

    algorithm = EncDeviceRsaProvider();

    if (algorithm == NULL) {
        Error = L"cannot open the RSA provider";
        return false;
    }

    if (BCryptImportKeyPair(algorithm,
                            NULL,
                            BCRYPT_RSAPUBLIC_BLOB,
                            &key,
                            publicBlob.data(),
                            (ULONG)publicBlob.size(),
                            0) < 0) {
        Error = L"cannot import the device public key";
        goto Exit;
    }

    padding.pszAlgId = BCRYPT_SHA256_ALGORITHM;
    padding.pbLabel = NULL;
    padding.cbLabel = 0;

    if (BCryptEncrypt(key,
                      (PUCHAR)Dek,
                      ENC_PROTO_DEK_BYTES,
                      &padding,
                      NULL,
                      0,
                      NULL,
                      0,
                      &needed,
                      BCRYPT_PAD_OAEP) < 0) {
        Error = L"cannot size the device envelope";
        goto Exit;
    }

    cipher.resize(needed);

    if (BCryptEncrypt(key,
                      (PUCHAR)Dek,
                      ENC_PROTO_DEK_BYTES,
                      &padding,
                      NULL,
                      0,
                      cipher.data(),
                      (ULONG)cipher.size(),
                      &needed,
                      BCRYPT_PAD_OAEP) < 0) {
        Error = L"cannot encrypt the device envelope";
        goto Exit;
    }

    cipher.resize(needed);
    WrappedBase64 = EncDeviceBase64Encode(cipher.data(), (DWORD)cipher.size());

    if (WrappedBase64.empty()) {
        Error = L"cannot base64-encode the device envelope";
        goto Exit;
    }

    ok = true;

Exit:

    if (key != NULL) {
        BCryptDestroyKey(key);
    }

    if (algorithm != NULL) {
        BCryptCloseAlgorithmProvider(algorithm, 0);
    }

    SecureZeroMemory(cipher.data(), cipher.size());

    return ok;
}

bool
EncDeviceKeyUnwrapDek(
    _Inout_ EncDeviceKeyState &State,
    _In_ const std::string &WrappedBase64,
    _Out_writes_bytes_(ENC_PROTO_DEK_BYTES) unsigned char *Dek,
    _Out_ std::wstring &Error
    )
{
    std::vector<unsigned char> cipher;
    BCRYPT_OAEP_PADDING_INFO padding;
    ULONG needed = 0;
    std::vector<unsigned char> plain;
    bool ok = false;

    Error.clear();
    ZeroMemory(Dek, ENC_PROTO_DEK_BYTES);

    if (!State.Loaded) {
        Error = L"the device key is not loaded";
        return false;
    }

    if (!EncDeviceBase64Decode(WrappedBase64, cipher)) {
        Error = L"the device envelope is not valid base64";
        return false;
    }

    padding.pszAlgId = BCRYPT_SHA256_ALGORITHM;
    padding.pbLabel = NULL;
    padding.cbLabel = 0;

    if (BCryptDecrypt(State.Key,
                      cipher.data(),
                      (ULONG)cipher.size(),
                      &padding,
                      NULL,
                      0,
                      NULL,
                      0,
                      &needed,
                      BCRYPT_PAD_OAEP) < 0) {
        Error = L"cannot size the unwrapped DEK";
        goto Exit;
    }

    if (needed != ENC_PROTO_DEK_BYTES) {
        Error = L"the device envelope did not contain a 32-byte DEK";
        goto Exit;
    }

    plain.resize(needed);

    if (BCryptDecrypt(State.Key,
                      cipher.data(),
                      (ULONG)cipher.size(),
                      &padding,
                      NULL,
                      0,
                      plain.data(),
                      (ULONG)plain.size(),
                      &needed,
                      BCRYPT_PAD_OAEP) < 0) {
        Error = L"the device envelope did not decrypt with this device key";
        goto Exit;
    }

    if (needed != ENC_PROTO_DEK_BYTES) {
        Error = L"the unwrapped DEK has the wrong size";
        goto Exit;
    }

    CopyMemory(Dek, plain.data(), ENC_PROTO_DEK_BYTES);
    ok = true;

Exit:

    SecureZeroMemory(plain.data(), plain.size());
    SecureZeroMemory(cipher.data(), cipher.size());

    if (!ok) {
        SecureZeroMemory(Dek, ENC_PROTO_DEK_BYTES);
    }

    return ok;
}

std::string
EncDeviceKeyBytesToHex(
    _In_reads_bytes_(Length) const unsigned char *Bytes,
    _In_ size_t Length
    )
{
    static const char hex[] = "0123456789abcdef";
    std::string text;

    text.resize(Length * 2);

    for (size_t i = 0; i < Length; i++) {
        text[i * 2] = hex[Bytes[i] >> 4];
        text[i * 2 + 1] = hex[Bytes[i] & 0x0F];
    }

    return text;
}
