/*++

Module Name:

    ServerTrust.cpp

Abstract:

    See ServerTrust.h.

Environment:

    User mode.

--*/

#include "ServerTrust.h"

#include <bcrypt.h>
#include <wincrypt.h>

#include <vector>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "crypt32.lib")

static
std::string
EncTrustBase64DecodeUtf8(
    _In_ const std::string &Text
    )
{
    std::string cleaned;
    std::vector<unsigned char> bytes;
    DWORD length = 0;

    for (size_t i = 0; i < Text.size(); i++) {
        unsigned char c = (unsigned char)Text[i];

        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            continue;
        }

        cleaned.push_back((char)c);
    }

    if (cleaned.empty()) {
        return std::string();
    }

    if (!CryptStringToBinaryA(cleaned.c_str(),
                              (DWORD)cleaned.size(),
                              CRYPT_STRING_BASE64,
                              NULL,
                              &length,
                              NULL,
                              NULL)) {
        return std::string();
    }

    bytes.resize(length);

    if (!CryptStringToBinaryA(cleaned.c_str(),
                              (DWORD)cleaned.size(),
                              CRYPT_STRING_BASE64,
                              bytes.data(),
                              &length,
                              NULL,
                              NULL)) {
        return std::string();
    }

    bytes.resize(length);
    return std::string((const char *)bytes.data(), bytes.size());
}

static
bool
EncTrustReadFileUtf8(
    _In_ const std::wstring &Path,
    _Out_ std::string &Text
    )
{
    HANDLE file;
    LARGE_INTEGER size;
    std::vector<unsigned char> bytes;
    DWORD read = 0;

    Text.clear();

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
        size.QuadPart > 1024 * 1024) {
        CloseHandle(file);
        return false;
    }

    bytes.resize((size_t)size.QuadPart);

    if (!ReadFile(file, bytes.data(), (DWORD)bytes.size(), &read, NULL) ||
        read != bytes.size()) {
        CloseHandle(file);
        return false;
    }

    CloseHandle(file);

    size_t offset = 0;

    if (bytes.size() >= 3 &&
        bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF) {
        offset = 3;
    }

    Text.assign((const char *)bytes.data() + offset,
                bytes.size() - offset);
    return true;
}

static
bool
EncTrustExtractXmlTag(
    _In_ const std::string &Xml,
    _In_ const char *Tag,
    _Out_ std::string &Value
    )
{
    std::string open = std::string("<") + Tag + ">";
    std::string close = std::string("</") + Tag + ">";
    size_t begin = Xml.find(open);

    Value.clear();

    if (begin == std::string::npos) {
        return false;
    }

    begin += open.size();

    size_t end = Xml.find(close, begin);

    if (end == std::string::npos) {
        return false;
    }

    Value = Xml.substr(begin, end - begin);
    return true;
}

bool
EncServerTrustLoadFromXml(
    _In_ const std::wstring &Path,
    _Inout_ EncServerTrustState &State,
    _Out_ std::wstring &Error
    )
{
    std::string xml;
    std::string modulusText;
    std::string exponentText;
    std::string modulus;
    std::string exponent;
    std::vector<unsigned char> publicBlob;
    BCRYPT_RSAKEY_BLOB header = {};
    DWORD bitLength;

    Error.clear();
    EncServerTrustUnload(State);

    if (!EncTrustReadFileUtf8(Path, xml)) {
        Error = L"cannot read the server public key " + Path;
        return false;
    }

    if (!EncTrustExtractXmlTag(xml, "Modulus", modulusText) ||
        !EncTrustExtractXmlTag(xml, "Exponent", exponentText)) {
        Error = L"the server public key is not RSAKeyValue XML";
        return false;
    }

    modulus = EncTrustBase64DecodeUtf8(modulusText);
    exponent = EncTrustBase64DecodeUtf8(exponentText);

    if (modulus.empty() || exponent.empty()) {
        Error = L"the server public key has invalid base64 fields";
        return false;
    }

    if (modulus.size() > 1024 || exponent.size() > 16) {
        Error = L"the server public key size is not supported";
        return false;
    }

    bitLength = (DWORD)(modulus.size() * 8);

    header.Magic = BCRYPT_RSAPUBLIC_MAGIC;
    header.BitLength = bitLength;
    header.cbPublicExp = (ULONG)exponent.size();
    header.cbModulus = (ULONG)modulus.size();
    header.cbPrime1 = 0;
    header.cbPrime2 = 0;

    publicBlob.resize(sizeof(header) + exponent.size() + modulus.size());
    CopyMemory(publicBlob.data(), &header, sizeof(header));
    CopyMemory(publicBlob.data() + sizeof(header),
               exponent.data(),
               exponent.size());
    CopyMemory(publicBlob.data() + sizeof(header) + exponent.size(),
               modulus.data(),
               modulus.size());

    if (BCryptOpenAlgorithmProvider(&State.Algorithm,
                                    BCRYPT_RSA_ALGORITHM,
                                    NULL,
                                    0) < 0) {
        Error = L"cannot open the RSA provider";
        return false;
    }

    if (BCryptImportKeyPair(State.Algorithm,
                            NULL,
                            BCRYPT_RSAPUBLIC_BLOB,
                            &State.Key,
                            publicBlob.data(),
                            (ULONG)publicBlob.size(),
                            0) < 0) {
        Error = L"cannot import the server public key";
        EncServerTrustUnload(State);
        return false;
    }

    State.Loaded = true;
    return true;
}

bool
EncServerTrustVerify(
    _Inout_ EncServerTrustState &State,
    _In_ const void *Data,
    _In_ size_t Length,
    _In_ const std::vector<unsigned char> &Signature,
    _Out_ std::wstring &Error
    )
{
    BCRYPT_ALG_HANDLE sha256 = NULL;
    BCRYPT_HASH_HANDLE hash = NULL;
    BCRYPT_PKCS1_PADDING_INFO padding = {};
    unsigned char digest[32] = {};
    bool ok = false;

    Error.clear();

    if (!State.Loaded) {
        Error = L"the server public key is not loaded";
        return false;
    }

    if (Signature.empty() || Signature.size() > 1024) {
        Error = L"the manifest signature is empty or too large";
        return false;
    }

    //
    // The RSA key handle belongs to the RSA provider; hashing needs its own
    // SHA-256 provider (BCryptCreateHash on an RSA handle fails).
    //
    if (BCryptOpenAlgorithmProvider(&sha256,
                                    BCRYPT_SHA256_ALGORITHM,
                                    NULL,
                                    0) < 0 ||
        BCryptCreateHash(sha256,
                         &hash,
                         NULL,
                         0,
                         NULL,
                         0,
                         0) < 0 ||
        BCryptHashData(hash, (PUCHAR)Data, (ULONG)Length, 0) < 0 ||
        BCryptFinishHash(hash, digest, sizeof(digest), 0) < 0) {

        Error = L"cannot hash the manifest payload";
        goto Exit;
    }

    padding.pszAlgId = BCRYPT_SHA256_ALGORITHM;

    if (BCryptVerifySignature(State.Key,
                              &padding,
                              digest,
                              sizeof(digest),
                              (PUCHAR)Signature.data(),
                              (ULONG)Signature.size(),
                              BCRYPT_PAD_PKCS1) < 0) {
        Error = L"the manifest signature does not verify with the pinned server key";
        goto Exit;
    }

    ok = true;

Exit:

    if (hash != NULL) {
        BCryptDestroyHash(hash);
    }

    if (sha256 != NULL) {
        BCryptCloseAlgorithmProvider(sha256, 0);
    }

    SecureZeroMemory(digest, sizeof(digest));
    return ok;
}

void
EncServerTrustUnload(
    _Inout_ EncServerTrustState &State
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

    State.Loaded = false;
}
