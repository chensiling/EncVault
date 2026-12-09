/*++

Module Name:

    Audit.cpp

Abstract:

    The signed decrypt audit log (sequence + hash chain + machine-key HMAC)
    and its verifier.

Environment:

    User mode.

--*/

#include "ServicePrivate.h"

static
bool
EncAuditReadFile(
    _In_ const std::wstring &Path,
    _Out_ std::vector<unsigned char> &Data,
    _Out_ std::wstring &Error
    )
{
    HANDLE file = INVALID_HANDLE_VALUE;
    LARGE_INTEGER size;
    DWORD read = 0;

    Data.clear();

    file = CreateFileW(Path.c_str(),
                       GENERIC_READ,
                       FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                       NULL,
                       OPEN_EXISTING,
                       FILE_ATTRIBUTE_NORMAL,
                       NULL);

    if (file == INVALID_HANDLE_VALUE) {
        Error = L"cannot open " + Path;
        return false;
    }

    if (!GetFileSizeEx(file, &size) || size.QuadPart < 0 ||
        size.QuadPart > 64 * 1024 * 1024) {
        CloseHandle(file);
        Error = L"audit file is too large or unreadable";
        return false;
    }

    Data.resize((size_t)size.QuadPart);

    if (!Data.empty() &&
        (!ReadFile(file, Data.data(), (DWORD)Data.size(), &read, NULL) ||
         read != Data.size())) {
        CloseHandle(file);
        Error = L"cannot read " + Path;
        return false;
    }

    CloseHandle(file);
    return true;
}

static
bool
EncAuditSha256(
    _In_ const std::string &Data,
    _Out_ std::wstring &Hex
    )
{
    return EncExportSha256Hex((const unsigned char *)Data.data(),
                              (ULONG)Data.size(),
                              Hex);
}

static
std::string
EncAuditNarrowAscii(
    _In_ const std::wstring &Text
    )
{
    std::string result;
    result.reserve(Text.size());
    for (wchar_t c : Text) {
        result.push_back(c >= 0 && c <= 0x7f ? (char)c : '?');
    }
    return result;
}

static
bool
EncAuditHmacSha256(
    _In_ const std::vector<unsigned char> &Key,
    _In_ const std::string &Data,
    _Out_ std::wstring &Hex
    )
{
    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_HASH_HANDLE hash = NULL;
    unsigned char digest[32];
    wchar_t text[sizeof(digest) * 2 + 1];
    NTSTATUS status;
    bool ok = false;

    Hex.clear();

    status = BCryptOpenAlgorithmProvider(&algorithm,
                                         BCRYPT_SHA256_ALGORITHM,
                                         NULL,
                                         BCRYPT_ALG_HANDLE_HMAC_FLAG);
    if (status < 0) {
        return false;
    }

    status = BCryptCreateHash(algorithm,
                              &hash,
                              NULL,
                              0,
                              (PUCHAR)Key.data(),
                              (ULONG)Key.size(),
                              0);
    if (status < 0) {
        goto cleanup;
    }

    status = BCryptHashData(hash,
                            (PUCHAR)Data.data(),
                            (ULONG)Data.size(),
                            0);
    if (status < 0) {
        goto cleanup;
    }

    status = BCryptFinishHash(hash, digest, sizeof(digest), 0);
    if (status < 0) {
        goto cleanup;
    }

    for (size_t i = 0; i < sizeof(digest); i++) {
        swprintf_s(text + i * 2, 3, L"%02x", digest[i]);
    }

    Hex.assign(text, sizeof(digest) * 2);
    ok = true;

cleanup:
    if (hash != NULL) {
        BCryptDestroyHash(hash);
    }
    if (algorithm != NULL) {
        BCryptCloseAlgorithmProvider(algorithm, 0);
    }
    return ok;
}

static
std::wstring
EncAuditKeyPath(
    VOID
    )
{
    return EncProgramDataPath(L"\\EncVault\\audit\\audit.key");
}

static
bool
EncAuditKeyLoad(
    _Out_ std::vector<unsigned char> &Key,
    _Out_ std::wstring &Error,
    _In_ bool CreateIfMissing = true
    )
{
    std::wstring path = EncAuditKeyPath();
    std::wstring directory = EncProgramDataPath(L"\\EncVault\\audit");
    std::vector<unsigned char> protectedBlob;
    DATA_BLOB in = {};
    DATA_BLOB out = {};
    unsigned char random[32];
    bool ok = false;

    Key.clear();

    (void)CreateDirectoryW(EncProgramDataPath(L"\\EncVault").c_str(), NULL);
    (void)CreateDirectoryW(directory.c_str(), NULL);

    if (EncAuditReadFile(path, protectedBlob, Error)) {
        in.cbData = (DWORD)protectedBlob.size();
        in.pbData = protectedBlob.data();

        if (CryptUnprotectData(&in,
                               NULL,
                               NULL,
                               NULL,
                               NULL,
                               CRYPTPROTECT_LOCAL_MACHINE,
                               &out) &&
            out.cbData == sizeof(random)) {
            Key.assign(out.pbData, out.pbData + out.cbData);
            ok = true;
        } else {
            Error = L"cannot unprotect the audit signing key";
        }

        if (out.pbData != NULL) {
            LocalFree(out.pbData);
        }

        return ok;
    }

    //
    // Missing key is the normal first-run case. Generate one and protect it
    // machine-wide so the elevated one-shot verifier can use the same key.
    //
    if (GetLastError() != ERROR_FILE_NOT_FOUND &&
        GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES) {
        return false;
    }

    if (!CreateIfMissing) {
        Error = L"audit signing key is missing";
        return false;
    }

    if (BCryptGenRandom(NULL,
                        random,
                        sizeof(random),
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) {
        Error = L"cannot generate the audit signing key";
        return false;
    }

    in.cbData = sizeof(random);
    in.pbData = random;

    if (!CryptProtectData(&in,
                          L"EncVault audit signing key",
                          NULL,
                          NULL,
                          NULL,
                          CRYPTPROTECT_LOCAL_MACHINE,
                          &out)) {
        SecureZeroMemory(random, sizeof(random));
        Error = L"cannot protect the audit signing key";
        return false;
    }

    HANDLE file = CreateFileW(path.c_str(),
                              GENERIC_WRITE,
                              0,
                              NULL,
                              CREATE_NEW,
                              FILE_ATTRIBUTE_NORMAL,
                              NULL);
    if (file != INVALID_HANDLE_VALUE) {
        DWORD written = 0;
        ok = WriteFile(file,
                       out.pbData,
                       out.cbData,
                       &written,
                       NULL) &&
             written == out.cbData &&
             FlushFileBuffers(file);
        CloseHandle(file);
    }

    LocalFree(out.pbData);

    if (!ok) {
        SecureZeroMemory(random, sizeof(random));
        Error = L"cannot create the audit signing key";
        return false;
    }

    Key.assign(random, random + sizeof(random));
    SecureZeroMemory(random, sizeof(random));
    Error.clear();
    return true;
}

static
bool
EncAuditLineField(
    _In_ const std::string &Line,
    _In_ const char *Name,
    _Out_ std::string &Value
    )
{
    std::string needle = std::string("\"") + Name + "\":";
    size_t start = Line.find(needle);
    size_t end;

    Value.clear();

    if (start == std::string::npos) {
        return false;
    }

    start += needle.size();

    if (start < Line.size() && Line[start] == '"') {
        start++;
        end = Line.find('"', start);
        if (end == std::string::npos) {
            return false;
        }
        Value.assign(Line, start, end - start);
        return true;
    }

    end = Line.find_first_of(",}", start);
    if (end == std::string::npos) {
        end = Line.size();
    }
    Value.assign(Line, start, end - start);
    return true;
}

static
bool
EncAuditReadLastSigned(
    _In_ const std::wstring &Path,
    _Out_ ULONGLONG &Sequence,
    _Out_ std::wstring &Hash
    )
{
    std::vector<unsigned char> data;
    std::wstring error;
    std::string text;
    size_t start = 0;

    Sequence = 0;
    Hash.assign(64, L'0');

    if (!EncAuditReadFile(Path, data, error)) {
        return true;
    }

    text.assign((const char *)data.data(), data.size());

    while (start < text.size()) {
        size_t end = text.find('\n', start);
        if (end == std::string::npos) {
            end = text.size();
        }

        std::string line = text.substr(start, end - start);
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }

        std::string value;
        if (line.find("\"sig\"") != std::string::npos &&
            EncAuditLineField(line, "seq", value)) {
            Sequence = wcstoull(std::wstring(value.begin(), value.end()).c_str(),
                                NULL,
                                10);
            if (EncAuditLineField(line, "hash", value) &&
                value.size() == 64) {
                Hash.assign(value.begin(), value.end());
            }
        }

        start = end + 1;
    }

    return true;
}

static
bool
EncAuditVerifyFile(
    _In_ const std::wstring &Path,
    _Out_ ULONGLONG &Signed,
    _Out_ ULONGLONG &Legacy,
    _Out_ std::wstring &Error
    )
{
    std::vector<unsigned char> data;
    std::vector<unsigned char> key;
    std::string text;
    std::wstring keyError;
    std::wstring expectedPrev(64, L'0');
    ULONGLONG expectedSequence = 1;
    size_t start = 0;

    Signed = 0;
    Legacy = 0;
    Error.clear();

    if (!EncAuditReadFile(Path, data, Error)) {
        return false;
    }

    if (!EncAuditKeyLoad(key, keyError, false)) {
        Error = keyError;
        return false;
    }

    text.assign((const char *)data.data(), data.size());

    while (start < text.size()) {
        size_t end = text.find('\n', start);
        if (end == std::string::npos) {
            end = text.size();
        }

        std::string line = text.substr(start, end - start);
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }

        if (line.find("\"sig\"") == std::string::npos) {
            Legacy++;
            start = end + 1;
            continue;
        }

        Signed++;

        std::string seqText;
        std::string prevHash;
        std::string hash;
        std::string sig;

        if (!EncAuditLineField(line, "seq", seqText) ||
            !EncAuditLineField(line, "prevHash", prevHash) ||
            !EncAuditLineField(line, "hash", hash) ||
            !EncAuditLineField(line, "sig", sig)) {
            Error = L"a signed audit record is missing fields";
            return false;
        }

        ULONGLONG sequence = wcstoull(std::wstring(seqText.begin(), seqText.end()).c_str(),
                                      NULL,
                                      10);

        if (sequence != expectedSequence ||
            _wcsicmp(std::wstring(prevHash.begin(), prevHash.end()).c_str(),
                     expectedPrev.c_str()) != 0) {
            Error = L"audit hash chain is broken";
            return false;
        }

        size_t hashAt = line.rfind(",\"hash\":\"");
        if (hashAt == std::string::npos) {
            Error = L"a signed audit record has no hash boundary";
            return false;
        }

        std::string prefix = line.substr(0, hashAt);
        std::wstring computedHash;
        if (!EncAuditSha256(prefix, computedHash) ||
            _wcsicmp(computedHash.c_str(),
                     std::wstring(hash.begin(), hash.end()).c_str()) != 0) {
            Error = L"audit record hash mismatch";
            return false;
        }

        std::wstring hmac;
        if (!EncAuditHmacSha256(key, hash, hmac) ||
            _wcsicmp(hmac.c_str(), std::wstring(sig.begin(), sig.end()).c_str()) != 0) {
            Error = L"audit record signature mismatch";
            return false;
        }

        expectedPrev.assign(hash.begin(), hash.end());
        expectedSequence++;
        start = end + 1;
    }

    if (Signed == 0) {
        Error = L"audit file has no signed records";
        return false;
    }

    return true;
}

bool
EncVerifyAudit(
    _In_ const std::wstring &Path
    )
{
    ULONGLONG signedRecords = 0;
    ULONGLONG legacyRecords = 0;
    std::wstring error;

    if (EncAuditVerifyFile(Path,
                           signedRecords,
                           legacyRecords,
                           error)) {
        wprintf(L"STATE: VALID\nSIGNED: %llu\nLEGACY_UNSIGNED: %llu\n",
                (unsigned long long)signedRecords,
                (unsigned long long)legacyRecords);
        return true;
    }

    wprintf(L"STATE: INVALID\nREASON: %s\nSIGNED: %llu\nLEGACY_UNSIGNED: %llu\n",
            error.c_str(),
            (unsigned long long)signedRecords,
            (unsigned long long)legacyRecords);
    return false;
}

bool
EncExportAudit(
    _In_ const std::wstring &Source,
    _In_ const std::wstring &Destination,
    _In_ const std::wstring &PlainSha256,
    _In_ const std::wstring &Reason,
    _In_ const std::wstring &Result,
    _In_ const std::wstring &Error,
    _In_opt_ const std::wstring *Token
    )
{
    std::wstring directory = EncProgramDataPath(L"\\EncVault\\audit");
    std::wstring file;
    SYSTEMTIME now;
    wchar_t name[64];
    wchar_t timeText[64];
    std::string json;
    std::vector<unsigned char> signingKey;
    std::wstring keyError;
    std::wstring previousHash(64, L'0');
    ULONGLONG sequence = 0;
    std::wstring hash;
    std::wstring signature;

    (void)CreateDirectoryW(directory.c_str(), NULL);

    GetSystemTime(&now);
    swprintf_s(name,
               ARRAYSIZE(name),
               L"decrypt-%04u%02u%02u.jsonl",
               now.wYear,
               now.wMonth,
               now.wDay);
    swprintf_s(timeText,
               ARRAYSIZE(timeText),
               L"%04u-%02u-%02uT%02u:%02u:%02u.%03uZ",
               now.wYear,
               now.wMonth,
               now.wDay,
               now.wHour,
               now.wMinute,
               now.wSecond,
               now.wMilliseconds);

    file = directory + L"\\" + name;

    if (!EncAuditKeyLoad(signingKey, keyError)) {
        return false;
    }

    (void)EncAuditReadLastSigned(file, sequence, previousHash);

    json += "{\"time\":";
    EncJsonAppendString(json, std::wstring(timeText));
    json += ",\"operator\":";
    EncJsonAppendString(json, EncExportOperator());
    json += ",\"source\":";
    EncJsonAppendString(json, Source);
    json += ",\"destination\":";
    EncJsonAppendString(json, Destination);
    json += ",\"plainSha256\":";
    EncJsonAppendString(json, PlainSha256);
    json += ",\"reason\":";
    EncJsonAppendString(json, Reason);
    json += ",\"result\":";
    EncJsonAppendString(json, Result);

    if (Token != NULL && !Token->empty()) {
        json += ",\"token\":";
        EncJsonAppendString(json, *Token);
    }

    if (!Error.empty()) {
        json += ",\"error\":";
        EncJsonAppendString(json, Error);
    }

    json += ",\"seq\":" + std::to_string(sequence + 1);
    json += ",\"prevHash\":\"";
    json += EncAuditNarrowAscii(previousHash);
    json += "\"";

    if (!EncAuditSha256(json, hash) ||
        !EncAuditHmacSha256(signingKey,
                            EncAuditNarrowAscii(hash),
                            signature)) {
        SecureZeroMemory(signingKey.data(), signingKey.size());
        return false;
    }

    json += ",\"hash\":\"";
    json += EncAuditNarrowAscii(hash);
    json += "\",\"sig\":\"";
    json += EncAuditNarrowAscii(signature);
    json += "\"}\r\n";

    SecureZeroMemory(signingKey.data(), signingKey.size());

    HANDLE handle = CreateFileW(file.c_str(),
                                FILE_APPEND_DATA,
                                FILE_SHARE_READ | FILE_SHARE_WRITE |
                                    FILE_SHARE_DELETE,
                                NULL,
                                OPEN_ALWAYS,
                                FILE_ATTRIBUTE_NORMAL,
                                NULL);

    if (handle == INVALID_HANDLE_VALUE) {
        return false;
    }

    DWORD written = 0;
    BOOL ok = WriteFile(handle,
                        json.data(),
                        (DWORD)json.size(),
                        &written,
                        NULL);

    if (ok && written == (DWORD)json.size()) {
        (void)FlushFileBuffers(handle);
    }

    CloseHandle(handle);

    return ok && written == (DWORD)json.size();
}
