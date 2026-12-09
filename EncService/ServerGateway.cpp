/*++

Module Name:

    ServerGateway.cpp

Abstract:

    See ServerGateway.h.

Environment:

    User mode.

--*/

#include "Common.h"
#include "ServerGateway.h"

#include <winhttp.h>
#include <wincrypt.h>
#include <bcrypt.h>

#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "crypt32.lib")

#include <cwctype>
#include <string>

//
// TLS pin state (process-wide; set once from --server-cert-pin). Empty = normal
// WinHTTP certificate validation.
//
static std::string g_EncGatewayCertPin;
static bool g_EncGatewayCertPinSet = false;

void
EncGatewaySetCertificatePin(
    _In_ const std::string &Sha256Hex
    )
{
    g_EncGatewayCertPin.clear();
    g_EncGatewayCertPinSet = false;

    std::string normalized;

    for (size_t i = 0; i < Sha256Hex.size(); i++) {
        char c = Sha256Hex[i];

        if (c >= '0' && c <= '9') {
            normalized.push_back(c);
        } else if (c >= 'a' && c <= 'f') {
            normalized.push_back(c);
        } else if (c >= 'A' && c <= 'F') {
            normalized.push_back((char)(c - 'A' + 'a'));
        }
    }

    if (normalized.size() == 64) {
        g_EncGatewayCertPin = normalized;
        g_EncGatewayCertPinSet = true;
    }
}

bool
EncGatewayCertificatePinSet(
    VOID
    )
{
    return g_EncGatewayCertPinSet;
}

static
std::string
EncGatewayCertSha256(
    _In_reads_bytes_(Length) const unsigned char *Bytes,
    _In_ DWORD Length
    )
{
    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_HASH_HANDLE hash = NULL;
    unsigned char digest[32] = {};
    std::string text;
    static const char hex[] = "0123456789abcdef";
    bool ok = false;

    if (BCryptOpenAlgorithmProvider(&algorithm,
                                    BCRYPT_SHA256_ALGORITHM,
                                    NULL,
                                    0) >= 0 &&
        BCryptCreateHash(algorithm, &hash, NULL, 0, NULL, 0, 0) >= 0 &&
        BCryptHashData(hash, (PUCHAR)Bytes, Length, 0) >= 0 &&
        BCryptFinishHash(hash, digest, sizeof(digest), 0) >= 0) {
        ok = true;
    }

    if (hash != NULL) {
        BCryptDestroyHash(hash);
    }

    if (algorithm != NULL) {
        BCryptCloseAlgorithmProvider(algorithm, 0);
    }

    if (!ok) {
        return text;
    }

    text.reserve(sizeof(digest) * 2);

    for (size_t i = 0; i < sizeof(digest); i++) {
        text.push_back(hex[digest[i] >> 4]);
        text.push_back(hex[digest[i] & 0x0F]);
    }

    return text;
}

static
void
EncGatewayApplyPinOptions(
    _In_ HINTERNET Request,
    _In_ bool Secure,
    _Out_ std::wstring &Error
    )
{
    DWORD flags;

    Error.clear();

    if (!Secure || !g_EncGatewayCertPinSet) {
        return;
    }

    //
    // Pin mode deliberately bypasses the OS chain for self-signed test servers;
    // the exact certificate fingerprint below is the security decision. A
    // production deployment should still use a CA-issued certificate, where the
    // chain is valid and only the pin comparison matters.
    //
    flags = SECURITY_FLAG_IGNORE_UNKNOWN_CA |
            SECURITY_FLAG_IGNORE_CERT_CN_INVALID;

    if (!WinHttpSetOption(Request,
                          WINHTTP_OPTION_SECURITY_FLAGS,
                          &flags,
                          sizeof(flags))) {
        Error = L"cannot enable pin mode security flags";
    }
}

static
bool
EncGatewayVerifyPinnedCertificate(
    _In_ HINTERNET Request,
    _In_ bool Secure,
    _In_ bool WantFingerprint,
    _Out_ std::string &Fingerprint,
    _Out_ std::wstring &Error
    )
{
    PCCERT_CONTEXT certificate = NULL;
    DWORD size = sizeof(certificate);
    std::string fingerprint;

    Fingerprint.clear();
    Error.clear();

    if (!Secure || (!g_EncGatewayCertPinSet && !WantFingerprint)) {
        return true;
    }

    if (!WinHttpQueryOption(Request,
                            WINHTTP_OPTION_SERVER_CERT_CONTEXT,
                            &certificate,
                            &size) ||
        certificate == NULL) {
        Error = L"cannot read the server certificate for pinning";
        return false;
    }

    fingerprint = EncGatewayCertSha256(certificate->pbCertEncoded,
                                       certificate->cbCertEncoded);

    CertFreeCertificateContext(certificate);

    if (fingerprint.empty()) {
        Error = L"cannot hash the server certificate";
        return false;
    }

    Fingerprint = fingerprint;

    if (g_EncGatewayCertPinSet && fingerprint != g_EncGatewayCertPin) {
        Error = L"server certificate pin mismatch";
        return false;
    }

    return true;
}

static
bool
EncGatewayFindField(
    _In_ const std::wstring &Json,
    _In_ const wchar_t *Name,
    _Out_ size_t &ValuePos
    )
{
    std::wstring needle = L"\"";

    needle += Name;
    needle += L"\":";

    size_t name = Json.find(needle);

    if (name == std::wstring::npos) {
        return false;
    }

    ValuePos = name + needle.size();
    return true;
}

static
bool
EncGatewayFindJsonStringField(
    _In_ const std::string &Json,
    _In_ const char *Name,
    _Out_ size_t &ValuePos
    )
{
    std::string needle = std::string("\"") + Name + "\":";
    size_t name = Json.find(needle);

    if (name == std::string::npos) {
        return false;
    }

    ValuePos = name + needle.size();
    return true;
}

static
std::string
EncGatewayJsonUnescape(
    _In_ const std::string &Text
    )
{
    std::string result;
    result.reserve(Text.size());

    for (size_t i = 0; i < Text.size(); i++) {

        if (Text[i] != '\\' || i + 1 >= Text.size()) {
            result.push_back(Text[i]);
            continue;
        }

        char next = Text[++i];

        switch (next) {
        case '\\': result.push_back('\\'); break;
        case '"':  result.push_back('"'); break;
        case '/':  result.push_back('/'); break;
        case 'b':  result.push_back('\b'); break;
        case 'f':  result.push_back('\f'); break;
        case 'n':  result.push_back('\n'); break;
        case 'r':  result.push_back('\r'); break;
        case 't':  result.push_back('\t'); break;
        case 'u':
        {
            unsigned int code = 0;
            size_t j = i + 1;
            bool valid = true;

            for (size_t k = 0; k < 4; k++, j++) {
                if (j >= Text.size()) {
                    valid = false;
                    break;
                }

                char h = Text[j];
                unsigned int value;

                if (h >= '0' && h <= '9') {
                    value = (unsigned int)(h - '0');
                } else if (h >= 'a' && h <= 'f') {
                    value = (unsigned int)(h - 'a' + 10);
                } else if (h >= 'A' && h <= 'F') {
                    value = (unsigned int)(h - 'A' + 10);
                } else {
                    valid = false;
                    break;
                }

                code = (code << 4) | value;
            }

            if (!valid) {
                result.push_back('u');
                break;
            }

            i = j - 1;

            if (code < 0x80) {
                result.push_back((char)code);
            } else if (code < 0x800) {
                result.push_back((char)(0xC0 | (code >> 6)));
                result.push_back((char)(0x80 | (code & 0x3F)));
            } else {
                result.push_back((char)(0xE0 | (code >> 12)));
                result.push_back((char)(0x80 | ((code >> 6) & 0x3F)));
                result.push_back((char)(0x80 | (code & 0x3F)));
            }
            break;
        }
        default:
            result.push_back(next);
            break;
        }
    }

    return result;
}

static
unsigned short
EncGatewayDefaultPort(
    _In_ INTERNET_SCHEME Scheme
    )
{
    if (Scheme == INTERNET_SCHEME_HTTPS) {
        return INTERNET_DEFAULT_HTTPS_PORT;
    }

    return INTERNET_DEFAULT_HTTP_PORT;
}

bool
EncGatewayIsHttpsUrl(
    _In_ const std::wstring &Url
    )
{
    URL_COMPONENTS components = {};

    components.dwStructSize = sizeof(components);
    components.dwSchemeLength = (DWORD)-1;

    if (!WinHttpCrackUrl(Url.c_str(), 0, 0, &components)) {
        return false;
    }

    return components.nScheme == INTERNET_SCHEME_HTTPS;
}

static
bool
EncGatewayRequest(
    _In_ const wchar_t *Method,
    _In_ const std::wstring &Url,
    _In_ const std::string *RequestBody,
    _In_ DWORD TimeoutMs,
    _Out_ std::string &Body,
    _Out_ std::wstring &Error,
    _Out_opt_ std::string *CertificateFingerprint = NULL
    )
{
    URL_COMPONENTS components = {};
    HINTERNET session = NULL;
    HINTERNET connection = NULL;
    HINTERNET request = NULL;
    std::wstring host;
    std::wstring path;
    DWORD status = 0;
    DWORD size = 0;
    DWORD flags = 0;
    bool ok = false;

    Body.clear();
    Error.clear();

    components.dwStructSize = sizeof(components);
    components.dwSchemeLength = (DWORD)-1;
    components.dwHostNameLength = (DWORD)-1;
    components.dwUrlPathLength = (DWORD)-1;
    components.dwExtraInfoLength = (DWORD)-1;

    if (!WinHttpCrackUrl(Url.c_str(), 0, 0, &components)) {
        Error = L"cannot parse the server URL (error " +
                std::to_wstring(GetLastError()) + L")";
        return false;
    }

    if (components.nScheme != INTERNET_SCHEME_HTTPS) {
        Error = L"only https:// server URLs are supported";
        return false;
    }

    if (components.nScheme == INTERNET_SCHEME_HTTPS) {
        flags = WINHTTP_FLAG_SECURE;
    }

    host.assign(components.lpszHostName, components.dwHostNameLength);
    path.assign(components.lpszUrlPath, components.dwUrlPathLength);

    if (components.lpszExtraInfo != NULL && components.dwExtraInfoLength != 0) {
        path.append(components.lpszExtraInfo, components.dwExtraInfoLength);
    }

    session = WinHttpOpen(L"EncVault-ServerGateway/1.0",
                          WINHTTP_ACCESS_TYPE_NO_PROXY,
                          WINHTTP_NO_PROXY_NAME,
                          WINHTTP_NO_PROXY_BYPASS,
                          0);

    if (session == NULL) {
        Error = L"WinHttpOpen failed (error " +
                std::to_wstring(GetLastError()) + L")";
        goto Exit;
    }

    WinHttpSetTimeouts(session,
                       (int)TimeoutMs,
                       (int)TimeoutMs,
                       (int)TimeoutMs,
                       (int)TimeoutMs);

    {
        unsigned short port = components.nPort;

        if (port == 0) {
            port = EncGatewayDefaultPort(components.nScheme);
        }

        connection = WinHttpConnect(session,
                                    host.c_str(),
                                    (INTERNET_PORT)port,
                                    0);
    }

    if (connection == NULL) {
        Error = L"WinHttpConnect failed (error " +
                std::to_wstring(GetLastError()) + L")";
        goto Exit;
    }

    request = WinHttpOpenRequest(connection,
                                 Method,
                                 path.c_str(),
                                 NULL,
                                 WINHTTP_NO_REFERER,
                                 WINHTTP_DEFAULT_ACCEPT_TYPES,
                                 flags);

    if (request == NULL) {
        Error = L"WinHttpOpenRequest failed (error " +
                std::to_wstring(GetLastError()) + L")";
        goto Exit;
    }

    EncGatewayApplyPinOptions(request, flags != 0, Error);

    if (!Error.empty()) {
        goto Exit;
    }

    {
        LPCWSTR headers = (RequestBody != NULL)
                              ? L"Content-Type: application/json\r\n"
                              : WINHTTP_NO_ADDITIONAL_HEADERS;
        DWORD headersLength = (RequestBody != NULL)
                                  ? (DWORD)-1
                                  : 0;
        LPVOID bodyData = (RequestBody != NULL)
                              ? (LPVOID)RequestBody->data()
                              : WINHTTP_NO_REQUEST_DATA;
        DWORD bodyLength = (RequestBody != NULL)
                               ? (DWORD)RequestBody->size()
                               : 0;

        if (!WinHttpSendRequest(request,
                                headers,
                                headersLength,
                                bodyData,
                                bodyLength,
                                bodyLength,
                                0)) {
            Error = L"WinHttpSendRequest failed (error " +
                    std::to_wstring(GetLastError()) + L")";
            goto Exit;
        }
    }

    if (!WinHttpReceiveResponse(request, NULL)) {
        Error = L"WinHttpReceiveResponse failed (error " +
                std::to_wstring(GetLastError()) + L")";
        goto Exit;
    }

    {
        std::string fingerprint;

        if (!EncGatewayVerifyPinnedCertificate(request,
                                               flags != 0,
                                               CertificateFingerprint != NULL,
                                               fingerprint,
                                               Error)) {
            goto Exit;
        }

        if (CertificateFingerprint != NULL) {
            *CertificateFingerprint = fingerprint;
        }
    }

    size = sizeof(status);

    if (!WinHttpQueryHeaders(request,
                             WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                             WINHTTP_HEADER_NAME_BY_INDEX,
                             &status,
                             &size,
                             WINHTTP_NO_HEADER_INDEX)) {
        Error = L"WinHttpQueryHeaders failed (error " +
                std::to_wstring(GetLastError()) + L")";
        goto Exit;
    }

    if (status != 200) {
        Error = L"server HTTP status " + std::to_wstring(status);
        goto Exit;
    }

    for (;;) {

        DWORD available = 0;
        DWORD read = 0;
        char buffer[65536];

        if (!WinHttpQueryDataAvailable(request, &available)) {
            Error = L"WinHttpQueryDataAvailable failed";
            goto Exit;
        }

        if (available == 0) {
            break;
        }

        if (available > sizeof(buffer)) {
            available = sizeof(buffer);
        }

        if (!WinHttpReadData(request, buffer, available, &read)) {
            Error = L"WinHttpReadData failed";
            goto Exit;
        }

        if (read == 0) {
            break;
        }

        Body.append(buffer, read);

        if (Body.size() > 1024 * 1024) {
            Error = L"server response is larger than 1 MiB";
            goto Exit;
        }
    }

    ok = true;

Exit:

    if (request != NULL) {
        WinHttpCloseHandle(request);
    }

    if (connection != NULL) {
        WinHttpCloseHandle(connection);
    }

    if (session != NULL) {
        WinHttpCloseHandle(session);
    }

    return ok;
}

bool
EncGatewayGet(
    _In_ const std::wstring &Url,
    _In_ DWORD TimeoutMs,
    _Out_ std::string &Body,
    _Out_ std::wstring &Error
    )
{
    return EncGatewayRequest(L"GET", Url, NULL, TimeoutMs, Body, Error, NULL);
}

bool
EncGatewayPost(
    _In_ const std::wstring &Url,
    _In_ const std::string &Body,
    _In_ DWORD TimeoutMs,
    _Out_ std::string &Response,
    _Out_ std::wstring &Error
    )
{
    return EncGatewayRequest(L"POST", Url, &Body, TimeoutMs, Response, Error, NULL);
}

bool
EncGatewayGetCertificate(
    _In_ const std::wstring &Url,
    _In_ DWORD TimeoutMs,
    _Out_ std::string &FingerprintHex,
    _Out_ std::wstring &Error
    )
{
    std::string body;

    FingerprintHex.clear();
    return EncGatewayRequest(L"GET",
                             Url,
                             NULL,
                             TimeoutMs,
                             body,
                             Error,
                             &FingerprintHex);
}

bool
EncGatewayParseIntField(
    _In_ const std::wstring &Json,
    _In_ const wchar_t *Name,
    _Out_ long &Value
    )
{
    size_t position = 0;
    wchar_t *end = NULL;
    long parsed;

    if (!EncGatewayFindField(Json, Name, position)) {
        return false;
    }

    parsed = wcstol(Json.c_str() + position, &end, 10);

    if (end == Json.c_str() + position) {
        return false;
    }

    Value = parsed;
    return true;
}

bool
EncGatewayHasFieldValue(
    _In_ const std::wstring &Json,
    _In_ const wchar_t *Name,
    _In_ const wchar_t *Value
    )
{
    size_t position = 0;
    std::wstring expected;

    if (!EncGatewayFindField(Json, Name, position)) {
        return false;
    }

    while (position < Json.size() &&
           iswspace(Json[position])) {
        position++;
    }

    if (position >= Json.size() || Json[position] != L'"') {
        return false;
    }

    position++;
    expected = Value;
    expected += L"\"";

    return Json.compare(position, expected.size(), expected) == 0;
}

void
EncGatewaySplitJsonObjects(
    _In_ const std::string &Json,
    _Out_ std::vector<std::string> &Objects
    )
{
    size_t position = 0;

    Objects.clear();

    while (position < Json.size()) {

        size_t start = Json.find('{', position);

        if (start == std::string::npos) {
            break;
        }

        size_t end = Json.find('}', start + 1);

        if (end == std::string::npos) {
            break;
        }

        Objects.push_back(Json.substr(start, end - start + 1));
        position = end + 1;
    }
}

bool
EncGatewayJsonStringField(
    _In_ const std::string &Json,
    _In_ const char *Name,
    _Out_ std::string &Value
    )
{
    size_t position = 0;
    size_t begin;
    size_t end;

    Value.clear();

    if (!EncGatewayFindJsonStringField(Json, Name, position)) {
        return false;
    }

    while (position < Json.size() &&
           isspace((unsigned char)Json[position])) {
        position++;
    }

    if (position >= Json.size() || Json[position] != '"') {
        return false;
    }

    begin = position + 1;
    end = begin;

    while (end < Json.size()) {

        if (Json[end] == '\\') {
            end += 2;
            continue;
        }

        if (Json[end] == '"') {
            break;
        }

        end++;
    }

    if (end >= Json.size()) {
        return false;
    }

    Value = EncGatewayJsonUnescape(Json.substr(begin, end - begin));
    return true;
}

bool
EncGatewayDownload(
    _In_ const std::wstring &Url,
    _In_ const std::wstring &DestPath,
    _In_ DWORD TimeoutMs,
    _Out_ std::string &Sha256Hex,
    _Out_ ULONGLONG &Size,
    _Out_ std::wstring &Error
    )
{
    URL_COMPONENTS components = {};
    HINTERNET session = NULL;
    HINTERNET connection = NULL;
    HINTERNET request = NULL;
    HANDLE file = INVALID_HANDLE_VALUE;
    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_HASH_HANDLE hash = NULL;
    PUCHAR hashObject = NULL;
    DWORD hashObjectLength = 0;
    DWORD hashLength = 0;
    DWORD status = 0;
    DWORD size = 0;
    UCHAR digest[32] = {};
    std::wstring host;
    std::wstring path;
    DWORD flags = 0;
    bool ok = false;

    Sha256Hex.clear();
    Size = 0;
    Error.clear();

    components.dwStructSize = sizeof(components);
    components.dwSchemeLength = (DWORD)-1;
    components.dwHostNameLength = (DWORD)-1;
    components.dwUrlPathLength = (DWORD)-1;
    components.dwExtraInfoLength = (DWORD)-1;

    if (!WinHttpCrackUrl(Url.c_str(), 0, 0, &components)) {
        Error = L"cannot parse the blob URL";
        return false;
    }

    if (components.nScheme != INTERNET_SCHEME_HTTPS) {
        Error = L"only https:// blob URLs are supported";
        return false;
    }

    if (components.nScheme == INTERNET_SCHEME_HTTPS) {
        flags = WINHTTP_FLAG_SECURE;
    }

    host.assign(components.lpszHostName, components.dwHostNameLength);
    path.assign(components.lpszUrlPath, components.dwUrlPathLength);

    if (components.lpszExtraInfo != NULL && components.dwExtraInfoLength != 0) {
        path.append(components.lpszExtraInfo, components.dwExtraInfoLength);
    }

    file = CreateFileW(DestPath.c_str(),
                       GENERIC_WRITE,
                       0,
                       NULL,
                       CREATE_ALWAYS,
                       FILE_ATTRIBUTE_NORMAL,
                       NULL);

    if (file == INVALID_HANDLE_VALUE) {
        Error = L"cannot create the staging file (error " +
                std::to_wstring(GetLastError()) + L")";
        return false;
    }

    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&algorithm,
                                                   BCRYPT_SHA256_ALGORITHM,
                                                   NULL,
                                                   0))) {
        Error = L"cannot open the SHA-256 provider";
        goto Exit;
    }

    if (!BCRYPT_SUCCESS(BCryptGetProperty(algorithm,
                                          BCRYPT_OBJECT_LENGTH,
                                          (PUCHAR)&hashObjectLength,
                                          sizeof(hashObjectLength),
                                          &hashLength,
                                          0))) {
        Error = L"cannot query the SHA-256 object size";
        goto Exit;
    }

    hashObject = (PUCHAR)HeapAlloc(GetProcessHeap(), 0, hashObjectLength);

    if (hashObject == NULL) {
        Error = L"out of memory for the SHA-256 state";
        goto Exit;
    }

    if (!BCRYPT_SUCCESS(BCryptCreateHash(algorithm,
                                        &hash,
                                        hashObject,
                                        hashObjectLength,
                                        NULL,
                                        0,
                                        0))) {
        Error = L"cannot create the SHA-256 hash";
        goto Exit;
    }

    session = WinHttpOpen(L"EncVault-ServerGateway/1.0",
                          WINHTTP_ACCESS_TYPE_NO_PROXY,
                          WINHTTP_NO_PROXY_NAME,
                          WINHTTP_NO_PROXY_BYPASS,
                          0);

    if (session == NULL) {
        Error = L"WinHttpOpen failed";
        goto Exit;
    }

    WinHttpSetTimeouts(session,
                       (int)TimeoutMs,
                       (int)TimeoutMs,
                       (int)TimeoutMs,
                       (int)TimeoutMs);

    {
        unsigned short port = components.nPort;

        if (port == 0) {
            port = EncGatewayDefaultPort(components.nScheme);
        }

        connection = WinHttpConnect(session,
                                    host.c_str(),
                                    (INTERNET_PORT)port,
                                    0);
    }

    if (connection == NULL) {
        Error = L"WinHttpConnect failed";
        goto Exit;
    }

    request = WinHttpOpenRequest(connection,
                                 L"GET",
                                 path.c_str(),
                                 NULL,
                                 WINHTTP_NO_REFERER,
                                 WINHTTP_DEFAULT_ACCEPT_TYPES,
                                 flags);

    if (request == NULL) {
        Error = L"WinHttpOpenRequest failed";
        goto Exit;
    }

    EncGatewayApplyPinOptions(request, flags != 0, Error);

    if (!Error.empty()) {
        goto Exit;
    }

    if (!WinHttpSendRequest(request,
                            WINHTTP_NO_ADDITIONAL_HEADERS,
                            0,
                            WINHTTP_NO_REQUEST_DATA,
                            0,
                            0,
                            0) ||
        !WinHttpReceiveResponse(request, NULL)) {
        Error = L"blob request failed";
        goto Exit;
    }

    size = sizeof(status);

    {
        std::string fingerprint;

        if (!EncGatewayVerifyPinnedCertificate(request,
                                               flags != 0,
                                               false,
                                               fingerprint,
                                               Error)) {
            goto Exit;
        }
    }

    if (!WinHttpQueryHeaders(request,
                             WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                             WINHTTP_HEADER_NAME_BY_INDEX,
                             &status,
                             &size,
                             WINHTTP_NO_HEADER_INDEX)) {
        Error = L"cannot query the blob status";
        goto Exit;
    }

    if (status != 200) {
        Error = L"blob HTTP status " + std::to_wstring(status);
        goto Exit;
    }

    for (;;) {

        DWORD available = 0;
        DWORD read = 0;
        char buffer[65536];
        DWORD written = 0;

        if (!WinHttpQueryDataAvailable(request, &available)) {
            Error = L"blob read failed";
            goto Exit;
        }

        if (available == 0) {
            break;
        }

        if (available > sizeof(buffer)) {
            available = sizeof(buffer);
        }

        if (!WinHttpReadData(request, buffer, available, &read)) {
            Error = L"blob read failed";
            goto Exit;
        }

        if (read == 0) {
            break;
        }

        if (!WriteFile(file, buffer, read, &written, NULL) || written != read) {
            Error = L"cannot write the staging file";
            goto Exit;
        }

        if (!BCRYPT_SUCCESS(BCryptHashData(hash, (PUCHAR)buffer, read, 0))) {
            Error = L"cannot hash the blob";
            goto Exit;
        }

        Size += read;
    }

    if (!BCRYPT_SUCCESS(BCryptFinishHash(hash, digest, sizeof(digest), 0))) {
        Error = L"cannot finish the SHA-256";
        goto Exit;
    }

    {
        static const char hex[] = "0123456789abcdef";
        Sha256Hex.reserve(sizeof(digest) * 2);

        for (size_t i = 0; i < sizeof(digest); i++) {
            Sha256Hex.push_back(hex[digest[i] >> 4]);
            Sha256Hex.push_back(hex[digest[i] & 0x0F]);
        }
    }

    ok = true;

Exit:

    if (hash != NULL) {
        BCryptDestroyHash(hash);
    }

    if (hashObject != NULL) {
        HeapFree(GetProcessHeap(), 0, hashObject);
    }

    if (algorithm != NULL) {
        BCryptCloseAlgorithmProvider(algorithm, 0);
    }

    if (request != NULL) {
        WinHttpCloseHandle(request);
    }

    if (connection != NULL) {
        WinHttpCloseHandle(connection);
    }

    if (session != NULL) {
        WinHttpCloseHandle(session);
    }

    if (file != INVALID_HANDLE_VALUE) {
        CloseHandle(file);
    }

    return ok;
}

std::vector<unsigned char>
EncGatewayBase64Decode(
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
        return bytes;
    }

    if (!CryptStringToBinaryA(cleaned.c_str(),
                              (DWORD)cleaned.size(),
                              CRYPT_STRING_BASE64,
                              NULL,
                              &length,
                              NULL,
                              NULL)) {
        return bytes;
    }

    bytes.resize(length);

    if (!CryptStringToBinaryA(cleaned.c_str(),
                              (DWORD)cleaned.size(),
                              CRYPT_STRING_BASE64,
                              bytes.data(),
                              &length,
                              NULL,
                              NULL)) {
        bytes.clear();
        return bytes;
    }

    bytes.resize(length);
    return bytes;
}

std::string
EncGatewayBase64Encode(
    _In_reads_bytes_(Length) const unsigned char *Bytes,
    _In_ size_t Length
    )
{
    DWORD chars = 0;
    std::string text;

    if (Length == 0) {
        return text;
    }

    if (!CryptBinaryToStringA(Bytes,
                              (DWORD)Length,
                              CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF,
                              NULL,
                              &chars)) {
        return text;
    }

    text.resize(chars);

    if (!CryptBinaryToStringA(Bytes,
                              (DWORD)Length,
                              CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF,
                              &text[0],
                              &chars)) {
        text.clear();
        return text;
    }

    text.resize(chars);

    while (!text.empty() && (text.back() == '\r' || text.back() == '\n')) {
        text.pop_back();
    }

    return text;
}