/*++

Module Name:

    Export.cpp

Abstract:

    B13 decrypt/export: the local one-time approval token and the fully
    authenticated plaintext export.

Environment:

    User mode.

--*/

#include "ServicePrivate.h"

//
// B13 second slice: one-time approval token bound to the ciphertext file hash,
// the exact source/destination, the operator, the device and an expiry.
//
struct EncExportToken {
    std::wstring Token;
    std::wstring Source;
    std::wstring Destination;
    std::wstring Sha256;
    std::wstring Operator;
    std::wstring Device;
    ULONGLONG Expires;
};

static bool
EncExportIsElevated(
    VOID
    )
{
    HANDLE token = NULL;
    TOKEN_ELEVATION elevation = {};
    DWORD returned = 0;
    bool elevated = false;

    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        return false;
    }

    if (GetTokenInformation(token,
                            TokenElevation,
                            &elevation,
                            sizeof(elevation),
                            &returned)) {
        elevated = elevation.TokenIsElevated != 0;
    }

    CloseHandle(token);
    return elevated;
}

std::wstring
EncExportOperator(
    VOID
    )
{
    WCHAR name[256] = L"unknown";
    DWORD size = ARRAYSIZE(name);

    (void)GetUserNameW(name, &size);
    return name;
}

bool
EncExportFullPath(
    _In_ const std::wstring &Path,
    _Out_ std::wstring &FullPath
    )
{
    DWORD needed = GetFullPathNameW(Path.c_str(), 0, NULL, NULL);

    if (needed == 0) {
        return false;
    }

    std::vector<WCHAR> buffer(needed + 1);
    DWORD written = GetFullPathNameW(Path.c_str(),
                                     (DWORD)buffer.size(),
                                     buffer.data(),
                                     NULL);

    if (written == 0 || written >= buffer.size()) {
        return false;
    }

    FullPath.assign(buffer.data(), written);
    return true;
}

bool
EncExportDosToDevicePath(
    _In_ const std::wstring &FullPath,
    _Out_ std::wstring &DevicePath
    )
{
    std::wstring path = FullPath;

    if (path.rfind(L"\\\\?\\", 0) == 0) {
        path = path.substr(4);
    }

    if (path.rfind(L"\\??\\", 0) == 0) {
        path = path.substr(4);
    }

    if (path.size() >= 2 && path[1] == L':') {
        WCHAR drive[3] = { path[0], L':', 0 };
        WCHAR target[1024];

        if (QueryDosDeviceW(drive, target, ARRAYSIZE(target)) == 0) {
            return false;
        }

        DevicePath = target;
        DevicePath += path.substr(2);
        return true;
    }

    if (path.rfind(L"\\Device\\", 0) == 0) {
        DevicePath = path;
        return true;
    }

    return false;
}

static
bool
EncExportPathInRoot(
    _In_ const std::wstring &DevicePath,
    _In_ const std::wstring &Root
    )
{
    size_t rootLength = Root.size();

    while (rootLength > 0 && Root[rootLength - 1] == L'\\') {
        rootLength--;
    }

    if (rootLength == 0 || DevicePath.size() < rootLength) {
        return false;
    }

    if (_wcsnicmp(DevicePath.c_str(), Root.c_str(), rootLength) != 0) {
        return false;
    }

    return DevicePath.size() == rootLength ||
           DevicePath[rootLength] == L'\\';
}

bool
EncExportSha256Hex(
    _In_reads_bytes_(Length) const unsigned char *Data,
    _In_ ULONG Length,
    _Out_ std::wstring &Hex
    )
{
    BCRYPT_ALG_HANDLE algorithm = NULL;
    unsigned char digest[32];
    wchar_t text[sizeof(digest) * 2 + 1];
    NTSTATUS status;

    status = BCryptOpenAlgorithmProvider(&algorithm,
                                         BCRYPT_SHA256_ALGORITHM,
                                         NULL,
                                         0);

    if (status < 0) {
        return false;
    }

    status = BCryptHash(algorithm,
                        NULL,
                        0,
                        (PUCHAR)Data,
                        Length,
                        digest,
                        sizeof(digest));

    BCryptCloseAlgorithmProvider(algorithm, 0);

    if (status < 0) {
        return false;
    }

    for (size_t i = 0; i < sizeof(digest); i++) {
        swprintf_s(text + i * 2, 3, L"%02x", digest[i]);
    }

    Hex.assign(text, sizeof(digest) * 2);
    return true;
}

static
bool
EncExportSha256File(
    _In_ const std::wstring &Path,
    _Out_ std::wstring &Hex
    )
{
    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_HASH_HANDLE hash = NULL;
    unsigned char digest[32];
    wchar_t text[sizeof(digest) * 2 + 1];
    unsigned char buffer[65536];
    HANDLE file = INVALID_HANDLE_VALUE;
    NTSTATUS status;
    bool ok = false;

    Hex.clear();

    file = CreateFileW(Path.c_str(),
                       GENERIC_READ,
                       FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                       NULL,
                       OPEN_EXISTING,
                       FILE_ATTRIBUTE_NORMAL,
                       NULL);

    if (file == INVALID_HANDLE_VALUE) {
        return false;
    }

    status = BCryptOpenAlgorithmProvider(&algorithm,
                                         BCRYPT_SHA256_ALGORITHM,
                                         NULL,
                                         0);

    if (status < 0) {
        goto cleanup;
    }

    status = BCryptCreateHash(algorithm, &hash, NULL, 0, NULL, 0, 0);

    if (status < 0) {
        goto cleanup;
    }

    for (;;) {
        DWORD read = 0;

        if (!ReadFile(file, buffer, sizeof(buffer), &read, NULL)) {
            goto cleanup;
        }

        if (read == 0) {
            break;
        }

        status = BCryptHashData(hash, buffer, read, 0);

        if (status < 0) {
            goto cleanup;
        }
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
    if (file != INVALID_HANDLE_VALUE) {
        CloseHandle(file);
    }
    SecureZeroMemory(buffer, sizeof(buffer));

    return ok;
}

static
ULONGLONG
EncExportNowUnix(
    VOID
    )
{
    FILETIME now;
    ULONGLONG ticks;

    GetSystemTimeAsFileTime(&now);
    ticks = ((ULONGLONG)now.dwHighDateTime << 32) | now.dwLowDateTime;

    return ticks > 116444736000000000ull
               ? (ticks - 116444736000000000ull) / 10000000ull
               : 0;
}

static
std::wstring
EncExportTokenDirectory(
    VOID
    )
{
    return EncProgramDataPath(L"\\EncVault\\approvals");
}

static
std::wstring
EncExportTokenFilePath(
    _In_ const std::wstring &Token
    )
{
    return EncExportTokenDirectory() + L"\\" + Token + L".json";
}

static
bool
EncExportRandomToken(
    _Out_ std::wstring &Token
    )
{
    unsigned char bytes[32];
    wchar_t text[sizeof(bytes) * 2 + 1];
    NTSTATUS status;

    Token.clear();

    status = BCryptGenRandom(NULL,
                             bytes,
                             sizeof(bytes),
                             BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (status < 0) {
        return false;
    }

    for (size_t i = 0; i < sizeof(bytes); i++) {
        swprintf_s(text + i * 2, 3, L"%02x", bytes[i]);
    }

    text[sizeof(bytes) * 2] = L'\0';
    Token.assign(text);
    SecureZeroMemory(bytes, sizeof(bytes));
    return true;
}

static
bool
EncExportWriteToken(
    _In_ const EncExportToken &Token,
    _Out_ std::wstring &Error
    )
{
    std::wstring directory = EncExportTokenDirectory();
    std::wstring path = EncExportTokenFilePath(Token.Token);
    std::wstring text;
    HANDLE file = INVALID_HANDLE_VALUE;
    DWORD written = 0;
    bool ok = false;

    (void)CreateDirectoryW(directory.c_str(), NULL);

    text = L"token=" + Token.Token + L"\r\n";
    text += L"source=" + Token.Source + L"\r\n";
    text += L"destination=" + Token.Destination + L"\r\n";
    text += L"sha256=" + Token.Sha256 + L"\r\n";
    text += L"operator=" + Token.Operator + L"\r\n";
    text += L"device=" + Token.Device + L"\r\n";
    text += L"expires=" + std::to_wstring(Token.Expires) + L"\r\n";

    file = CreateFileW(path.c_str(),
                       GENERIC_WRITE,
                       0,
                       NULL,
                       CREATE_NEW,
                       FILE_ATTRIBUTE_NORMAL,
                       NULL);

    if (file == INVALID_HANDLE_VALUE) {
        Error = L"cannot create the approval token file";
        return false;
    }

    ok = WriteFile(file,
                   text.data(),
                   (DWORD)(text.size() * sizeof(WCHAR)),
                   &written,
                   NULL) &&
         written == (DWORD)(text.size() * sizeof(WCHAR)) &&
         FlushFileBuffers(file);

    CloseHandle(file);

    if (!ok) {
        DeleteFileW(path.c_str());
        Error = L"cannot write the approval token file";
    }

    return ok;
}

static
bool
EncExportReadToken(
    _In_ const std::wstring &Token,
    _Out_ EncExportToken &Result,
    _Out_ std::wstring &Error
    )
{
    std::wstring path = EncExportTokenFilePath(Token);
    HANDLE file = INVALID_HANDLE_VALUE;
    std::vector<WCHAR> bytes(32768);
    DWORD read = 0;
    std::wstring text;
    size_t start = 0;

    Result = {};
    Result.Token = Token;

    file = CreateFileW(path.c_str(),
                       GENERIC_READ,
                       FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                       NULL,
                       OPEN_EXISTING,
                       FILE_ATTRIBUTE_NORMAL,
                       NULL);

    if (file == INVALID_HANDLE_VALUE) {
        Error = L"approval token does not exist";
        return false;
    }

    if (!ReadFile(file,
                  bytes.data(),
                  (DWORD)(bytes.size() * sizeof(WCHAR)),
                  &read,
                  NULL)) {
        CloseHandle(file);
        Error = L"cannot read the approval token";
        return false;
    }

    CloseHandle(file);

    if (read == 0 || (read % sizeof(WCHAR)) != 0) {
        Error = L"approval token file is malformed";
        return false;
    }

    text.assign(bytes.data(), read / sizeof(WCHAR));

    while (start < text.size()) {
        size_t end = text.find(L'\n', start);

        if (end == std::wstring::npos) {
            end = text.size();
        }

        std::wstring line = text.substr(start, end - start);

        if (!line.empty() && line.back() == L'\r') {
            line.pop_back();
        }

        size_t equals = line.find(L'=');

        if (equals != std::wstring::npos) {
            std::wstring key = line.substr(0, equals);
            std::wstring value = line.substr(equals + 1);

            if (key == L"source") {
                Result.Source = value;
            } else if (key == L"destination") {
                Result.Destination = value;
            } else if (key == L"sha256") {
                Result.Sha256 = value;
            } else if (key == L"operator") {
                Result.Operator = value;
            } else if (key == L"device") {
                Result.Device = value;
            } else if (key == L"expires") {
                Result.Expires = wcstoull(value.c_str(), NULL, 10);
            }
        }

        start = end + 1;
    }

    if (Result.Source.empty() ||
        Result.Destination.empty() ||
        Result.Sha256.empty() ||
        Result.Operator.empty() ||
        Result.Device.empty() ||
        Result.Expires == 0) {
        Error = L"approval token file is missing fields";
        Result = {};
        return false;
    }

    return true;
}

static
bool
EncExportConsumeToken(
    _In_ const std::wstring &Token,
    _Out_ std::wstring &Error
    )
{
    std::wstring path = EncExportTokenFilePath(Token);
    std::wstring used = path + L".used";

    if (!MoveFileExW(path.c_str(),
                     used.c_str(),
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        Error = L"approval token is missing or already used";
        return false;
    }

    return true;
}

static
bool
EncExportDeviceName(
    _Out_ std::wstring &Name
    )
{
    WCHAR buffer[256] = {};
    DWORD size = ARRAYSIZE(buffer);

    if (!GetComputerNameW(buffer, &size)) {
        return false;
    }

    Name.assign(buffer, size);
    return true;
}

int
EncApproveExport(
    _In_ const std::wstring &Source,
    _In_ const std::wstring &Destination,
    _In_ const std::wstring &Reason
    )
/*++

Routine Description:

    B13 second slice: local administrator approval. This creates a one-time
    token bound to the ciphertext's SHA-256, the exact source/destination,
    operator, device and expiry. It does not decrypt anything.

--*/
{
    EncExportToken token;
    std::wstring sourceFull;
    std::wstring destinationFull;
    std::wstring sourceDevice;
    std::wstring destinationDevice;
    std::wstring sourceSha256;
    std::wstring error;

    if (!g_EncOneShotConfirm) {
        wprintf(L"STATE: REFUSED\nREASON: --confirm is required\n");
        return 1;
    }

    if (Reason.empty()) {
        wprintf(L"STATE: REFUSED\nREASON: --reason is required for the audit trail\n");
        return 1;
    }

    if (!EncExportIsElevated()) {
        wprintf(L"STATE: ACCESS_DENIED\nREASON: caller is not an elevated administrator\n");
        (void)EncExportAudit(Source, Destination, L"", Reason, L"denied",
                             L"caller is not an elevated administrator");
        return 1;
    }

    if (!EncExportFullPath(Source, sourceFull) ||
        !EncExportFullPath(Destination, destinationFull)) {
        error = L"cannot resolve source/destination to full paths";
        goto failed;
    }

    if (!EncExportDosToDevicePath(sourceFull, sourceDevice) ||
        !EncExportDosToDevicePath(destinationFull, destinationDevice)) {
        error = L"only local NT volume paths are supported";
        goto failed;
    }

    if (sourceDevice.find(L"\\__@BFiles\\") != std::wstring::npos) {
        error = L"source is a private driver image, not a user file";
        goto failed;
    }

    {
        EncPolicyText policy;
        std::wstring policyError;
        bool sourceInBox = false;

        if (!EncPolicyLoad(g_EncPolicyFile, policy, policyError) ||
            policy.Roots.empty()) {
            error = L"policy is absent or has no roots";
            goto failed;
        }

        for (size_t i = 0; i < policy.Roots.size(); i++) {
            if (EncExportPathInRoot(sourceDevice, policy.Roots[i])) {
                sourceInBox = true;
            }
            if (EncExportPathInRoot(destinationDevice, policy.Roots[i])) {
                error = L"destination is inside a policy root";
                goto failed;
            }
        }

        if (!sourceInBox) {
            error = L"source is not inside a policy root";
            goto failed;
        }
    }

    if (!EncExportSha256File(sourceFull, sourceSha256)) {
        error = L"cannot hash the ciphertext source";
        goto failed;
    }

    if (!EncExportRandomToken(token.Token) ||
        !EncExportDeviceName(token.Device)) {
        error = L"cannot create the approval token";
        goto failed;
    }

    token.Source = sourceFull;
    token.Destination = destinationFull;
    token.Sha256 = sourceSha256;
    token.Operator = EncExportOperator();
    token.Expires = EncExportNowUnix() + g_EncOneShotTtlSeconds;

    if (!EncExportWriteToken(token, error)) {
        goto failed;
    }

    if (!EncExportAudit(sourceFull,
                        destinationFull,
                        sourceSha256,
                        Reason,
                        L"approved",
                        L"",
                        &token.Token)) {
        error = L"cannot write the approval audit record";
        DeleteFileW(EncExportTokenFilePath(token.Token).c_str());
        goto failed;
    }

    wprintf(L"STATE: APPROVED\n");
    wprintf(L"TOKEN: %s\n", token.Token.c_str());
    wprintf(L"EXPIRES: %llu\n", (unsigned long long)token.Expires);
    wprintf(L"SOURCE: %s\n", sourceFull.c_str());
    wprintf(L"DESTINATION: %s\n", destinationFull.c_str());
    return 0;

failed:
    wprintf(L"STATE: FAILED\n");
    if (!error.empty()) {
        wprintf(L"REASON: %s\n", error.c_str());
    }
    (void)EncExportAudit(sourceFull.empty() ? Source : sourceFull,
                         destinationFull.empty() ? Destination : destinationFull,
                         L"",
                         Reason,
                         L"failed",
                         error);
    return 1;
}

int
EncDecryptExport(
    _In_ const std::wstring &Source,
    _In_ const std::wstring &Destination,
    _In_ const std::wstring &Reason,
    _In_ const std::wstring &Token
    )
/*++

Routine Description:

    B13 first slice: one-shot, locally approved (elevated administrator)
    decrypt/export. Reads the source as raw EDLP ciphertext, verifies every
    block's GCM tag, hashes the plaintext, and only then creates the
    destination. A missing confirmation, a non-elevated caller, a source
    outside the policy roots, a destination inside them, a tampered source, a
    failed audit write, or a write error all fail closed and leave no target
    file (a target created before a later error is deleted).

--*/
{
    std::wstring sourceFull;
    std::wstring destinationFull;
    std::wstring sourceDevice;
    std::wstring destinationDevice;
    std::wstring reason = Reason;
    std::wstring error;
    std::wstring sha256;
    HANDLE sourceHandle = INVALID_HANDLE_VALUE;
    HANDLE destinationHandle = INVALID_HANDLE_VALUE;
    LARGE_INTEGER fileSize = {};
    unsigned char header[ENC_EXPORT_HEADER_SIZE] = {};
    unsigned char dek[ENC_PROTO_DEK_BYTES] = {};
    std::vector<unsigned char> plaintext;
    std::vector<unsigned char> cipherBlock(ENC_EXPORT_STRIDE);
    std::vector<unsigned char> plainBlock(ENC_EXPORT_BLOCK_SIZE);
    DWORD read = 0;
    ULONG magic = 0;
    USHORT version = 0;
    USHORT headerSize = 0;
    ULONG blockSize = 0;
    ULONG plainSize = 0;
    ULONG algorithm = 0;
    ULONGLONG blockCount = 0;
    bool targetCreated = false;
    bool success = false;
    int result = 1;

    if (!g_EncOneShotConfirm) {
        wprintf(L"STATE: REFUSED\nREASON: --confirm is required\n");
        return 1;
    }

    if (reason.empty()) {
        wprintf(L"STATE: REFUSED\nREASON: --reason is required for the audit trail\n");
        return 1;
    }

    if (Token.empty()) {
        wprintf(L"STATE: REFUSED\nREASON: --token is required; issue one with "
                L"--approve-export\n");
        return 1;
    }

    if (!EncExportIsElevated()) {
        error = L"caller is not an elevated administrator";
        wprintf(L"STATE: ACCESS_DENIED\nREASON: %s\n", error.c_str());
        (void)EncExportAudit(Source, Destination, L"", Reason, L"denied", error,
                             &Token);
        return 1;
    }

    if (!EncExportFullPath(Source, sourceFull) ||
        !EncExportFullPath(Destination, destinationFull)) {
        error = L"cannot resolve source/destination to full paths";
        goto cleanup;
    }

    if (!EncExportDosToDevicePath(sourceFull, sourceDevice) ||
        !EncExportDosToDevicePath(destinationFull, destinationDevice)) {
        error = L"only local NT volume paths are supported";
        goto cleanup;
    }

    if (sourceDevice.find(L"\\__@BFiles\\") != std::wstring::npos) {
        error = L"source is a private driver image, not a user file";
        goto cleanup;
    }

    {
        EncPolicyText policy;
        std::wstring policyError;
        bool sourceInBox = false;

        if (!EncPolicyLoad(g_EncPolicyFile, policy, policyError) ||
            policy.Roots.empty()) {
            error = L"policy is absent or has no roots";
            goto cleanup;
        }

        for (size_t i = 0; i < policy.Roots.size(); i++) {
            if (EncExportPathInRoot(sourceDevice, policy.Roots[i])) {
                sourceInBox = true;
            }

            if (EncExportPathInRoot(destinationDevice, policy.Roots[i])) {
                error = L"destination is inside a policy root";
                goto cleanup;
            }
        }

        if (!sourceInBox) {
            error = L"source is not inside a policy root";
            goto cleanup;
        }
    }

    //
    // B13 second slice: validate and consume the one-time approval token
    // before any plaintext is produced. (A failure after this point still
    // leaves the token consumed, which is the safe one-time semantics.)
    //
    {
        EncExportToken approved;
        std::wstring tokenError;
        std::wstring actualSha256;
        std::wstring operatorName = EncExportOperator();
        std::wstring deviceName;

        if (!EncExportReadToken(Token, approved, tokenError)) {
            error = tokenError;
            goto cleanup;
        }

        if (_wcsicmp(approved.Source.c_str(), sourceFull.c_str()) != 0 ||
            _wcsicmp(approved.Destination.c_str(), destinationFull.c_str()) != 0) {
            error = L"approval token is bound to different source/destination paths";
            goto cleanup;
        }

        if (_wcsicmp(approved.Operator.c_str(), operatorName.c_str()) != 0) {
            error = L"approval token is bound to a different operator";
            goto cleanup;
        }

        if (!EncExportDeviceName(deviceName) ||
            _wcsicmp(approved.Device.c_str(), deviceName.c_str()) != 0) {
            error = L"approval token is bound to a different device";
            goto cleanup;
        }

        if (approved.Expires <= EncExportNowUnix()) {
            error = L"approval token has expired";
            goto cleanup;
        }

        if (!EncExportSha256File(sourceFull, actualSha256) ||
            _wcsicmp(approved.Sha256.c_str(), actualSha256.c_str()) != 0) {
            error = L"approval token is bound to a different source file hash";
            goto cleanup;
        }

        if (!EncExportConsumeToken(Token, tokenError)) {
            error = tokenError;
            goto cleanup;
        }
    }

    sourceHandle = CreateFileW(sourceFull.c_str(),
                               GENERIC_READ,
                               FILE_SHARE_READ | FILE_SHARE_WRITE |
                                   FILE_SHARE_DELETE,
                               NULL,
                               OPEN_EXISTING,
                               FILE_ATTRIBUTE_NORMAL,
                               NULL);

    if (sourceHandle == INVALID_HANDLE_VALUE) {
        error = L"cannot open source";
        goto cleanup;
    }

    if (!GetFileSizeEx(sourceHandle, &fileSize) || fileSize.QuadPart < ENC_EXPORT_HEADER_SIZE) {
        error = L"source is too small to be an EDLP file";
        goto cleanup;
    }

    if (!ReadFile(sourceHandle,
                  header,
                  sizeof(header),
                  &read,
                  NULL) ||
        read != sizeof(header)) {
        error = L"cannot read the EDLP header";
        goto cleanup;
    }

    if (EncEdlpHeaderNeedsRecovery(header, read)) {
        error = L"source has an unfinished save; driver recovery is required";
        goto cleanup;
    }

    CopyMemory(&magic, header, sizeof(magic));
    CopyMemory(&version, header + 4, sizeof(version));
    CopyMemory(&headerSize, header + 6, sizeof(headerSize));
    CopyMemory(&blockSize, header + 40, sizeof(blockSize));
    CopyMemory(&plainSize, header + ENC_EXPORT_PLAINSIZE_OFFSET, sizeof(plainSize));
    CopyMemory(&algorithm, header + ENC_EXPORT_ALGORITHM_OFFSET, sizeof(algorithm));

    if (magic != ENC_EXPORT_MAGIC ||
        version != 1 ||
        headerSize != ENC_EXPORT_HEADER_SIZE ||
        blockSize != ENC_EXPORT_BLOCK_SIZE ||
        algorithm != 2) {

        error = L"source is not a valid EDLP GCM file";
        goto cleanup;
    }

    if (plainSize > ENC_EXPORT_MAX_PLAIN) {
        error = L"plaintext exceeds the 64 MiB first-slice limit";
        goto cleanup;
    }

    blockCount = ((ULONGLONG)plainSize + ENC_EXPORT_BLOCK_SIZE - 1) /
                 ENC_EXPORT_BLOCK_SIZE;

    if ((ULONGLONG)fileSize.QuadPart <
        ENC_EXPORT_HEADER_SIZE + blockCount * ENC_EXPORT_STRIDE) {
        error = L"source is shorter than its EDLP layout";
        goto cleanup;
    }

    {
        NTSTATUS unwrapStatus = EncUnwrapDek(g_EncKeys,
                                             header + ENC_EXPORT_KEYID_OFFSET,
                                             header + ENC_EXPORT_WRAPPED_OFFSET,
                                             dek);

        if (unwrapStatus != STATUS_SUCCESS) {
            error = L"cannot unwrap the file DEK";
            goto cleanup;
        }
    }

    plaintext.assign(plainSize, 0);

    for (ULONGLONG i = 0; i < blockCount; i++) {
        LARGE_INTEGER offset;
        ULONG remaining = plainSize - (ULONG)(i * ENC_EXPORT_BLOCK_SIZE);
        ULONG copyBytes = remaining > ENC_EXPORT_BLOCK_SIZE
                              ? ENC_EXPORT_BLOCK_SIZE
                              : remaining;

        offset.QuadPart = (LONGLONG)(ENC_EXPORT_HEADER_SIZE +
                                     i * ENC_EXPORT_STRIDE);

        if (!SetFilePointerEx(sourceHandle, offset, NULL, FILE_BEGIN) ||
            !ReadFile(sourceHandle,
                      cipherBlock.data(),
                      (DWORD)cipherBlock.size(),
                      &read,
                      NULL) ||
            read != cipherBlock.size()) {
            error = L"cannot read an EDLP data block";
            goto cleanup;
        }

        if (!EncDecryptDataBlock(dek,
                                 cipherBlock.data() + ENC_EXPORT_BLOCK_SIZE,
                                 cipherBlock.data(),
                                 cipherBlock.data() + ENC_EXPORT_BLOCK_SIZE +
                                     ENC_EXPORT_NONCE_SIZE,
                                 plainBlock.data(),
                                 ENC_EXPORT_BLOCK_SIZE)) {
            error = L"GCM tag verification failed";
            goto cleanup;
        }

        CopyMemory(plaintext.data() + i * ENC_EXPORT_BLOCK_SIZE,
                   plainBlock.data(),
                   copyBytes);
    }

    if (!EncExportSha256Hex(plaintext.data(),
                            (ULONG)plaintext.size(),
                            sha256)) {
        error = L"cannot hash the plaintext";
        goto cleanup;
    }

    {
        std::wstring parent = destinationFull;
        size_t slash = parent.find_last_of(L"\\\\/");

        if (slash == std::wstring::npos) {
            error = L"destination has no parent directory";
            goto cleanup;
        }

        parent.resize(slash);
        DWORD attributes = GetFileAttributesW(parent.c_str());

        if (attributes == INVALID_FILE_ATTRIBUTES ||
            (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
            error = L"destination directory does not exist";
            goto cleanup;
        }
    }

    destinationHandle = CreateFileW(destinationFull.c_str(),
                                    GENERIC_WRITE,
                                    0,
                                    NULL,
                                    CREATE_NEW,
                                    FILE_ATTRIBUTE_NORMAL,
                                    NULL);

    if (destinationHandle == INVALID_HANDLE_VALUE) {
        error = L"cannot create the destination (it must not already exist)";
        goto cleanup;
    }

    targetCreated = true;

    {
        DWORD written = 0;

        if (!WriteFile(destinationHandle,
                       plaintext.data(),
                       (DWORD)plaintext.size(),
                       &written,
                       NULL) ||
            written != (DWORD)plaintext.size() ||
            !FlushFileBuffers(destinationHandle)) {
            error = L"cannot write the plaintext destination";
            goto cleanup;
        }
    }

    CloseHandle(destinationHandle);
    destinationHandle = INVALID_HANDLE_VALUE;

    if (!EncExportAudit(sourceFull,
                        destinationFull,
                        sha256,
                        reason,
                        L"success",
                        L"",
                        &Token)) {
        error = L"cannot write the audit record; destination removed";
        goto cleanup;
    }

    success = true;
    result = 0;
    wprintf(L"STATE: EXPORTED\n");
    wprintf(L"SOURCE: %s\n", sourceFull.c_str());
    wprintf(L"DESTINATION: %s\n", destinationFull.c_str());
    wprintf(L"PLAIN_SIZE: %lu\n", plainSize);
    wprintf(L"SHA256: %s\n", sha256.c_str());

cleanup:

    if (destinationHandle != INVALID_HANDLE_VALUE) {
        CloseHandle(destinationHandle);
    }

    if (sourceHandle != INVALID_HANDLE_VALUE) {
        CloseHandle(sourceHandle);
    }

    if (!success) {
        if (targetCreated) {
            DeleteFileW(destinationFull.c_str());
        }

        wprintf(L"STATE: FAILED\n");
        if (!error.empty()) {
            wprintf(L"REASON: %s\n", error.c_str());
        }

        (void)EncExportAudit(sourceFull.empty() ? Source : sourceFull,
                             destinationFull.empty() ? Destination : destinationFull,
                             L"",
                             reason,
                             L"failed",
                             error,
                             &Token);
    }

    SecureZeroMemory(dek, sizeof(dek));

    if (!plaintext.empty()) {
        SecureZeroMemory(plaintext.data(), plaintext.size());
    }

    return result;
}
