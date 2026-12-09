/*++

Module Name:

    Delivery.cpp

Abstract:

    Server file delivery: poll the signed manifest, download to staging,
    rewrap the DEK for the local KEK and hand the file to the driver's INGEST
    command.

Environment:

    User mode.

--*/

#include "ServicePrivate.h"

//
// Header field offsets, mirroring DrvEncVault/EncFileHeader.h. EncService is a
// user-mode project and cannot include the kernel header, but the ingest path
// already relies on this fixed v1 layout.
//
#define ENC_DELIVERY_HEADER_SIZE     4096u
#define ENC_DELIVERY_KEYID_OFFSET    8u
#define ENC_DELIVERY_WRAPPED_OFFSET  56u
#define ENC_DELIVERY_MAGIC           0x504C4445u

//
// v12 server delivery: EncService polls the signed server manifest (Doc/02 §9),
// downloads each
// ready blob into a staging directory OUTSIDE the box, verifies its SHA-256,
// then asks the driver to ingest it into the manifest's target path. The
// serverFileId -> target mapping is persisted so a service restart does not
// ingest the same file twice.
//
BOOL g_EncDeliverEnabled = FALSE;
std::wstring g_EncStagingDir;
HANDLE g_EncDeliveryThread = NULL;
volatile LONG g_EncDeliveryStop = 0;
std::vector<std::wstring> g_EncDeliveredIds;

void
EncDeliveryLoadState(
    VOID
    )
{
    std::wstring stateFile = g_EncStagingDir + L"\\delivered.ids";
    HANDLE file = CreateFileW(stateFile.c_str(),
                              GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              NULL,
                              OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL,
                              NULL);

    if (file == INVALID_HANDLE_VALUE) {
        return;
    }

    LARGE_INTEGER size = {};
    if (GetFileSizeEx(file, &size) && size.QuadPart > 0 && size.QuadPart < 1024 * 1024) {
        std::string contents((size_t)size.QuadPart, '\0');
        DWORD read = 0;
        if (ReadFile(file, &contents[0], (DWORD)contents.size(), &read, NULL)) {
            contents.resize(read);
            size_t position = 0;
            while (position < contents.size()) {
                size_t newline = contents.find('\n', position);
                if (newline == std::string::npos) {
                    newline = contents.size();
                }
                std::string line = contents.substr(position, newline - position);
                position = newline + 1;
                if (!line.empty() && line.back() == '\r') {
                    line.pop_back();
                }
                if (!line.empty()) {
                    g_EncDeliveredIds.push_back(EncControlUtf8ToWide(line));
                }
            }
        }
    }

    CloseHandle(file);
}

static
void
EncDeliverySaveState(
    VOID
    )
{
    std::wstring stateFile = g_EncStagingDir + L"\\delivered.ids";
    std::string body;

    for (size_t i = 0; i < g_EncDeliveredIds.size(); i++) {
        body += EncUtf8(g_EncDeliveredIds[i]);
        body += "\n";
    }

    HANDLE file = CreateFileW(stateFile.c_str(),
                              GENERIC_WRITE,
                              0,
                              NULL,
                              CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL,
                              NULL);

    if (file == INVALID_HANDLE_VALUE) {
        return;
    }

    DWORD written = 0;
    (void)WriteFile(file, body.data(), (DWORD)body.size(), &written, NULL);
    CloseHandle(file);
}

static
bool
EncDeliveryAlreadyDone(
    _In_ const std::wstring &ServerFileId
    )
{
    for (size_t i = 0; i < g_EncDeliveredIds.size(); i++) {
        if (_wcsicmp(g_EncDeliveredIds[i].c_str(), ServerFileId.c_str()) == 0) {
            return true;
        }
    }

    return false;
}

//
// The staging file was created by this service (admin) under ProgramData; a
// rename into the box preserves that file's DACL, which usually lets normal
// users read but not write. Re-apply the target directory's DACL after ingest
// so the file behaves like any other file in C:\testbox.
//
void
EncApplyTargetDirectoryAcl(
    _In_ const std::wstring &TargetPath
    )
{
    size_t slash = TargetPath.find_last_of(L"\\/");

    if (slash == std::wstring::npos || slash <= 2) {
        return;
    }

    std::wstring directory = TargetPath.substr(0, slash);
    PSECURITY_DESCRIPTOR parentDescriptor = NULL;
    PACL parentDacl = NULL;
    DWORD error = GetNamedSecurityInfoW(
        const_cast<LPWSTR>(directory.c_str()),
        SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION,
        NULL,
        NULL,
        &parentDacl,
        NULL,
        &parentDescriptor);

    if (error != ERROR_SUCCESS || parentDescriptor == NULL) {
        EncLog(L"delivery: cannot read target directory DACL for %s (error %lu)",
               TargetPath.c_str(),
               error);
        return;
    }

    error = SetNamedSecurityInfoW(
        const_cast<LPWSTR>(TargetPath.c_str()),
        SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION,
        NULL,
        NULL,
        parentDacl,
        NULL);

    LocalFree(parentDescriptor);

    if (error != ERROR_SUCCESS) {
        EncLog(L"delivery: cannot apply target directory DACL to %s (error %lu)",
               TargetPath.c_str(),
               error);
    } else {
        EncLog(L"delivery: applied target directory DACL to %s", TargetPath.c_str());
    }
}

static
bool
EncDeliverySendIngest(
    _In_ const std::wstring &StagingLocal,
    _In_ const std::wstring &TargetLocal,
    _In_ ULONG Mask,
    _In_ ULONG Flags,
    _Out_ ULONGLONG &FileId,
    _Out_ ULONG &PhysicalSize,
    _Out_ std::wstring &Error
    )
{
    HANDLE port = EncCtlPortSelect();
    std::wstring stagingFull;
    std::wstring targetFull;
    std::wstring stagingDevice;
    std::wstring targetDevice;
    ENC_INGEST_FILE_REQUEST request = {};
    UCHAR replyBuffer[64] = {};
    PENC_INGEST_FILE_REPLY reply = (PENC_INGEST_FILE_REPLY)replyBuffer;
    DWORD returned = 0;
    HRESULT hr;

    FileId = 0;
    PhysicalSize = 0;

    if (port == NULL) {
        Error = L"key service is not connected to the driver";
        return false;
    }

    if (!EncExportFullPath(StagingLocal, stagingFull) ||
        !EncExportDosToDevicePath(stagingFull, stagingDevice) ||
        !EncExportFullPath(TargetLocal, targetFull) ||
        !EncExportDosToDevicePath(targetFull, targetDevice)) {

        Error = L"cannot resolve the ingest paths";
        return false;
    }

    if (stagingDevice.size() >= ENC_CONTROL_PATH_CHARS ||
        targetDevice.size() >= ENC_CONTROL_PATH_CHARS) {
        Error = L"ingest path too long";
        return false;
    }

    request.Header.Type = ENC_MSG_INGEST_FILE;
    request.Header.Size = sizeof(request);
    request.StagingChars = (ULONG)stagingDevice.size();
    request.TargetChars = (ULONG)targetDevice.size();
    request.Mask = Mask;
    request.Flags = Flags;
    wmemcpy(request.Staging, stagingDevice.c_str(), stagingDevice.size());
    request.Staging[stagingDevice.size()] = L'\0';
    wmemcpy(request.Target, targetDevice.c_str(), targetDevice.size());
    request.Target[targetDevice.size()] = L'\0';

    hr = FilterSendMessage(port,
                           &request,
                           sizeof(request),
                           replyBuffer,
                           sizeof(replyBuffer),
                           &returned);

    if (FAILED(hr) || returned < sizeof(*reply)) {
        wchar_t buffer[128];
        swprintf_s(buffer, L"driver message failed (hr=0x%08X)", (unsigned)hr);
        Error = buffer;
        return false;
    }

    if (reply->Header.Status != 0) {
        wchar_t buffer[128];
        swprintf_s(buffer, L"driver ingest status 0x%08X", reply->Header.Status);
        Error = buffer;
        return false;
    }

    FileId = reply->FileId;
    PhysicalSize = reply->PhysicalSize;
    return true;
}

static
bool
EncDeliveryPostAck(
    _In_ const std::wstring &Base,
    _In_ const std::wstring &ServerFileId,
    _Out_ std::wstring &Error
    )
{
    std::string body = "{\"deviceKeyId\":\"" +
                       EncGatewayJsonEscape(g_EncDeviceKey.KeyId) + "\"}";
    std::string response;
    std::wstring url = Base + L"/v1/files/" + ServerFileId + L"/ack";

    return EncGatewayPost(url,
                          body,
                          ENC_SERVER_TIMEOUT_MS,
                          response,
                          Error);
}

static
bool
EncDeliveryUploadAudit(
    _In_ const std::wstring &Base,
    _In_ const std::wstring &ServerFileId,
    _In_ const std::wstring &TargetPath,
    _In_ ULONGLONG FileId,
    _In_ ULONG Mask,
    _Out_ std::wstring &Error
    )
{
    wchar_t fileIdText[32];
    std::string event;
    std::string body;
    std::string response;

    swprintf_s(fileIdText, L"0x%llX", (unsigned long long)FileId);

    event = "{\"type\":\"INGEST_DELIVERY\",\"serverFileId\":\"" +
            EncGatewayJsonEscape(ServerFileId) +
            "\",\"fileId\":\"" +
            EncGatewayJsonEscape(fileIdText) +
            "\",\"targetPath\":\"" +
            EncGatewayJsonEscape(TargetPath) +
            "\",\"mask\":" +
            std::to_string((unsigned long)Mask) +
            "}";

    body = "{\"events\":[" + event + "]}";
    return EncGatewayPost(Base + L"/v1/audit/events",
                          body,
                          ENC_SERVER_TIMEOUT_MS,
                          response,
                          Error);
}

static
bool
EncDeliveryRewrapFile(
    _In_ const std::wstring &Path,
    _In_ const std::string &WrappedDekBase64,
    _Out_ std::wstring &Error
    )
/*++

Routine Description:

    Replace the transport header's DEK wrap with the local KEK wrap:

      server device envelope (RSA-OAEP) -> plaintext DEK
        -> EncWrapDek(local KEK) -> header + 56

    The rest of the 4 KB header (PlainSize, FileNonce, BlockSize, Algorithm)
    comes from the server body; the block data is untouched. The write happens
    before the driver ingest, so the driver only ever sees a header bound to
    this machine's KEK.

--*/
{
    HANDLE file = INVALID_HANDLE_VALUE;
    unsigned char header[ENC_DELIVERY_HEADER_SIZE] = {};
    unsigned char dek[ENC_PROTO_DEK_BYTES] = {};
    DWORD read = 0;
    DWORD written = 0;
    LARGE_INTEGER zero = {};
    NTSTATUS status;
    bool ok = false;

    Error.clear();

    if (!g_EncDeviceKey.Loaded) {
        Error = L"the device key is not loaded";
        return false;
    }

    if (!EncDeviceKeyUnwrapDek(g_EncDeviceKey,
                               WrappedDekBase64,
                               dek,
                               Error)) {
        return false;
    }

    file = CreateFileW(Path.c_str(),
                       GENERIC_READ | GENERIC_WRITE,
                       FILE_SHARE_READ,
                       NULL,
                       OPEN_EXISTING,
                       FILE_ATTRIBUTE_NORMAL,
                       NULL);

    if (file == INVALID_HANDLE_VALUE) {
        Error = L"cannot open the staging file for the header rewrite";
        goto Exit;
    }

    if (!ReadFile(file, header, sizeof(header), &read, NULL) ||
        read != sizeof(header)) {
        Error = L"cannot read the staging header";
        goto Exit;
    }

    if (EncEdlpHeaderNeedsRecovery(header, read)) {
        Error = L"the staging file has an unfinished save; recovery is required before rewrapping";
        goto Exit;
    }

    if (*(const ULONG *)header != ENC_DELIVERY_MAGIC ||
        *(const USHORT *)(header + 4) != 1 ||
        *(const USHORT *)(header + 6) != ENC_DELIVERY_HEADER_SIZE) {
        Error = L"the staging body does not start with a v1 EDLP header";
        goto Exit;
    }

    CopyMemory(header + ENC_DELIVERY_KEYID_OFFSET,
               g_EncKeys.KeyId,
               ENC_PROTO_KEY_ID_BYTES);

    if (!EncWrapDek(g_EncKeys, dek, header + ENC_DELIVERY_WRAPPED_OFFSET)) {
        Error = L"cannot wrap the DEK under the local KEK";
        goto Exit;
    }

    if (!SetFilePointerEx(file, zero, NULL, FILE_BEGIN) ||
        !WriteFile(file, header, sizeof(header), &written, NULL) ||
        written != sizeof(header) ||
        !FlushFileBuffers(file)) {
        Error = L"cannot publish the rewrapped header";
        goto Exit;
    }

    ok = true;

Exit:

    if (file != INVALID_HANDLE_VALUE) {
        CloseHandle(file);
    }

    SecureZeroMemory(dek, sizeof(dek));
    SecureZeroMemory(header, sizeof(header));

    (void)status;
    return ok;
}

DWORD
WINAPI
EncDeliveryWorker(
    _In_ LPVOID Parameter
    )
/*++

Routine Description:

    v12 delivery slice: poll /v1/files, download each ready blob to staging,
    verify SHA-256, hand it to the driver's INGEST_FILE (atomic rename into the
    box), and remember the serverFileId. Staging lives outside every policy
    root; the driver validates that and the EDLP header again.

--*/
{
    UNREFERENCED_PARAMETER(Parameter);

    while (InterlockedCompareExchange(&g_EncDeliveryStop, 0, 0) == 0) {

        std::wstring base;
        std::wstring manifestUrl;
        std::string body;
        std::wstring error;
        std::vector<std::string> objects;

        if (!g_EncDeliverEnabled ||
            !EncServerNetworkEnabled() ||
            g_EncStagingDir.empty()) {

            Sleep(ENC_LEASE_POLL_MS);
            continue;
        }

        base = g_EncServerUrl;

        while (!base.empty() && base.back() == L'/') {
            base.pop_back();
        }

        manifestUrl = base + L"/v1/files";

        if (!EncGatewayGet(manifestUrl,
                           ENC_SERVER_TIMEOUT_MS,
                           body,
                           error)) {

            if (g_EncLeaseLastState != 4) {
                EncLog(L"delivery: manifest unreachable (%s)", error.c_str());
                g_EncLeaseLastState = 4;
            }

            Sleep(ENC_LEASE_POLL_MS);
            continue;
        }

        //
        // Signed manifest envelope: {"payload":"b64","sig":"b64"}. The pinned
        // server key must verify the payload before any file entry is trusted;
        // an unsigned plain array is refused.
        //
        {
            std::string payload64;
            std::string sig64;

            if (EncGatewayJsonStringField(body, "payload", payload64) &&
                EncGatewayJsonStringField(body, "sig", sig64)) {

                std::vector<unsigned char> payload =
                    EncGatewayBase64Decode(payload64);
                std::vector<unsigned char> signature =
                    EncGatewayBase64Decode(sig64);

                if (!g_EncServerTrust.Loaded) {
                    EncLog(L"delivery: signed manifest but no --server-key; refusing");
                    Sleep(ENC_LEASE_POLL_MS);
                    continue;
                }

                if (payload.empty() ||
                    !EncServerTrustVerify(g_EncServerTrust,
                                          payload.data(),
                                          payload.size(),
                                          signature,
                                          error)) {

                    EncLog(L"delivery: manifest signature verification failed (%s)",
                           error.c_str());
                    Sleep(ENC_LEASE_POLL_MS);
                    continue;
                }

                body.assign((const char *)payload.data(), payload.size());
                EncLog(L"delivery: manifest signature verified");
            } else {
                EncLog(L"delivery: unsigned manifest rejected (no --server-key)");
                Sleep(ENC_LEASE_POLL_MS);
                continue;
            }
        }

        EncGatewaySplitJsonObjects(body, objects);
        for (size_t i = 0; i < objects.size(); i++) {

            std::string &object = objects[i];
            std::wstring state;
            std::wstring serverFileId;
            std::wstring targetPath;
            std::wstring blobUrl;
            std::wstring sha256;
            std::wstring objectWide;
            std::wstring stagingFile;
            std::wstring downloadUrl;
            std::string actualSha;
            ULONGLONG downloadedSize = 0;
            long maskValue = 0;
            ULONG mask = 0;
            ULONGLONG fileId = 0;
            ULONG physicalSize = 0;
            std::wstring ingestError;

            objectWide.assign(object.begin(), object.end());

            {
                std::string value;
                if (EncGatewayJsonStringField(object, "state", value)) {
                    state.assign(value.begin(), value.end());
                } else {
                    continue;
                }
            }

            if (_wcsicmp(state.c_str(), L"ready") != 0) {
                continue;
            }

            {
                std::string value;
                if (!EncGatewayJsonStringField(object, "serverFileId", value)) {
                    continue;
                }
                serverFileId.assign(value.begin(), value.end());
            }

            {
                std::string value;
                if (!EncGatewayJsonStringField(object, "targetPath", value)) {
                    continue;
                }
                targetPath = EncControlUtf8ToWide(value);
            }

            {
                std::string value;
                if (!EncGatewayJsonStringField(object, "blobUrl", value)) {
                    continue;
                }
                blobUrl.assign(value.begin(), value.end());
            }

            {
                std::string value;
                if (EncGatewayJsonStringField(object, "sha256", value)) {
                    sha256.assign(value.begin(), value.end());
                }
            }

            if (EncGatewayParseIntField(objectWide, L"mask", maskValue) && maskValue >= 0) {
                mask = (ULONG)maskValue & ENC_PERM_ALL;
            }

            if (EncDeliveryAlreadyDone(serverFileId)) {
                continue;
            }

            stagingFile = g_EncStagingDir + L"\\" + serverFileId + L".part";

            downloadUrl = blobUrl;
            if (downloadUrl.rfind(L"http", 0) != 0) {
                downloadUrl = base + blobUrl;
            }

            if (!EncGatewayDownload(downloadUrl,
                                    stagingFile,
                                    ENC_SERVER_TIMEOUT_MS,
                                    actualSha,
                                    downloadedSize,
                                    error)) {

                EncLog(L"delivery: download %s failed (%s)",
                       serverFileId.c_str(),
                       error.c_str());
                DeleteFileW(stagingFile.c_str());
                continue;
            }

            if (!sha256.empty()) {

                std::wstring expected(sha256.begin(), sha256.end());

                if (_wcsicmp(expected.c_str(),
                             std::wstring(actualSha.begin(), actualSha.end()).c_str()) != 0) {

                    EncLog(L"delivery: SHA-256 mismatch for %s",
                           serverFileId.c_str());
                    DeleteFileW(stagingFile.c_str());
                    continue;
                }
            }

            //
            // Device-envelope delivery: the server wrapped the file DEK with
            // this device's public key. Rewrap it under the local KEK before
            // the driver ingest; fail closed if the envelope cannot be
            // unwrapped.
            //
            {
                std::string wrappedDek;

                if (EncGatewayJsonStringField(object, "wrappedDek", wrappedDek) &&
                    !wrappedDek.empty()) {

                    if (!EncDeliveryRewrapFile(stagingFile,
                                               wrappedDek,
                                               ingestError)) {
                        EncLog(L"delivery: device envelope for %s failed (%s)",
                               serverFileId.c_str(),
                               ingestError.c_str());
                        DeleteFileW(stagingFile.c_str());
                        continue;
                    }

                    EncLog(L"delivery: rewrapped %s under the local KEK",
                           serverFileId.c_str());
                }
            }

            {
                //
                // Version replacement: a newer server version for the same
                // target asks the driver for an atomic rename over the old file.
                //
                ULONG ingestFlags = 0;
                std::string replaceText;

                if (EncGatewayJsonStringField(object, "replace", replaceText) &&
                    replaceText == "true") {
                    ingestFlags = ENC_INGEST_FLAG_REPLACE;
                }

                if (!EncDeliverySendIngest(stagingFile,
                                           targetPath,
                                           mask,
                                           ingestFlags,
                                           fileId,
                                           physicalSize,
                                           ingestError)) {
                    EncLog(L"delivery: ingest %s -> %s failed (%s)",
                           serverFileId.c_str(),
                           targetPath.c_str(),
                           ingestError.c_str());
                    DeleteFileW(stagingFile.c_str());
                    continue;
                }

                //
                // The target came from the service's ProgramData staging file,
                // so its DACL is the staging DACL. Reapply the target directory
                // DACL so a normal (non-admin) trusted process can write it.
                //
                EncApplyTargetDirectoryAcl(targetPath);
            }


            {
                std::wstring ackError;

                if (EncDeliveryPostAck(base, serverFileId, ackError)) {
                    EncLog(L"delivery: acked %s", serverFileId.c_str());
                } else {
                    EncLog(L"delivery: ack %s failed (%s)",
                           serverFileId.c_str(),
                           ackError.c_str());
                }
            }

            {
                std::wstring auditError;

                if (EncDeliveryUploadAudit(base,
                                           serverFileId,
                                           targetPath,
                                           fileId,
                                           mask,
                                           auditError)) {
                    EncLog(L"delivery: audit uploaded for %s", serverFileId.c_str());
                } else {
                    EncLog(L"delivery: audit upload for %s failed (%s)",
                           serverFileId.c_str(),
                           auditError.c_str());
                }
            }

            g_EncDeliveredIds.push_back(serverFileId);
            EncDeliverySaveState();
            DeleteFileW(stagingFile.c_str());

            EncLog(L"delivery: ingested %s -> %s (%llu bytes, fileid 0x%llX, mask %lu)",
                   serverFileId.c_str(),
                   targetPath.c_str(),
                   (unsigned long long)downloadedSize,
                   (unsigned long long)fileId,
                   mask);
        }

        Sleep(ENC_LEASE_POLL_MS);
    }

    return 0;
}
