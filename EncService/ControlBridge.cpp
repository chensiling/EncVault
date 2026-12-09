/*++

Module Name:

    ControlBridge.cpp

Abstract:

    The file-based control bridge (control.req / control.resp) and the driver
    control commands (query, convert, set-box-state, permission, ingest).

Environment:

    User mode.

--*/

#include "ServicePrivate.h"

//
// B14 control-plane request/response files. The running service owns the
// driver port, so a second EncService.exe cannot connect to it directly; the
// one-shot CLI drops a request file next to policy.txt and the running service
// forwards it over the port. This keeps the driver-side commands testable
// without a second port connection and gives the future Agent the same path.
//
#define ENC_CONTROL_POLL_MS 200
#define ENC_CONTROL_RESPONSE_WAIT_MS 2500

std::wstring g_EncControlRequestFile;
std::wstring g_EncControlResponseFile;
static HANDLE g_EncControlThread = NULL;
static volatile LONG g_EncControlStop = 0;

static
bool
EncControlGetReplyFromDriver(
    _In_ const std::wstring &Command,
    _In_ const std::wstring &Argument,
    _Out_ std::wstring &Reply
    )
/*++

Routine Description:

    Forward one B14 control command to the driver over the connected port.

--*/
{
    Reply.clear();

    HANDLE port = EncCtlPortSelect();

    if (port == NULL) {
        Reply = L"ERR: key service is not connected to the driver";
        return false;
    }

    if (Command == L"QUERY") {
        std::wstring full;
        std::wstring device;

        if (!EncExportFullPath(Argument, full) ||
            !EncExportDosToDevicePath(full, device)) {
            Reply = L"ERR: cannot resolve the path";
            return false;
        }

        if (device.size() >= ENC_CONTROL_PATH_CHARS) {
            Reply = L"ERR: path too long";
            return false;
        }

        ENC_FILE_STATE_REQUEST request = {};
        ENC_FILE_STATE_REPLY reply = {};
        DWORD returned = 0;

        request.Header.Type = ENC_MSG_QUERY_FILE_STATE;
        request.Header.Size = sizeof(request);
        request.PathChars = (ULONG)device.size();
        wmemcpy(request.Path, device.c_str(), device.size());
        request.Path[device.size()] = L'\0';

        if (FAILED(FilterSendMessage(port,
                                     &request,
                                     sizeof(request),
                                     &reply,
                                     sizeof(reply),
                                     &returned)) ||
            returned < sizeof(reply)) {
            Reply = L"ERR: driver control message failed";
            return false;
        }

        if (reply.Header.Status != 0) {
            wchar_t buffer[128];
            swprintf_s(buffer, L"ERR: driver status 0x%08X", reply.Header.Status);
            Reply = buffer;
            return false;
        }

        const wchar_t *state =
            reply.State == ENC_FILE_STATE_ENCRYPTED ? L"ENCRYPTED" :
            reply.State == ENC_FILE_STATE_PLAINTEXT ? L"PLAINTEXT" :
            reply.State == ENC_FILE_STATE_CORRUPT ? L"CORRUPT" : L"MISSING";

        wchar_t body[512];
        wchar_t permission[16];

        if (reply.PermissionMask == ENC_FILE_PERMISSION_NONE) {
            wcscpy_s(permission, L"none");
        } else {
            swprintf_s(permission, L"0x%X", reply.PermissionMask);
        }

        swprintf_s(body,
                   L"STATE: %s\nPHYSICAL_SIZE: %lu\nPLAIN_SIZE: %lu\n"
                   L"ALGORITHM: %s\nIN_BOX: %lu\nBOX_STATE: %s\n"
                   L"PERMISSION: %s",
                   state,
                   reply.PhysicalSize,
                   reply.PlainSize,
                   reply.State == ENC_FILE_STATE_ENCRYPTED ? L"GCM" : L"NONE",
                   reply.InBox,
                   reply.BoxState == ENC_BOX_STATE_ACTIVE ? L"active" : L"locked",
                   permission);
        Reply = body;
        return true;
    }

    if (Command == L"CONVERT") {
        std::wstring full;
        std::wstring device;

        if (!EncExportFullPath(Argument, full) ||
            !EncExportDosToDevicePath(full, device)) {
            Reply = L"ERR: cannot resolve the path";
            return false;
        }

        if (device.size() >= ENC_CONTROL_PATH_CHARS) {
            Reply = L"ERR: path too long";
            return false;
        }

        ENC_CONVERT_FILE_REQUEST request = {};
        UCHAR convertReplyBuffer[64] = {};
        PENC_CONVERT_FILE_REPLY reply =
            (PENC_CONVERT_FILE_REPLY)convertReplyBuffer;
        DWORD returned = 0;

        request.Header.Type = ENC_MSG_CONVERT_FILE;
        request.Header.Size = sizeof(request);
        request.PathChars = (ULONG)device.size();
        wmemcpy(request.Path, device.c_str(), device.size());
        request.Path[device.size()] = L'\0';

        HRESULT convertHr = FilterSendMessage(port,
                                              &request,
                                              sizeof(request),
                                              convertReplyBuffer,
                                              sizeof(convertReplyBuffer),
                                              &returned);

        if (FAILED(convertHr) || returned < sizeof(*reply)) {
            wchar_t buffer[256];
            swprintf_s(buffer,
                       L"ERR: driver control message failed (hr=0x%08X "
                       L"returned=%lu in=%lu out=%lu)",
                       (unsigned)convertHr,
                       returned,
                       (unsigned)sizeof(request),
                       (unsigned)sizeof(convertReplyBuffer));
            Reply = buffer;
            return false;
        }

        if (reply->Header.Status != 0) {
            wchar_t buffer[128];
            swprintf_s(buffer, L"ERR: driver convert status 0x%08X",
                       reply->Header.Status);
            Reply = buffer;
            return false;
        }

        Reply = L"STATE: CONVERTED";
        return true;
    }

    if (Command == L"SETBOX") {
        ULONG state = _wcsicmp(Argument.c_str(), L"active") == 0
                      ? ENC_BOX_STATE_ACTIVE
                      : ENC_BOX_STATE_LOCKED;

        ENC_SET_BOX_STATE_REQUEST request = {};
        UCHAR boxReplyBuffer[64] = {};
        PENC_SET_BOX_STATE_REPLY reply =
            (PENC_SET_BOX_STATE_REPLY)boxReplyBuffer;
        DWORD returned = 0;

        request.Header.Type = ENC_MSG_SET_BOX_STATE;
        request.Header.Size = sizeof(request);
        request.State = state;

        HRESULT boxHr = FilterSendMessage(port,
                                          &request,
                                          sizeof(request),
                                          boxReplyBuffer,
                                          sizeof(boxReplyBuffer),
                                          &returned);

        if (FAILED(boxHr) || returned < sizeof(*reply)) {
            wchar_t buffer[256];
            swprintf_s(buffer,
                       L"ERR: driver control message failed (hr=0x%08X "
                       L"returned=%lu in=%lu out=%lu)",
                       (unsigned)boxHr,
                       returned,
                       (unsigned)sizeof(request),
                       (unsigned)sizeof(boxReplyBuffer));
            Reply = buffer;
            return false;
        }

        if (reply->Header.Status != 0) {
            wchar_t buffer[128];
            swprintf_s(buffer, L"ERR: driver box-state status 0x%08X",
                       reply->Header.Status);
            Reply = buffer;
            return false;
        }

        Reply = reply->State == ENC_BOX_STATE_ACTIVE
                ? L"STATE: active" : L"STATE: locked";
        return true;
    }

    if (Command == L"PERM") {

        size_t separator = Argument.find_last_of(L'|');

        if (separator == std::wstring::npos) {
            Reply = L"ERR: bad permission argument (expected <path>|<mask>)";
            return false;
        }

        std::wstring path = Argument.substr(0, separator);
        std::wstring maskText = Argument.substr(separator + 1);
        std::wstring full;
        std::wstring device;
        ULONG mask = (ULONG)_wtoi(maskText.c_str());

        if (!EncExportFullPath(path, full) ||
            !EncExportDosToDevicePath(full, device)) {
            Reply = L"ERR: cannot resolve the permission path";
            return false;
        }

        if (device.size() >= ENC_CONTROL_PATH_CHARS) {
            Reply = L"ERR: path too long";
            return false;
        }

        ENC_SET_FILE_PERMISSION_REQUEST request = {};
        UCHAR permissionReplyBuffer[64] = {};
        PENC_SET_FILE_PERMISSION_REPLY reply =
            (PENC_SET_FILE_PERMISSION_REPLY)permissionReplyBuffer;
        DWORD returned = 0;

        request.Header.Type = ENC_MSG_SET_FILE_PERMISSION;
        request.Header.Size = sizeof(request);
        request.PathChars = (ULONG)device.size();
        request.Mask = mask;
        wmemcpy(request.Path, device.c_str(), device.size());
        request.Path[device.size()] = L'\0';

        HRESULT permissionHr = FilterSendMessage(port,
                                                 &request,
                                                 sizeof(request),
                                                 permissionReplyBuffer,
                                                 sizeof(permissionReplyBuffer),
                                                 &returned);

        if (FAILED(permissionHr) || returned < sizeof(*reply)) {
            wchar_t buffer[256];
            swprintf_s(buffer,
                       L"ERR: driver permission message failed (hr=0x%08X "
                       L"returned=%lu in=%lu out=%lu)",
                       (unsigned)permissionHr,
                       returned,
                       (unsigned)sizeof(request),
                       (unsigned)sizeof(permissionReplyBuffer));
            Reply = buffer;
            return false;
        }

        if (reply->Header.Status != 0) {
            wchar_t buffer[128];
            swprintf_s(buffer, L"ERR: driver permission status 0x%08X",
                       reply->Header.Status);
            Reply = buffer;
            return false;
        }

        wchar_t body[128];
        swprintf_s(body, L"STATE: PERMISSIONS SET\nMASK: %lu", reply->Mask);
        Reply = body;
        return true;
    }

    if (Command == L"MKDIR") {

        size_t separator = Argument.find_last_of(L'|');

        if (separator == std::wstring::npos) {
            Reply = L"ERR: bad mkdir argument (expected <path>|<mask>)";
            return false;
        }

        std::wstring path = Argument.substr(0, separator);
        ULONG mask = (ULONG)_wtoi(Argument.substr(separator + 1).c_str());
        std::wstring full;
        std::wstring device;

        if (!EncExportFullPath(path, full) ||
            !EncExportDosToDevicePath(full, device)) {
            Reply = L"ERR: cannot resolve the directory path";
            return false;
        }
        if (device.size() >= ENC_CONTROL_PATH_CHARS) {
            Reply = L"ERR: path too long";
            return false;
        }

        ENC_INGEST_DIRECTORY_REQUEST request = {};
        UCHAR replyBuffer[64] = {};
        PENC_INGEST_DIRECTORY_REPLY directoryReply =
            (PENC_INGEST_DIRECTORY_REPLY)replyBuffer;
        DWORD returned = 0;

        request.Header.Type = ENC_MSG_INGEST_DIRECTORY;
        request.Header.Size = sizeof(request);
        request.PathChars = (ULONG)device.size();
        request.Mask = mask;
        wmemcpy(request.Path, device.c_str(), device.size());
        request.Path[device.size()] = L'\0';

        HRESULT hr = FilterSendMessage(port,
                                       &request,
                                       sizeof(request),
                                       replyBuffer,
                                       sizeof(replyBuffer),
                                       &returned);

        if (FAILED(hr) || returned < sizeof(*directoryReply) ||
            directoryReply->Header.Status != 0) {
            wchar_t buffer[176];
            swprintf_s(buffer,
                       L"ERR: directory ingest failed (hr=0x%08X status=0x%08X)",
                       (unsigned)hr,
                       directoryReply->Header.Status);
            Reply = buffer;
            return false;
        }

        wchar_t body[160];
        swprintf_s(body, L"STATE: DIRECTORY READY\nMASK: %lu\nFILE_ID: 0x%llX",
                   mask, (unsigned long long)directoryReply->FileId);
        Reply = body;
        return true;
    }

    if (Command == L"INGEST") {

        size_t maskSeparator = Argument.find_last_of(L'|');

        if (maskSeparator == std::wstring::npos) {
            Reply = L"ERR: bad ingest argument (expected <staging>|<target>|<mask>)";
            return false;
        }

        std::wstring maskText = Argument.substr(maskSeparator + 1);
        std::wstring paths = Argument.substr(0, maskSeparator);
        size_t pathSeparator = paths.find_last_of(L'|');

        if (pathSeparator == std::wstring::npos) {
            Reply = L"ERR: bad ingest argument (expected <staging>|<target>|<mask>)";
            return false;
        }

        std::wstring staging = paths.substr(0, pathSeparator);
        std::wstring target = paths.substr(pathSeparator + 1);
        std::wstring stagingFull;
        std::wstring targetFull;
        std::wstring stagingDevice;
        std::wstring targetDevice;
        ULONG mask = (ULONG)_wtoi(maskText.c_str());

        if (!EncExportFullPath(staging, stagingFull) ||
            !EncExportDosToDevicePath(stagingFull, stagingDevice) ||
            !EncExportFullPath(target, targetFull) ||
            !EncExportDosToDevicePath(targetFull, targetDevice)) {
            Reply = L"ERR: cannot resolve the ingest path";
            return false;
        }

        if (stagingDevice.size() >= ENC_CONTROL_PATH_CHARS ||
            targetDevice.size() >= ENC_CONTROL_PATH_CHARS) {
            Reply = L"ERR: ingest path too long";
            return false;
        }

        ENC_INGEST_FILE_REQUEST request = {};
        UCHAR ingestReplyBuffer[64] = {};
        PENC_INGEST_FILE_REPLY reply = (PENC_INGEST_FILE_REPLY)ingestReplyBuffer;
        DWORD returned = 0;

        request.Header.Type = ENC_MSG_INGEST_FILE;
        request.Header.Size = sizeof(request);
        request.StagingChars = (ULONG)stagingDevice.size();
        request.TargetChars = (ULONG)targetDevice.size();
        request.Mask = mask;
        wmemcpy(request.Staging, stagingDevice.c_str(), stagingDevice.size());
        request.Staging[stagingDevice.size()] = L'\0';
        wmemcpy(request.Target, targetDevice.c_str(), targetDevice.size());
        request.Target[targetDevice.size()] = L'\0';

        HRESULT ingestHr = FilterSendMessage(port,
                                             &request,
                                             sizeof(request),
                                             ingestReplyBuffer,
                                             sizeof(ingestReplyBuffer),
                                             &returned);

        if (FAILED(ingestHr) || returned < sizeof(*reply)) {
            wchar_t buffer[256];
            swprintf_s(buffer,
                       L"ERR: driver ingest message failed (hr=0x%08X "
                       L"returned=%lu in=%lu out=%lu)",
                       (unsigned)ingestHr,
                       returned,
                       (unsigned)sizeof(request),
                       (unsigned)sizeof(ingestReplyBuffer));
            Reply = buffer;
            return false;
        }

        if (reply->Header.Status != 0) {
            wchar_t buffer[128];
            swprintf_s(buffer, L"ERR: driver ingest status 0x%08X",
                       reply->Header.Status);
            Reply = buffer;
            return false;
        }

        wchar_t body[160];
        swprintf_s(body,
                   L"STATE: INGESTED\nFILE_ID: 0x%llX\nPHYSICAL_SIZE: %lu",
                   (unsigned long long)reply->FileId,
                   reply->PhysicalSize);
        Reply = body;
        return true;
    }

    Reply = L"ERR: unknown control command";
    return false;
}

static
bool
EncControlReadFile(
    _In_ const std::wstring &Path,
    _Out_ std::string &Contents
    )
{
    Contents.clear();

    HANDLE file = CreateFileW(Path.c_str(),
                              GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              NULL,
                              OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL,
                              NULL);

    if (file == INVALID_HANDLE_VALUE) {
        return false;
    }

    LARGE_INTEGER size = {};
    if (!GetFileSizeEx(file, &size) || size.QuadPart <= 0 ||
        size.QuadPart > 8192) {
        CloseHandle(file);
        return false;
    }

    Contents.resize((size_t)size.QuadPart);
    DWORD read = 0;
    BOOL ok = ReadFile(file, &Contents[0], (DWORD)Contents.size(), &read, NULL);
    CloseHandle(file);

    if (!ok) {
        Contents.clear();
        return false;
    }

    Contents.resize(read);
    return true;
}

static
bool
EncControlWriteFile(
    _In_ const std::wstring &Path,
    _In_ const std::string &Contents
    )
{
    std::wstring temporary = Path + L".tmp";
    HANDLE file = CreateFileW(temporary.c_str(),
                              GENERIC_WRITE,
                              0,
                              NULL,
                              CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL,
                              NULL);

    if (file == INVALID_HANDLE_VALUE) {
        return false;
    }

    DWORD written = 0;
    BOOL ok = WriteFile(file,
                        Contents.data(),
                        (DWORD)Contents.size(),
                        &written,
                        NULL);

    CloseHandle(file);

    if (!ok || written != Contents.size()) {
        DeleteFileW(temporary.c_str());
        return false;
    }

    if (!MoveFileExW(temporary.c_str(),
                     Path.c_str(),
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DeleteFileW(temporary.c_str());
        return false;
    }

    return true;
}

static
DWORD
WINAPI
EncControlWorker(
    _In_ LPVOID Context
    )
/*++

Routine Description:

    B14: poll the control-request file, forward the command to the driver and
    write the response. This runs beside the main port loop; FilterSendMessage
    is safe to call concurrently with FilterGetMessage.

--*/
{
    UNREFERENCED_PARAMETER(Context);

    while (InterlockedCompareExchange(&g_EncControlStop, 0, 0) == 0) {

        std::string request;

        if (EncControlReadFile(g_EncControlRequestFile, request)) {

            DeleteFileW(g_EncControlRequestFile.c_str());

            std::wstring wide = EncControlUtf8ToWide(request);
            size_t first = wide.find(L'\t');
            size_t second = (first == std::wstring::npos)
                            ? std::wstring::npos
                            : wide.find(L'\t', first + 1);

            std::wstring command =
                (first == std::wstring::npos) ? wide : wide.substr(0, first);
            std::wstring argument =
                (second == std::wstring::npos)
                    ? std::wstring()
                    : wide.substr(second + 1);

            std::wstring reply;
            bool ok = EncControlGetReplyFromDriver(command, argument, reply);

            std::string body = EncUtf8(reply);
            std::string response = ok ? "OK\n" : "ERR\n";
            response += body;

            (void)EncControlWriteFile(g_EncControlResponseFile, response);

        } else {
            Sleep(ENC_CONTROL_POLL_MS);
        }
    }

    return 0;
}

bool
EncControlQueryActiveSandboxes(
    _Out_ std::vector<ULONGLONG> &Ids,
    _Out_ std::wstring &Error
    )
{
    HANDLE port;
    ENC_QUERY_SANDBOXES_REQUEST request = {};
    ENC_QUERY_SANDBOXES_REPLY reply = {};
    DWORD returned = 0;

    Ids.clear();
    Error.clear();

    port = EncCtlPortSelect();

    if (port == NULL) {
        Error = L"key service is not connected to the driver";
        return false;
    }

    request.Header.Type = ENC_MSG_QUERY_SANDBOXES;
    request.Header.Size = sizeof(request);

    if (FAILED(FilterSendMessage(port,
                                 &request,
                                 sizeof(request),
                                 &reply,
                                 sizeof(reply),
                                 &returned)) ||
        returned < sizeof(reply)) {
        Error = L"driver sandbox query failed";
        return false;
    }

    if (reply.Header.Status != 0) {
        wchar_t buffer[96];
        swprintf_s(buffer, L"driver sandbox query status 0x%08X",
                   reply.Header.Status);
        Error = buffer;
        return false;
    }

    ULONG count = min(reply.Count, ENC_SANDBOX_ACTIVE_MAX);

    for (ULONG i = 0; i < count; i++) {
        Ids.push_back(reply.Ids[i]);
    }

    return true;
}


bool
EncControlTryCommand(
    _In_ const std::wstring &Command,
    _In_ const std::wstring &Argument,
    _Out_ std::wstring &Reply,
    _Out_opt_ bool *Answered
    )
/*++

Routine Description:

    One-shot CLI side: write a request file, wait for the running service's
    response, and return false when no service answered (the caller then falls
    back to the direct query/rename path). *Answered distinguishes "the service
    answered with an error" from "no service was running".

--*/
{
    Reply.clear();
    if (Answered != NULL) {
        *Answered = false;
    }

    if (g_EncControlRequestFile.empty() || g_EncControlResponseFile.empty()) {
        return false;
    }

    DeleteFileW(g_EncControlResponseFile.c_str());

    wchar_t id[64];
    swprintf_s(id, L"%lu-%llu",
               GetCurrentProcessId(),
               (unsigned long long)GetTickCount64());

    std::wstring request = Command + L"\t" + id + L"\t" + Argument;
    if (!EncControlWriteFile(g_EncControlRequestFile, EncUtf8(request))) {
        return false;
    }

    for (int i = 0; i < ENC_CONTROL_RESPONSE_WAIT_MS / 50; i++) {
        Sleep(50);

        std::string response;
        if (!EncControlReadFile(g_EncControlResponseFile, response)) {
            continue;
        }

        DeleteFileW(g_EncControlResponseFile.c_str());

        if (Answered != NULL) {
            *Answered = true;
        }

        if (response.rfind("OK\n", 0) == 0) {
            Reply = EncControlUtf8ToWide(response.substr(3));
            return true;
        }

        Reply = EncControlUtf8ToWide(response.substr(response.find('\n') + 1));
        return false;
    }

    //
    // No response. If a request is still there, remove it so a later run does
    // not execute a stale command.
    //
    DeleteFileW(g_EncControlRequestFile.c_str());
    return false;
}

bool
EncControlStart(
    VOID
    )
{
    InterlockedExchange(&g_EncControlStop, 0);

    g_EncControlThread = CreateThread(NULL, 0, EncControlWorker, NULL, 0, NULL);

    return g_EncControlThread != NULL;
}

void
EncControlStop(
    VOID
    )
{
    InterlockedExchange(&g_EncControlStop, 1);

    if (g_EncControlThread != NULL) {
        WaitForSingleObject(g_EncControlThread, 2000);
        CloseHandle(g_EncControlThread);
        g_EncControlThread = NULL;
    }
}

bool
EncQueryFileState(
    _In_ const std::wstring &Path,
    _Out_opt_ bool *Encrypted
    )
/*++

Routine Description:

    B14: report one file's on-disk EDLP state. Opens the file with a read-only
    handle; the driver's management-image create rule serves an encrypted file
    as its raw A image, so this works while the driver is loaded as well as
    with it unloaded. The 4 KB header is parsed by fixed offsets (the same
    layout as DrvEncVault/EncFileHeader.h); no key material is unwrapped.

--*/
{
    DWORD attributes = GetFileAttributesW(Path.c_str());
    LARGE_INTEGER fileSize = {};
    HANDLE file = INVALID_HANDLE_VALUE;
    unsigned char header[4096] = {};
    DWORD read = 0;
    ULONG magic = 0;
    USHORT version = 0;
    USHORT headerSize = 0;
    ULONG blockSize = 0;
    ULONG plainSize = 0;
    ULONG algorithm = 0;

    if (Encrypted != NULL) {
        *Encrypted = false;
    }

    if (attributes == INVALID_FILE_ATTRIBUTES) {
        wprintf(L"STATE: MISSING\nPATH: %s\n", Path.c_str());
        return false;
    }

    if ((attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        wprintf(L"STATE: DIRECTORY\nPATH: %s\n", Path.c_str());
        return false;
    }

    file = CreateFileW(Path.c_str(),
                       GENERIC_READ,
                       FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                       NULL,
                       OPEN_EXISTING,
                       FILE_ATTRIBUTE_NORMAL,
                       NULL);

    if (file == INVALID_HANDLE_VALUE) {
        wprintf(L"STATE: ACCESS_DENIED\nPATH: %s\nERROR: %lu\n",
                Path.c_str(),
                GetLastError());
        return false;
    }

    if (!GetFileSizeEx(file, &fileSize)) {
        fileSize.QuadPart = 0;
    }

    if (!ReadFile(file, header, (DWORD)sizeof(header), &read, NULL)) {
        read = 0;
    }

    CloseHandle(file);

    if (EncEdlpHeaderNeedsRecovery(header, read)) {
        wprintf(L"STATE: RECOVERY_REQUIRED\nPATH: %s\n"
                L"REASON: unfinished encrypted save; preserve the file for driver recovery\n",
                Path.c_str());
        return false;
    }

    if (read >= 8) {
        CopyMemory(&magic, header, sizeof(magic));
        CopyMemory(&version, header + 4, sizeof(version));
        CopyMemory(&headerSize, header + 6, sizeof(headerSize));
    }

    if (read >= 52) {
        CopyMemory(&blockSize, header + 40, sizeof(blockSize));
        CopyMemory(&plainSize, header + 44, sizeof(plainSize));
        CopyMemory(&algorithm, header + 48, sizeof(algorithm));
    }

    if (read >= 4096 &&
        magic == 0x504C4445u &&
        version == 1 &&
        headerSize == 4096 &&
        blockSize == 4096 &&
        (algorithm == 1 || algorithm == 2)) {

        wprintf(L"STATE: ENCRYPTED\n");
        wprintf(L"PATH: %s\n", Path.c_str());
        wprintf(L"PHYSICAL_SIZE: %llu\n",
                (unsigned long long)fileSize.QuadPart);
        wprintf(L"PLAIN_SIZE: %lu\n", (unsigned long)plainSize);
        wprintf(L"ALGORITHM: %s\n", algorithm == 2 ? L"GCM" : L"XTS");
        wprintf(L"KEY_ID: %s\n", EncHexKeyId(header + 8).c_str());

        if (Encrypted != NULL) {
            *Encrypted = true;
        }

        return true;
    }

    wprintf(L"STATE: PLAINTEXT\n");
    wprintf(L"PATH: %s\n", Path.c_str());
    wprintf(L"PHYSICAL_SIZE: %llu\n",
            (unsigned long long)fileSize.QuadPart);
    return true;
}

bool
EncConvertFile(
    _In_ const std::wstring &Path
    )
/*++

Routine Description:

    B14: ask the driver to convert one plaintext file by renaming it to a
    sibling temporary name and back. The driver's rename post-op runs
    EncConvertFileInPlace for a plaintext in-box file; this is the same
    mechanism the box sweep already uses, now addressable for one file. It
    needs the driver and an active policy; the service's own image is the
    management image, so the operation is not subject to B0.

--*/
{
    std::wstring temporary = Path;
    WCHAR processId[32];
    DWORD attributes = GetFileAttributesW(Path.c_str());

    if (attributes == INVALID_FILE_ATTRIBUTES) {
        DWORD error = GetLastError();

        wprintf(L"STATE: MISSING\n");
        wprintf(L"PATH: %s\n", Path.c_str());
        wprintf(L"ERROR: %lu\n", error);

        if (error == ERROR_FILE_NOT_FOUND ||
            error == ERROR_PATH_NOT_FOUND) {
            wprintf(L"REASON: source file does not exist\n");
        }

        return false;
    }

    if ((attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        wprintf(L"STATE: DIRECTORY\nPATH: %s\n", Path.c_str());
        return false;
    }

    // This CLI can be invoked while the filter is unloaded. Do not rename a
    // pending EDLP file as a conversion trigger or report it as plaintext.
    // The kernel also checks the marker when the filter is active, closing
    // the race between this advisory preflight and the actual operation.
    {
        UCHAR prefix[ENC_EXPORT_FLAGS_OFFSET + sizeof(ULONG)] = {};
        DWORD prefixBytes = 0;
        HANDLE check = CreateFileW(Path.c_str(), GENERIC_READ,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                  NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (check == INVALID_HANDLE_VALUE) {
            wprintf(L"STATE: CONVERT_FAILED\nPATH: %s\nERROR: %lu\n",
                    Path.c_str(), GetLastError());
            return false;
        }
        BOOL readOk = ReadFile(check, prefix, sizeof(prefix), &prefixBytes, NULL);
        DWORD readError = readOk ? ERROR_SUCCESS : GetLastError();
        CloseHandle(check);
        if (!readOk) {
            wprintf(L"STATE: CONVERT_FAILED\nPATH: %s\nERROR: %lu\n",
                    Path.c_str(), readError);
            return false;
        }
        if (EncEdlpHeaderNeedsRecovery(prefix, prefixBytes)) {
            wprintf(L"STATE: RECOVERY_REQUIRED\nPATH: %s\n"
                    L"REASON: conversion cannot replace encrypted-save recovery\n",
                    Path.c_str());
            return false;
        }
    }

    swprintf_s(processId, L".encvault-convert-%lu", GetCurrentProcessId());
    temporary += processId;

    if (!MoveFileExW(Path.c_str(),
                     temporary.c_str(),
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {

        DWORD error = GetLastError();

        wprintf(L"STATE: CONVERT_FAILED\nPATH: %s\nERROR: %lu\n",
                Path.c_str(),
                error);
        return false;
    }

    if (!MoveFileExW(temporary.c_str(),
                     Path.c_str(),
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DWORD error = GetLastError();

        //
        // Best effort: leave the file under its original name rather than a
        // temporary one, even if the rename-back failed for another reason.
        //
        (void)MoveFileExW(temporary.c_str(),
                          Path.c_str(),
                          MOVEFILE_REPLACE_EXISTING);

        wprintf(L"STATE: CONVERT_FAILED\nPATH: %s\nERROR: %lu\n",
                Path.c_str(),
                error);
        return false;
    }

    wprintf(L"STATE: CONVERTED\nPATH: %s\n", Path.c_str());

    bool encrypted = false;
    (void)EncQueryFileState(Path, &encrypted);

    if (!encrypted) {
        wprintf(L"STATE: CONVERT_FAILED\nREASON: file is still plaintext "
                L"(driver inactive, policy off, or rename conversion did not run)\n");
        return false;
    }

    return true;
}
