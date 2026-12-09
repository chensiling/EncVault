/*++

Module Name:

    FileOps.cpp

Abstract:

    The driver file-operation ring: drain it, de-duplicate, and append the
    JSONL the Agent/UI reads.

Environment:

    User mode.

--*/

#include "ServicePrivate.h"

//
// UI 2026-11-01: Explorer's recycle-bin move produces a disposition delete, a
// rename to $Recycle.Bin and sometimes the same disposition twice. Collapse
// those into one DELETE row for the in-box source path, and drop duplicate
// rows (same PID/operation/path within 2 s). One Service thread owns this state.
//
struct EncFileOpRecentRow {
    ULONG Pid;
    ULONG Operation;
    ULONGLONG Tick;
    std::wstring Path;
};

std::wstring g_EncFileOpFile;
std::wstring g_EncFileOpSeqFile;
HANDLE g_EncFileOpThread = NULL;
volatile LONG g_EncFileOpStop = 0;
ULONGLONG g_EncFileOpSequence = 0;
ULONGLONG g_EncFileOpStreamId = 0;
static SRWLOCK g_EncFileOpFileLock = SRWLOCK_INIT;
static std::vector<EncFileOpRecentRow> g_EncFileOpRecent;

static std::wstring
EncFileOpDosPath(
    _In_ const std::wstring &NtPath
    )
{
    for (wchar_t drive = L'C'; drive <= L'Z'; drive++) {

        wchar_t device[3] = { drive, L':', L'\0' };
        wchar_t target[512] = {};
        size_t length;

        if (QueryDosDeviceW(device, target, ARRAYSIZE(target)) == 0) {
            continue;
        }

        length = wcslen(target);

        if (NtPath.size() >= length &&
            _wcsnicmp(NtPath.c_str(), target, length) == 0 &&
            (NtPath.size() == length || NtPath[length] == L'\\')) {

            return std::wstring(device) + NtPath.substr(length);
        }
    }

    return NtPath;
}

static std::wstring
EncFileOpTimeText(
    _In_ ULONGLONG Timestamp
    )
{
    wchar_t timeText[40] = L"";
    FILETIME fileTime;
    SYSTEMTIME systemTime;

    if (Timestamp == 0) {
        return timeText;
    }

    fileTime.dwLowDateTime = (DWORD)(Timestamp & 0xFFFFFFFFull);
    fileTime.dwHighDateTime = (DWORD)(Timestamp >> 32);

    if (FileTimeToSystemTime(&fileTime, &systemTime)) {
        swprintf_s(timeText,
                   ARRAYSIZE(timeText),
                   L"%04u-%02u-%02uT%02u:%02u:%02u.%03uZ",
                   systemTime.wYear,
                   systemTime.wMonth,
                   systemTime.wDay,
                   systemTime.wHour,
                   systemTime.wMinute,
                   systemTime.wSecond,
                   systemTime.wMilliseconds);
    }

    return timeText;
}

static std::wstring
EncFileOpProcessPath(
    _In_ ULONG ProcessId
    )
{
    HANDLE process;
    WCHAR buffer[1024] = {};
    DWORD size = ARRAYSIZE(buffer);

    if (ProcessId == 0) {
        return L"";
    }

    process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, ProcessId);

    if (process == NULL) {
        return L"";
    }

    if (!QueryFullProcessImageNameW(process, 0, buffer, &size)) {
        CloseHandle(process);
        return L"";
    }

    CloseHandle(process);
    return std::wstring(buffer, size);
}

static const char *
EncFileOpOperationName(
    _In_ ULONG Operation
    )
{
    switch (Operation) {
    case ENC_FILE_OP_READ: return "read";
    case ENC_FILE_OP_WRITE: return "write";
    case ENC_FILE_OP_RENAME: return "rename";
    case ENC_FILE_OP_DELETE: return "delete";
    case ENC_FILE_OP_MOVE_OUT: return "moveOut";
    case ENC_FILE_OP_MOVE_IN: return "moveIn";
    default: return "unknown";
    }
}

static bool
EncFileOpIsRecycleDosPath(
    _In_ const std::wstring &Path
    )
{
    std::wstring lowered;
    lowered.reserve(Path.size());

    for (size_t i = 0; i < Path.size(); i++) {
        lowered.push_back((wchar_t)towlower(Path[i]));
    }

    return lowered.find(L"\\$recycle.bin\\") != std::wstring::npos;
}

static std::wstring
EncFileOpProjectAgentPath(
    VOID
    )
{
    static std::wstring agentPath;
    static bool initialized = false;

    if (!initialized) {
        wchar_t servicePath[1024] = {};
        DWORD length = GetModuleFileNameW(NULL, servicePath, ARRAYSIZE(servicePath));

        if (length > 0 && length < ARRAYSIZE(servicePath)) {
            std::wstring path(servicePath, length);
            size_t slash = path.find_last_of(L"\\/");

            if (slash != std::wstring::npos) {
                path.resize(slash);
                slash = path.find_last_of(L"\\/");

                if (slash != std::wstring::npos) {
                    path.resize(slash);
                    agentPath = path + L"\\agent\\EncClicent.Agent.exe";
                }
            }
        }

        initialized = true;
    }

    return agentPath;
}

static bool
EncFileOpIsDuplicate(
    _In_ ULONG Pid,
    _In_ ULONG Operation,
    _In_ const std::wstring &Path
    )
{
    ULONGLONG now = GetTickCount64();
    std::vector<EncFileOpRecentRow>::iterator it;

    for (it = g_EncFileOpRecent.begin(); it != g_EncFileOpRecent.end(); ) {
        if (now - it->Tick > 2000) {
            it = g_EncFileOpRecent.erase(it);
        } else {
            ++it;
        }
    }

    for (it = g_EncFileOpRecent.begin(); it != g_EncFileOpRecent.end(); ++it) {
        if (it->Pid == Pid &&
            it->Operation == Operation &&
            _wcsicmp(it->Path.c_str(), Path.c_str()) == 0) {
            return true;
        }
    }

    EncFileOpRecentRow row;
    row.Pid = Pid;
    row.Operation = Operation;
    row.Tick = now;
    row.Path = Path;
    g_EncFileOpRecent.push_back(row);

    if (g_EncFileOpRecent.size() > 64) {
        g_EncFileOpRecent.erase(g_EncFileOpRecent.begin());
    }

    return false;
}

static void
EncFileOpWriteJson(
    _In_ const ENC_FILE_OP_RECORD &Record
    )
{
    std::wstring path;
    std::wstring previousPath;
    std::wstring displayPath;
    std::wstring displayPreviousPath;
    std::wstring processName;
    std::wstring processPath;
    ULONG operation = Record.Operation;
    std::string json;

    if (g_EncFileOpFile.empty()) {
        return;
    }

    path.assign(Record.Path, Record.PathLength / sizeof(WCHAR));
    previousPath.assign(Record.PreviousPath, Record.PreviousPathLength / sizeof(WCHAR));
    processName.assign(Record.ImageName, wcsnlen(Record.ImageName, ENC_FILE_OP_IMAGE_CHARS));
    processPath = EncFileOpProcessPath(Record.ProcessId);

    //
    // Do not hide every Agent.exe: only this package's own Agent is the
    // maintenance process. The full path comparison is what makes that
    // distinction possible.
    //
    {
        std::wstring projectAgent = EncFileOpProjectAgentPath();

        if (!projectAgent.empty() &&
            !processPath.empty() &&
            _wcsicmp(projectAgent.c_str(), processPath.c_str()) == 0) {
            return;
        }
    }

    displayPath = EncFileOpDosPath(path);
    displayPreviousPath = EncFileOpDosPath(previousPath);

    if ((operation == ENC_FILE_OP_MOVE_OUT ||
         operation == ENC_FILE_OP_RENAME) &&
        EncFileOpIsRecycleDosPath(displayPath) &&
        !displayPreviousPath.empty()) {

        operation = ENC_FILE_OP_DELETE;
        displayPath = displayPreviousPath;
        displayPreviousPath.clear();
    }

    if (EncFileOpIsDuplicate(Record.ProcessId, operation, displayPath)) {
        return;
    }

    json += "{\"seq\":";
    json += std::to_string((unsigned long long)Record.Sequence);
    json += ",\"time\":";
    EncJsonAppendString(json, EncFileOpTimeText(Record.Timestamp));
    json += ",\"operation\":\"";
    json += EncFileOpOperationName(operation);
    json += "\",\"result\":\"";
    json += Record.Result == ENC_FILE_OP_ALLOW ? "allow" : "deny";
    json += "\",\"encryption\":\"";
    json += Record.Encryption == ENC_FILE_OP_ENCRYPTED ? "encrypted" : "plaintext";
    json += "\",\"status\":";
    json += std::to_string((unsigned long long)(unsigned int)Record.Status);
    json += ",\"pid\":";
    json += std::to_string((unsigned long long)Record.ProcessId);
    json += ",\"processName\":";
    EncJsonAppendString(json, processName);
    json += ",\"processPath\":";
    EncJsonAppendString(json, processPath);
    json += ",\"trusted\":";
    json += Record.Trusted != 0 ? "true" : "false";
    json += ",\"path\":";
    EncJsonAppendString(json, displayPath);
    json += ",\"previousPath\":";
    EncJsonAppendString(json, displayPreviousPath);
    json += ",\"note\":\"\"}\r\n";

    AcquireSRWLockExclusive(&g_EncFileOpFileLock);

    HANDLE file = CreateFileW(g_EncFileOpFile.c_str(),
                              FILE_APPEND_DATA,
                              FILE_SHARE_READ | FILE_SHARE_WRITE |
                                  FILE_SHARE_DELETE,
                              NULL,
                              OPEN_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL,
                              NULL);

    if (file != INVALID_HANDLE_VALUE) {
        DWORD written = 0;

        if (!WriteFile(file, json.data(), (DWORD)json.size(), &written, NULL) ||
            written != (DWORD)json.size()) {
            EncLog(L"file-op: cannot append (error %lu)", GetLastError());
        }

        CloseHandle(file);
    } else {
        EncLog(L"file-op: cannot open %s (error %lu)",
               g_EncFileOpFile.c_str(),
               GetLastError());
    }

    ReleaseSRWLockExclusive(&g_EncFileOpFileLock);
}

void
EncFileOpLoadSequence(
    VOID
    )
{
    if (g_EncFileOpSeqFile.empty()) {
        return;
    }

    HANDLE file = CreateFileW(g_EncFileOpSeqFile.c_str(),
                              GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              NULL,
                              OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL,
                              NULL);

    if (file == INVALID_HANDLE_VALUE) {
        return;
    }

    char buffer[128] = {};
    DWORD read = 0;

    if (ReadFile(file, buffer, sizeof(buffer) - 1, &read, NULL)) {
        unsigned long long stream = 0;
        unsigned long long sequence = 0;

        if (sscanf_s(buffer, "stream=%llu\nseq=%llu", &stream, &sequence) == 2) {
            g_EncFileOpStreamId = stream;
            g_EncFileOpSequence = sequence;
        }
    }

    CloseHandle(file);
}

void
EncFileOpSaveSequence(
    VOID
    )
{
    char buffer[128];
    int length;

    if (g_EncFileOpSeqFile.empty()) {
        return;
    }

    length = sprintf_s(buffer,
                       sizeof(buffer),
                       "stream=%llu\nseq=%llu\n",
                       (unsigned long long)g_EncFileOpStreamId,
                       (unsigned long long)g_EncFileOpSequence);

    if (length <= 0) {
        return;
    }

    std::wstring temporary = g_EncFileOpSeqFile + L".tmp";

    AcquireSRWLockExclusive(&g_EncFileOpFileLock);

    HANDLE file = CreateFileW(temporary.c_str(),
                              GENERIC_WRITE,
                              FILE_SHARE_READ,
                              NULL,
                              CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL,
                              NULL);

    bool ok = false;

    if (file != INVALID_HANDLE_VALUE) {
        DWORD written = 0;

        if (WriteFile(file, buffer, (DWORD)length, &written, NULL) &&
            written == (DWORD)length) {
            ok = true;
        }

        CloseHandle(file);
    }

    if (ok) {
        if (!MoveFileExW(temporary.c_str(),
                         g_EncFileOpSeqFile.c_str(),
                         MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            EncLog(L"file-op: cannot persist sequence (error %lu)", GetLastError());
        }
    } else {
        DeleteFileW(temporary.c_str());
    }

    ReleaseSRWLockExclusive(&g_EncFileOpFileLock);
}

static bool
EncPollFileOpsOnce(
    _In_ HANDLE Port
    )
{
    ENC_FILE_OP_POLL_REQUEST request;
    std::vector<unsigned char> output(
        sizeof(ENC_FILE_OP_POLL_REPLY) +
        ENC_FILE_OP_POLL_MAX * sizeof(ENC_FILE_OP_RECORD));
    DWORD returned = 0;
    HRESULT hr;

    ZeroMemory(&request, sizeof(request));
    request.Header.Type = ENC_MSG_FILE_OP_POLL;
    request.Header.Size = sizeof(request);
    request.AfterSequence = g_EncFileOpSequence;

    hr = FilterSendMessage(Port,
                           &request,
                           sizeof(request),
                           output.data(),
                           (DWORD)output.size(),
                           &returned);

    if (FAILED(hr) || returned < FIELD_OFFSET(ENC_FILE_OP_POLL_REPLY, Events)) {
        if (g_EncPortDebug) {
            EncLog(L"diag: file-op poll send failed hr=0x%08X returned=%lu",
                   (unsigned)hr, (unsigned long)returned);
        }
        return false;
    }

    ENC_FILE_OP_POLL_REPLY *reply = (ENC_FILE_OP_POLL_REPLY *)output.data();

    if (reply->Header.Status != STATUS_SUCCESS) {
        return false;
    }

    if (reply->LatestSequence < g_EncFileOpSequence) {
        g_EncFileOpSequence = 0;
        EncFileOpSaveSequence();
        return true;
    }

    if (reply->Lost != 0) {
        EncLog(L"file-op poll: %lu record(s) lost to the driver ring",
               (unsigned long)reply->Lost);
    }

    ULONG count = reply->EventCount;

    if (count > ENC_FILE_OP_POLL_MAX) {
        count = ENC_FILE_OP_POLL_MAX;
    }

    bool changed = false;

    for (ULONG i = 0; i < count; i++) {
        const ENC_FILE_OP_RECORD &record = reply->Events[i];

        if (record.Sequence <= g_EncFileOpSequence) {
            continue;
        }

        EncFileOpWriteJson(record);
        g_EncFileOpSequence = record.Sequence;
        changed = true;
    }

    if (changed) {
        EncFileOpSaveSequence();
    }

    return true;
}

DWORD
WINAPI
EncFileOpPoller(
    _In_ LPVOID Parameter
    )
{
    UNREFERENCED_PARAMETER(Parameter);

    if (g_EncDisableFileOpPoll) {
        EncLog(L"diag: file-op poller disabled by ENCVault_DISABLE_FILEOP_POLL");
        return 0;
    }

    while (InterlockedCompareExchange(&g_EncFileOpStop, 0, 0) == 0) {
        HANDLE port = EncCtlPortSelect();

        if (port != NULL) {
            (void)EncPollFileOpsOnce(port);
        }

        Sleep(1000);
    }

    return 0;
}
