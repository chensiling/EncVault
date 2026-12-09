/*++

Module Name:

    Events.cpp

Abstract:

    The driver denial-event ring: drain it, rotate and persist the
    stream/sequence, and upload the records to the server.

Environment:

    User mode.

--*/

#include "ServicePrivate.h"

//
// B14 event stream. The driver keeps a small ring; this service drains it and
// appends one JSON object per record to events.jsonl next to policy.txt. The
// Agent/UI reads that file in a later slice; keeping the file append-only also
// gives the audit trail a stable source independent of the ETL.
//
std::wstring g_EncEventFile;
std::wstring g_EncEventSeqFile;
HANDLE g_EncEventThread = NULL;
volatile LONG g_EncEventStop = 0;
ULONGLONG g_EncEventSequence = 0;
ULONGLONG g_EncEventUploadedSequence = 0;
std::wstring g_EncEventUploadSeqFile;
HANDLE g_EncEventUploadThread = NULL;
volatile LONG g_EncEventUploadStop = 0;
static ULONGLONG g_EncLastUploadFailureTick = 0;
ULONGLONG g_EncEventStreamId = 0;
static SRWLOCK g_EncEventFileLock = SRWLOCK_INIT;

static const char *
EncEventTypeName(
    _In_ ULONG Type
    )
{
    switch (Type) {
    case ENC_EVENT_OPEN_DENIED:    return "open-denied";
    case ENC_EVENT_SETINFO_DENIED: return "setinfo-denied";
    case ENC_EVENT_SERVICE_LOST:   return "service-lost";
    case ENC_EVENT_SHADOW_STALE:   return "shadow-stale";
    case ENC_EVENT_BOX_STATE:      return "box-state";
    case ENC_EVENT_PERMISSION_DENIED: return "permission-denied";
    default:                       return "unknown";
    }
}

static
ULONGLONG
EncEventRotationLimit(
    VOID
    )
/*++

Routine Description:

    Normal limit is 4 MiB. The VM/test harness may lower it with the
    ENCVault_EVENT_MAX_BYTES environment variable so rotation is exercised
    without generating megabytes of denials. Values outside [128, 1 GiB] are
    ignored; production should never set this variable.

--*/
{
    WCHAR text[32] = {};
    DWORD length;
    wchar_t *end = NULL;
    unsigned long long value;

    length = GetEnvironmentVariableW(L"ENCVault_EVENT_MAX_BYTES",
                                     text,
                                     ARRAYSIZE(text));

    if (length > 0 && length < ARRAYSIZE(text)) {
        value = wcstoull(text, &end, 10);

        if (end != text && value >= 128 && value <= 1024ull * 1024ull * 1024ull) {
            return (ULONGLONG)value;
        }
    }

    return 4ull * 1024ull * 1024ull;
}

static void
EncEventRotateIfNeeded(
    VOID
    )
/*++

Routine Description:

    B14 event-file rotation. events.jsonl is append-only and one-shot services
    are restarted often; without rotation it grows without bound. Rotate at 4
    MiB to a timestamped sibling. events.seq is deliberately not rotated: it
    carries the driver stream identity + last sequence, so polling resumes
    across the rename.

    Caller holds g_EncEventFileLock exclusively.

--*/
{
    const ULONGLONG maxBytes = EncEventRotationLimit();
    HANDLE file;
    LARGE_INTEGER size;
    SYSTEMTIME now;
    wchar_t rotated[160];
    wchar_t suffix[48];

    if (g_EncEventFile.empty()) {
        return;
    }

    file = CreateFileW(g_EncEventFile.c_str(),
                       GENERIC_READ,
                       FILE_SHARE_READ | FILE_SHARE_WRITE |
                           FILE_SHARE_DELETE,
                       NULL,
                       OPEN_EXISTING,
                       FILE_ATTRIBUTE_NORMAL,
                       NULL);

    if (file == INVALID_HANDLE_VALUE) {
        return;
    }

    if (!GetFileSizeEx(file, &size) || size.QuadPart < (LONGLONG)maxBytes) {
        CloseHandle(file);
        return;
    }

    CloseHandle(file);

    GetLocalTime(&now);
    swprintf_s(suffix,
               ARRAYSIZE(suffix),
               L"-%04u%02u%02u-%02u%02u%02u-%03u",
               now.wYear,
               now.wMonth,
               now.wDay,
               now.wHour,
               now.wMinute,
               now.wSecond,
               now.wMilliseconds);

    {
        size_t slash = g_EncEventFile.find_last_of(L"\\\\/");
        std::wstring directory = (slash == std::wstring::npos)
            ? L"."
            : g_EncEventFile.substr(0, slash);
        std::wstring base = (slash == std::wstring::npos)
            ? g_EncEventFile
            : g_EncEventFile.substr(slash + 1);

        size_t dot = base.find_last_of(L'.');
        std::wstring stem = (dot == std::wstring::npos) ? base : base.substr(0, dot);

        //
        // A fast test threshold can rotate several times in the same
        // millisecond. Never overwrite an older rotation: append a counter
        // until the target name is unique.
        //
        for (unsigned int attempt = 0; attempt < 1000; attempt++) {
            if (attempt == 0) {
                swprintf_s(rotated,
                           ARRAYSIZE(rotated),
                           L"%s\\%s%s.jsonl",
                           directory.c_str(),
                           stem.c_str(),
                           suffix);
            } else {
                swprintf_s(rotated,
                           ARRAYSIZE(rotated),
                           L"%s\\%s%s-%u.jsonl",
                           directory.c_str(),
                           stem.c_str(),
                           suffix,
                           attempt);
            }

            if (GetFileAttributesW(rotated) == INVALID_FILE_ATTRIBUTES) {
                break;
            }

            rotated[0] = L'\0';
        }

        if (rotated[0] == L'\0') {
            EncLog(L"event: cannot find a unique rotation name for %s",
                   g_EncEventFile.c_str());
            return;
        }
    }

    if (!MoveFileExW(g_EncEventFile.c_str(),
                     rotated,
                     MOVEFILE_WRITE_THROUGH)) {
        EncLog(L"event: cannot rotate %s (error %lu)",
               g_EncEventFile.c_str(),
               GetLastError());
    } else {
        EncLog(L"event: rotated %s -> %s",
               g_EncEventFile.c_str(),
               rotated);
    }
}

static void
EncEventWriteJson(
    _In_ const ENC_EVENT_RECORD &Event
    )
{
    wchar_t timeText[40] = L"";
    std::string json;
    size_t pathChars = Event.PathLength / sizeof(WCHAR);
    std::wstring path;

    if (Event.Timestamp != 0) {
        FILETIME fileTime;
        SYSTEMTIME systemTime;

        fileTime.dwLowDateTime = (DWORD)(Event.Timestamp & 0xFFFFFFFFull);
        fileTime.dwHighDateTime = (DWORD)(Event.Timestamp >> 32);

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
    }

    if (pathChars > ENC_EVENT_PATH_CHARS) {
        pathChars = ENC_EVENT_PATH_CHARS;
    }

    path.assign(Event.Path, pathChars);

    json += "{\"seq\":";
    json += std::to_string((unsigned long long)Event.Sequence);
    json += ",\"time\":";
    EncJsonAppendString(json, std::wstring(timeText));
    json += ",\"type\":\"";
    json += EncEventTypeName(Event.Type);
    json += "\",\"status\":";
    json += std::to_string((unsigned long long)(unsigned int)Event.Status);
    json += ",\"path\":";
    EncJsonAppendString(json, path);
    json += "}\r\n";

    if (g_EncEventFile.empty()) {
        return;
    }

    AcquireSRWLockExclusive(&g_EncEventFileLock);

    EncEventRotateIfNeeded();

    HANDLE file = CreateFileW(g_EncEventFile.c_str(),
                              FILE_APPEND_DATA,
                              FILE_SHARE_READ | FILE_SHARE_WRITE |
                                  FILE_SHARE_DELETE,
                              NULL,
                              OPEN_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL,
                              NULL);

    if (file != INVALID_HANDLE_VALUE) {
        DWORD written = 0;

        if (!WriteFile(file,
                       json.data(),
                       (DWORD)json.size(),
                       &written,
                       NULL) ||
            written != (DWORD)json.size()) {
            EncLog(L"event: cannot append (error %lu)", GetLastError());
        }

        CloseHandle(file);
    } else {
        EncLog(L"event: cannot open %s (error %lu)",
               g_EncEventFile.c_str(),
               GetLastError());
    }

    ReleaseSRWLockExclusive(&g_EncEventFileLock);
}

void
EncEventLoadSequence(
    VOID
    )
/*++

Routine Description:

    Reads the persisted {driver StreamId, event sequence}. Missing/corrupt file
    is not fatal: the next handshake compares the driver's StreamId and resets
    when it differs, so a stale sidecar cannot suppress a new driver's events.

--*/
{
    if (g_EncEventSeqFile.empty()) {
        return;
    }

    HANDLE file = CreateFileW(g_EncEventSeqFile.c_str(),
                              GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE |
                                  FILE_SHARE_DELETE,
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

        if (sscanf_s(buffer,
                     "stream=%llu\nseq=%llu",
                     &stream,
                     &sequence) == 2) {
            g_EncEventStreamId = stream;
            g_EncEventSequence = sequence;
        }
    }

    CloseHandle(file);
}

void
EncEventSaveSequence(
    VOID
    )
/*++

Routine Description:

    Persists the current {driver StreamId, sequence} atomically. Called after a
    poll batch and whenever the handshake changes the stream identity.

--*/
{
    if (g_EncEventSeqFile.empty()) {
        return;
    }

    char buffer[128];
    int length = sprintf_s(buffer,
                           sizeof(buffer),
                           "stream=%llu\nseq=%llu\n",
                           (unsigned long long)g_EncEventStreamId,
                           (unsigned long long)g_EncEventSequence);

    if (length <= 0) {
        return;
    }

    std::wstring temporary = g_EncEventSeqFile + L".tmp";

    AcquireSRWLockExclusive(&g_EncEventFileLock);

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

        if (WriteFile(file,
                      buffer,
                      (DWORD)length,
                      &written,
                      NULL) &&
            written == (DWORD)length) {
            ok = true;
        }

        CloseHandle(file);
    }

    if (ok) {
        if (!MoveFileExW(temporary.c_str(),
                         g_EncEventSeqFile.c_str(),
                         MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            EncLog(L"event: cannot persist sequence (error %lu)",
                   GetLastError());
        }
    } else {
        EncLog(L"event: cannot write sequence file (error %lu)", GetLastError());
        DeleteFileW(temporary.c_str());
    }

    ReleaseSRWLockExclusive(&g_EncEventFileLock);
}

static bool
EncPollEventsOnce(
    _In_ HANDLE Port
    )
{
    ENC_EVENT_POLL_REQUEST request;
    std::vector<unsigned char> output(
        sizeof(ENC_EVENT_POLL_REPLY) +
        ENC_EVENT_POLL_MAX * sizeof(ENC_EVENT_RECORD));
    DWORD returned = 0;
    HRESULT hr;

    ZeroMemory(&request, sizeof(request));
    request.Header.Type = ENC_MSG_EVENT_POLL;
    request.Header.Size = sizeof(request);
    request.AfterSequence = g_EncEventSequence;

    hr = FilterSendMessage(Port,
                           &request,
                           sizeof(request),
                           output.data(),
                           (DWORD)output.size(),
                           &returned);

    if (FAILED(hr)) {
        if (g_EncPortDebug) {
            EncLog(L"diag: event poll send failed hr=0x%08X", (unsigned)hr);
        }
        return false;
    }

    if (returned < FIELD_OFFSET(ENC_EVENT_POLL_REPLY, Events)) {
        if (g_EncPortDebug) {
            EncLog(L"diag: event poll reply too short (%lu bytes)", (unsigned long)returned);
        }
        return false;
    }

    ENC_EVENT_POLL_REPLY *reply = (ENC_EVENT_POLL_REPLY *)output.data();

    if (reply->Header.Status != STATUS_SUCCESS) {
        EncLog(L"event poll: driver refused (0x%08X)",
               (unsigned)reply->Header.Status);
        return false;
    }

    //
    // The driver load restarted its sequence (normally the handshake already
    // noticed a new StreamId). Resume from zero so the new driver's early
    // records are not mistaken for "nothing newer".
    //
    if (reply->LatestSequence < g_EncEventSequence) {
        EncLog(L"event stream: driver sequence restarted (persisted %llu, "
               L"driver latest %lu); replaying from 0",
               (unsigned long long)g_EncEventSequence,
               (unsigned long)reply->LatestSequence);
        g_EncEventSequence = 0;
        g_EncEventUploadedSequence = 0;
        EncEventSaveSequence();
        EncEventSaveUploadedSequence();
        return true;
    }

    if (reply->Lost != 0) {
        EncLog(L"event poll: %lu record(s) lost to the driver ring",
               (unsigned long)reply->Lost);
    }

    ULONG count = reply->EventCount;

    if (count > ENC_EVENT_POLL_MAX) {
        count = ENC_EVENT_POLL_MAX;
    }

    bool changed = false;

    for (ULONG i = 0; i < count; i++) {
        const ENC_EVENT_RECORD &event = reply->Events[i];

        if (event.Sequence <= g_EncEventSequence) {
            continue;
        }

        EncEventWriteJson(event);
        g_EncEventSequence = event.Sequence;
        changed = true;
    }

    if (changed) {
        EncEventSaveSequence();
    }

    return true;
}

DWORD
WINAPI
EncEventPoller(
    _In_ LPVOID Parameter
    )
{
    UNREFERENCED_PARAMETER(Parameter);

    if (g_EncDisableEventPoll) {
        EncLog(L"diag: event poller disabled by ENCVault_DISABLE_EVENT_POLL");
        return 0;
    }

    while (InterlockedCompareExchange(&g_EncEventStop, 0, 0) == 0) {

        HANDLE port = EncCtlPortSelect();

        if (port != NULL) {
            (void)EncPollEventsOnce(port);
        }

        Sleep(1000);
    }

    return 0;
}

void
EncEventLoadUploadedSequence(
    VOID
    )
{
    if (g_EncEventUploadSeqFile.empty()) {
        return;
    }

    HANDLE file = CreateFileW(g_EncEventUploadSeqFile.c_str(),
                              GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE |
                                  FILE_SHARE_DELETE,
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

        if (sscanf_s(buffer,
                     "stream=%llu\nseq=%llu",
                     &stream,
                     &sequence) == 2 &&
            stream == g_EncEventStreamId) {
            g_EncEventUploadedSequence = sequence;
        }
    }

    CloseHandle(file);
}

void
EncEventSaveUploadedSequence(
    VOID
    )
{
    if (g_EncEventUploadSeqFile.empty()) {
        return;
    }

    char buffer[128];
    int length = sprintf_s(buffer,
                           sizeof(buffer),
                           "stream=%llu\nseq=%llu\n",
                           (unsigned long long)g_EncEventStreamId,
                           (unsigned long long)g_EncEventUploadedSequence);

    if (length <= 0) {
        return;
    }

    std::wstring temporary = g_EncEventUploadSeqFile + L".tmp";

    AcquireSRWLockExclusive(&g_EncEventFileLock);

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

        if (WriteFile(file,
                      buffer,
                      (DWORD)length,
                      &written,
                      NULL) &&
            written == (DWORD)length) {
            ok = true;
        }

        CloseHandle(file);
    }

    if (ok) {
        if (!MoveFileExW(temporary.c_str(),
                         g_EncEventUploadSeqFile.c_str(),
                         MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            EncLog(L"events: cannot persist upload sequence (error %lu)",
                   GetLastError());
        }
    } else {
        DeleteFileW(temporary.c_str());
    }

    ReleaseSRWLockExclusive(&g_EncEventFileLock);
}

static void
EncEventCollectUnuploaded(
    _Out_ std::map<ULONGLONG, std::string> &Pending
    )
{
    std::wstring directory;
    std::wstring pattern;
    WIN32_FIND_DATAW data;
    HANDLE find;

    Pending.clear();

    if (g_EncEventFile.empty()) {
        return;
    }

    {
        size_t slash = g_EncEventFile.find_last_of(L"\\/");

        directory = (slash == std::wstring::npos)
                        ? std::wstring()
                        : g_EncEventFile.substr(0, slash + 1);
    }

    pattern = directory + L"events*.jsonl";

    find = FindFirstFileW(pattern.c_str(), &data);

    if (find == INVALID_HANDLE_VALUE) {
        return;
    }

    do {

        if ((data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            continue;
        }

        std::wstring path = directory + data.cFileName;
        HANDLE file = CreateFileW(path.c_str(),
                                  GENERIC_READ,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE |
                                      FILE_SHARE_DELETE,
                                  NULL,
                                  OPEN_EXISTING,
                                  FILE_ATTRIBUTE_NORMAL,
                                  NULL);

        if (file == INVALID_HANDLE_VALUE) {
            continue;
        }

        LARGE_INTEGER size = {};

        if (GetFileSizeEx(file, &size) &&
            size.QuadPart > 0 &&
            size.QuadPart <= 64 * 1024 * 1024) {

            std::string contents((size_t)size.QuadPart, '\0');
            DWORD read = 0;

            if (ReadFile(file,
                         &contents[0],
                         (DWORD)contents.size(),
                         &read,
                         NULL)) {

                contents.resize(read);

                size_t position = 0;

                while (position < contents.size()) {

                    size_t newline = contents.find('\n', position);

                    if (newline == std::string::npos) {
                        newline = contents.size();
                    }

                    std::string line = contents.substr(position, newline - position);
                    position = newline + 1;

                    while (!line.empty() &&
                           (line.back() == '\r' || line.back() == ' ')) {
                        line.pop_back();
                    }

                    if (line.empty()) {
                        continue;
                    }

                    const char *seqText = strstr(line.c_str(), "\"seq\":");
                    unsigned long long sequence = 0;

                    if (seqText == NULL ||
                        sscanf_s(seqText, "\"seq\":%llu", &sequence) != 1) {
                        continue;
                    }

                    if (sequence > g_EncEventUploadedSequence &&
                        Pending.find(sequence) == Pending.end()) {
                        Pending[sequence] = line;
                    }
                }
            }
        }

        CloseHandle(file);

    } while (FindNextFileW(find, &data));

    FindClose(find);
}

static bool
EncEventUploadOnce(
    VOID
    )
{
    std::map<ULONGLONG, std::string> pending;
    std::string body;
    std::wstring base = g_EncServerUrl;
    std::string response;
    std::wstring error;
    ULONGLONG lastSequence = g_EncEventUploadedSequence;
    size_t count = 0;
    size_t bodyLimit = 900 * 1024;

    if (g_EncServerUrl.empty() || g_EncEventFile.empty()) {
        return true;
    }

    EncEventCollectUnuploaded(pending);

    if (pending.empty()) {
        return true;
    }

    while (!base.empty() && base.back() == L'/') {
        base.pop_back();
    }

    body = "{\"deviceKeyId\":\"";

    if (g_EncDeviceKey.Loaded) {
        body += EncUtf8(g_EncDeviceKey.KeyId);
    }

    body += "\",\"events\":[";

    for (std::map<ULONGLONG, std::string>::const_iterator it = pending.begin();
         it != pending.end();
         ++it) {

        if (body.size() + it->second.size() + 8 > bodyLimit) {
            break;
        }

        if (count != 0) {
            body += ",";
        }

        body += it->second;
        lastSequence = it->first;
        count++;
    }

    body += "]}";

    if (count == 0) {
        return true;
    }

    if (!EncGatewayPost(base + L"/v1/audit/events",
                        body,
                        ENC_SERVER_TIMEOUT_MS,
                        response,
                        error)) {

        ULONGLONG now = GetTickCount64();

        if (now - g_EncLastUploadFailureTick > 30000) {
            g_EncLastUploadFailureTick = now;
            EncLog(L"events: upload failed (%s)", error.c_str());
        }

        return false;
    }

    g_EncEventUploadedSequence = lastSequence;
    EncEventSaveUploadedSequence();

    EncLog(L"events: uploaded %lu record(s), seq %llu..%llu",
           (unsigned long)count,
           (unsigned long long)(lastSequence - count + 1),
           (unsigned long long)lastSequence);

    return true;
}

DWORD
WINAPI
EncEventUploader(
    _In_ LPVOID Parameter
    )
/*++

Routine Description:

    Uploads the persisted driver event records to the server in batches. It reads
    events*.jsonl from disk (the poller keeps appending) so a service restart
    resumes from events.upload.seq instead of losing the local queue. The server
    treats the upload as audit data; a failed POST is retried on the next tick.

--*/
{
    UNREFERENCED_PARAMETER(Parameter);

    while (InterlockedCompareExchange(&g_EncEventUploadStop, 0, 0) == 0) {

        if (!g_EncServerUrl.empty() && !g_EncEventUploadSeqFile.empty()) {
            (void)EncEventUploadOnce();
        }

        Sleep(2000);
    }

    return 0;
}
