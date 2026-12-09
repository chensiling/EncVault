/*++

Module Name:

    BoxStatus.cpp

Abstract:

    box-status.json: the box state snapshot EncService publishes for the
    Agent/UI.

Environment:

    User mode.

--*/

#include "ServicePrivate.h"

//
// Box status file (Doc/04 §2.8): EncService is the only component that knows the
// sweep state, so it publishes a small JSON file next to policy.txt. The Agent
// reads it and exposes it to the UI. It lives next to the policy file so a
// --policy-file test instance keeps its state isolated.
//
std::wstring g_EncBoxStatusFile;
static CRITICAL_SECTION g_EncBoxStatusLock;
static bool g_EncBoxStatusLockReady = false;
static std::wstring g_EncBoxState = L"preparing";
static std::wstring g_EncBoxMessage = L"service starting";
static bool g_EncBoxScanning = false;
bool g_EncBoxHadActive = false;
static int g_EncBoxRootCount = 0;
static unsigned long long g_EncBoxStartedTick = 0;
static unsigned long long g_EncBoxTotalFiles = 0;
static std::wstring g_EncBoxCurrent;
static std::vector<EncSweepFailure> g_EncBoxFailures;
EncSweepStats g_EncBoxStats = {};

static std::string
EncBoxStateName(
    VOID
    )
{
    if (_wcsicmp(g_EncBoxState.c_str(), L"closed") == 0) {
        return "closed";
    }
    if (_wcsicmp(g_EncBoxState.c_str(), L"sweeping") == 0) {
        return "sweeping";
    }
    if (_wcsicmp(g_EncBoxState.c_str(), L"active") == 0) {
        return "active";
    }
    if (_wcsicmp(g_EncBoxState.c_str(), L"degraded") == 0) {
        return "degraded";
    }
    if (_wcsicmp(g_EncBoxState.c_str(), L"locked") == 0) {
        return "locked";
    }
    return "preparing";
}

static void
EncBoxWriteLocked(
    VOID
    )
{
    if (!g_EncBoxStatusLockReady || g_EncBoxStatusFile.empty()) {
        return;
    }

    SYSTEMTIME utc;
    wchar_t updated[64];
    GetSystemTime(&utc);
    _snwprintf_s(updated, _TRUNCATE,
                 L"%04u-%02u-%02uT%02u:%02u:%02u.%03uZ",
                 utc.wYear, utc.wMonth, utc.wDay,
                 utc.wHour, utc.wMinute, utc.wSecond, utc.wMilliseconds);

    std::string json;

    json.reserve(1024);
    json += "{\n";
    json += "  \"schema\": 1,\n";
    json += "  \"state\": \"" + EncBoxStateName() + "\",\n";
    json += "  \"scanning\": ";
    json += g_EncBoxScanning ? "true" : "false";
    json += ",\n";
    json += "  \"message\": ";
    EncJsonAppendString(json, g_EncBoxMessage);
    json += ",\n";
    json += "  \"rootCount\": " + std::to_string(g_EncBoxRootCount) + ",\n";
    json += "  \"totalFiles\": " + std::to_string(g_EncBoxTotalFiles);
    json += ",\n";
    json += "  \"scannedFiles\": " + std::to_string(g_EncBoxStats.Scanned) + ",\n";
    json += "  \"convertedFiles\": " + std::to_string(g_EncBoxStats.Converted) + ",\n";
    json += "  \"encryptedFiles\": " + std::to_string(g_EncBoxStats.AlreadyEncrypted) + ",\n";
    json += "  \"peFiles\": " + std::to_string(g_EncBoxStats.PeSkipped) + ",\n";
    json += "  \"failedFiles\": " + std::to_string(g_EncBoxStats.Failed) + ",\n";
    json += "  \"currentPath\": ";
    EncJsonAppendString(json, g_EncBoxCurrent);
    json += ",\n";
    json += "  \"updatedUtc\": \"";
    json += EncUtf8(updated);
    json += "\",\n";
    json += "  \"failures\": [";

    for (size_t i = 0; i < g_EncBoxFailures.size(); i++) {
        if (i > 0) {
            json += ",";
        }
        json += "\n    {\"path\": ";
        EncJsonAppendString(json, g_EncBoxFailures[i].Path);
        json += ", \"reason\": ";
        EncJsonAppendString(json, g_EncBoxFailures[i].Reason);
        json += "}";
    }

    if (!g_EncBoxFailures.empty()) {
        json += "\n  ";
    }
    json += "]\n}\n";

    std::wstring temp = g_EncBoxStatusFile + L".tmp";
    HANDLE file = CreateFileW(temp.c_str(), GENERIC_WRITE,
                              FILE_SHARE_READ, NULL, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, NULL);

    if (file == INVALID_HANDLE_VALUE) {
        return;
    }

    DWORD written = 0;
    bool ok = WriteFile(file, json.data(), (DWORD)json.size(),
                        &written, NULL) != FALSE &&
              written == json.size();

    FlushFileBuffers(file);
    CloseHandle(file);

    if (!ok ||
        !MoveFileExW(temp.c_str(), g_EncBoxStatusFile.c_str(),
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DeleteFileW(temp.c_str());
    }
}

void
EncBoxSetLocked(
    _In_ const wchar_t *State,
    _In_ const std::wstring &Message
    )
{
    if (!g_EncBoxStatusLockReady) {
        return;
    }

    EnterCriticalSection(&g_EncBoxStatusLock);
    g_EncBoxState = State;
    g_EncBoxMessage = Message;
    g_EncBoxScanning = false;
    g_EncBoxCurrent.clear();
    EncBoxWriteLocked();
    LeaveCriticalSection(&g_EncBoxStatusLock);
}

void
EncBoxBegin(
    _In_ int RootCount,
    _In_ bool Initial
    )
{
    if (!g_EncBoxStatusLockReady) {
        return;
    }

    EnterCriticalSection(&g_EncBoxStatusLock);
    ZeroMemory(&g_EncBoxStats, sizeof(g_EncBoxStats));
    g_EncBoxFailures.clear();
    g_EncBoxRootCount = RootCount;
    g_EncBoxScanning = true;
    g_EncBoxCurrent.clear();
    g_EncBoxStartedTick = GetTickCount64();

    if (Initial || g_EncBoxHadActive == false) {
        g_EncBoxState = L"sweeping";
        g_EncBoxMessage = L"scanning box for plaintext files";
    } else {
        g_EncBoxMessage = L"background rescan";
    }

    EncBoxWriteLocked();
    LeaveCriticalSection(&g_EncBoxStatusLock);
}

void
EncBoxFinish(
    VOID
    )
{
    if (!g_EncBoxStatusLockReady) {
        return;
    }

    EnterCriticalSection(&g_EncBoxStatusLock);
    g_EncBoxScanning = false;
    g_EncBoxCurrent.clear();
    g_EncBoxHadActive = true;

    if (g_EncBoxStats.Failed > 0) {
        g_EncBoxState = L"degraded";
        g_EncBoxMessage = L"some files could not be converted";
    } else {
        g_EncBoxState = L"active";
        g_EncBoxMessage = L"box invariant verified";
    }

    EncBoxWriteLocked();
    LeaveCriticalSection(&g_EncBoxStatusLock);
}

void
EncBoxProgress(
    VOID
    )
{
    if (!g_EncBoxStatusLockReady) {
        return;
    }

    EnterCriticalSection(&g_EncBoxStatusLock);
    if ((g_EncBoxStats.Scanned % 8) == 0 ||
        (GetTickCount64() - g_EncBoxStartedTick) >= 500) {
        EncBoxWriteLocked();
    }
    LeaveCriticalSection(&g_EncBoxStatusLock);
}

void
EncBoxFail(
    _In_ const std::wstring &Path,
    _In_ const wchar_t *Reason
    )
{
    if (!g_EncBoxStatusLockReady) {
        return;
    }

    EnterCriticalSection(&g_EncBoxStatusLock);
    g_EncBoxStats.Failed++;

    if (g_EncBoxFailures.size() < 50) {
        EncSweepFailure failure;
        failure.Path = Path;
        failure.Reason = Reason;
        g_EncBoxFailures.push_back(failure);
    }

    if (g_EncBoxState != L"degraded") {
        g_EncBoxState = L"degraded";
        g_EncBoxMessage = Reason;
    }

    EncBoxWriteLocked();
    LeaveCriticalSection(&g_EncBoxStatusLock);
}

void
EncBoxSetCurrent(
    _In_ const std::wstring &Path
    )
{
    if (!g_EncBoxStatusLockReady) {
        return;
    }

    EnterCriticalSection(&g_EncBoxStatusLock);
    g_EncBoxCurrent = Path;
    LeaveCriticalSection(&g_EncBoxStatusLock);
}

void
EncBoxSetTotal(
    _In_ unsigned long long Total
    )
{
    if (!g_EncBoxStatusLockReady) {
        return;
    }

    EnterCriticalSection(&g_EncBoxStatusLock);
    g_EncBoxTotalFiles = Total;
    EncBoxWriteLocked();
    LeaveCriticalSection(&g_EncBoxStatusLock);
}

void
EncBoxInit(
    VOID
    )
{
    if (g_EncBoxStatusLockReady) {
        return;
    }

    InitializeCriticalSection(&g_EncBoxStatusLock);
    g_EncBoxStatusLockReady = true;
    g_EncBoxState = L"preparing";
    g_EncBoxMessage = L"service starting";
    EncBoxSetLocked(L"preparing", g_EncBoxMessage);
}

void
EncBoxPolicyPending(
    _In_ int RootCount
    )
{
    if (!g_EncBoxStatusLockReady) {
        return;
    }

    EnterCriticalSection(&g_EncBoxStatusLock);
    ZeroMemory(&g_EncBoxStats, sizeof(g_EncBoxStats));
    g_EncBoxFailures.clear();
    g_EncBoxRootCount = RootCount;
    g_EncBoxScanning = true;
    g_EncBoxCurrent.clear();
    g_EncBoxState = L"sweeping";
    g_EncBoxMessage = L"policy applied; waiting for the box scan";
    g_EncBoxHadActive = false;
    EncBoxWriteLocked();
    LeaveCriticalSection(&g_EncBoxStatusLock);
}

void
EncBoxClosed(
    VOID
    )
{
    if (!g_EncBoxStatusLockReady) {
        return;
    }

    EnterCriticalSection(&g_EncBoxStatusLock);
    ZeroMemory(&g_EncBoxStats, sizeof(g_EncBoxStats));
    g_EncBoxFailures.clear();
    g_EncBoxRootCount = 0;
    g_EncBoxScanning = false;
    g_EncBoxCurrent.clear();
    g_EncBoxState = L"closed";
    g_EncBoxMessage = L"no protected roots";
    g_EncBoxHadActive = false;
    EncBoxWriteLocked();
    LeaveCriticalSection(&g_EncBoxStatusLock);
}
