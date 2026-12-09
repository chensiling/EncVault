/*++

Module Name:

    Support.cpp

Abstract:

    Small process-wide helpers shared by the EncService modules: logging,
    diagnostics, ProgramData paths, UTF-8/JSON conversion and directory
    creation.

Environment:

    User mode.

--*/

#include "ServicePrivate.h"

//
// Diagnostic switches (2026-11-10, C1/Win10 investigation). Read once from the
// environment so a VM round can isolate the port watchdog and the two poller
// threads without a rebuild:
//
//   ENCVault_PORT_DEBUG=1            log every port probe + GetMessage failure
//   ENCVault_DISABLE_WATCHDOG=1      do not run the per-connection watchdog
//   ENCVault_DISABLE_EVENT_POLL=1    do not drain the B14 denial ring
//   ENCVault_DISABLE_FILEOP_POLL=1   do not drain the B22 file-op ring
//
// None of these change the protocol or the fail-closed behavior; they only
// suppress a background thread. The acceptance needs the event poll only for
// its step-24 assertions, so a diagnostic round can run without it.
//
BOOL g_EncPortDebug = FALSE;
BOOL g_EncDisableWatchdog = FALSE;
BOOL g_EncDisableEventPoll = FALSE;
BOOL g_EncDisableFileOpPoll = FALSE;

//
// Log serialization. The sweep worker logs from a second thread; without this
// the console/file lines interleave mid-line and make a VM transcript useless.
//
static SRWLOCK g_EncLogLock = SRWLOCK_INIT;

//
// Where the log also goes when --log is given. The service writes this file
// itself: on 2026-10-15 in the VM, an EncService.exe started with a redirected
// stdout produced no output anywhere, which left the acceptance script (and the
// operator) with nothing to look at. A file the process opens and flushes
// itself has no such dependency.
//
static HANDLE g_EncLogFile = INVALID_HANDLE_VALUE;

//
// Server access requires https:// with the normal TLS validation (or the exact
// certificate pin). Plain http is refused by the gateway; there is no dev
// transport switch.
//
bool
EncServerNetworkEnabled(
    VOID
    )
{
    return !g_EncServerUrl.empty() && EncGatewayIsHttpsUrl(g_EncServerUrl);
}

bool
EncLogOpen(
    _In_z_ PCWSTR Path
    )
{
    g_EncLogFile = CreateFileW(Path,
                               FILE_APPEND_DATA,
                               FILE_SHARE_READ | FILE_SHARE_WRITE,
                               NULL,
                               CREATE_ALWAYS,
                               FILE_ATTRIBUTE_NORMAL,
                               NULL);

    return g_EncLogFile != INVALID_HANDLE_VALUE;
}

void
EncLog(
    _In_z_ PCWSTR Format,
    ...
    )
{
    SYSTEMTIME now;
    wchar_t line[768];
    va_list args;

    va_start(args, Format);
    _vsnwprintf_s(line, _TRUNCATE, Format, args);
    va_end(args);

    //
    // Timestamp every line: a driver-side timeout shows up as a multi-second gap
    // here (the "reply failed 0x801F0020" that started this).
    //
    GetLocalTime(&now);

    AcquireSRWLockExclusive(&g_EncLogLock);

    wprintf(L"[EncService] %02u:%02u:%02u.%03u %s\n",
            now.wHour, now.wMinute, now.wSecond, now.wMilliseconds, line);
    fflush(stdout);

    if (g_EncLogFile != INVALID_HANDLE_VALUE) {
        char utf8[4096];
        char stamp[16];
        int bytes = WideCharToMultiByte(CP_UTF8, 0, line, -1, utf8,
                                        sizeof(utf8), NULL, NULL);

        if (bytes > 1) {
            DWORD written = 0;

            _snprintf_s(stamp, _TRUNCATE, "%02u:%02u:%02u.%03u ",
                        now.wHour, now.wMinute, now.wSecond, now.wMilliseconds);

            WriteFile(g_EncLogFile, stamp, (DWORD)strlen(stamp), &written, NULL);
            WriteFile(g_EncLogFile, utf8, (DWORD)(bytes - 1), &written, NULL);
            WriteFile(g_EncLogFile, "\r\n", 2, &written, NULL);
        }
    }

    ReleaseSRWLockExclusive(&g_EncLogLock);
}

static
BOOL
EncDiagFlag(
    _In_z_ PCWSTR Name
    )
{
    wchar_t value[8] = {};
    DWORD length = GetEnvironmentVariableW(Name, value, ARRAYSIZE(value));

    return length == 1 && value[0] == L'1';
}

VOID
EncInitDiagnostics(
    VOID
    )
{
    g_EncPortDebug = EncDiagFlag(L"ENCVault_PORT_DEBUG");
    g_EncDisableWatchdog = EncDiagFlag(L"ENCVault_DISABLE_WATCHDOG");
    g_EncDisableEventPoll = EncDiagFlag(L"ENCVault_DISABLE_EVENT_POLL");
    g_EncDisableFileOpPoll = EncDiagFlag(L"ENCVault_DISABLE_FILEOP_POLL");

    if (g_EncPortDebug || g_EncDisableWatchdog ||
        g_EncDisableEventPoll || g_EncDisableFileOpPoll) {

        EncLog(L"diag: PORT_DEBUG=%u DISABLE_WATCHDOG=%u "
               L"DISABLE_EVENT_POLL=%u DISABLE_FILEOP_POLL=%u",
               (unsigned)g_EncPortDebug,
               (unsigned)g_EncDisableWatchdog,
               (unsigned)g_EncDisableEventPoll,
               (unsigned)g_EncDisableFileOpPoll);
    }
}

std::wstring
EncHexKeyId(
    _In_reads_bytes_(ENC_PROTO_KEY_ID_BYTES) const unsigned char *KeyId
    )
{
    wchar_t text[ENC_PROTO_KEY_ID_BYTES * 2 + 1];

    for (int i = 0; i < ENC_PROTO_KEY_ID_BYTES; i++) {
        swprintf_s(text + i * 2, 3, L"%02x", KeyId[i]);
    }

    return text;
}

std::wstring
EncProgramDataPath(
    _In_z_ PCWSTR Suffix
    )
{
    wchar_t directory[MAX_PATH];

    if (GetEnvironmentVariableW(L"ProgramData", directory, MAX_PATH) == 0) {
        return Suffix;
    }

    return std::wstring(directory) + Suffix;
}

std::string
EncUtf8(
    _In_ const std::wstring &Text
    )
{
    if (Text.empty()) {
        return std::string();
    }

    int bytes = WideCharToMultiByte(CP_UTF8, 0, Text.c_str(),
                                    (int)Text.size(), NULL, 0, NULL, NULL);

    if (bytes <= 0) {
        return std::string();
    }

    std::string result((size_t)bytes, '\0');
    WideCharToMultiByte(CP_UTF8, 0, Text.c_str(), (int)Text.size(),
                        &result[0], bytes, NULL, NULL);
    return result;
}

void
EncJsonAppendString(
    _Inout_ std::string &Json,
    _In_ const std::wstring &Text
    )
{
    std::string utf8 = EncUtf8(Text);

    Json.push_back('"');

    for (size_t i = 0; i < utf8.size(); i++) {
        unsigned char ch = (unsigned char)utf8[i];

        switch (ch) {
        case '"':  Json += "\\\""; break;
        case '\\': Json += "\\\\"; break;
        case '\b': Json += "\\b"; break;
        case '\f': Json += "\\f"; break;
        case '\n': Json += "\\n"; break;
        case '\r': Json += "\\r"; break;
        case '\t': Json += "\\t"; break;
        default:
            if (ch < 0x20) {
                char escaped[8];
                sprintf_s(escaped, sizeof(escaped), "\\u%04X", ch);
                Json += escaped;
            } else {
                Json.push_back((char)ch);
            }
            break;
        }
    }

    Json.push_back('"');
}

std::wstring
EncControlUtf8ToWide(
    _In_ const std::string &Text
    )
{
    if (Text.empty()) {
        return std::wstring();
    }

    int chars = MultiByteToWideChar(CP_UTF8, 0, Text.c_str(),
                                    (int)Text.size(), NULL, 0);

    if (chars <= 0) {
        return std::wstring();
    }

    std::wstring result((size_t)chars, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, Text.c_str(), (int)Text.size(),
                        &result[0], chars);
    return result;
}

bool
EncEnsureDirectory(
    _In_ const std::wstring &Path
    )
{
    if (CreateDirectoryW(Path.c_str(), NULL)) {
        return true;
    }

    return GetLastError() == ERROR_ALREADY_EXISTS;
}

std::string
EncGatewayJsonEscape(
    _In_ const std::wstring &Text
    )
{
    std::string utf8 = EncUtf8(Text);
    std::string result;
    static const char hex[] = "0123456789abcdef";

    result.reserve(utf8.size() + 8);

    for (size_t i = 0; i < utf8.size(); i++) {

        unsigned char c = (unsigned char)utf8[i];

        switch (c) {
        case '\\': result += "\\\\"; break;
        case '"':  result += "\\\""; break;
        case '\b': result += "\\b"; break;
        case '\f': result += "\\f"; break;
        case '\n': result += "\\n"; break;
        case '\r': result += "\\r"; break;
        case '\t': result += "\\t"; break;
        default:
            if (c < 0x20) {
                result += "\\u00";
                result.push_back(hex[c >> 4]);
                result.push_back(hex[c & 0x0F]);
            } else {
                result.push_back((char)c);
            }
            break;
        }
    }

    return result;
}
