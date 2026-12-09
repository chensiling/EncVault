/*++

Module Name:

    EncPolicy.cpp

Abstract:

    See EncPolicy.h.

Environment:

    User mode.

--*/

#include "EncPolicy.h"

#include <cstdio>

static
bool
EncReadAllBytes(
    _In_ const std::wstring &Path,
    _Out_ std::vector<unsigned char> &Bytes,
    _Out_ bool &Exists
    )
{
    HANDLE file;
    DWORD size;
    DWORD read = 0;

    Exists = false;
    Bytes.clear();

    file = CreateFileW(Path.c_str(), GENERIC_READ,
                       FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                       OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);

    if (file == INVALID_HANDLE_VALUE) {
        //
        // "Not there yet" is not an error: it is the ordinary state before the
        // first policy is configured, and it means the box is off.
        //
        return GetLastError() == ERROR_FILE_NOT_FOUND ||
               GetLastError() == ERROR_PATH_NOT_FOUND;
    }

    size = GetFileSize(file, NULL);

    if (size == INVALID_FILE_SIZE) {
        CloseHandle(file);
        return false;
    }

    Bytes.resize(size);

    if (size != 0 && !ReadFile(file, Bytes.data(), size, &read, NULL)) {
        CloseHandle(file);
        return false;
    }

    CloseHandle(file);
    Exists = true;

    return read == size;
}

//
// The text is UTF-8 or UTF-16LE (PowerShell writes either depending on the
// cmdlet); both are accepted, BOM or not, so the encoding of a one-line
// config file can never look like a driver bug.
//
static
std::wstring
EncDecodeText(
    _In_ const std::vector<unsigned char> &Bytes
    )
{
    if (Bytes.size() >= 2 && Bytes[0] == 0xFF && Bytes[1] == 0xFE) {
        return std::wstring((const wchar_t *)(Bytes.data() + 2),
                            (Bytes.size() - 2) / sizeof(wchar_t));
    }

    size_t offset = (Bytes.size() >= 3 &&
                     Bytes[0] == 0xEF && Bytes[1] == 0xBB && Bytes[2] == 0xBF)
                        ? 3 : 0;

    if (offset >= Bytes.size()) {
        return std::wstring();
    }

    int chars = MultiByteToWideChar(CP_UTF8, 0,
                                    (const char *)Bytes.data() + offset,
                                    (int)(Bytes.size() - offset),
                                    NULL, 0);

    if (chars <= 0) {
        return std::wstring();
    }

    std::wstring text((size_t)chars, L'\0');

    MultiByteToWideChar(CP_UTF8, 0,
                        (const char *)Bytes.data() + offset,
                        (int)(Bytes.size() - offset),
                        &text[0], chars);

    return text;
}

static
std::wstring
EncTrim(
    _In_ const std::wstring &Value
    )
{
    size_t first = Value.find_first_not_of(L" \t\r\n");
    size_t last = Value.find_last_not_of(L" \t\r\n");

    if (first == std::wstring::npos) {
        return std::wstring();
    }

    return Value.substr(first, last - first + 1);
}

bool
EncPolicyLoad(
    _In_ const std::wstring &Path,
    _Out_ EncPolicyText &Policy,
    _Out_ std::wstring &Error
    )
{
    std::vector<unsigned char> bytes;
    std::wstring text;
    bool exists = false;
    size_t pos = 0;
    int lineNumber = 0;

    Policy.Roots.clear();
    Policy.Trusted.clear();
    Policy.Apps.clear();
    Error.clear();

    if (!EncReadAllBytes(Path, bytes, exists)) {
        Error = L"cannot read " + Path;
        return false;
    }

    if (!exists) {
        return true;
    }

    text = EncDecodeText(bytes);

    while (pos <= text.size()) {
        size_t end = text.find(L'\n', pos);
        std::wstring line;
        std::wstring key;
        std::wstring value;
        size_t eq;

        if (end == std::wstring::npos) {
            if (pos >= text.size()) {
                break;
            }
            end = text.size();
        }

        line = EncTrim(text.substr(pos, end - pos));
        pos = end + 1;
        lineNumber++;

        if (line.empty() || line[0] == L'#') {
            continue;
        }

        eq = line.find(L'=');

        if (eq == std::wstring::npos) {
            wchar_t message[128];
            _snwprintf_s(message, _TRUNCATE,
                         L"%s:%d: expected key=value", Path.c_str(), lineNumber);
            Error = message;
            return false;
        }

        key = EncTrim(line.substr(0, eq));
        value = EncTrim(line.substr(eq + 1));

        if (value.empty()) {
            wchar_t message[128];
            _snwprintf_s(message, _TRUNCATE,
                         L"%s:%d: empty value", Path.c_str(), lineNumber);
            Error = message;
            return false;
        }

        if (_wcsicmp(key.c_str(), L"root") == 0) {
            Policy.Roots.push_back(value);
        } else if (_wcsicmp(key.c_str(), L"app") == 0) {
            //
            // v14 sandbox profile (Doc/10): the image is trusted AND its
            // out-of-box writes are redirected. app= implies trusted, which is
            // what the plaintext view of in-box documents needs.
            //
            bool duplicate = false;

            for (size_t i = 0; i < Policy.Apps.size(); i++) {
                if (_wcsicmp(Policy.Apps[i].c_str(), value.c_str()) == 0) {
                    duplicate = true;
                    break;
                }
            }

            if (!duplicate) {
                Policy.Apps.push_back(value);
            }

            for (size_t i = 0; i < Policy.Trusted.size(); i++) {
                if (_wcsicmp(Policy.Trusted[i].c_str(), value.c_str()) == 0) {
                    duplicate = true;
                    break;
                }
            }

            if (!duplicate) {
                Policy.Trusted.push_back(value);
            }
        } else if (_wcsicmp(key.c_str(), L"trusted") == 0 ||
                   _wcsicmp(key.c_str(), L"whitelist") == 0) {
            //
            // "whitelist=" is the pre-v3 (2026-10-17 era) spelling of the
            // same list; accepting it keeps an old policy file loading during
            // the migration. The driver's trusted list is the authoritative
            // form now.
            //
            Policy.Trusted.push_back(value);
        } else if (_wcsicmp(key.c_str(), L"file") == 0) {
            //
            // Retired B21 file-operation rule. The server now issues per-file
            // permissions over the control port, so a stale policy file that
            // still carries file=<path>|<mask> lines is accepted but ignored.
            //
            continue;
        } else {
            wchar_t message[192];
            _snwprintf_s(message, _TRUNCATE,
                         L"%s:%d: unknown directive '%s' (root, trusted or app)",
                         Path.c_str(), lineNumber, key.c_str());
            Error = message;
            return false;
        }
    }

    return true;
}

static
std::wstring
EncPolicyUtf8ToWide(
    _In_ const std::string &Text
    )
{
    if (Text.empty()) {
        return std::wstring();
    }

    int length = MultiByteToWideChar(CP_UTF8,
                                     0,
                                     Text.c_str(),
                                     (int)Text.size(),
                                     NULL,
                                     0);

    if (length <= 0) {
        return std::wstring();
    }

    std::wstring result;
    result.resize((size_t)length);

    MultiByteToWideChar(CP_UTF8,
                        0,
                        Text.c_str(),
                        (int)Text.size(),
                        &result[0],
                        length);

    return result;
}

static
bool
EncPolicyParseJsonStringArray(
    _In_ const std::string &Payload,
    _In_ const char *Name,
    _Out_ std::vector<std::string> &Values
    )
{
    std::string needle = std::string("\"") + Name + "\"";
    size_t name = Payload.find(needle);

    Values.clear();

    if (name == std::string::npos) {
        return false;
    }

    size_t begin = Payload.find('[', name + needle.size());

    if (begin == std::string::npos) {
        return false;
    }

    begin++;
    size_t position = begin;

    for (;;) {

        while (position < Payload.size() &&
               isspace((unsigned char)Payload[position])) {
            position++;
        }

        if (position >= Payload.size()) {
            return false;
        }

        if (Payload[position] == ']') {
            return true;
        }

        if (Payload[position] == ',') {
            position++;
            continue;
        }

        if (Payload[position] != '"') {
            return false;
        }

        position++;
        std::string value;

        while (position < Payload.size()) {

            char c = Payload[position];

            if (c == '"') {
                position++;
                break;
            }

            if (c == '\\' && position + 1 < Payload.size()) {
                position++;
                c = Payload[position];
            }

            value.push_back(c);
            position++;
        }

        Values.push_back(value);
    }
}

bool
EncPolicyParseJsonPayload(
    _In_ const std::string &Payload,
    _Out_ EncPolicyText &Policy,
    _Out_ std::wstring &Error
    )
{
    std::vector<std::string> roots;
    std::vector<std::string> trusted;
    std::vector<std::string> apps;

    Policy.Roots.clear();
    Policy.Trusted.clear();
    Policy.Apps.clear();
    Error.clear();

    if (!EncPolicyParseJsonStringArray(Payload, "roots", roots) ||
        !EncPolicyParseJsonStringArray(Payload, "trusted", trusted)) {

        Error = L"the server policy payload does not contain roots/trusted arrays";
        return false;
    }

    //
    // "apps" is the v14 sandbox array (Doc/10 §5.3). It is optional: a server
    // that predates the sandbox keeps producing policies without it.
    //
    EncPolicyParseJsonStringArray(Payload, "apps", apps);

    for (size_t i = 0; i < roots.size(); i++) {
        std::wstring path = EncPolicyUtf8ToWide(roots[i]);

        if (!path.empty()) {
            Policy.Roots.push_back(path);
        }
    }

    for (size_t i = 0; i < trusted.size(); i++) {
        std::wstring path = EncPolicyUtf8ToWide(trusted[i]);

        if (!path.empty()) {
            Policy.Trusted.push_back(path);
        }
    }

    for (size_t i = 0; i < apps.size(); i++) {
        std::wstring path = EncPolicyUtf8ToWide(apps[i]);

        if (path.empty()) {
            continue;
        }

        Policy.Apps.push_back(path);

        bool known = false;

        for (size_t t = 0; t < Policy.Trusted.size(); t++) {
            if (_wcsicmp(Policy.Trusted[t].c_str(), path.c_str()) == 0) {
                known = true;
                break;
            }
        }

        if (!known) {
            Policy.Trusted.push_back(path);
        }
    }

    return true;
}

bool
EncPolicyBuildMessage(
    _In_ const EncPolicyText &Policy,
    _In_ const std::wstring &OverlayRoot,
    _Out_ std::vector<unsigned char> &Message,
    _Out_ std::wstring &Error
    )
/*++

Routine Description:

    Builds ENC_POLICY_REQUEST followed by the three lists, roots first: each
    string NUL-terminated, each list closed by one more NUL (REG_MULTI_SZ
    shape, the form EncPolicyUpdate parses). An empty list contributes zero
    bytes, which the driver reads as "no roots" (box off), "nobody trusted" or
    "no sandbox profile".

    A sandbox profile record is "<image>|sandbox|<overlay root>" (protocol
    v14, Doc/10). Without an overlay root there is nothing to redirect into, so
    a policy that carries app= entries cannot be built - the caller is expected
    to have created and validated the root first.

--*/
{
    ENC_POLICY_REQUEST request;
    std::vector<unsigned char> roots;
    std::vector<unsigned char> trusted;
    std::vector<unsigned char> profiles;
    size_t i;

    Error.clear();
    Message.clear();

    if (!Policy.Apps.empty() && OverlayRoot.empty()) {
        Error = L"app= entries need an overlay root";
        return false;
    }

    for (i = 0; i < Policy.Roots.size(); i++) {
        const wchar_t *entry = Policy.Roots[i].c_str();
        const unsigned char *bytes = (const unsigned char *)entry;
        size_t length = (wcslen(entry) + 1) * sizeof(wchar_t);

        roots.insert(roots.end(), bytes, bytes + length);
    }

    for (i = 0; i < Policy.Trusted.size(); i++) {
        const wchar_t *entry = Policy.Trusted[i].c_str();
        const unsigned char *bytes = (const unsigned char *)entry;
        size_t length = (wcslen(entry) + 1) * sizeof(wchar_t);

        trusted.insert(trusted.end(), bytes, bytes + length);
    }

    for (i = 0; i < Policy.Apps.size(); i++) {
        std::wstring record = Policy.Apps[i] + L"|sandbox|" + OverlayRoot;
        const unsigned char *bytes = (const unsigned char *)record.c_str();
        size_t length = (record.size() + 1) * sizeof(wchar_t);

        profiles.insert(profiles.end(), bytes, bytes + length);
    }

    if (!roots.empty()) {
        roots.push_back(0);
        roots.push_back(0);
    }

    if (!trusted.empty()) {
        trusted.push_back(0);
        trusted.push_back(0);
    }

    if (!profiles.empty()) {
        profiles.push_back(0);
        profiles.push_back(0);
    }

    if (sizeof(ENC_POLICY_REQUEST) +
            roots.size() + trusted.size() + profiles.size() >
        ENC_POLICY_MAX_BYTES) {

        Error = L"policy too large";
        return false;
    }

    ZeroMemory(&request, sizeof(request));
    request.Header.Type = ENC_MSG_POLICY;
    request.Header.Size = sizeof(request);
    request.RootsBytes = (ULONG)roots.size();
    request.TrustedBytes = (ULONG)trusted.size();
    request.ProfilesBytes = (ULONG)profiles.size();
    // Reserved stays zero from ZeroMemory.

    Message.resize(sizeof(request) +
                   roots.size() +
                   trusted.size() +
                   profiles.size());

    CopyMemory(Message.data(), &request, sizeof(request));

    size_t offset = sizeof(request);

    if (!roots.empty()) {
        CopyMemory(Message.data() + offset, roots.data(), roots.size());
        offset += roots.size();
    }

    if (!trusted.empty()) {
        CopyMemory(Message.data() + offset, trusted.data(), trusted.size());
        offset += trusted.size();
    }

    if (!profiles.empty()) {
        CopyMemory(Message.data() + offset, profiles.data(), profiles.size());
        offset += profiles.size();
    }

    return true;
}

std::wstring
EncPolicyDescribe(
    _In_ const EncPolicyText &Policy
    )
{
    wchar_t message[192];

    _snwprintf_s(message, _TRUNCATE,
                 L"%u root(s), %u trusted image(s), %u sandbox profile(s)",
                 (unsigned)Policy.Roots.size(),
                 (unsigned)Policy.Trusted.size(),
                 (unsigned)Policy.Apps.size());

    return message;
}
