/*++

Module Name:

    DeviceEnroll.cpp

Abstract:

    Device identity: the machine fingerprint and device enrollment with the
    server.

Environment:

    User mode.

--*/

#include "ServicePrivate.h"

static
std::wstring
EncDeviceFingerprint(
    VOID
    )
{
    wchar_t computer[256] = {};
    DWORD computerLength = 256;
    wchar_t machineGuid[256] = {};
    DWORD machineGuidLength = sizeof(machineGuid);
    std::wstring result;

    if (!GetComputerNameW(computer, &computerLength)) {
        computer[0] = L'\0';
    }

    if (RegGetValueW(HKEY_LOCAL_MACHINE,
                     L"SOFTWARE\\Microsoft\\Cryptography",
                     L"MachineGuid",
                     RRF_RT_REG_SZ,
                     NULL,
                     machineGuid,
                     &machineGuidLength) != ERROR_SUCCESS) {
        machineGuid[0] = L'\0';
    }

    result = computer;
    result += L"|";
    result += machineGuid;
    return result;
}

int
EncEnrollDevice(
    _In_ const std::wstring &Code
    )
{
    std::wstring directory = g_EncDeviceKeyDir.empty()
                                 ? EncDeviceKeyDefaultDirectory()
                                 : g_EncDeviceKeyDir;
    std::wstring error;
    std::wstring base = g_EncServerUrl;
    std::vector<unsigned char> publicBlob;
    std::string public64;
    std::string body;
    std::string response;
    std::string deviceId;

    if (g_EncServerUrl.empty()) {
        wprintf(L"ERR: --enroll-device needs --server <url>\n");
        return 1;
    }

    if (!EncGatewayIsHttpsUrl(g_EncServerUrl)) {
        wprintf(L"ERR: --enroll-device requires an https:// server URL\n");
        return 1;
    }

    if (!EncDeviceKeyEnsureLoaded(g_EncDeviceKey, directory, error)) {
        wprintf(L"ERR: %s\n", error.c_str());
        return 1;
    }

    {
        std::wstring publicPath = directory + L"\\device-key.pub";
        HANDLE file = CreateFileW(publicPath.c_str(),
                                  GENERIC_READ,
                                  FILE_SHARE_READ,
                                  NULL,
                                  OPEN_EXISTING,
                                  FILE_ATTRIBUTE_NORMAL,
                                  NULL);

        if (file == INVALID_HANDLE_VALUE) {
            wprintf(L"ERR: cannot read %s\n", publicPath.c_str());
            return 1;
        }

        LARGE_INTEGER size = {};
        DWORD read = 0;

        if (!GetFileSizeEx(file, &size) ||
            size.QuadPart <= 0 ||
            size.QuadPart > 4096) {
            CloseHandle(file);
            wprintf(L"ERR: the device public key file is invalid\n");
            return 1;
        }

        publicBlob.resize((size_t)size.QuadPart);

        if (!ReadFile(file, publicBlob.data(), (DWORD)publicBlob.size(), &read, NULL) ||
            read != publicBlob.size()) {
            CloseHandle(file);
            wprintf(L"ERR: cannot read the device public key\n");
            return 1;
        }

        CloseHandle(file);
    }

    public64 = EncGatewayBase64Encode(publicBlob.data(), publicBlob.size());

    if (public64.empty()) {
        wprintf(L"ERR: cannot base64-encode the device public key\n");
        return 1;
    }

    while (!base.empty() && base.back() == L'/') {
        base.pop_back();
    }

    body = "{\"code\":\"" + EncGatewayJsonEscape(Code) +
           "\",\"pubkey\":\"" + public64 +
           "\",\"fingerprint\":\"" +
           EncGatewayJsonEscape(EncDeviceFingerprint()) + "\"}";

    if (!EncGatewayPost(base + L"/v1/devices/enroll",
                        body,
                        ENC_SERVER_TIMEOUT_MS,
                        response,
                        error)) {
        wprintf(L"ERR: device enrollment failed (%s)\n", error.c_str());
        return 1;
    }

    if (!EncGatewayJsonStringField(response, "deviceId", deviceId) ||
        deviceId.empty()) {
        wprintf(L"ERR: the server did not return a deviceId\n");
        return 1;
    }

    wprintf(L"STATE: ENROLLED\n");
    wprintf(L"DEVICE_ID: %hs\n", deviceId.c_str());
    wprintf(L"DEVICE_KEY_ID: %s\n", g_EncDeviceKey.KeyId.c_str());
    return 0;
}
