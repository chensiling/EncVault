/*++

Module Name:

    DeviceKey.h

Abstract:

    The device's RSA key pair and the server-delivery envelope (Doc 02 §5).

    The server wraps a file's DEK with the device public key; this process
    unwraps it with the device private key, then rewraps it under the local KEK
    before the driver sees the header. The server never learns the local KEK,
    and the local KEK never leaves this process.

    Layout under %ProgramData%\EncVault\device (or an explicit directory for
    tests):

      device-key.dpapi   DPAPI machine-scope protected BCRYPT_RSAPRIVATE_BLOB
      device-key.pub     BCRYPT_RSAPUBLIC_BLOB (used by the wrap helper)
      device-key.pub.xml RSAKeyValue XML of the public half (test tooling)
      device-key.id      short key id (16 hex chars, SHA-256 prefix)

    Tier 1 test tooling uses the same files; production enrols the public key
    through POST /v1/devices/enroll and keeps the private half DPAPI-sealed.

Environment:

    User mode.

--*/

#pragma once

#include <windows.h>
#include <bcrypt.h>

#include <string>
#include <vector>

struct EncDeviceKeyState {

    BCRYPT_ALG_HANDLE Algorithm;
    BCRYPT_KEY_HANDLE Key;          // private key, imported from the DPAPI blob
    std::wstring KeyId;
    std::wstring Directory;
    bool Loaded;
};

//
// %ProgramData%\EncVault\device
//
std::wstring
EncDeviceKeyDefaultDirectory(
    VOID
    );

//
// Create the directory tree if needed.
//
bool
EncDeviceKeyEnsureDirectory(
    _In_ const std::wstring &Directory,
    _Out_ std::wstring &Error
    );

//
// Generate a fresh RSA-2048 key pair, DPAPI-protect the private half and write
// all files. Existing files are replaced (test/rotation path).
//
bool
EncDeviceKeyGenerate(
    _In_ const std::wstring &Directory,
    _Out_ std::wstring &KeyId,
    _Out_ std::wstring &Error
    );

//
// Load and import the private half into State. Idempotent.
//
bool
EncDeviceKeyEnsureLoaded(
    _Inout_ EncDeviceKeyState &State,
    _In_ const std::wstring &Directory,
    _Out_ std::wstring &Error
    );

void
EncDeviceKeyUnload(
    _Inout_ EncDeviceKeyState &State
    );

//
// Test helper (server-side envelope path): wrap a 32-byte DEK with the device
// public key, RSA-OAEP-SHA256, base64 output.
//
bool
EncDeviceKeyWrapDek(
    _In_ const std::wstring &Directory,
    _In_reads_bytes_(ENC_PROTO_DEK_BYTES) const unsigned char *Dek,
    _Out_ std::string &WrappedBase64,
    _Out_ std::wstring &Error
    );

//
// Client side: base64 envelope -> 32-byte DEK. Fails closed on a wrong key,
// corrupted ciphertext or a non-32-byte plaintext.
//
bool
EncDeviceKeyUnwrapDek(
    _Inout_ EncDeviceKeyState &State,
    _In_ const std::string &WrappedBase64,
    _Out_writes_bytes_(ENC_PROTO_DEK_BYTES) unsigned char *Dek,
    _Out_ std::wstring &Error
    );

//
// Lowercase hex for a 32-byte secret (CLI plumbing).
//
std::string
EncDeviceKeyBytesToHex(
    _In_reads_bytes_(Length) const unsigned char *Bytes,
    _In_ size_t Length
    );
