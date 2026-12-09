/*++

Module Name:

    ServerTrust.h

Abstract:

    Server authenticity for the delivery path (Doc/02 §2, §10): a pinned RSA
    public key verifies the signed delivery manifest, so a compromised or
    spoofed server cannot feed the driver file bodies or permissions.

    The manifest envelope on the wire is:

        {"payload":"<base64 UTF-8 JSON array>",
         "sig":"<base64 RSA-PKCS1-v1.5-SHA256(payload)>"}

    The public key is installed out-of-band (production: server trust anchor at
    enrollment; Tier 1/2: the test server key). Signature verification uses
    CNG and fails closed.

Environment:

    User mode.

--*/

#pragma once

#include <windows.h>
#include <bcrypt.h>

#include <string>
#include <vector>

struct EncServerTrustState {

    BCRYPT_ALG_HANDLE Algorithm;
    BCRYPT_KEY_HANDLE Key;          // RSA public key
    bool Loaded;
};

//
// Load the pinned server public key from an RSAKeyValue XML file
// (<RSAKeyValue><Modulus>base64</Modulus><Exponent>base64</Exponent>...).
//
bool
EncServerTrustLoadFromXml(
    _In_ const std::wstring &Path,
    _Inout_ EncServerTrustState &State,
    _Out_ std::wstring &Error
    );

//
// Verify PKCS#1 v1.5 SHA-256 over Data. Fails closed on an unloaded key, an
// invalid signature or a malformed signature blob.
//
bool
EncServerTrustVerify(
    _Inout_ EncServerTrustState &State,
    _In_ const void *Data,
    _In_ size_t Length,
    _In_ const std::vector<unsigned char> &Signature,
    _Out_ std::wstring &Error
    );

void
EncServerTrustUnload(
    _Inout_ EncServerTrustState &State
    );
