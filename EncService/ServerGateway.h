/*++

Module Name:

    ServerGateway.h

Abstract:

    The service's single server client (Doc/02 §10, Doc/04 §2.3): one WinHTTP
    surface for the lease, the signed delivery manifest, blob download, ACK,
    audit upload and device enrollment.

    Transport rules:
      * only https:// is accepted; plain http is refused;
      * the normal WinHTTP TLS validation (chain and host name) applies;
      * --server-cert-pin replaces chain validation with an exact SHA-256 pin.

    The JSON helpers are deliberately not a general parser: the delivery
    manifest is flat, and the real server slice will bring a proper parser.

--*/

#pragma once

#include <string>
#include <vector>

//
// TLS certificate pinning. When a pin is set, https:// requests accept the
// certificate even if the OS chain cannot build (self-signed test servers), but
// the SHA-256 of the presented certificate DER must equal the pin exactly. This
// is an explicit trade-off: exact pin instead of CA chain.
//
void
EncGatewaySetCertificatePin(
    _In_ const std::string &Sha256Hex
    );

bool
EncGatewayCertificatePinSet(
    VOID
    );

//
// Fetch the SHA-256 fingerprint of the certificate presented by Url (any
// status; the certificate is checked before the HTTP status).
//
bool
EncGatewayGetCertificate(
    _In_ const std::wstring &Url,
    _In_ DWORD TimeoutMs,
    _Out_ std::string &FingerprintHex,
    _Out_ std::wstring &Error
    );

//
// GET Url and return the response body. Fails on transport errors and on any
// status other than 200; Error carries a human-readable reason for the log.
//
bool
EncGatewayGet(
    _In_ const std::wstring &Url,
    _In_ DWORD TimeoutMs,
    _Out_ std::string &Body,
    _Out_ std::wstring &Error
    );

//
// POST Body (Content-Type application/json) and return the response body.
//
bool
EncGatewayPost(
    _In_ const std::wstring &Url,
    _In_ const std::string &Body,
    _In_ DWORD TimeoutMs,
    _Out_ std::string &Response,
    _Out_ std::wstring &Error
    );

//
// True for an https:// URL (only that scheme is accepted).
//
bool
EncGatewayIsHttpsUrl(
    _In_ const std::wstring &Url
    );

//
// Download Url to DestPath (binary; the response is not assumed to be text)
// while hashing it with SHA-256. Returns the lowercase hex digest and the byte
// count. On failure the destination file may exist partially; the caller
// deletes it.
//
bool
EncGatewayDownload(
    _In_ const std::wstring &Url,
    _In_ const std::wstring &DestPath,
    _In_ DWORD TimeoutMs,
    _Out_ std::string &Sha256Hex,
    _Out_ ULONGLONG &Size,
    _Out_ std::wstring &Error
    );

//
// Base64 helpers for the signed-manifest envelope and the enrollment payload.
//
std::vector<unsigned char>
EncGatewayBase64Decode(
    _In_ const std::string &Text
    );

std::string
EncGatewayBase64Encode(
    _In_reads_bytes_(Length) const unsigned char *Bytes,
    _In_ size_t Length
    );

//
// Minimal helpers for the small JSON documents the server returns.
//
bool
EncGatewayParseIntField(
    _In_ const std::wstring &Json,
    _In_ const wchar_t *Name,
    _Out_ long &Value
    );

bool
EncGatewayHasFieldValue(
    _In_ const std::wstring &Json,
    _In_ const wchar_t *Name,
    _In_ const wchar_t *Value
    );

void
EncGatewaySplitJsonObjects(
    _In_ const std::string &Json,
    _Out_ std::vector<std::string> &Objects
    );

bool
EncGatewayJsonStringField(
    _In_ const std::string &Json,
    _In_ const char *Name,
    _Out_ std::string &Value
    );
