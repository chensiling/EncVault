/*++

Module Name:

    EncPolicy.h

Abstract:

    The box policy (Doc/02 §6, Doc/06) as the service sees it: a text file the
    developer or administrator edits, read here and pushed to the driver over
    the communication port. The driver owns the enforcement; this is only the
    source of truth and the transport.

    The policy is position-bound AND process-controlled (2026-10-19 goal):
    only a trusted process gets the plaintext view of a file inside a root;
    everyone else, and every process outside the roots, gets the ciphertext.

    File format, one directive per line:

        # comment
        root=\Device\HarddiskVolume3\test                 (repeatable; recursive)
        trusted=\Device\HarddiskVolume3\...\powershell.exe
                                                          (repeatable; exact
                                                           process image path)
        app=\Device\HarddiskVolume3\...\wps.exe          (repeatable; protocol
                                                           v14 sandbox profile:
                                                           the image is trusted
                                                           AND its out-of-box
                                                           writes are redirected
                                                           into the overlay)

    Paths are NT device paths, which is what the driver compares against -
    tools\dev-filter.ps1 converts the DOS paths a human types. An empty roots
    list means "policy off"; an empty trusted list means "nobody is trusted".
    The retired B21 "file=<path>|<mask>" directive is accepted and ignored so a
    stale policy file keeps loading; it no longer configures permissions (the
    server owns per-file permissions now). An unknown directive is an error
    rather than a silent skip: a typo that
    quietly unprotects a directory is the one failure mode this file must not
    have. The old "whitelist=" spelling is accepted as a deprecated alias for
    "trusted=" so a policy file written before the v3 migration keeps
    loading. The file may be absent, which means "no policy" (box off).

    The two lists travel in one EncMsgPolicy message (protocol v3, see
    Shared\EncProtocol.h), so they are always applied atomically: the driver
    never sees a new trusted list paired with an old roots list.

Environment:

    User mode.

--*/

#pragma once

#include "Common.h"

#include <string>
#include <vector>

struct EncPolicyText {
    std::vector<std::wstring> Roots;
    std::vector<std::wstring> Trusted;

    //
    // v14 sandbox profiles (Doc/10): exact process images whose writes
    // outside the box are redirected into the overlay. "app=" also adds the
    // image to Trusted, because the sandbox serves an application that must
    // see its in-box documents as plaintext.
    //
    std::vector<std::wstring> Apps;
};

//
// Reads and parses the policy file. Missing file -> empty policy, TRUE. Bad
// syntax -> FALSE with the offending line in Error.
//
bool
EncPolicyLoad(
    _In_ const std::wstring &Path,
    _Out_ EncPolicyText &Policy,
    _Out_ std::wstring &Error
    );

//
// Parses the server policy payload (JSON object with "roots" and "trusted"
// string arrays, DOS paths). The caller converts them to NT device paths before
// pushing. Empty roots is a valid "policy off" payload.
//
bool
EncPolicyParseJsonPayload(
    _In_ const std::string &Payload,
    _Out_ EncPolicyText &Policy,
    _Out_ std::wstring &Error
    );

//
// Renders the policy as an EncMsgPolicy message (header + the REG_MULTI_SZ
// shaped lists the driver parses: roots, trusted images, sandbox profiles).
// OverlayRoot is the NT device path the sandbox profiles point at; it may be
// empty only when the policy has no app= entries.
//
bool
EncPolicyBuildMessage(
    _In_ const EncPolicyText &Policy,
    _In_ const std::wstring &OverlayRoot,
    _Out_ std::vector<unsigned char> &Message,
    _Out_ std::wstring &Error
    );

//
// One-line summary for the log: "3 root(s), 1 trusted image(s), 1 sandbox
// profile(s)".
//
std::wstring
EncPolicyDescribe(
    _In_ const EncPolicyText &Policy
    );
