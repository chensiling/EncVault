/*++

Module Name:

    SandboxPolicy.cpp

Abstract:

    The overlay root the sandbox profiles point at (Doc/10 §3.2, §5.3, §6).

    The service owns the directory: it creates
    %ProgramData%\EncVault\sandbox with a DACL that lets the redirected
    application create and write its files. That ACL is not an optimization:
    the redirected create runs in the APPLICATION's token, so an
    administrators-only DACL would make every sandboxed write fail with
    ACCESS_DENIED. The driver, not the DACL, is what keeps other processes out
    - a direct open of the overlay root is refused (Sandbox.c checks a one-shot
    redirect ledger).

    Residual, deliberate and documented in Doc/10 §13: the tree holds plaintext
    and local users who can reach it keep read access. Moving the I/O into the
    driver (or encrypting the overlay) is what would let this DACL drop Users
    entirely.

Environment:

    User mode.

--*/

#include "ServicePrivate.h"

#include <aclapi.h>
#include <algorithm>
#include <vector>

#pragma comment(lib, "advapi32.lib")

static const wchar_t g_EncSandboxSuffix[] = L"\\EncVault\\sandbox";

//
// SYSTEM and Administrators full, interactive users "modify", all
// inheritable: the redirected create runs in the application's token, but a
// non-interactive service account has no reason to read this area. The
// remaining step (driver-owned I/O) is what makes the ACL a second boundary
// rather than the only one; see Doc/10 §6.
//
static
bool
EncSandboxBuildAcl(
    _Out_ PACL *Acl,
    _Out_ std::wstring &Error
    )
{
    EXPLICIT_ACCESS_W entries[4];
    BYTE systemSid[SECURITY_MAX_SID_SIZE];
    BYTE adminSid[SECURITY_MAX_SID_SIZE];
    BYTE interactiveSid[SECURITY_MAX_SID_SIZE];
    BYTE packageSid[SECURITY_MAX_SID_SIZE];
    DWORD systemSize = sizeof(systemSid);
    DWORD adminSize = sizeof(adminSid);
    DWORD interactiveSize = sizeof(interactiveSid);
    DWORD packageSize = sizeof(packageSid);
    DWORD status;

    *Acl = NULL;
    Error.clear();

    if (!CreateWellKnownSid(WinLocalSystemSid, NULL, systemSid, &systemSize) ||
        !CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL,
                            adminSid, &adminSize) ||
        !CreateWellKnownSid(WinInteractiveSid, NULL, interactiveSid,
                            &interactiveSize) ||
        !CreateWellKnownSid(WinBuiltinAnyPackageSid, NULL, packageSid,
                            &packageSize)) {

        Error = L"cannot build the well-known SIDs";
        return false;
    }

    ZeroMemory(entries, sizeof(entries));

    entries[0].grfAccessPermissions = GENERIC_ALL;
    entries[0].grfAccessMode = SET_ACCESS;
    entries[0].grfInheritance = SUB_CONTAINERS_AND_OBJECTS_INHERIT;
    entries[0].Trustee.TrusteeForm = TRUSTEE_IS_SID;
    entries[0].Trustee.TrusteeType = TRUSTEE_IS_USER;
    entries[0].Trustee.ptstrName = (LPWSTR)systemSid;

    entries[1].grfAccessPermissions = GENERIC_ALL;
    entries[1].grfAccessMode = SET_ACCESS;
    entries[1].grfInheritance = SUB_CONTAINERS_AND_OBJECTS_INHERIT;
    entries[1].Trustee.TrusteeForm = TRUSTEE_IS_SID;
    entries[1].Trustee.TrusteeType = TRUSTEE_IS_GROUP;
    entries[1].Trustee.ptstrName = (LPWSTR)adminSid;

    entries[2].grfAccessPermissions = FILE_GENERIC_READ |
                                      FILE_GENERIC_WRITE |
                                      FILE_GENERIC_EXECUTE |
                                      DELETE;
    entries[2].grfAccessMode = SET_ACCESS;
    entries[2].grfInheritance = SUB_CONTAINERS_AND_OBJECTS_INHERIT;
    entries[2].Trustee.TrusteeForm = TRUSTEE_IS_SID;
    entries[2].Trustee.TrusteeType = TRUSTEE_IS_GROUP;
    entries[2].Trustee.ptstrName = (LPWSTR)interactiveSid;

    //
    // AppContainer/Store packages do not carry the interactive SID. The
    // driver still gates direct overlay access; this ACE only lets a
    // sandboxed package's redirected create inherit the same modify rights.
    //
    entries[3].grfAccessPermissions = FILE_GENERIC_READ |
                                      FILE_GENERIC_WRITE |
                                      FILE_GENERIC_EXECUTE |
                                      DELETE;
    entries[3].grfAccessMode = SET_ACCESS;
    entries[3].grfInheritance = SUB_CONTAINERS_AND_OBJECTS_INHERIT;
    entries[3].Trustee.TrusteeForm = TRUSTEE_IS_SID;
    entries[3].Trustee.TrusteeType = TRUSTEE_IS_GROUP;
    entries[3].Trustee.ptstrName = (LPWSTR)packageSid;

    status = SetEntriesInAclW(4, entries, NULL, Acl);

    if (status != ERROR_SUCCESS) {
        wchar_t message[160];

        _snwprintf_s(message, _TRUNCATE,
                     L"SetEntriesInAcl failed (Win32 %u)", (unsigned)status);
        Error = message;
        return false;
    }

    return true;
}


static
bool
EncPrepareWritableDirectory(
    _In_ const std::wstring &Directory,
    _Out_ std::wstring &Error
    )
/*++

Routine Description:

    Creates (or repairs) a directory that redirected user-token creates must be
    able to write. SYSTEM and Administrators get full control, BUILTIN\Users
    gets modify, all inheritable. Hidden + system is best effort.

--*/
{
    PACL acl = NULL;
    SECURITY_DESCRIPTOR descriptor;
    SECURITY_ATTRIBUTES attributes;
    DWORD error;

    Error.clear();

    if (!EncSandboxBuildAcl(&acl, Error)) {
        return false;
    }

    if (!InitializeSecurityDescriptor(&descriptor,
                                      SECURITY_DESCRIPTOR_REVISION) ||
        !SetSecurityDescriptorDacl(&descriptor, TRUE, acl, FALSE)) {

        LocalFree(acl);
        Error = L"cannot build the directory security descriptor";
        return false;
    }

    ZeroMemory(&attributes, sizeof(attributes));
    attributes.nLength = sizeof(attributes);
    attributes.lpSecurityDescriptor = &descriptor;
    attributes.bInheritHandle = FALSE;

    if (!CreateDirectoryW(Directory.c_str(), &attributes)) {

        error = GetLastError();

        if (error != ERROR_ALREADY_EXISTS) {
            wchar_t message[220];

            LocalFree(acl);
            _snwprintf_s(message, _TRUNCATE,
                         L"cannot create %s (Win32 %u)",
                         Directory.c_str(), (unsigned)error);
            Error = message;
            return false;
        }

        if (!SetFileSecurityW(Directory.c_str(),
                              DACL_SECURITY_INFORMATION,
                              &descriptor)) {

            wchar_t message[220];

            error = GetLastError();
            LocalFree(acl);
            _snwprintf_s(message, _TRUNCATE,
                         L"cannot set the DACL on %s (Win32 %u)",
                         Directory.c_str(), (unsigned)error);
            Error = message;
            return false;
        }
    }

    LocalFree(acl);

    SetFileAttributesW(Directory.c_str(),
                       FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM);
    return true;
}


bool
EncSandboxPrepareOverlayRoot(
    _Out_ std::wstring &DevicePath,
    _Out_ std::wstring &Error
    )
/*++

Routine Description:

    Creates (or repairs) %ProgramData%\EncVault\sandbox and returns its NT
    device path - the value the policy message's sandbox profiles carry.
    Called before every policy push that has app= entries, so a policy edit or
    a service restart heals a missing or wrongly-ACLed directory.

--*/
{
    std::wstring directory = EncProgramDataPath(g_EncSandboxSuffix);
    std::wstring full;

    DevicePath.clear();

    if (!EncPrepareWritableDirectory(directory, Error)) {
        return false;
    }

    if (!EncExportFullPath(directory, full) ||
        !EncExportDosToDevicePath(full, DevicePath)) {

        Error = L"cannot convert " + directory + L" to an NT device path";
        return false;
    }

    {
        std::wstring janitorError;
        if (!EncSandboxJanitorRun(janitorError)) {
            EncLog(L"sandbox janitor: %s", janitorError.c_str());
        }
    }

    return true;
}


namespace {

struct EncJanitorEntry {
    std::wstring Path;
    ULONGLONG Bytes;
    FILETIME LastWrite;
    bool Active;
};

bool
EncJanitorTreeStats(
    _In_ const std::wstring &Path,
    _Out_ ULONGLONG &Bytes,
    _Inout_ FILETIME &LastWrite
    )
{
    WIN32_FIND_DATAW data;
    HANDLE find;
    std::wstring pattern = Path + L"\\*";
    bool ok = true;

    Bytes = 0;
    find = FindFirstFileW(pattern.c_str(), &data);

    if (find == INVALID_HANDLE_VALUE) {
        return GetLastError() == ERROR_FILE_NOT_FOUND;
    }

    do {
        std::wstring child;

        if (wcscmp(data.cFileName, L".") == 0 ||
            wcscmp(data.cFileName, L"..") == 0) {
            continue;
        }

        child = Path + L"\\" + data.cFileName;

        if (CompareFileTime(&data.ftLastWriteTime, &LastWrite) > 0) {
            LastWrite = data.ftLastWriteTime;
        }

        if ((data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            if ((data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                continue;
            }

            ULONGLONG childBytes = 0;
            if (!EncJanitorTreeStats(child, childBytes, LastWrite)) {
                ok = false;
            }
            Bytes += childBytes;
        } else {
            Bytes += ((ULONGLONG)data.nFileSizeHigh << 32) |
                     data.nFileSizeLow;
        }
    } while (FindNextFileW(find, &data));

    FindClose(find);
    return ok;
}

void
EncJanitorDeleteTree(
    _In_ const std::wstring &Path
    )
{
    WIN32_FIND_DATAW data;
    HANDLE find;
    std::wstring pattern = Path + L"\\*";

    find = FindFirstFileW(pattern.c_str(), &data);

    if (find != INVALID_HANDLE_VALUE) {
        do {
            std::wstring child;

            if (wcscmp(data.cFileName, L".") == 0 ||
                wcscmp(data.cFileName, L"..") == 0) {
                continue;
            }

            child = Path + L"\\" + data.cFileName;

            if ((data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
                if ((data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                    SetFileAttributesW(child.c_str(), FILE_ATTRIBUTE_NORMAL);
                    RemoveDirectoryW(child.c_str());
                } else {
                    EncJanitorDeleteTree(child);
                }
            } else {
                SetFileAttributesW(child.c_str(), FILE_ATTRIBUTE_NORMAL);
                DeleteFileW(child.c_str());
            }
        } while (FindNextFileW(find, &data));
        FindClose(find);
    }

    SetFileAttributesW(Path.c_str(), FILE_ATTRIBUTE_NORMAL);
    RemoveDirectoryW(Path.c_str());
}

} // namespace


bool
EncSandboxJanitorRun(
    _Out_ std::wstring &Error
    )
/*++

Routine Description:

    Removes stale sandbox trees. Active sandboxes touch their files, so the
    TTL is deliberately long (7 days); the quota pass also refuses to evict a
    tree touched in the last hour. This is the bounded MVP janitor from
    Doc/10 §4.6: no driver active-id query yet, so age/quota are the only
    signals.

--*/
{
    static const ULONGLONG ttl100ns = 7ull * 24 * 60 * 60 * 10000000ull;
    static const ULONGLONG minQuotaAge100ns = 60ull * 60 * 10000000ull;
    static const ULONGLONG quotaBytes = 2ull * 1024 * 1024 * 1024;

    std::wstring root = EncProgramDataPath(g_EncSandboxSuffix);
    std::wstring pattern = root + L"\\*";
    std::vector<EncJanitorEntry> entries;
    std::vector<ULONGLONG> active;
    std::wstring activeError;
    WIN32_FIND_DATAW data;
    HANDLE find;
    ULONGLONG total = 0;
    ULONGLONG removedBytes = 0;
    unsigned removed = 0;
    ULARGE_INTEGER now;

    Error.clear();

    if (GetFileAttributesW(root.c_str()) == INVALID_FILE_ATTRIBUTES) {
        return true;
    }

    //
    // The driver owns the process table. Without its active set, age-only
    // cleanup could delete a group whose application is still running; skip
    // this pass and let the periodic thread try again after the port is up.
    //
    if (!EncControlQueryActiveSandboxes(active, activeError)) {
        EncLog(L"sandbox janitor: active ids unavailable (%s); skip reclaim",
               activeError.c_str());
        return true;
    }

    GetSystemTimeAsFileTime((FILETIME *)&now);

    find = FindFirstFileW(pattern.c_str(), &data);

    if (find == INVALID_HANDLE_VALUE) {
        Error = L"cannot enumerate the sandbox root";
        return false;
    }

    do {
        EncJanitorEntry entry;

        if (wcscmp(data.cFileName, L".") == 0 ||
            wcscmp(data.cFileName, L"..") == 0) {
            continue;
        }

        if ((data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
            //
            // The flat (pre-group) overlay layout is retired: nothing in the
            // driver creates files directly under the root any more, so a file
            // here is a leftover from that layout. Remove it once it is past
            // the same TTL the group trees use. Best effort - a file the
            // driver or an application still holds stays for the next pass.
            //
            ULARGE_INTEGER strayWrite;
            ULARGE_INTEGER strayNow;

            strayWrite.LowPart = data.ftLastWriteTime.dwLowDateTime;
            strayWrite.HighPart = data.ftLastWriteTime.dwHighDateTime;
            strayNow.QuadPart = now.QuadPart;

            if (strayWrite.QuadPart <= strayNow.QuadPart &&
                strayNow.QuadPart - strayWrite.QuadPart >= ttl100ns) {

                std::wstring stray = root + L"\\" + data.cFileName;

                if (DeleteFileW(stray.c_str()) != FALSE) {
                    removed++;
                    removedBytes += data.nFileSizeLow;
                }
            }
            continue;
        }

        entry.Path = root + L"\\" + data.cFileName;
        entry.Bytes = 0;
        entry.LastWrite = data.ftLastWriteTime;
        entry.Active = false;

        {
            wchar_t *end = NULL;
            ULONGLONG id = wcstoull(data.cFileName, &end, 16);

            if (end != NULL && *end == L'\0' &&
                wcslen(data.cFileName) == 16) {
                for (size_t a = 0; a < active.size(); a++) {
                    if (active[a] == id) {
                        entry.Active = true;
                        break;
                    }
                }
            }
        }

        if (!EncJanitorTreeStats(entry.Path, entry.Bytes, entry.LastWrite)) {
            continue;
        }

        total += entry.Bytes;
        entries.push_back(entry);
    } while (FindNextFileW(find, &data));

    FindClose(find);

    GetSystemTimeAsFileTime((FILETIME *)&now);

    for (size_t i = 0; i < entries.size(); i++) {
        ULARGE_INTEGER writeTime;
        ULONGLONG age;

        writeTime.LowPart = entries[i].LastWrite.dwLowDateTime;
        writeTime.HighPart = entries[i].LastWrite.dwHighDateTime;

        if (writeTime.QuadPart > now.QuadPart) {
            continue;
        }

        age = now.QuadPart - writeTime.QuadPart;

        if (entries[i].Active) {
            continue;
        }

        if (age >= ttl100ns) {
            EncJanitorDeleteTree(entries[i].Path);
            removed++;
            removedBytes += entries[i].Bytes;
            total = (total >= entries[i].Bytes) ? total - entries[i].Bytes : 0;
            entries[i].Bytes = 0;
        }
    }

    if (total > quotaBytes) {
        std::sort(entries.begin(), entries.end(),
                  [](const EncJanitorEntry &a, const EncJanitorEntry &b) {
                      return CompareFileTime(&a.LastWrite, &b.LastWrite) < 0;
                  });

        for (size_t i = 0; i < entries.size() && total > quotaBytes; i++) {
            ULARGE_INTEGER writeTime;
            ULONGLONG age;

            if (entries[i].Bytes == 0 || entries[i].Active) {
                continue;
            }

            writeTime.LowPart = entries[i].LastWrite.dwLowDateTime;
            writeTime.HighPart = entries[i].LastWrite.dwHighDateTime;

            if (writeTime.QuadPart > now.QuadPart) {
                continue;
            }

            age = now.QuadPart - writeTime.QuadPart;

            if (age < minQuotaAge100ns) {
                continue;
            }

            EncJanitorDeleteTree(entries[i].Path);
            removed++;
            removedBytes += entries[i].Bytes;
            total = (total >= entries[i].Bytes) ? total - entries[i].Bytes : 0;
            entries[i].Bytes = 0;
        }
    }

    EncLog(L"sandbox janitor: scanned=%u active=%u removed=%u removedBytes=%llu remaining=%llu",
           (unsigned)entries.size(),
           (unsigned)active.size(),
           removed,
           (unsigned long long)removedBytes,
           (unsigned long long)total);

    return true;
}


namespace {

void
EncScratchSweepDirectory(
    _In_ const std::wstring &Path,
    _In_ ULONGLONG Now,
    _In_ ULONGLONG Ttl,
    _Inout_ unsigned &Scanned,
    _Inout_ unsigned &Removed,
    _Inout_ ULONGLONG &RemovedBytes
    )
{
    WIN32_FIND_DATAW data;
    HANDLE find;
    std::wstring pattern = Path + L"\\*";

    find = FindFirstFileW(pattern.c_str(), &data);
    if (find == INVALID_HANDLE_VALUE) {
        return;
    }

    do {
        std::wstring child;

        if (wcscmp(data.cFileName, L".") == 0 ||
            wcscmp(data.cFileName, L"..") == 0) {
            continue;
        }

        child = Path + L"\\" + data.cFileName;

        if ((data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            if ((data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                continue;
            }
            EncScratchSweepDirectory(child, Now, Ttl, Scanned, Removed,
                                     RemovedBytes);
            RemoveDirectoryW(child.c_str());
        } else {
            ULARGE_INTEGER writeTime;

            Scanned++;
            writeTime.LowPart = data.ftLastWriteTime.dwLowDateTime;
            writeTime.HighPart = data.ftLastWriteTime.dwHighDateTime;

            if (writeTime.QuadPart <= Now &&
                Now - writeTime.QuadPart >= Ttl) {

                if (DeleteFileW(child.c_str()) != FALSE) {
                    Removed++;
                    RemovedBytes += ((ULONGLONG)data.nFileSizeHigh << 32) |
                                    data.nFileSizeLow;
                }
            }
        }
    } while (FindNextFileW(find, &data));

    FindClose(find);
}

} // namespace


bool
EncScratchJanitorRun(
    _Out_ std::wstring &Error
    )
/*++

Routine Description:

    Removes stale trusted-save temp files under %ProgramData%\EncVault\scratch.
    EncScratchRedirectCreate sends every new in-box file of a trusted process
    there, and a save that is never committed (the application wrote the final
    name directly, or crashed) would otherwise leave that plaintext copy on
    disk forever. The TTL is short (30 min) because a save temp is only useful
    while the application is still performing the save; a file still open by
    the application fails DeleteFileW and stays for the next pass.

--*/
{
    static const ULONGLONG ttl100ns = 30ull * 60 * 10000000ull;

    std::wstring root = EncProgramDataPath(L"\\EncVault\\scratch");
    ULARGE_INTEGER now;
    unsigned scanned = 0;
    unsigned removed = 0;
    ULONGLONG removedBytes = 0;

    Error.clear();

    if (GetFileAttributesW(root.c_str()) == INVALID_FILE_ATTRIBUTES) {
        return true;
    }

    GetSystemTimeAsFileTime((FILETIME *)&now);

    EncScratchSweepDirectory(root, now.QuadPart, ttl100ns,
                             scanned, removed, removedBytes);

    EncLog(L"scratch janitor: scanned=%u removed=%u removedBytes=%llu",
           scanned, removed, (unsigned long long)removedBytes);

    return true;
}


bool
EncWorkViewsDisableCleanup(
    _Out_ std::wstring &Error
    )
/*++

Routine Description:

    The driver uses the work B-image layout whenever %ProgramData%\EncVault\work
    exists, regardless of the service flag. A root left by an earlier
    --work-views run therefore keeps the driver on the failing layout even when
    this service starts with --no-work-views. Remove it on startup when work
    views are disabled, so the legacy <box>\__@BFiles layout is used.

--*/
{
    std::wstring root = EncProgramDataPath(L"\\EncVault\\work");

    Error.clear();

    if (GetFileAttributesW(root.c_str()) == INVALID_FILE_ATTRIBUTES) {
        return true;
    }

    EncJanitorDeleteTree(root);

    if (GetFileAttributesW(root.c_str()) != INVALID_FILE_ATTRIBUTES) {
        Error = L"cannot remove " + root;
        return false;
    }

    return true;
}


bool
EncScratchPrepareRoot(
    _Out_ std::wstring &Error
    )
/*++

Routine Description:

    Creates (or repairs) %ProgramData%\EncVault\scratch, the out-of-box home
    for trusted save temp files. Without it EncScratchRedirectCreate falls back
    to the legacy in-box draft path, which is how WPP's writable temp mapping
    reached SectionDeny:not-adopted (VM 2026-12-01).

--*/
{
    std::wstring directory = EncProgramDataPath(L"\\EncVault\\scratch");

    Error.clear();
    return EncPrepareWritableDirectory(directory, Error);
}


bool
EncWorkPrepareViewsRoot(
    _Out_ std::wstring &Error
    )
/*++

Routine Description:

    Creates (or repairs) %ProgramData%\EncVault\work\views. This is the
    phase-1b B-image root; the driver uses it only when it exists. The ACL is
    the same writable ACL as the sandbox overlay because the redirected B open
    runs in the application's token.

--*/
{
    std::wstring parent = EncProgramDataPath(L"\\EncVault\\work");
    std::wstring directory = parent + L"\\views";

    Error.clear();

    if (!EncEnsureDirectory(parent)) {
        Error = L"cannot create " + parent;
        return false;
    }

    return EncPrepareWritableDirectory(directory, Error);
}
