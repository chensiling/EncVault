/*++

Module Name:

    Sweep.cpp

Abstract:

    The box sweep: scan the policy roots and let the driver convert in-box
    plaintext files in place (rename to a sibling and back).

Environment:

    User mode.

--*/

#include "ServicePrivate.h"

//
// B26b: full-block authentication is expensive to repeat every 30 s. Cache
// only valid files, keyed by path + size + last-write time; any change (or a
// cache miss) forces a fresh full scan. Invalid files are never cached, so a
// failed/foreign-key file is re-examined every sweep until it is repaired.
//
struct EncSweepAuthStamp {
    ULONGLONG Size;
    FILETIME WriteTime;
};

struct EncSweepAuthLess {
    bool operator()(const std::wstring &Left, const std::wstring &Right) const {
        return _wcsicmp(Left.c_str(), Right.c_str()) < 0;
    }
};

//
// Box sweep worker. The driver converts a plaintext file in place on rename
// (EncPostSetInformation); this worker scans the policy roots and renames each
// non-PE plaintext file to a unique sibling and back, which triggers that
// existing path without a new kernel control API. A later driver control API
// can replace the rename with a direct convert message.
//
CRITICAL_SECTION g_EncSweepLock;
bool g_EncSweepLockReady = false;
static std::vector<std::wstring> g_EncSweepPending;
static bool g_EncSweepPendingValid = false;
static volatile LONG g_EncSweepBusy = 0;
static volatile LONG g_EncSweepStop = 0;
static HANDLE g_EncSweepThread = NULL;
static std::map<std::wstring, EncSweepAuthStamp, EncSweepAuthLess>
    g_EncSweepAuthCache;

//
// A force conversion that failed or produced an invalid container must not be
// retried at the same size every 30 s: each retry used to append blocks and
// grow the file. Record the post-attempt size and skip until the file changes.
//
static std::map<std::wstring, ULONGLONG, EncSweepAuthLess>
    g_EncSweepForceFailedSize;

//
// B26: one forced/normal conversion through the driver's control connection.
// The sweep uses Force=true only after its own EDLP authentication failed.
//
static
bool
EncDriverConvertFile(
    _In_ const std::wstring &Path,
    _In_ bool Force,
    _Out_ std::wstring &Error
    )
{
    HANDLE port = EncCtlPortSelect();
    std::wstring full;
    std::wstring device;
    ENC_CONVERT_FILE_REQUEST request = {};
    UCHAR replyBuffer[64] = {};
    PENC_CONVERT_FILE_REPLY reply = (PENC_CONVERT_FILE_REPLY)replyBuffer;
    DWORD returned = 0;
    HRESULT hr;

    Error.clear();

    if (port == NULL) {
        Error = L"key service is not connected to the driver";
        return false;
    }

    if (!EncExportFullPath(Path, full) ||
        !EncExportDosToDevicePath(full, device)) {
        Error = L"cannot resolve the path";
        return false;
    }

    if (device.size() >= ENC_CONTROL_PATH_CHARS) {
        Error = L"path too long";
        return false;
    }

    request.Header.Type = ENC_MSG_CONVERT_FILE;
    request.Header.Size = sizeof(request);
    request.PathChars = (ULONG)device.size();
    request.Flags = Force ? ENC_CONVERT_FILE_FLAG_FORCE : 0;
    wmemcpy(request.Path, device.c_str(), device.size());
    request.Path[device.size()] = L'\0';

    hr = FilterSendMessage(port,
                           &request,
                           sizeof(request),
                           replyBuffer,
                           sizeof(replyBuffer),
                           &returned);

    if (FAILED(hr) || returned < sizeof(*reply)) {
        wchar_t buffer[128];
        swprintf_s(buffer,
                   L"driver control message failed (hr=0x%08X returned=%lu)",
                   (unsigned)hr,
                   (unsigned long)returned);
        Error = buffer;
        return false;
    }

    if (reply->Header.Status != 0) {
        wchar_t buffer[64];
        swprintf_s(buffer, L"driver status 0x%08X",
                   reply->Header.Status);
        Error = buffer;
        return false;
    }

    return true;
}

bool
EncSweepPrefix(
    _In_ const std::wstring &Text,
    _In_ const std::wstring &Prefix
    )
{
    return Text.size() >= Prefix.size() &&
           _wcsnicmp(Text.c_str(), Prefix.c_str(), Prefix.size()) == 0;
}

static
std::wstring
EncSweepLongPath(
    _In_ const std::wstring &Path
    )
{
    if (EncSweepPrefix(Path, L"\\\\?\\") || EncSweepPrefix(Path, L"\\\\")) {
        return Path;
    }

    return L"\\\\?\\" + Path;
}

static
std::wstring
EncSweepJoin(
    _In_ const std::wstring &Directory,
    _In_ const std::wstring &Name
    )
{
    if (!Directory.empty() && Directory[Directory.size() - 1] == L'\\') {
        return Directory + Name;
    }

    return Directory + L"\\" + Name;
}

static
bool
EncSweepDeviceRootToDos(
    _In_ const std::wstring &Root,
    _Out_ std::wstring &DosPath
    )
{
    std::wstring normalized = Root;

    //
    // The driver/policy representation is an NT device path. A Win32 scan can
    // use the same path through \\?\GLOBALROOT, but QueryDosDevice gives a
    // normal DOS path that FindFirstFileW and MoveFileExW handle everywhere
    // (including the test VM's C: install).
    //
    if (EncSweepPrefix(normalized, L"\\\\?\\GLOBALROOT")) {
        normalized = normalized.substr(wcslen(L"\\\\?\\GLOBALROOT"));
    }

    if (EncSweepPrefix(normalized, L"\\Device\\")) {
        for (wchar_t letter = L'A'; letter <= L'Z'; letter++) {
            wchar_t drive[3] = { letter, L':', 0 };
            wchar_t target[1024];

            if (QueryDosDeviceW(drive, target, ARRAYSIZE(target)) == 0) {
                continue;
            }

            std::wstring device = target;

            if (!EncSweepPrefix(normalized, device)) {
                continue;
            }

            if (normalized.size() > device.size() &&
                normalized[device.size()] != L'\\') {
                continue;
            }

            DosPath = std::wstring(drive) + normalized.substr(device.size());
            return true;
        }

        return false;
    }

    if (normalized.size() >= 2 && normalized[1] == L':') {
        DosPath = normalized;
        return true;
    }

    return false;
}

static
bool
EncSweepReadAt(
    _In_ HANDLE File,
    _In_ LONGLONG Offset,
    _Out_writes_bytes_(Length) PVOID Buffer,
    _In_ DWORD Length
    )
{
    LARGE_INTEGER position;
    DWORD read = 0;

    position.QuadPart = Offset;

    if (!SetFilePointerEx(File, position, NULL, FILE_BEGIN)) {
        return false;
    }

    return ReadFile(File, Buffer, Length, &read, NULL) != FALSE &&
           read == Length;
}

//
// B26b: cache helpers for the full-block authentication. The cache stores only
// files that passed; a hit requires the same size and last-write time.
//
static
bool
EncSweepAuthCacheHit(
    _In_ HANDLE File,
    _In_ const std::wstring &Path
    )
{
    BY_HANDLE_FILE_INFORMATION info;
    ULONGLONG size;

    if (!GetFileInformationByHandle(File, &info)) {
        return false;
    }

    auto it = g_EncSweepAuthCache.find(Path);

    if (it == g_EncSweepAuthCache.end()) {
        return false;
    }

    size = ((ULONGLONG)info.nFileSizeHigh << 32) | info.nFileSizeLow;

    return it->second.Size == size &&
           CompareFileTime(&it->second.WriteTime, &info.ftLastWriteTime) == 0;
}

static
void
EncSweepAuthCacheStore(
    _In_ HANDLE File,
    _In_ const std::wstring &Path
    )
{
    BY_HANDLE_FILE_INFORMATION info;

    if (!GetFileInformationByHandle(File, &info)) {
        return;
    }

    EncSweepAuthStamp &stamp = g_EncSweepAuthCache[Path];

    stamp.Size = ((ULONGLONG)info.nFileSizeHigh << 32) | info.nFileSizeLow;
    stamp.WriteTime = info.ftLastWriteTime;
}

static
void
EncSweepAuthCacheErase(
    _In_ const std::wstring &Path
    )
{
    g_EncSweepAuthCache.erase(Path);
}

//
// B26: authenticate an on-disk EDLP container before the sweep may count it
// as encrypted. Structural fields + WrappedDek unwrap + EVERY block's GCM tag
// (B26b). First/last was the first slice; a forged middle block now fails too.
// The caller uses the size/mtime cache for files that passed.
//
static
bool
EncSweepValidateEdlp(
    _In_ HANDLE File,
    _In_ const std::wstring &Path,
    _Out_ bool *Forceable,
    _Out_opt_ bool *StructurallyValid
    )
{
    UCHAR header[ENC_EXPORT_HEADER_SIZE] = {};
    UCHAR plain[ENC_EXPORT_BLOCK_SIZE] = {};
    UCHAR dek[ENC_PROTO_DEK_BYTES] = {};
    USHORT version = 0;
    USHORT headerSize = 0;
    ULONG blockSize = 0;
    ULONG plainSize = 0;
    ULONG algorithm = 0;
    ULONG flags = 0;
    ULONG magic = 0;
    LARGE_INTEGER physical = {};
    ULONGLONG blocks;
    ULONGLONG layout;
    bool valid = false;
    NTSTATUS unwrapStatus;

    *Forceable = true;

    if (StructurallyValid != NULL) {
        *StructurallyValid = false;
    }

    // Check the prefix even if the rest of a pending container is truncated.
    // Recovery belongs to the driver; conversion would destroy its evidence.
    {
        UCHAR prefix[ENC_EXPORT_FLAGS_OFFSET + sizeof(ULONG)] = {};
        if (EncSweepReadAt(File, 0, prefix, sizeof(prefix)) &&
            EncEdlpHeaderNeedsRecovery(prefix, sizeof(prefix))) {
            *Forceable = false;
            EncLog(L"sweep: EDLP recovery pending; conversion refused: %s", Path.c_str());
            return false;
        }
    }

    if (!EncSweepReadAt(File, 0, header, sizeof(header))) {
        EncLog(L"sweep: EDLP auth: cannot read header: %s", Path.c_str());
        return false;
    }

    memcpy(&magic, header, sizeof(magic));
    memcpy(&version, header + ENC_EXPORT_VERSION_OFFSET, sizeof(version));
    memcpy(&headerSize, header + ENC_EXPORT_HEADERSIZE_OFFSET, sizeof(headerSize));
    memcpy(&blockSize, header + ENC_EXPORT_BLOCKSIZE_OFFSET, sizeof(blockSize));
    memcpy(&plainSize, header + ENC_EXPORT_PLAINSIZE_OFFSET, sizeof(plainSize));
    memcpy(&algorithm, header + ENC_EXPORT_ALGORITHM_OFFSET, sizeof(algorithm));
    memcpy(&flags, header + ENC_EXPORT_FLAGS_OFFSET, sizeof(flags));

    if (magic != ENC_EXPORT_MAGIC ||
        version != 1 ||
        headerSize != ENC_EXPORT_HEADER_SIZE ||
        blockSize != ENC_EXPORT_BLOCK_SIZE ||
        algorithm != 2 ||
        flags != 0) {

        EncLog(L"sweep: EDLP auth: bad structure: %s "
               L"(magic=0x%08X version=%u header=%u block=%u algo=%u flags=0x%X)",
               Path.c_str(),
               magic,
               (unsigned)version,
               (unsigned)headerSize,
               blockSize,
               algorithm,
               flags);
        return false;
    }

    if (StructurallyValid != NULL) {
        *StructurallyValid = true;
    }

    if (!GetFileSizeEx(File, &physical)) {
        EncLog(L"sweep: EDLP auth: cannot query size: %s", Path.c_str());
        return false;
    }

    unwrapStatus = EncUnwrapDek(g_EncKeys,
                                header + ENC_EXPORT_KEYID_OFFSET,
                                header + ENC_EXPORT_WRAPPED_OFFSET,
                                dek);

    if (unwrapStatus != STATUS_SUCCESS) {

        //
        // An unknown KeyId means the file belongs to a key this service does
        // not hold (another tenant/machine). Converting it would turn the
        // foreign ciphertext into local plaintext and destroy the ability to
        // recover it with the right key, so it is degraded, not forced.
        //
        *Forceable = (unwrapStatus != STATUS_INVALID_PARAMETER);

        EncLog(L"sweep: EDLP auth: WrappedDek unwrap failed 0x%08X: %s",
               (unsigned)unwrapStatus,
               Path.c_str());
        goto Done;
    }

    if (plainSize == 0) {
        //
        // An empty container is exactly the header. Extra bytes mean either a
        // forged tail or physical damage, so it is not trusted.
        //
        valid = physical.QuadPart == ENC_EXPORT_HEADER_SIZE;
        if (!valid) {
            EncLog(L"sweep: EDLP auth: empty container has %lld bytes, "
                   L"expected %u: %s",
                   physical.QuadPart,
                   ENC_EXPORT_HEADER_SIZE,
                   Path.c_str());
        }
        goto Done;
    }

    blocks = ((ULONGLONG)plainSize + ENC_EXPORT_BLOCK_SIZE - 1) /
             ENC_EXPORT_BLOCK_SIZE;
    layout = ENC_EXPORT_HEADER_SIZE + blocks * ENC_EXPORT_STRIDE;

    //
    // Driver writes are sector-padded, so allow up to one sector of tail
    // padding; more than that is a plaintext/payload tail.
    //
    if ((ULONGLONG)physical.QuadPart < layout ||
        (ULONGLONG)physical.QuadPart >= layout + 4096) {

        EncLog(L"sweep: EDLP auth: size %lld outside layout [%llu,%llu): %s",
               physical.QuadPart,
               layout,
               layout + 4096,
               Path.c_str());
        goto Done;
    }

    {
        //
        // B26b: verify every block, in batches of 32 records, so a forged
        // middle block cannot hide between a genuine first and last block.
        //
        const ULONG batchBlocks = 32;
        ULONGLONG index = 0;
        std::vector<unsigned char> batch;

        batch.resize((size_t)batchBlocks * ENC_EXPORT_STRIDE);

        while (index < blocks) {

            ULONGLONG remaining = blocks - index;
            ULONG count = (ULONG)(remaining < batchBlocks
                                  ? remaining
                                  : batchBlocks);
            ULONG bytes = count * ENC_EXPORT_STRIDE;

            if (!EncSweepReadAt(
                    File,
                    (LONGLONG)(ENC_EXPORT_HEADER_SIZE +
                               index * ENC_EXPORT_STRIDE),
                    batch.data(),
                    bytes)) {

                EncLog(L"sweep: EDLP auth: cannot read block %llu: %s",
                       index,
                       Path.c_str());
                goto Done;
            }

            for (ULONG i = 0; i < count; i++) {

                unsigned char *recordPtr =
                    batch.data() + (size_t)i * ENC_EXPORT_STRIDE;

                if (!EncDecryptDataBlock(
                        dek,
                        recordPtr + ENC_EXPORT_BLOCK_SIZE,
                        recordPtr,
                        recordPtr + ENC_EXPORT_BLOCK_SIZE +
                            ENC_EXPORT_NONCE_SIZE,
                        plain,
                        ENC_EXPORT_BLOCK_SIZE)) {

                    EncLog(L"sweep: EDLP auth: block %llu GCM tag failed: %s",
                           index + i,
                           Path.c_str());
                    goto Done;
                }
            }

            index += count;
        }
    }

    valid = true;

Done:
    SecureZeroMemory(dek, sizeof(dek));
    SecureZeroMemory(plain, sizeof(plain));
    return valid;
}

static
bool
EncSweepIsPe(
    _In_ HANDLE File
    )
{
    unsigned char dos[64];
    unsigned char signature[4];
    LARGE_INTEGER size;
    LONG peOffset;
    LONGLONG signatureOffset;

    if (!EncSweepReadAt(File, 0, dos, sizeof(dos)) ||
        dos[0] != 'M' || dos[1] != 'Z') {
        return false;
    }

    if (!GetFileSizeEx(File, &size)) {
        return false;
    }

    CopyMemory(&peOffset, dos + 0x3C, sizeof(peOffset));

    if (peOffset < (LONG)sizeof(dos)) {
        return false;
    }

    signatureOffset = (LONGLONG)peOffset;

    if (signatureOffset + 4 > size.QuadPart) {
        return false;
    }

    if (!EncSweepReadAt(File, signatureOffset, signature, sizeof(signature))) {
        return false;
    }

    return signature[0] == 'P' && signature[1] == 'E' &&
           signature[2] == 0 && signature[3] == 0;
}

static
bool
EncSweepMoveRetry(
    _In_ const std::wstring &From,
    _In_ const std::wstring &To
    )
{
    for (int attempt = 0; attempt < 20; attempt++) {

        if (MoveFileExW(From.c_str(),
                        To.c_str(),
                        MOVEFILE_WRITE_THROUGH)) {
            return true;
        }

        DWORD error = GetLastError();

        if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) {
            return false;
        }

        Sleep(50);
    }

    return false;
}

static
bool
EncSweepMakeTempPath(
    _In_ const std::wstring &Path,
    _Out_ std::wstring &TempPath
    )
{
    size_t slash = Path.find_last_of(L'\\');
    std::wstring directory = (slash == std::wstring::npos)
                                 ? std::wstring()
                                 : Path.substr(0, slash);
    std::wstring name = (slash == std::wstring::npos)
                            ? Path
                            : Path.substr(slash + 1);

    for (int attempt = 0; attempt < 100; attempt++) {

        wchar_t suffix[96];

        swprintf_s(suffix,
                   L".encsweep-%lu-%llu-%d.tmp",
                   GetCurrentProcessId(),
                   (unsigned long long)GetTickCount64(),
                   attempt);

        std::wstring candidate = EncSweepJoin(directory, name + suffix);

        if (GetFileAttributesW(EncSweepLongPath(candidate).c_str()) ==
            INVALID_FILE_ATTRIBUTES) {
            TempPath = candidate;
            return true;
        }
    }

    return false;
}

static
bool
EncSweepPhysicalSize(
    _In_ const std::wstring &Path,
    _Out_ ULONGLONG &Physical
    )
{
    DWORD high = 0;
    DWORD low;

    SetLastError(ERROR_SUCCESS);
    low = GetCompressedFileSizeW(EncSweepLongPath(Path).c_str(), &high);

    if (low == INVALID_FILE_SIZE && GetLastError() != ERROR_SUCCESS) {
        return false;
    }

    Physical = ((ULONGLONG)high << 32) | low;
    return true;
}

static
bool
EncSweepConvertFile(
    _In_ const std::wstring &Path,
    _Out_ EncSweepStats &Stats
    )
{
    HANDLE file;
    LARGE_INTEGER logical;
    ULONGLONG physical = 0;
    bool pe;

    file = CreateFileW(EncSweepLongPath(Path).c_str(),
                       GENERIC_READ,
                       FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                       NULL,
                       OPEN_EXISTING,
                       FILE_FLAG_SEQUENTIAL_SCAN,
                       NULL);

    if (file == INVALID_HANDLE_VALUE) {
        EncLog(L"sweep: cannot open %s (error %lu)",
               Path.c_str(), GetLastError());
        EncBoxFail(Path, L"cannot open file");
        return false;
    }

    //
    // This read-only open of an encrypted in-box file is served as the raw A
    // image by the driver's management-image rule (the service is trusted for
    // plaintext reads but must not create a B image per scanned file). The raw
    // EDLP magic is therefore visible here; a plaintext file does not carry it.
    // Skipping encrypted files at this point avoids opening them through a
    // trusted B view, which would create a shadow copy of every box file.
    //
    // B26: the magic alone is not trusted. Authenticate the header, unwrap the
    // DEK and check block 0 + the last block. A forged container is forced
    // through the conversion path instead of being counted as encrypted.
    //
    {
        UCHAR magic[4] = { 0, 0, 0, 0 };
        bool isEdlp = EncSweepReadAt(file, 0, magic, sizeof(magic)) &&
                      magic[0] == 'E' && magic[1] == 'D' &&
                      magic[2] == 'L' && magic[3] == 'P';

        if (isEdlp) {

            bool forceable = true;
            bool structurallyValid = false;

            // A cached size/mtime verdict never overrides a pending commit.
            UCHAR prefix[ENC_EXPORT_FLAGS_OFFSET + sizeof(ULONG)] = {};
            if (EncSweepReadAt(file, 0, prefix, sizeof(prefix)) &&
                EncEdlpHeaderNeedsRecovery(prefix, sizeof(prefix))) {
                EncSweepAuthCacheErase(Path);
                CloseHandle(file);
                EncLog(L"sweep: recovery required; preserving EDLP file: %s", Path.c_str());
                EncBoxFail(Path, L"EDLP save recovery is pending; conversion refused");
                return false;
            }

            if (EncSweepAuthCacheHit(file, Path)) {
                CloseHandle(file);
                Stats.AlreadyEncrypted++;
                return true;
            }

            if (EncSweepValidateEdlp(file, Path, &forceable, &structurallyValid)) {
                EncSweepAuthCacheStore(file, Path);
                CloseHandle(file);
                Stats.AlreadyEncrypted++;
                return true;
            }

            EncSweepAuthCacheErase(Path);

            if (structurallyValid) {
                //
                // Do not force-convert a structurally complete EDLP file.
                // A false authentication failure (for example a lost
                // management raw view) must never turn a genuine container
                // into plaintext and re-encrypt it; leave it degraded and
                // require an operator decision instead.
                //
                EncLog(L"sweep: refusing to force-convert a structurally "
                       L"valid EDLP container: %s", Path.c_str());
                CloseHandle(file);
                file = INVALID_HANDLE_VALUE;
                EncBoxFail(Path, L"refusing to re-encrypt a structurally valid EDLP container");
                return false;
            }

            if (!forceable) {
                EncLog(L"sweep: EDLP file uses a key this service does not "
                       L"hold; leaving it for the right key: %s",
                       Path.c_str());
                CloseHandle(file);
                EncBoxFail(Path, L"EDLP file uses a key this service does not hold");
                return false;
            }

            {
                LARGE_INTEGER viewSize = {};

                //
                // A physical EDLP file is at least one 4 KB header. A smaller
                // size here means the management raw view was lost and the
                // driver translated the size to PlainSize (7, 10, ...); force
                // conversion would then treat the whole ciphertext as
                // plaintext and grow the file on every sweep.
                //
                if (GetFileSizeEx(file, &viewSize) &&
                    viewSize.QuadPart < ENC_EXPORT_HEADER_SIZE) {

                    EncLog(L"sweep: refusing to force-convert a valid EDLP "
                           L"container (view size %lld < header; management "
                           L"raw view unavailable): %s",
                           viewSize.QuadPart,
                           Path.c_str());
                    CloseHandle(file);
                    file = INVALID_HANDLE_VALUE;
                    EncBoxFail(Path, L"refusing to re-encrypt an EDLP container");
                    return false;
                }
            }

            {
                LARGE_INTEGER failedSize = {};

                if (GetFileSizeEx(file, &failedSize)) {
                    auto failed = g_EncSweepForceFailedSize.find(Path);

                    if (failed != g_EncSweepForceFailedSize.end() &&
                        failed->second == (ULONGLONG)failedSize.QuadPart) {

                        EncLog(L"sweep: force conversion already failed at "
                               L"this size; refusing to grow it again: %s",
                               Path.c_str());
                        CloseHandle(file);
                        file = INVALID_HANDLE_VALUE;
                        EncBoxFail(Path, L"forced conversion previously failed");
                        return false;
                    }
                }
            }

            EncLog(L"sweep: EDLP authentication failed; forcing conversion: %s",
                   Path.c_str());

            CloseHandle(file);
            file = INVALID_HANDLE_VALUE;

            //
            // Do not force-convert a file that a writer currently holds. The
            // guard's share mode (read only) makes an existing FILE_WRITE_DATA
            // handle a sharing violation; the next 30 s sweep retries. This is
            // the B26 "no live-file repair" boundary.
            //
            HANDLE guard = CreateFileW(EncSweepLongPath(Path).c_str(),
                                       GENERIC_READ,
                                       FILE_SHARE_READ,
                                       NULL,
                                       OPEN_EXISTING,
                                       FILE_FLAG_SEQUENTIAL_SCAN,
                                       NULL);

            if (guard == INVALID_HANDLE_VALUE) {
                DWORD guardError = GetLastError();

                if (guardError == ERROR_SHARING_VIOLATION ||
                    guardError == ERROR_LOCK_VIOLATION) {
                    EncLog(L"sweep: invalid EDLP has an open writer; deferring: %s",
                           Path.c_str());
                    return true;
                }

                EncLog(L"sweep: cannot take the repair guard for %s (error %lu)",
                       Path.c_str(),
                       guardError);
                EncBoxFail(Path, L"cannot take the repair guard");
                return false;
            }

            std::wstring error;
            bool converted = EncDriverConvertFile(Path, true, error);

            CloseHandle(guard);

            if (!converted) {
                EncLog(L"sweep: forced conversion failed for %s: %s",
                       Path.c_str(),
                       error.c_str());

                HANDLE failedHandle = CreateFileW(EncSweepLongPath(Path).c_str(),
                                                  GENERIC_READ,
                                                  FILE_SHARE_READ | FILE_SHARE_WRITE |
                                                      FILE_SHARE_DELETE,
                                                  NULL,
                                                  OPEN_EXISTING,
                                                  FILE_FLAG_SEQUENTIAL_SCAN,
                                                  NULL);

                if (failedHandle != INVALID_HANDLE_VALUE) {
                    LARGE_INTEGER failedSize = {};
                    if (GetFileSizeEx(failedHandle, &failedSize)) {
                        g_EncSweepForceFailedSize[Path] =
                            (ULONGLONG)failedSize.QuadPart;
                    }
                    CloseHandle(failedHandle);
                }

                std::wstring failure = L"forced conversion failed: " + error;
                EncBoxFail(Path, failure.c_str());
                return false;
            }

            HANDLE recheck = CreateFileW(EncSweepLongPath(Path).c_str(),
                                         GENERIC_READ,
                                         FILE_SHARE_READ | FILE_SHARE_WRITE |
                                             FILE_SHARE_DELETE,
                                         NULL,
                                         OPEN_EXISTING,
                                         FILE_FLAG_SEQUENTIAL_SCAN,
                                         NULL);

            if (recheck == INVALID_HANDLE_VALUE) {
                EncLog(L"sweep: cannot reopen repaired file %s (error %lu)",
                       Path.c_str(),
                       GetLastError());
                EncBoxFail(Path, L"cannot reopen the repaired file");
                return false;
            }

            bool recheckValid = false;
            bool repaired = EncSweepValidateEdlp(recheck, Path, &forceable, &recheckValid);

            if (repaired) {
                EncSweepAuthCacheStore(recheck, Path);
            }

            CloseHandle(recheck);

            if (!repaired) {
                EncLog(L"sweep: forced conversion produced an invalid EDLP "
                       L"file: %s",
                       Path.c_str());

                {
                    LARGE_INTEGER failedSize = {};
                    if (GetFileSizeEx(recheck, &failedSize)) {
                        g_EncSweepForceFailedSize[Path] =
                            (ULONGLONG)failedSize.QuadPart;
                    }
                }

                EncBoxFail(Path, L"forced conversion did not produce a valid EDLP file");
                return false;
            }

            g_EncSweepForceFailedSize.erase(Path);
            Stats.Converted++;
            return true;
        }
    }

    if (!GetFileSizeEx(file, &logical)) {
        EncLog(L"sweep: cannot query size %s (error %lu)",
               Path.c_str(), GetLastError());
        CloseHandle(file);
        EncBoxFail(Path, L"cannot query file size");
        return false;
    }

    //
    // Secondary guard for a file whose magic could not be read (for example
    // zero-length or a race). A file that is genuinely EDLP still carries the
    // 4096-byte header plus per-block overhead, so its physical size is at
    // least PlainSize + 4096 when the open happens to be trusted. With the
    // untrusted raw view logical == physical, so this branch is normally not
    // taken - it is kept as a fail-safe for a future trusted sweep path.
    //
    if (EncSweepPhysicalSize(Path, physical) &&
        logical.QuadPart >= 0 &&
        physical >= (ULONGLONG)logical.QuadPart + ENC_SWEEP_EDLP_OVERHEAD) {
        CloseHandle(file);
        Stats.AlreadyEncrypted++;
        return true;
    }

    pe = EncSweepIsPe(file);
    CloseHandle(file);

    if (pe) {
        Stats.PeSkipped++;
        return true;
    }

    //
    // The driver's rename post-op converts a plaintext in-box file in place
    // (EncConvertFileInPlace). The temporary name is a sibling, so the file
    // never leaves the box and no second-volume copy is involved.
    //
    std::wstring temp;

    if (!EncSweepMakeTempPath(Path, temp)) {
        EncLog(L"sweep: cannot create a temporary name for %s", Path.c_str());
        EncBoxFail(Path, L"cannot create a temporary name");
        return false;
    }

    if (!EncSweepMoveRetry(Path, temp)) {
        EncLog(L"sweep: rename-to-temp failed for %s (error %lu)",
               Path.c_str(), GetLastError());
        EncBoxFail(Path, L"rename to temporary name failed");
        return false;
    }

    if (!EncSweepMoveRetry(temp, Path)) {
        EncLog(L"sweep: rename-back failed for %s; encrypted copy is at %s",
               Path.c_str(), temp.c_str());
        EncBoxFail(Path, L"rename back failed");
        return false;
    }

    if (!EncSweepPhysicalSize(Path, physical) ||
        physical < (ULONGLONG)logical.QuadPart + ENC_SWEEP_EDLP_OVERHEAD) {
        EncLog(L"sweep: still plaintext after rename: %s", Path.c_str());
        EncBoxFail(Path, L"file is still plaintext after rename");
        return false;
    }

    Stats.Converted++;
    return true;
}

static
void
EncSweepDirectory(
    _In_ const std::wstring &Directory,
    _Inout_ EncSweepStats &Stats,
    _In_ ULONG Depth
    )
{
    if (Depth > 64) {
        EncLog(L"sweep: directory depth limit reached at %s", Directory.c_str());
        EncBoxFail(Directory, L"directory depth limit reached");
        return;
    }

    std::wstring pattern = EncSweepLongPath(Directory);

    if (pattern.empty() || pattern[pattern.size() - 1] != L'\\') {
        pattern += L'\\';
    }

    pattern += L'*';

    WIN32_FIND_DATAW data;
    HANDLE find = FindFirstFileExW(pattern.c_str(),
                                   FindExInfoBasic,
                                   &data,
                                   FindExSearchNameMatch,
                                   NULL,
                                   FIND_FIRST_EX_LARGE_FETCH);

    if (find == INVALID_HANDLE_VALUE) {
        EncLog(L"sweep: cannot enumerate %s (error %lu)",
               Directory.c_str(), GetLastError());
        EncBoxFail(Directory, L"cannot enumerate directory");
        return;
    }

    do {
        if (wcscmp(data.cFileName, L".") == 0 ||
            wcscmp(data.cFileName, L"..") == 0) {
            continue;
        }

        if (_wcsicmp(data.cFileName, L"__@BFiles") == 0) {
            continue;
        }

        if ((data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            continue;
        }

        std::wstring child = EncSweepJoin(Directory, data.cFileName);

        if ((data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            EncSweepDirectory(child, Stats, Depth + 1);
        } else {
            EncBoxSetCurrent(child);
            Stats.Scanned++;
            EncSweepConvertFile(child, Stats);
            EncBoxProgress();
        }
    } while (FindNextFileW(find, &data));

    FindClose(find);
}

static
void
EncSweepCountDirectory(
    _In_ const std::wstring &Directory,
    _Inout_ ULONGLONG &Total,
    _In_ ULONG Depth
    )
{
    if (Depth > 64) {
        return;
    }

    std::wstring pattern = EncSweepLongPath(Directory);

    if (pattern.empty() || pattern[pattern.size() - 1] != L'\\') {
        pattern += L'\\';
    }
    pattern += L'*';

    WIN32_FIND_DATAW data;
    HANDLE find = FindFirstFileExW(pattern.c_str(),
                                   FindExInfoBasic,
                                   &data,
                                   FindExSearchNameMatch,
                                   NULL,
                                   FIND_FIRST_EX_LARGE_FETCH);

    if (find == INVALID_HANDLE_VALUE) {
        return;
    }

    do {
        if (wcscmp(data.cFileName, L".") == 0 ||
            wcscmp(data.cFileName, L"..") == 0) {
            continue;
        }
        if (_wcsicmp(data.cFileName, L"__@BFiles") == 0) {
            continue;
        }
        if ((data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            continue;
        }

        std::wstring child = EncSweepJoin(Directory, data.cFileName);

        if ((data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            EncSweepCountDirectory(child, Total, Depth + 1);
        } else {
            Total++;
        }
    } while (FindNextFileW(find, &data));

    FindClose(find);
}

static
void
EncSweepRunRoots(
    _In_ const std::vector<std::wstring> &Roots
    )
{
    if (Roots.empty()) {
        EncBoxClosed();
        return;
    }

    bool initial = !g_EncBoxHadActive;

    EncBoxBegin((int)Roots.size(), initial);

    ULONGLONG total = 0;

    for (size_t i = 0; i < Roots.size(); i++) {
        std::wstring dos;

        if (EncSweepDeviceRootToDos(Roots[i], dos)) {
            EncSweepCountDirectory(dos, total, 0);
        }
    }

    EncBoxSetTotal(total);

    for (size_t i = 0; i < Roots.size(); i++) {

        std::wstring dos;

        if (!EncSweepDeviceRootToDos(Roots[i], dos)) {
            EncLog(L"sweep: cannot map device root to a DOS path: %s",
                   Roots[i].c_str());
            EncBoxFail(Roots[i], L"cannot map device root to a DOS path");
            continue;
        }

        EncLog(L"sweep: start root=%s", dos.c_str());

        EncSweepDirectory(dos, g_EncBoxStats, 0);
    }

    EncLog(L"sweep: complete scanned=%llu encrypted=%llu pe=%llu "
           L"converted=%llu failed=%llu",
           g_EncBoxStats.Scanned,
           g_EncBoxStats.AlreadyEncrypted,
           g_EncBoxStats.PeSkipped,
           g_EncBoxStats.Converted,
           g_EncBoxStats.Failed);

    EncBoxFinish();
}

static
DWORD
WINAPI
EncSweepThreadProc(
    _In_ LPVOID
    )
{
    std::vector<std::wstring> lastRoots;

    for (;;) {

        std::vector<std::wstring> roots;
        bool hasPending = false;

        EnterCriticalSection(&g_EncSweepLock);

        if (g_EncSweepPendingValid) {
            roots.swap(g_EncSweepPending);
            g_EncSweepPendingValid = false;
            hasPending = true;
        }

        LeaveCriticalSection(&g_EncSweepLock);

        if (hasPending && roots.empty()) {
            // The policy is off: no root to patrol.
            lastRoots.clear();
            break;
        }

        if (hasPending) {
            lastRoots = roots;
            EncSweepRunRoots(roots);
        } else if (!lastRoots.empty()) {
            bool wake = false;

            for (int tick = 0; tick < ENC_SWEEP_INTERVAL_MS / 100; tick++) {

                if (InterlockedCompareExchange(&g_EncSweepStop, 0, 0) != 0) {
                    wake = true;
                    break;
                }

                EnterCriticalSection(&g_EncSweepLock);
                bool pending = g_EncSweepPendingValid;
                LeaveCriticalSection(&g_EncSweepLock);

                if (pending) {
                    wake = true;
                    break;
                }

                Sleep(100);
            }

            if (InterlockedCompareExchange(&g_EncSweepStop, 0, 0) != 0) {
                break;
            }

            if (!wake) {
                EnterCriticalSection(&g_EncSweepLock);
                if (!g_EncSweepPendingValid) {
                    g_EncSweepPending = lastRoots;
                    g_EncSweepPendingValid = true;
                }
                LeaveCriticalSection(&g_EncSweepLock);
            }

            continue;
        } else {
            break;
        }

        if (InterlockedCompareExchange(&g_EncSweepStop, 0, 0) != 0) {
            break;
        }
    }

    EnterCriticalSection(&g_EncSweepLock);
    g_EncSweepBusy = 0;
    LeaveCriticalSection(&g_EncSweepLock);

    return 0;
}

void
EncSweepSchedule(
    _In_ const std::vector<std::wstring> &Roots
    )
{
    if (!g_EncSweepLockReady ||
        InterlockedCompareExchange(&g_EncSweepStop, 0, 0) != 0) {
        return;
    }

    bool start = false;

    EnterCriticalSection(&g_EncSweepLock);

    g_EncSweepPending = Roots;
    g_EncSweepPendingValid = true;

    if (g_EncSweepBusy == 0) {
        g_EncSweepBusy = 1;
        start = true;
    }

    LeaveCriticalSection(&g_EncSweepLock);

    if (start) {
        HANDLE thread = CreateThread(NULL, 0, EncSweepThreadProc, NULL, 0, NULL);

        if (thread == NULL) {
            EnterCriticalSection(&g_EncSweepLock);
            g_EncSweepBusy = 0;
            LeaveCriticalSection(&g_EncSweepLock);
            EncLog(L"sweep: cannot start the worker (error %lu)", GetLastError());
            return;
        }

        EnterCriticalSection(&g_EncSweepLock);
        if (g_EncSweepThread != NULL) {
            CloseHandle(g_EncSweepThread);
        }
        g_EncSweepThread = thread;
        LeaveCriticalSection(&g_EncSweepLock);
    }
}

void
EncSweepStop(
    VOID
    )
{
    InterlockedExchange(&g_EncSweepStop, 1);

    HANDLE thread = NULL;

    if (g_EncSweepLockReady) {
        EnterCriticalSection(&g_EncSweepLock);
        thread = g_EncSweepThread;
        g_EncSweepThread = NULL;
        LeaveCriticalSection(&g_EncSweepLock);
    }

    if (thread != NULL) {
        WaitForSingleObject(thread, 15000);
        CloseHandle(thread);
    }
}
