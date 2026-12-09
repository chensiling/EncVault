/*++

Module Name:

    Layout.h

Abstract:

 Plaintext <-> physical mapping for the v1 on-disk layout.

        偏移 0         4096         8208 8220 8236   12332            文件末尾
        [header 4K][block0 密文 4KB][nonce 12][tag 16][block1 密文 4KB]...

    One 4 KB block of ciphertext is followed by the 12-byte random GCM nonce
    it was encrypted under and its 16-byte GCM tag, and the next block follows
    immediately: stride 4124 bytes, overhead 0.98%.

    The nonce is stored per block (fresh random bytes on every write) rather
    than derived from the block index and a file nonce: a block that gets
    rewritten would otherwise reuse the (key, nonce) pair of its previous
    version, and under GCM a nonce seen twice leaks the two plaintexts' XOR
    and - given an old copy of the file - lets the authentication key be
    recovered. Deterministic derivation is only safe for write-once data,
 which a file is not.

    Why nonce and tag sit inline even though that makes the stride not a
    multiple of the sector size: non-cached I/O cannot address a block directly
    that way, but nothing in this driver needs it to. The data path reads and
    writes through its own buffered I/O and completes the application's IRP
 itself, so the physical offsets never have to satisfy the
    alignment rules that apply to an application's handle. In exchange the
    layout gets what actually matters here: rewriting or appending a block
    never moves another block's nonce or tag, and a file needs no minimum
    size.

    (The alternative - packing tags into per-group sectors to keep every offset
    4 KB aligned - is what a design that *forwards* rewritten, non-cached IRPs
 would need. That design was corrected away from.)

Environment:

    Kernel mode (file system minifilter)

--*/

#ifndef _ENC_LAYOUT_H_
#define _ENC_LAYOUT_H_

#include <fltKernel.h>
#include "EncFileHeader.h"

//
// One block's ciphertext, then the random nonce it was encrypted under, then
// its authentication tag.
//
#define ENC_BLOCK_STRIDE (ENC_DATA_BLOCK_SIZE + ENC_GCM_NONCE_SIZE + ENC_GCM_TAG_SIZE)

//
// B26c: a driver-written source file is sector-padded past its logical
// layout. A passthrough copy must be allowed to carry that padding; the same
// window is what the sweep's physical-size check accepts.
//
#define ENC_PHYSICAL_PAD_MAX 4095u

//
// Largest number of blocks a single data-path chunk buffers - a 64 MB read and
// a 4 KB read both come through the same code, and the big one must not turn
// into a 64 MB non-paged allocation.
//
#define ENC_MAX_CHUNK_BLOCKS 256u

//
// Block containing a given plaintext offset.
//
FORCEINLINE
ULONG
EncBlockIndexForOffset(
    _In_ ULONGLONG PlainOffset
    )
{
    return (ULONG)(PlainOffset / ENC_DATA_BLOCK_SIZE);
}

//
// Physical offset of a block's ciphertext, of the random nonce it was
// encrypted under, and of its tag - one contiguous record per block.
//
FORCEINLINE
ULONGLONG
EncBlockDataOffset(
    _In_ ULONG BlockIndex
    )
{
    return ENC_HEADER_SIZE + (ULONGLONG)BlockIndex * ENC_BLOCK_STRIDE;
}

FORCEINLINE
ULONGLONG
EncBlockNonceOffset(
    _In_ ULONG BlockIndex
    )
{
    return EncBlockDataOffset(BlockIndex) + ENC_DATA_BLOCK_SIZE;
}

FORCEINLINE
ULONGLONG
EncBlockTagOffset(
    _In_ ULONG BlockIndex
    )
{
    return EncBlockNonceOffset(BlockIndex) + ENC_GCM_NONCE_SIZE;
}

//
// Physical size a file of PlainSize bytes occupies. Used to validate a header
// against the actual file size (the truncation check the format requires) and,
// later, to translate SetInformation.
//
FORCEINLINE
ULONGLONG
EncPhysicalSizeForPlainSize(
    _In_ ULONGLONG PlainSize
    )
{
    ULONGLONG blocks = (PlainSize + ENC_DATA_BLOCK_SIZE - 1) / ENC_DATA_BLOCK_SIZE;

    return ENC_HEADER_SIZE + blocks * ENC_BLOCK_STRIDE;
}

//
// Number of blocks needed to cover a plaintext range.
//
FORCEINLINE
ULONG
EncBlocksForRange(
    _In_ ULONGLONG PlainOffset,
    _In_ ULONG PlainLength
    )
{
    ULONGLONG firstBlock = PlainOffset / ENC_DATA_BLOCK_SIZE;
    ULONGLONG lastBlock = (PlainOffset + PlainLength - 1) / ENC_DATA_BLOCK_SIZE;

    return (ULONG)(lastBlock - firstBlock + 1);
}

#endif // _ENC_LAYOUT_H_
