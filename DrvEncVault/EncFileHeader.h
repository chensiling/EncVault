/*++

Module Name:

    EncFileHeader.h

Abstract:

 On-disk format of an encrypted file: a 4096-byte header at offset
    0, followed by 4096-byte encrypted blocks.

 Layout note: the original C listing sizes Reserved as [4096 - 68], but
    the named fields ahead of it already add up to 120 bytes (4+2+2+16+16+4+4+
    4+4+64), which would make the structure 4148 bytes. This header uses the
    correct remainder and pins the total with C_ASSERT, because a structure
    that does not match ENC_HEADER_SIZE silently mis-parses every file.

    Detection validates the structural fields (Magic/Version/HeaderSize/
    BlockSize/Algorithm/Flags); the stream context then carries PlainSize,
    FileNonce (kept for format compatibility - data nonces are stored per
    block now, see Layout.h) and the key material (KeyId, WrappedDek) that
    phase 4 will hand to the user-mode key service.

Environment:

    Kernel mode (file system minifilter)

--*/

#ifndef _ENC_FILE_HEADER_H_
#define _ENC_FILE_HEADER_H_

#include <fltKernel.h>

//
// Header identification.
//
#define ENC_HEADER_MAGIC    0x504C4445u   // 'EDLP'
#define ENC_HEADER_VERSION  1u            // v1 of the format; bump on layout change

//
// Fixed sizes. HeaderSize and BlockSize are 4096 so the header is exactly one
// leading unit and every block stays independently addressable at a fixed
// stride (Layout.h). The original rationale - sector alignment for a
// FILE_FLAG_NO_BUFFERING data path - went away in a later revision.
//
#define ENC_HEADER_SIZE      4096u
#define ENC_DATA_BLOCK_SIZE  4096u
#define ENC_GCM_TAG_SIZE     16u          // per-block authentication tag
#define ENC_GCM_NONCE_SIZE   12u          // 96-bit GCM nonce, stored per block
                                          // (random; Layout.h)
#define ENC_KEY_ID_SIZE      16u          // KEK identifier (GUID)
#define ENC_FILE_NONCE_SIZE  16u          // per-file nonce, random, from BCryptGenRandom
#define ENC_WRAPPED_DEK_SIZE 64u          // AES-KeyWrap output + integrity
#define ENC_DEK_SIZE         32u          // AES-256 data encryption key

//
// Algorithm identifiers, as stored in the header.
//
#define ENC_ALGORITHM_XTS  1u
#define ENC_ALGORITHM_GCM  2u             // selected algorithm

//
// Overlay EDLP marker. In-box files require Flags == 0; the sandbox overlay
// parser requires this bit and the in-box validators continue to reject it.
//
#define ENC_HEADER_FLAG_OVERLAY 0x00000001u

#pragma pack(push, 1)

typedef struct _ENC_FILE_HEADER {

    ULONG   Magic;                             // ENC_HEADER_MAGIC
    USHORT  Version;                           // ENC_HEADER_VERSION
    USHORT  HeaderSize;                        // ENC_HEADER_SIZE
    UCHAR   KeyId[ENC_KEY_ID_SIZE];            // which KEK wraps the DEK
    UCHAR   FileNonce[ENC_FILE_NONCE_SIZE];    // random per file (v1: no longer
                                               // the block-nonce base - each block
                                               // stores its own, see Layout.h)
    ULONG   BlockSize;                         // ENC_DATA_BLOCK_SIZE
    ULONG   PlainSize;                         // authoritative plaintext length
    ULONG   Algorithm;                         // ENC_ALGORITHM_*
    ULONG   Flags;                             // reserved, must be 0 in v1
    UCHAR   WrappedDek[ENC_WRAPPED_DEK_SIZE];  // DEK wrapped by the KEK
    UCHAR   Reserved[ENC_HEADER_SIZE - 120];   // pad the header to 4 KB

} ENC_FILE_HEADER, *PENC_FILE_HEADER;

#pragma pack(pop)

//
// The header must occupy exactly one leading 4 KB region - the data blocks
// start at ENC_HEADER_SIZE, and the whole read path is built on that.
//
C_ASSERT(sizeof(ENC_FILE_HEADER) == ENC_HEADER_SIZE);

#endif // _ENC_FILE_HEADER_H_
