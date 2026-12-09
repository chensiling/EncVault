#ifndef ENC_RECOVERY_FORMAT_H
#define ENC_RECOVERY_FORMAT_H

// Temporary EDLP v1 header states used by the shrink recovery journal.
// Clean files retain Flags=0 and the existing EDLP byte layout. Consumers
// must not decrypt, rewrap or force-convert a pending container as plaintext.
// Only the driver that owns the protected recovery record can settle it.
#define ENC_RECOVERY_FLAG_UNDO 0x554C4154u
#define ENC_RECOVERY_FLAG_REDO 0x524C4154u
#define ENC_RECOVERY_FLAGS_PENDING(flags) \
    ((flags) == ENC_RECOVERY_FLAG_UNDO || (flags) == ENC_RECOVERY_FLAG_REDO)

#endif
