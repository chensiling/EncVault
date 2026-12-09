#pragma once

// Temporary flags are rejected by clean EDLP v1 readers. Only a matching
// kernel EA on this file object authorizes recovery of a marked header.
#include "../Shared/EncRecoveryFormat.h"

typedef struct _ENC_FILE_ACCESS {
    struct _ENC_FILE_ACCESS *Next;
    PFLT_INSTANCE Instance;
    ULONGLONG FileId;
    BOOLEAN Exclusive;
} ENC_FILE_ACCESS;

VOID EncRecoveryInitialize(VOID);
VOID EncRecoveryUninitialize(VOID);
VOID EncRecoveryDetach(_In_ PCFLT_RELATED_OBJECTS Objects, _In_ FLT_INSTANCE_TEARDOWN_FLAGS Flags);
NTSTATUS EncEnterFileAccess(_Out_ ENC_FILE_ACCESS *Access, PFLT_INSTANCE Instance,
                            ULONGLONG FileId, BOOLEAN Exclusive);
VOID EncLeaveFileAccess(_Inout_ ENC_FILE_ACCESS *Access);
BOOLEAN EncFileAccessActive(_In_ PFLT_INSTANCE Instance, _In_ ULONGLONG FileId);
NTSTATUS EncEnterContextAccess(_Out_ ENC_FILE_ACCESS *Access, PFLT_INSTANCE Instance,
                               PENC_STREAM_CONTEXT Context, BOOLEAN Exclusive);

NTSTATUS EncCommitShrinkTail(PFLT_INSTANCE Instance, PENC_STREAM_CONTEXT Context,
                             PFILE_OBJECT Shadow, ULONG NewSize,
                             const UCHAR *OldRecord, const UCHAR *NewRecord);
NTSTATUS EncRecoverMarkedHeader(PFLT_INSTANCE Instance, PCUNICODE_STRING Path,
                                PFILE_OBJECT FileObject, PENC_FILE_HEADER Header);
BOOLEAN EncTailNeedsRecovery(PFLT_INSTANCE Instance, ULONGLONG FileId, const ENC_FILE_HEADER *Header);
