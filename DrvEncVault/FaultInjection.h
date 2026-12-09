#ifndef _ENC_FAULT_INJECTION_H_
#define _ENC_FAULT_INJECTION_H_

// Debug-only, explicitly armed, one-shot diagnostic. Release builds are inert.
VOID EncFaultInitialize(_In_ PUNICODE_STRING RegistryPath);
BOOLEAN EncFaultEofAfterShadowTruncate(_In_ PENC_STREAM_CONTEXT Context,
                                      _In_ ULONG NewPlainSize);
BOOLEAN EncFaultEofAfterOriginalTailMirror(_In_ PENC_STREAM_CONTEXT Context,
                                          _In_ ULONG NewPlainSize);

#endif
