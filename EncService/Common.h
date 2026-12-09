/*++

Module Name:

    Common.h

Abstract:

    What every EncService translation unit starts with: the Win32 headers, the
    NT status codes (the service reports failures to the driver as NTSTATUS
    values, so it needs the real symbols, not HRESULTs), and the wire protocol
    it shares with the driver.

Environment:

    User mode.

--*/

#pragma once

//
// ntstatus.h and winnt.h both define the STATUS_* names unless winnt.h is
// told to keep its hands off them.
//
#define WIN32_NO_STATUS
#include <windows.h>
#undef WIN32_NO_STATUS
#include <ntstatus.h>

#include "../Shared/EncProtocol.h"
