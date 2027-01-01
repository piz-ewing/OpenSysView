#include <ntddk.h>

NTSTATUS OsvProbeReadCopy(
    _Out_writes_bytes_(Length) PVOID Destination,
    _In_reads_bytes_(Length) const VOID* Source,
    _In_ ULONG Length
    )
{
    if (Length == 0) {
        return STATUS_SUCCESS;
    }

    if (Destination == NULL || Source == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    __try {
        ProbeForRead((PVOID)Source, Length, sizeof(UCHAR));
        RtlCopyMemory(Destination, Source, Length);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return GetExceptionCode();
    }

    return STATUS_SUCCESS;
}

NTSTATUS OsvProbeWriteCopy(
    _Out_writes_bytes_(Length) PVOID Destination,
    _In_reads_bytes_(Length) const VOID* Source,
    _In_ ULONG Length
    )
{
    if (Length == 0) {
        return STATUS_SUCCESS;
    }

    if (Destination == NULL || Source == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    __try {
        ProbeForWrite(Destination, Length, sizeof(UCHAR));
        RtlCopyMemory(Destination, Source, Length);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return GetExceptionCode();
    }

    return STATUS_SUCCESS;
}

NTSTATUS OsvKernelReadCopy(
    _Out_writes_bytes_(Length) PVOID Destination,
    _In_reads_bytes_(Length) const VOID* Source,
    _In_ ULONG Length
    )
{
    if (Length == 0) {
        return STATUS_SUCCESS;
    }

    if (Destination == NULL || Source == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    __try {
        RtlCopyMemory(Destination, Source, Length);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return GetExceptionCode();
    }

    return STATUS_SUCCESS;
}

NTSTATUS OsvKernelWriteCopy(
    _Out_writes_bytes_(Length) PVOID Destination,
    _In_reads_bytes_(Length) const VOID* Source,
    _In_ ULONG Length
    )
{
    if (Length == 0) {
        return STATUS_SUCCESS;
    }

    if (Destination == NULL || Source == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    __try {
        RtlCopyMemory(Destination, Source, Length);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return GetExceptionCode();
    }

    return STATUS_SUCCESS;
}
