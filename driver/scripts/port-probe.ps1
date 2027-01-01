param(
    [string]$PortName = '\OpenSysViewPort',
    [switch]$EnableFileMonitoring,
    [switch]$Phase1,
    [switch]$Offsets,
    [switch]$ClearOffsets,
    [switch]$ClearUnloaded,
    [switch]$Fuzz,
    [int]$ProcessId = 0,
    [int]$OutputBufferSize = 65536
)

$ErrorActionPreference = 'Stop'

if (-not ('OsvFltPort' -as [type])) {
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

public static class OsvFltPort
{
    [DllImport("fltlib.dll", CharSet = CharSet.Unicode)]
    private static extern int FilterConnectCommunicationPort(
        string lpPortName,
        uint dwOptions,
        IntPtr lpContext,
        ushort wSizeOfContext,
        IntPtr lpSecurityAttributes,
        out IntPtr hPort);

    [DllImport("fltlib.dll")]
    private static extern int FilterSendMessage(
        IntPtr hPort,
        IntPtr lpInBuffer,
        uint dwInBufferSize,
        IntPtr lpOutBuffer,
        uint dwOutBufferSize,
        out uint lpBytesReturned);

    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr hObject);

    public static int Connect(string name, out IntPtr port)
    {
        return FilterConnectCommunicationPort(name, 0, IntPtr.Zero, 0, IntPtr.Zero, out port);
    }

    public static int Send(IntPtr port, byte[] input, byte[] output, out uint written)
    {
        written = 0;
        IntPtr inPtr = Marshal.AllocHGlobal(input.Length);
        IntPtr outPtr = Marshal.AllocHGlobal(output.Length);
        try
        {
            Marshal.Copy(input, 0, inPtr, input.Length);
            int hr = FilterSendMessage(port, inPtr, (uint)input.Length, outPtr, (uint)output.Length, out written);
            if (hr >= 0 && written > 0)
            {
                int count = Math.Min((int)written, output.Length);
                Marshal.Copy(outPtr, output, 0, count);
            }
            return hr;
        }
        finally
        {
            Marshal.FreeHGlobal(inPtr);
            Marshal.FreeHGlobal(outPtr);
        }
    }

    public static void Close(IntPtr port)
    {
        if (port != IntPtr.Zero)
        {
            CloseHandle(port);
        }
    }
}
'@
}

$Magic = [uint32]0x4F535650
$ProtoVersion = [uint32]1
$HeaderSize = 40
$script:RequestId = [uint64]1

function New-U32([uint32]$Value) {
    return [BitConverter]::GetBytes($Value)
}

function New-U64([uint64]$Value) {
    return [BitConverter]::GetBytes($Value)
}

function New-Request([uint32]$Opcode, [byte[]]$Payload) {
    $ms = New-Object System.IO.MemoryStream
    $bw = New-Object System.IO.BinaryWriter($ms)
    $bw.Write([uint32]$Magic)
    $bw.Write([uint32]$ProtoVersion)
    $bw.Write([uint32]$Opcode)
    $bw.Write([uint32]0)
    $bw.Write([uint64]$script:RequestId)
    $bw.Write([uint32]$Payload.Length)
    $bw.Write([uint32]0)
    $bw.Write([uint64]0)
    if ($Payload.Length -gt 0) {
        $bw.Write($Payload)
    }
    $bw.Flush()
    $script:RequestId++
    return $ms.ToArray()
}

function Send-Request([IntPtr]$Port, [uint32]$Opcode, [byte[]]$Payload, [string]$Name) {
    $expectedRequestId = [uint64]$script:RequestId
    $request = New-Request -Opcode $Opcode -Payload $Payload
    $output = New-Object byte[] $OutputBufferSize
    [uint32]$written = 0
    $hr = [OsvFltPort]::Send($Port, $request, $output, [ref]$written)
    Write-Host ("[{0}] HRESULT=0x{1:X8} written={2}" -f $Name, $hr, $written)
    if ($hr -lt 0) {
        Write-Host ("[{0}] FilterSendMessage failed" -f $Name)
        return $null
    }
    if ($written -lt $HeaderSize) {
        Write-Host ("[{0}] response shorter than header" -f $Name)
        return $null
    }
    if ($written -gt $OutputBufferSize) {
        Write-Host ("[{0}] response length {1} exceeds output buffer {2}" -f $Name, $written, $OutputBufferSize)
        return $null
    }
    $magic = [BitConverter]::ToUInt32($output, 0)
    $version = [BitConverter]::ToUInt32($output, 4)
    $respOpcode = [BitConverter]::ToUInt32($output, 8)
    $flags = [BitConverter]::ToUInt32($output, 12)
    $requestId = [BitConverter]::ToUInt64($output, 16)
    $status = [BitConverter]::ToInt32($output, 24)
    $payloadLen = [BitConverter]::ToUInt32($output, 28)
    $reserved = [BitConverter]::ToUInt64($output, 32)

    $statusHex = ([int64]$status -band 4294967295L)
    Write-Host ("[{0}] header magic=0x{1:X8} version={2} opcode=0x{3:X4} flags=0x{4:X} request_id={5} status=0x{6:X8} payload_len={7}" -f `
        $Name, $magic, $version, $respOpcode, $flags, $requestId, $statusHex, $payloadLen)

    $expectedWritten = [int64]$HeaderSize + [int64]$payloadLen
    if ($magic -ne $Magic) {
        Write-Host ("[{0}] invalid response magic: 0x{1:X8}" -f $Name, $magic)
        return $null
    }
    if ($version -ne $ProtoVersion) {
        Write-Host ("[{0}] invalid response version: {1}" -f $Name, $version)
        return $null
    }
    if ($respOpcode -ne $Opcode) {
        Write-Host ("[{0}] response opcode mismatch: expected 0x{1:X4}, got 0x{2:X4}" -f $Name, $Opcode, $respOpcode)
        return $null
    }
    if ($flags -ne 0) {
        Write-Host ("[{0}] invalid response flags: 0x{1:X}" -f $Name, $flags)
        return $null
    }
    if ($reserved -ne 0) {
        Write-Host ("[{0}] invalid response reserved field: 0x{1:X}" -f $Name, $reserved)
        return $null
    }
    if ($requestId -ne $expectedRequestId) {
        Write-Host ("[{0}] response request_id mismatch: expected {1}, got {2}" -f $Name, $expectedRequestId, $requestId)
        return $null
    }
    if ([int64]$written -ne $expectedWritten -or $expectedWritten -gt [int64]$OutputBufferSize) {
        Write-Host ("[{0}] response payload length mismatch: header payload_len={1}, written={2}" -f $Name, $payloadLen, $written)
        return $null
    }
    if ($expectedWritten -gt 65536) {
        Write-Host ("[{0}] response exceeds MAX_MESSAGE_SIZE: {1}" -f $Name, $expectedWritten)
        return $null
    }

    return [PSCustomObject]@{
        Status = $status
        PayloadOffset = $HeaderSize
        PayloadLength = $payloadLen
        Buffer = $output
        Written = $written
    }
}

function Send-Raw([IntPtr]$Port, [byte[]]$Bytes, [string]$Name) {
    $output = New-Object byte[] $OutputBufferSize
    [uint32]$written = 0
    $hr = [OsvFltPort]::Send($Port, $Bytes, $output, [ref]$written)
    Write-Host ("[FUZZ:{0}] in_len={1} HRESULT=0x{2:X8} written={3}" -f $Name, $Bytes.Length, $hr, $written)
    if ($hr -ge 0 -and $written -ge $HeaderSize) {
        $respOpcode = [BitConverter]::ToUInt32($output, 8)
        $status = [BitConverter]::ToInt32($output, 24)
        $statusHex = ([int64]$status -band 4294967295L)
        Write-Host ("[FUZZ:{0}] response opcode=0x{1:X4} status=0x{2:X8}" -f $Name, $respOpcode, $statusHex)
    }
}

function New-HelloPayload {
    $ms = New-Object System.IO.MemoryStream
    $bw = New-Object System.IO.BinaryWriter($ms)
    $bw.Write([uint32]0x00010300)
    $bw.Write([uint32]$ProtoVersion)
    $bw.Write([uint32]$PID)
    $bw.Write([uint32]0)
    $bw.Flush()
    return $ms.ToArray()
}

function Show-Hello($Response) {
    if ($null -eq $Response -or $Response.PayloadLength -lt 32) {
        return
    }
    $b = $Response.Buffer
    $o = $Response.PayloadOffset
    Write-Host ("  driver_version=0x{0:X8} protocol={1} os={2}.{3}.{4}" -f `
        ([BitConverter]::ToUInt32($b, $o + 0)),
        ([BitConverter]::ToUInt32($b, $o + 4)),
        ([BitConverter]::ToUInt32($b, $o + 8)),
        ([BitConverter]::ToUInt32($b, $o + 12)),
        ([BitConverter]::ToUInt32($b, $o + 16)))
    Write-Host ("  capabilities=0x{0:X8} lifecycle={1} max_message_size={2}" -f `
        ([BitConverter]::ToUInt32($b, $o + 20)),
        ([BitConverter]::ToUInt32($b, $o + 24)),
        ([BitConverter]::ToUInt32($b, $o + 28)))
}

function Show-Status($Response) {
    if ($null -eq $Response -or $Response.PayloadLength -lt 24) {
        return
    }
    $b = $Response.Buffer
    $o = $Response.PayloadOffset
    Write-Host ("  lifecycle={0} connected_clients={1} capabilities=0x{2:X8} state_sequence={3}" -f `
        ([BitConverter]::ToUInt32($b, $o + 0)),
        ([BitConverter]::ToUInt32($b, $o + 4)),
        ([BitConverter]::ToUInt32($b, $o + 8)),
        ([BitConverter]::ToUInt64($b, $o + 16)))
}


function New-PidPayload([uint32]$ProcessId) {
    $ms = New-Object System.IO.MemoryStream
    $bw = New-Object System.IO.BinaryWriter($ms)
    $bw.Write($ProcessId)
    $bw.Write([uint32]0)
    $bw.Flush()
    return $ms.ToArray()
}

function New-MemoryPayload([uint32]$ProcessId, [uint64]$Address, [uint32]$Size) {
    $ms = New-Object System.IO.MemoryStream
    $bw = New-Object System.IO.BinaryWriter($ms)
    $bw.Write($ProcessId)
    $bw.Write([uint32]0)
    $bw.Write($Address)
    $bw.Write($Size)
    $bw.Write([uint32]0)
    $bw.Flush()
    return $ms.ToArray()
}

function New-TranslatePayload([uint32]$ProcessId, [uint64]$Address) {
    $ms = New-Object System.IO.MemoryStream
    $bw = New-Object System.IO.BinaryWriter($ms)
    $bw.Write($ProcessId)
    $bw.Write([uint32]0)
    $bw.Write($Address)
    $bw.Flush()
    return $ms.ToArray()
}

function New-ThreadPayload([uint32]$ProcessId, [uint32]$ThreadId) {
    $ms = New-Object System.IO.MemoryStream
    $bw = New-Object System.IO.BinaryWriter($ms)
    $bw.Write($ProcessId)
    $bw.Write($ThreadId)
    $bw.Write([uint32]0)
    $bw.Write([uint32]0)
    $bw.Flush()
    return $ms.ToArray()
}

function New-MemoryMapPayload([uint32]$ProcessId, [uint64]$StartAddress, [uint32]$Limit) {
    $ms = New-Object System.IO.MemoryStream
    $bw = New-Object System.IO.BinaryWriter($ms)
    $bw.Write($ProcessId)
    $bw.Write([uint32]0)
    $bw.Write($Limit)
    $bw.Write([uint32]0)
    $bw.Write($StartAddress)
    $bw.Flush()
    return $ms.ToArray()
}

function New-VadPayload([uint32]$ProcessId, [uint32]$Cursor, [uint32]$Limit) {
    $ms = New-Object System.IO.MemoryStream
    $bw = New-Object System.IO.BinaryWriter($ms)
    $bw.Write($ProcessId)
    $bw.Write([uint32]0)
    $bw.Write($Cursor)
    $bw.Write($Limit)
    $bw.Flush()
    return $ms.ToArray()
}

function New-HandlesPayload([uint32]$ProcessId, [uint32]$Cursor, [uint32]$Limit) {
    $ms = New-Object System.IO.MemoryStream
    $bw = New-Object System.IO.BinaryWriter($ms)
    $bw.Write($ProcessId)
    $bw.Write([uint32]0)
    $bw.Write($Cursor)
    $bw.Write($Limit)
    $bw.Flush()
    return $ms.ToArray()
}

function New-SystemHandlesPayload([uint32]$Cursor, [uint32]$Limit, [uint32]$Flags, [uint32]$ProcessId) {
    $ms = New-Object System.IO.MemoryStream
    $bw = New-Object System.IO.BinaryWriter($ms)
    $bw.Write($Cursor)
    $bw.Write($Limit)
    $bw.Write($Flags)
    $bw.Write($ProcessId)
    $bw.Flush()
    return $ms.ToArray()
}

function New-ModulesPayload([uint32]$ProcessId, [uint32]$Cursor, [uint32]$Limit) {
    $ms = New-Object System.IO.MemoryStream
    $bw = New-Object System.IO.BinaryWriter($ms)
    $bw.Write($ProcessId)
    $bw.Write($Cursor)
    $bw.Write($Limit)
    $bw.Write([uint32]0)
    $bw.Flush()
    return $ms.ToArray()
}

function New-TablePayload([uint32]$TableId, [uint32]$Cursor, [uint32]$Limit) {
    $ms = New-Object System.IO.MemoryStream
    $bw = New-Object System.IO.BinaryWriter($ms)
    $bw.Write($TableId)
    $bw.Write([uint32]0)
    $bw.Write($Cursor)
    $bw.Write($Limit)
    $bw.Flush()
    return $ms.ToArray()
}

function New-UnloadedDriversPayload([uint32]$Source, [uint32]$Cursor, [uint32]$Limit) {
    $ms = New-Object System.IO.MemoryStream
    $bw = New-Object System.IO.BinaryWriter($ms)
    $bw.Write($Source)
    $bw.Write([uint32]0)
    $bw.Write($Cursor)
    $bw.Write($Limit)
    $bw.Flush()
    return $ms.ToArray()
}

function New-UnloadedClearPayload([uint32]$Source) {
    $ms = New-Object System.IO.MemoryStream
    $bw = New-Object System.IO.BinaryWriter($ms)
    $bw.Write($Source)
    $bw.Write([uint32]0)
    $bw.Flush()
    return $ms.ToArray()
}

function New-NdisBlockPayload([uint32]$BlockType, [uint64]$BlockAddress) {
    $ms = New-Object System.IO.MemoryStream
    $bw = New-Object System.IO.BinaryWriter($ms)
    $bw.Write($BlockType)
    $bw.Write([uint32]0)
    $bw.Write($BlockAddress)
    $bw.Flush()
    return $ms.ToArray()
}

function New-DriverInfoPayload([string]$Name) {
    $buffer = New-Object byte[] 200
    $bytes = [Text.Encoding]::Unicode.GetBytes($Name)
    $count = [Math]::Min($bytes.Length, 190)
    [Array]::Copy($bytes, 0, $buffer, 8, $count)
    return $buffer
}

function Get-StringFromBuffer([byte[]]$Buffer, [int]$Offset, [int]$MaxUnits) {
    if ($MaxUnits -le 0) { return '' }
    $slice = New-Object byte[] ($MaxUnits * 2)
    [Array]::Copy($Buffer, $Offset, $slice, 0, $slice.Length)
    $text = [Text.Encoding]::Unicode.GetString($slice)
    $nul = $text.IndexOf([char]0)
    if ($nul -ge 0) { $text = $text.Substring(0, $nul) }
    return $text
}

function Format-Sid([byte[]]$Buffer, [int]$Offset, [int]$Length) {
    if ($Length -lt 8) { return '(none)' }
    $revision = $Buffer[$Offset]
    $count = [int]$Buffer[$Offset + 1]
    if (8 + ($count * 4) -gt $Length) { return '(invalid)' }
    [uint64]$authority = 0
    for ($i = 0; $i -lt 6; $i++) {
        $authority = ($authority * 256) + [uint64]$Buffer[$Offset + 2 + $i]
    }
    $parts = @("S-$revision-$authority")
    for ($i = 0; $i -lt $count; $i++) {
        $parts += [BitConverter]::ToUInt32($Buffer, $Offset + 8 + ($i * 4))
    }
    return ($parts -join '-')
}

function Get-PayloadU32($Response, [int]$Offset) {
    return [BitConverter]::ToUInt32($Response.Buffer, $Response.PayloadOffset + $Offset)
}

function Get-PayloadU64($Response, [int]$Offset) {
    return [BitConverter]::ToUInt64($Response.Buffer, $Response.PayloadOffset + $Offset)
}

function Show-ProcessSummary($Response) {
    if ($null -eq $Response -or $Response.Status -ne 0 -or $Response.PayloadLength -lt 648) { return }
    $o = $Response.PayloadOffset
    $name = Get-StringFromBuffer $Response.Buffer ($o + 64) 32
    $path = Get-StringFromBuffer $Response.Buffer ($o + 128) 260
    Write-Host ("  pid={0} ppid={1} session={2} bits={3} create_time={4} image_base=0x{5:X16}" -f `
        (Get-PayloadU32 $Response 24), (Get-PayloadU32 $Response 28), (Get-PayloadU32 $Response 36), `
        (Get-PayloadU32 $Response 40), (Get-PayloadU64 $Response 0), (Get-PayloadU64 $Response 16))
    Write-Host ("  protection raw=0x{0:X2} type={1} signer={2} audit={3}" -f `
        (Get-PayloadU32 $Response 56), (Get-PayloadU32 $Response 44), (Get-PayloadU32 $Response 48), (Get-PayloadU32 $Response 52))
    Write-Host ("  name={0} path={1}" -f $name, $path)
}

function Show-ProcessToken($Response) {
    if ($null -eq $Response -or $Response.Status -ne 0 -or $Response.PayloadLength -lt 56) { return }
    $o = $Response.PayloadOffset
    $userLen = Get-PayloadU32 $Response 4
    $integrityLen = Get-PayloadU32 $Response 8
    $appContainerLen = Get-PayloadU32 $Response 20
    $linkedUserLen = Get-PayloadU32 $Response 32
    $linkedIntegrityLen = Get-PayloadU32 $Response 36
    Write-Host ("  session={0} user_sid_len={1} integrity_sid_len={2} groups={3} privileges={4} capabilities={5} claims={6}" -f `
        (Get-PayloadU32 $Response 0), $userLen, $integrityLen, (Get-PayloadU32 $Response 12), (Get-PayloadU32 $Response 16), `
        (Get-PayloadU32 $Response 24), (Get-PayloadU32 $Response 28))
    Write-Host ("  elevation_type={0} linked_elevation_type={1} flags=0x{2:X8} app_container_sid_len={3} linked_user_sid_len={4} linked_integrity_sid_len={5}" -f `
        (Get-PayloadU32 $Response 40), (Get-PayloadU32 $Response 44), (Get-PayloadU32 $Response 48), $appContainerLen, $linkedUserLen, $linkedIntegrityLen)
    $pos = 56
    if ($userLen -gt 0 -and $pos + $userLen -le $Response.PayloadLength) {
        Write-Host ("  user_sid={0}" -f (Format-Sid $Response.Buffer ($o + $pos) $userLen))
    }
    if ($integrityLen -gt 0 -and 56 + $userLen + $integrityLen -le $Response.PayloadLength) {
        Write-Host ("  integrity_sid={0}" -f (Format-Sid $Response.Buffer ($o + 56 + $userLen) $integrityLen))
    }
    $appContainerOffset = 56 + $userLen + $integrityLen
    if ($appContainerLen -gt 0 -and $appContainerOffset + $appContainerLen -le $Response.PayloadLength) {
        Write-Host ("  app_container_sid={0}" -f (Format-Sid $Response.Buffer ($o + $appContainerOffset) $appContainerLen))
    }
    $linkedUserOffset = $appContainerOffset + $appContainerLen
    if ($linkedUserLen -gt 0 -and $linkedUserOffset + $linkedUserLen -le $Response.PayloadLength) {
        Write-Host ("  linked_user_sid={0}" -f (Format-Sid $Response.Buffer ($o + $linkedUserOffset) $linkedUserLen))
    }
    $linkedIntegrityOffset = $linkedUserOffset + $linkedUserLen
    if ($linkedIntegrityLen -gt 0 -and $linkedIntegrityOffset + $linkedIntegrityLen -le $Response.PayloadLength) {
        Write-Host ("  linked_integrity_sid={0}" -f (Format-Sid $Response.Buffer ($o + $linkedIntegrityOffset) $linkedIntegrityLen))
    }
}

function Show-ProcessModules($Response) {
    if ($null -eq $Response -or $Response.Status -ne 0 -or $Response.PayloadLength -lt 16) { return }
    $o = $Response.PayloadOffset
    $total = Get-PayloadU32 $Response 0
    $next = Get-PayloadU32 $Response 4
    $count = Get-PayloadU32 $Response 8
    Write-Host ("  total={0} next_cursor={1} count={2}" -f $total, $next, $count)
    for ($i = 0; $i -lt [Math]::Min([int]$count, 4); $i++) {
        $e = $o + 16 + ($i * 688)
        if ($e + 688 -gt $o + $Response.PayloadLength) { break }
        $nameLen = [BitConverter]::ToUInt32($Response.Buffer, $e + 28)
        $pathLen = [BitConverter]::ToUInt32($Response.Buffer, $e + 32)
        $name = Get-StringFromBuffer $Response.Buffer ($e + 40) ([Math]::Min([int]$nameLen, 64))
        $path = Get-StringFromBuffer $Response.Buffer ($e + 168) ([Math]::Min([int]$pathLen, 260))
        $bits = [BitConverter]::ToUInt32($Response.Buffer, $e + 24)
        Write-Host ("  [{0}] base=0x{1:X16} size=0x{2:X} load_time={3} bits={4} name={5} path={6}" -f `
            $i, [BitConverter]::ToUInt64($Response.Buffer, $e), [BitConverter]::ToUInt64($Response.Buffer, $e + 8), `
            [BitConverter]::ToUInt64($Response.Buffer, $e + 16), $bits, $name, $path)
    }
}

function Show-ProcessProtection($Response) {
    if ($null -eq $Response -or $Response.Status -ne 0 -or $Response.PayloadLength -lt 24) { return }
    Write-Host ("  pid={0} raw=0x{1:X2} type={2} signer={3} audit={4}" -f `
        (Get-PayloadU32 $Response 0), (Get-PayloadU32 $Response 4), (Get-PayloadU32 $Response 8), `
        (Get-PayloadU32 $Response 12), (Get-PayloadU32 $Response 16))
}

function Show-ThreadDetails($Response) {
    if ($null -eq $Response -or $Response.Status -ne 0 -or $Response.PayloadLength -lt 128) { return }
    Write-Host ("  tid={0} pid={1} teb=0x{2:X16} thread=0x{3:X16} process=0x{4:X16} priority={5} freeze={6} suspend={7} state={8} wait={9} system={10} terminating={11}" -f `
        (Get-PayloadU32 $Response 52), (Get-PayloadU32 $Response 48), (Get-PayloadU64 $Response 8), `
        (Get-PayloadU64 $Response 16), (Get-PayloadU64 $Response 24), (Get-PayloadU32 $Response 64), `
        (Get-PayloadU32 $Response 68), (Get-PayloadU32 $Response 72), (Get-PayloadU32 $Response 56), `
        (Get-PayloadU32 $Response 60), (Get-PayloadU32 $Response 76), (Get-PayloadU32 $Response 80))
    Write-Host ("  start=0x{0:X16} win32_start=0x{1:X16} flags=0x{2:X8} context_switches={3} kernel_time={4} user_time={5}" -f `
        (Get-PayloadU64 $Response 32), (Get-PayloadU64 $Response 40), (Get-PayloadU32 $Response 88), `
        (Get-PayloadU32 $Response 96), (Get-PayloadU32 $Response 100), (Get-PayloadU32 $Response 104))
    Write-Host ("  irp_list_count={0} detail_flags=0x{1:X8} top_level_irp=0x{2:X16} impersonation_data=0x{3:X16}" -f `
        (Get-PayloadU32 $Response 92), (Get-PayloadU32 $Response 108), `
        (Get-PayloadU64 $Response 112), (Get-PayloadU64 $Response 120))
}

function Show-ProcessVad($Response, [int]$MaxRows = 4) {
    if ($null -eq $Response -or $Response.Status -ne 0 -or $Response.PayloadLength -lt 16) {
        if ($null -ne $Response) { Write-Host ("  VAD status=0x{0:X8} payload={1}" -f (([int64]$Response.Status) -band 4294967295L), $Response.PayloadLength) }
        return
    }
    $total = Get-PayloadU32 $Response 0
    $next = Get-PayloadU32 $Response 4
    $count = Get-PayloadU32 $Response 8
    Write-Host ("  total={0} next_cursor={1} count={2}" -f $total, $next, $count)
    for ($i = 0; $i -lt [Math]::Min([int]$count, $MaxRows); $i++) {
        $off = 16 + ($i * 32)
        if ($off + 32 -gt $Response.PayloadLength) { break }
        Write-Host ("  [{0}] start=0x{1:X16} size=0x{2:X} protect=0x{3:X} kind={4} flags=0x{5:X}" -f `
            $i, (Get-PayloadU64 $Response ($off + 0)), (Get-PayloadU64 $Response ($off + 8)), `
            (Get-PayloadU32 $Response ($off + 16)), (Get-PayloadU32 $Response ($off + 20)), (Get-PayloadU32 $Response ($off + 24)))
    }
}

function Show-ProcessHandles($Response, [int]$MaxRows = 4) {
    if ($null -eq $Response -or $Response.Status -ne 0 -or $Response.PayloadLength -lt 16) {
        if ($null -ne $Response) { Write-Host ("  handles status=0x{0:X8} payload={1}" -f (([int64]$Response.Status) -band 4294967295L), $Response.PayloadLength) }
        return
    }
    $total = Get-PayloadU32 $Response 0
    $next = Get-PayloadU32 $Response 4
    $count = Get-PayloadU32 $Response 8
    Write-Host ("  total={0} next_cursor={1} count={2}" -f $total, $next, $count)
    for ($i = 0; $i -lt [Math]::Min([int]$count, $MaxRows); $i++) {
        $off = 16 + ($i * 32)
        if ($off + 32 -gt $Response.PayloadLength) { break }
        $typeIndex = [BitConverter]::ToUInt16($Response.Buffer, $Response.PayloadOffset + $off + 24)
        Write-Host ("  [{0}] handle=0x{1:X} object=0x{2:X16} access=0x{3:X8} attributes=0x{4:X8} type_index={5}" -f `
            $i, (Get-PayloadU64 $Response ($off + 0)), (Get-PayloadU64 $Response ($off + 8)), `
            (Get-PayloadU32 $Response ($off + 16)), (Get-PayloadU32 $Response ($off + 20)), $typeIndex)
    }
}

function Show-SystemHandles($Response, [int]$MaxRows = 4) {
    if ($null -eq $Response -or $Response.Status -ne 0 -or $Response.PayloadLength -lt 16) {
        if ($null -ne $Response) { Write-Host ("  system handles status=0x{0:X8} payload={1}" -f (([int64]$Response.Status) -band 4294967295L), $Response.PayloadLength) }
        return
    }
    $total = Get-PayloadU32 $Response 0
    $next = Get-PayloadU32 $Response 4
    $count = Get-PayloadU32 $Response 8
    Write-Host ("  system handles total={0} next_cursor={1} count={2}" -f $total, $next, $count)
    for ($i = 0; $i -lt [Math]::Min([int]$count, $MaxRows); $i++) {
        $off = 16 + ($i * 32)
        if ($off + 32 -gt $Response.PayloadLength) { break }
        $ownerPid = Get-PayloadU32 $Response $off
        $typeIndex = [BitConverter]::ToUInt16($Response.Buffer, $Response.PayloadOffset + $off + 4)
        Write-Host ("  [{0}] pid={1} handle=0x{2:X} type_index={3} access=0x{4:X8} attributes=0x{5:X8} object=0x{6:X16}" -f `
            $i, $ownerPid, (Get-PayloadU64 $Response ($off + 8)), $typeIndex, `
            (Get-PayloadU32 $Response ($off + 16)), (Get-PayloadU32 $Response ($off + 20)), `
            (Get-PayloadU64 $Response ($off + 24)))
    }
}

function Show-Translate($Response) {
    if ($null -eq $Response -or $Response.Status -ne 0 -or $Response.PayloadLength -lt 64) { return }
    $levels = Get-PayloadU32 $Response 20
    $cr3Kind = Get-PayloadU32 $Response 56
    $cr3KindName = switch ($cr3Kind) {
        1 { 'DirectoryTableBase' }
        2 { 'UserDirectoryTableBase' }
        default { 'AttachedCR3' }
    }
    Write-Host ("  va=0x{0:X16} pa=0x{1:X16} page_size=0x{2:X} levels={3} flags=0x{4:X8} state={5}" -f `
        (Get-PayloadU64 $Response 0), (Get-PayloadU64 $Response 8), (Get-PayloadU32 $Response 16), $levels, (Get-PayloadU32 $Response 24), (Get-PayloadU32 $Response 28))
    Write-Host ("  cr3=0x{0:X16} cr3_kind={1} dtb=0x{2:X16} udtb=0x{3:X16} cr3_flags=0x{4:X8}" -f `
        (Get-PayloadU64 $Response 32), $cr3KindName, (Get-PayloadU64 $Response 40), (Get-PayloadU64 $Response 48), (Get-PayloadU32 $Response 60))
    for ($i = 0; $i -lt [Math]::Min([int]$levels, 5); $i++) {
        $off = 64 + ($i * 24)
        if ($off + 24 -gt $Response.PayloadLength) { break }
        Write-Host ("    L{0} index=0x{1:X3} state={2} entry_phys=0x{3:X16} entry=0x{4:X16}" -f `
            $i, (Get-PayloadU32 $Response ($off + 0)), (Get-PayloadU32 $Response ($off + 4)), (Get-PayloadU64 $Response ($off + 8)), (Get-PayloadU64 $Response ($off + 16)))
    }
}

function Show-ProcessMemoryMap($Response, [int]$MaxRows = 4) {
    if ($null -eq $Response -or $Response.Status -ne 0 -or $Response.PayloadLength -lt 24) {
        if ($null -ne $Response) { Write-Host ("  memory map status=0x{0:X8} payload={1}" -f (([int64]$Response.Status) -band 4294967295L), $Response.PayloadLength) }
        return
    }
    $next = Get-PayloadU64 $Response 0
    $count = Get-PayloadU32 $Response 8
    Write-Host ("  next_address=0x{0:X16} count={1}" -f $next, $count)
    for ($i = 0; $i -lt [Math]::Min([int]$count, $MaxRows); $i++) {
        $off = 24 + ($i * 40)
        if ($off + 40 -gt $Response.PayloadLength) { break }
        Write-Host ("  [{0}] base=0x{1:X16} alloc=0x{2:X16} size=0x{3:X} state=0x{4:X} protect=0x{5:X} type=0x{6:X}" -f `
            $i, (Get-PayloadU64 $Response ($off + 0)), (Get-PayloadU64 $Response ($off + 8)), `
            (Get-PayloadU64 $Response ($off + 16)), (Get-PayloadU32 $Response ($off + 28)), `
            (Get-PayloadU32 $Response ($off + 32)), (Get-PayloadU32 $Response ($off + 36)))
    }
}

function Show-MemoryRead($Response, [int]$DisplayBytes = 16) {
    if ($null -eq $Response -or $Response.Status -ne 0 -or $Response.PayloadLength -lt 16) { return }
    $bytes = Get-PayloadU32 $Response 8
    $dataOffset = $Response.PayloadOffset + 16
    $available = [Math]::Min([int]$bytes, $Response.PayloadLength - 16)
    $count = [Math]::Min($available, $DisplayBytes)
    $hex = if ($count -gt 0) { [BitConverter]::ToString($Response.Buffer, $dataOffset, $count) } else { '' }
    Write-Host ("  requested_addr=0x{0:X16} bytes={1} data={2}" -f (Get-PayloadU64 $Response 0), $bytes, $hex)
}

function Show-TablePage($Response, [int]$MaxRows = 4) {
    if ($null -eq $Response -or $Response.Status -ne 0 -or $Response.PayloadLength -lt 24) {
        if ($null -ne $Response) { Write-Host ("  table status=0x{0:X8} payload={1}" -f (([int64]$Response.Status) -band 4294967295L), $Response.PayloadLength) }
        return
    }
    $total = Get-PayloadU32 $Response 8
    $next = Get-PayloadU32 $Response 12
    $rows = Get-PayloadU32 $Response 16
    Write-Host ("  table_id={0} total={1} next_cursor={2} row_count={3}" -f (Get-PayloadU32 $Response 0), $total, $next, $rows)
    $off = 24
    $limit = [Math]::Min([int]$rows, $MaxRows)
    for ($r = 0; $r -lt $limit; $r++) {
        if ($off + 4 -gt $Response.PayloadLength) { break }
        $cells = [BitConverter]::ToUInt16($Response.Buffer, $Response.PayloadOffset + $off)
        $off += 4
        $texts = @()
        for ($c = 0; $c -lt $cells; $c++) {
            if ($off + 4 -gt $Response.PayloadLength) { break }
            $len = [BitConverter]::ToUInt32($Response.Buffer, $Response.PayloadOffset + $off)
            $off += 4
            if ($len -eq 0) {
                $texts += ''
            } else {
                if ($off + $len -gt $Response.PayloadLength) { break }
                $texts += (Get-StringFromBuffer $Response.Buffer ($Response.PayloadOffset + $off) ($len / 2))
                $off += $len
            }
        }
        Write-Host ("  row[{0}] {1}" -f $r, ($texts -join ' | '))
    }
}


function Get-FirstTableRowCells($Response) {
    if ($null -eq $Response -or $Response.Status -ne 0 -or $Response.PayloadLength -lt 28) { return @() }
    $rowCount = Get-PayloadU32 $Response 16
    if ($rowCount -lt 1) { return @() }
    $off = 24
    $cells = [BitConverter]::ToUInt16($Response.Buffer, $Response.PayloadOffset + $off)
    $off += 4
    $texts = @()
    for ($c = 0; $c -lt $cells; $c++) {
        if ($off + 4 -gt $Response.PayloadLength) { break }
        $len = [BitConverter]::ToUInt32($Response.Buffer, $Response.PayloadOffset + $off)
        $off += 4
        if ($len -eq 0) {
            $texts += ''
        } else {
            if ($off + $len -gt $Response.PayloadLength) { break }
            $texts += (Get-StringFromBuffer $Response.Buffer ($Response.PayloadOffset + $off) ($len / 2))
            $off += $len
        }
    }
    return $texts
}

function Show-OffsetManifest($Response) {
    if ($null -eq $Response -or $Response.Status -ne 0 -or $Response.PayloadLength -lt 24) {
        if ($null -ne $Response) { Write-Host ("  offset manifest status=0x{0:X8} payload={1}" -f ([int64]$Response.Status -band 4294967295L), $Response.PayloadLength) }
        return
    }
    $version = Get-PayloadU32 $Response 0
    $manifestVersion = Get-PayloadU32 $Response 4
    $schema = Get-PayloadU32 $Response 8
    $count = Get-PayloadU32 $Response 12
    $descriptorSize = Get-PayloadU32 $Response 16
    Write-Host ("  manifest format={0} version={1} schema={2} count={3} descriptor_size={4}" -f $version, $manifestVersion, $schema, $count, $descriptorSize)
    for ($i = 0; $i -lt [int]$count; $i++) {
        $off = 24 + ($i * [int]$descriptorSize)
        if ($off + [int]$descriptorSize -gt $Response.PayloadLength) { break }
        $slot = Get-PayloadU32 $Response ($off + 0)
        $module = Get-PayloadU32 $Response ($off + 4)
        $kind = Get-PayloadU32 $Response ($off + 8)
        $width = Get-PayloadU32 $Response ($off + 12)
        $parent = Get-PayloadU32 $Response ($off + 16)
        $flags = Get-PayloadU32 $Response ($off + 20)
        $typeName = Get-StringFromBuffer $Response.Buffer ($Response.PayloadOffset + $off + 24) 64
        $symbolName = Get-StringFromBuffer $Response.Buffer ($Response.PayloadOffset + $off + 88) 64
        Write-Host ("  slot[{0}] module={1} kind={2} width={3} parent={4} flags=0x{5:X8} type={6} symbol={7}" -f $slot, $module, $kind, $width, $parent, $flags, $typeName, $symbolName)
    }
}

function Show-OffsetContext($Response) {
    if ($null -eq $Response -or $Response.Status -ne 0 -or $Response.PayloadLength -lt 16) {
        if ($null -ne $Response) { Write-Host ("  offset context status=0x{0:X8} payload={1}" -f ([int64]$Response.Status -band 4294967295L), $Response.PayloadLength) }
        return
    }
    $count = Get-PayloadU32 $Response 0
    $schema = Get-PayloadU32 $Response 4
    $build = Get-PayloadU32 $Response 8
    Write-Host ("  context count={0} schema={1} os_build={2}" -f $count, $schema, $build)
    for ($i = 0; $i -lt [int]$count; $i++) {
        $off = 16 + ($i * 156)
        if ($off + 156 -gt $Response.PayloadLength) { break }
        $module = Get-PayloadU32 $Response ($off + 0)
        $status = Get-PayloadU32 $Response ($off + 4)
        $schemaVersion = Get-PayloadU32 $Response ($off + 8)
        $bindingState = Get-PayloadU32 $Response ($off + 12)
        $generation = Get-PayloadU32 $Response ($off + 16)
        $boundCount = Get-PayloadU32 $Response ($off + 20)
        $digest = [BitConverter]::ToString($Response.Buffer, ($Response.PayloadOffset + $off + 24), 32)
        $fp = $off + 56
        $imageSize = Get-PayloadU32 $Response ($fp + 0)
        $timeDate = Get-PayloadU32 $Response ($fp + 4)
        $checkSum = Get-PayloadU32 $Response ($fp + 8)
        $guidBytes = New-Object byte[] 16
        [Array]::Copy($Response.Buffer, $Response.PayloadOffset + $fp + 12, $guidBytes, 0, 16)
        $guid = ([Guid]::new($guidBytes)).ToString()
        $age = Get-PayloadU32 $Response ($fp + 28)
        $pdbLen = [BitConverter]::ToUInt16($Response.Buffer, $Response.PayloadOffset + $fp + 32)
        $pdbName = Get-StringFromBuffer $Response.Buffer ($Response.PayloadOffset + $fp + 36) ([Math]::Min([int]$pdbLen, 64))
        Write-Host ("  module[{0}] id={1} status={2} schema={3} binding_state={4} generation={5} bound={6} digest={7}" -f $i, $module, $status, $schemaVersion, $bindingState, $generation, $boundCount, $digest)
        Write-Host ("    size=0x{0:X} time={1} checksum=0x{2:X} pdb={3} age={4} guid={5}" -f $imageSize, $timeDate, $checkSum, $pdbName, $age, $guid)
    }
}

$port = [IntPtr]::Zero
$hr = [OsvFltPort]::Connect($PortName, [ref]$port)
if ($hr -lt 0) {
    throw ("FilterConnectCommunicationPort failed HRESULT=0x{0:X8}. Run elevated and confirm service is loaded." -f $hr)
}
Write-Host ("Connected to {0}" -f $PortName)

try {
    $hello = Send-Request -Port $port -Opcode 0x0001 -Payload (New-HelloPayload) -Name 'HELLO'
    Show-Hello $hello

    $caps = Send-Request -Port $port -Opcode 0x0002 -Payload ([byte[]]@()) -Name 'GET_CAPABILITIES'
    Show-Hello $caps

    $version = Send-Request -Port $port -Opcode 0x0003 -Payload ([byte[]]@()) -Name 'GET_DRIVER_VERSION'
    if ($null -ne $version -and $version.PayloadLength -ge 8) {
        Write-Host ("  driver_version=0x{0:X8} protocol={1}" -f `
            ([BitConverter]::ToUInt32($version.Buffer, $version.PayloadOffset)),
            ([BitConverter]::ToUInt32($version.Buffer, $version.PayloadOffset + 4)))
    }

    $status = Send-Request -Port $port -Opcode 0x0004 -Payload ([byte[]]@()) -Name 'GET_STATUS'
    Show-Status $status

    if ($EnableFileMonitoring) {
        $enable = Send-Request -Port $port -Opcode 0x0101 -Payload ([byte[]]@()) -Name 'ENABLE_FILE_MONITORING'
        if ($null -ne $enable -and $enable.PayloadLength -ge 8) {
            Write-Host ("  lifecycle={0}" -f ([BitConverter]::ToUInt32($enable.Buffer, $enable.PayloadOffset)))
        }
        $status = Send-Request -Port $port -Opcode 0x0004 -Payload ([byte[]]@()) -Name 'GET_STATUS'
        Show-Status $status
    }


    if ($Offsets) {
        $manifestReq = New-Object byte[] 8
        $manifest = Send-Request -Port $port -Opcode 0x0600 -Payload $manifestReq -Name 'QUERY_OFFSET_MANIFEST'
        Show-OffsetManifest $manifest

        $contextReq = New-Object byte[] 12
        [BitConverter]::GetBytes([uint32]0x1E).CopyTo($contextReq, 4)
        $context = Send-Request -Port $port -Opcode 0x0601 -Payload $contextReq -Name 'QUERY_OFFSET_CONTEXT'
        Show-OffsetContext $context
        if ($ClearOffsets) {
            $clearReq = New-Object byte[] 12
            $clear = Send-Request -Port $port -Opcode 0x0603 -Payload $clearReq -Name 'CLEAR_MODULE_OFFSETS'
            if ($null -ne $clear -and $clear.Status -eq 0) {
                $context = Send-Request -Port $port -Opcode 0x0601 -Payload $contextReq -Name 'QUERY_OFFSET_CONTEXT_AFTER_CLEAR'
                Show-OffsetContext $context
            }
        }
    }

    if ($Phase1) {
        $self = if ($ProcessId -gt 0) { $ProcessId } else { $PID }
        $summary = Send-Request -Port $port -Opcode 0x0301 -Payload (New-PidPayload $self) -Name 'QUERY_PROCESS_SUMMARY'
        Show-ProcessSummary $summary

        $token = Send-Request -Port $port -Opcode 0x0302 -Payload (New-PidPayload $self) -Name 'QUERY_PROCESS_TOKEN'
        Show-ProcessToken $token

        $protection = Send-Request -Port $port -Opcode 0x0307 -Payload (New-PidPayload $self) -Name 'QUERY_PROCESS_PROTECTION'
        Show-ProcessProtection $protection

        $modules = Send-Request -Port $port -Opcode 0x0303 -Payload (New-ModulesPayload $self 0 4) -Name 'QUERY_PROCESS_MODULES'
        Show-ProcessModules $modules

        $memoryMap = Send-Request -Port $port -Opcode 0x0304 -Payload (New-MemoryMapPayload $self 0 8) -Name 'QUERY_PROCESS_MEMORY_MAP'
        Show-ProcessMemoryMap $memoryMap
        $vad = Send-Request -Port $port -Opcode 0x030A -Payload (New-VadPayload $self 0 8) -Name 'QUERY_PROCESS_VAD'
        Show-ProcessVad $vad
        $handles = Send-Request -Port $port -Opcode 0x0305 -Payload (New-HandlesPayload $self 0 8) -Name 'QUERY_PROCESS_HANDLES'
        Show-ProcessHandles $handles
        $systemHandles = Send-Request -Port $port -Opcode 0x030B -Payload (New-SystemHandlesPayload 0 4 1 0) -Name 'QUERY_SYSTEM_HANDLES'
        Show-SystemHandles $systemHandles
        $systemHandlesPid = Send-Request -Port $port -Opcode 0x030B -Payload (New-SystemHandlesPayload 0 2 1 $self) -Name 'QUERY_SYSTEM_HANDLES_PID'
        Show-SystemHandles $systemHandlesPid

        $threadId = [uint32](Get-Process -Id $self).Threads[0].Id
        $thread = Send-Request -Port $port -Opcode 0x0306 -Payload (New-ThreadPayload $self $threadId) -Name 'QUERY_THREAD_DETAILS'
        Show-ThreadDetails $thread

        $base = [uint64](Get-Process -Id $self).MainModule.BaseAddress.ToInt64()
        $mem = Send-Request -Port $port -Opcode 0x0201 -Payload (New-MemoryPayload $self $base 16) -Name 'READ_VIRTUAL_MEMORY'
        Show-MemoryRead $mem

        $translate = Send-Request -Port $port -Opcode 0x0205 -Payload (New-TranslatePayload $self $base) -Name 'TRANSLATE_VIRTUAL_ADDRESS'
        Show-Translate $translate
        if ($null -ne $translate -and $translate.Status -eq 0 -and $translate.PayloadLength -ge 16) {
            $physical = Get-PayloadU64 $translate 8
            if ($physical -ne 0) {
                $phys = Send-Request -Port $port -Opcode 0x0203 -Payload (New-MemoryPayload 0 $physical 16) -Name 'READ_PHYSICAL_MEMORY'
                Show-MemoryRead $phys
            }
        }

        $idt = Send-Request -Port $port -Opcode 0x0401 -Payload (New-TablePayload 1 0 4) -Name 'TABLE_IDT'
        Show-TablePage $idt
        $gdt = Send-Request -Port $port -Opcode 0x0401 -Payload (New-TablePayload 2 0 4) -Name 'TABLE_GDT'
        Show-TablePage $gdt
        $ssdt = Send-Request -Port $port -Opcode 0x0401 -Payload (New-TablePayload 3 0 4) -Name 'TABLE_SSDT'
        Show-TablePage $ssdt
        $shadowSsdt = Send-Request -Port $port -Opcode 0x0401 -Payload (New-TablePayload 4 0 4) -Name 'TABLE_SHADOW_SSDT'
        Show-TablePage $shadowSsdt
        $notifyCallbacks = Send-Request -Port $port -Opcode 0x0401 -Payload (New-TablePayload 5 0 4) -Name 'TABLE_NOTIFY_CALLBACKS'
        Show-TablePage $notifyCallbacks
        $timers = Send-Request -Port $port -Opcode 0x0401 -Payload (New-TablePayload 6 0 4) -Name 'TABLE_NOTIFY_TIMERS'
        Show-TablePage $timers
        $workers = Send-Request -Port $port -Opcode 0x0401 -Payload (New-TablePayload 7 0 4) -Name 'TABLE_NOTIFY_WORKERS'
        Show-TablePage $workers
        $notifyFilters = Send-Request -Port $port -Opcode 0x0401 -Payload (New-TablePayload 8 0 4) -Name 'TABLE_NOTIFY_FILTERS'
        Show-TablePage $notifyFilters
        $hotkeys = Send-Request -Port $port -Opcode 0x0401 -Payload (New-TablePayload 10 0 4) -Name 'TABLE_HOTKEYS'
        Show-TablePage $hotkeys
        $guiMessageHooks = Send-Request -Port $port -Opcode 0x0401 -Payload (New-TablePayload 30 0 4) -Name 'TABLE_GUI_MESSAGE_HOOKS'
        Show-TablePage $guiMessageHooks
        $guiEventHooks = Send-Request -Port $port -Opcode 0x0401 -Payload (New-TablePayload 31 0 4) -Name 'TABLE_GUI_EVENT_HOOKS'
        Show-TablePage $guiEventHooks
        $guiWindowTimers = Send-Request -Port $port -Opcode 0x0401 -Payload (New-TablePayload 32 0 4) -Name 'TABLE_GUI_WINDOW_TIMERS'
        Show-TablePage $guiWindowTimers
        $guiHandles = Send-Request -Port $port -Opcode 0x0401 -Payload (New-TablePayload 33 0 4) -Name 'TABLE_GUI_HANDLES'
        Show-TablePage $guiHandles
        $debugCallbacks = Send-Request -Port $port -Opcode 0x0401 -Payload (New-TablePayload 11 0 4) -Name 'TABLE_DEBUG_CALLBACKS'
        Show-TablePage $debugCallbacks
        $debugExceptions = Send-Request -Port $port -Opcode 0x0401 -Payload (New-TablePayload 12 0 4) -Name 'TABLE_DEBUG_EXCEPTIONS'
        Show-TablePage $debugExceptions
        $systemHandlesTable = Send-Request -Port $port -Opcode 0x0401 -Payload (New-TablePayload 25 0 4) -Name 'TABLE_SYSTEM_HANDLES'
        Show-TablePage $systemHandlesTable
        $minifilters = Send-Request -Port $port -Opcode 0x0401 -Payload (New-TablePayload 9 0 4) -Name 'TABLE_MINIFILTERS'
        Show-TablePage $minifilters
        $minifilterOps = Send-Request -Port $port -Opcode 0x0401 -Payload (New-TablePayload 13 0 4) -Name 'TABLE_MINIFILTER_OPERATIONS'
        Show-TablePage $minifilterOps
        $wfpCallouts = Send-Request -Port $port -Opcode 0x0401 -Payload (New-TablePayload 40 0 4) -Name 'TABLE_WFP_CALLOUTS'
        Show-TablePage $wfpCallouts
        $ndisTable = $null
        foreach ($net in @(@(20, 'TABLE_AFD'), @(21, 'TABLE_TDX'), @(22, 'TABLE_NSIPROXY'), @(23, 'TABLE_TCPIP'), @(24, 'TABLE_NDIS'))) {
            $table = Send-Request -Port $port -Opcode 0x0401 -Payload (New-TablePayload $net[0] 0 4) -Name $net[1]
            Show-TablePage $table
            if ($net[0] -eq 24) { $ndisTable = $table }
        }
        if ($null -ne $ndisTable -and $ndisTable.Status -eq 0) {
            $ndisCells = Get-FirstTableRowCells $ndisTable
            if ($ndisCells.Count -ge 2) {
                $blockType = 0
                switch ($ndisCells[0]) {
                    'LWF Filter Block' { $blockType = 1 }
                    'Miniport Block' { $blockType = 2 }
                    'Protocol Block' { $blockType = 3 }
                }
                $blockAddress = [uint64]0
                $hex = $ndisCells[1].Trim()
                if ($hex.StartsWith('0x') -or $hex.StartsWith('0X')) { $hex = $hex.Substring(2) }
                if ($blockType -ne 0 -and $hex.Length -gt 0) {
                    try { $blockAddress = [Convert]::ToUInt64($hex, 16) } catch { $blockAddress = [uint64]0 }
                }
                if ($blockType -ne 0 -and $blockAddress -ne 0) {
                    $properties = Send-Request -Port $port -Opcode 0x0503 -Payload (New-NdisBlockPayload $blockType $blockAddress) -Name 'GET_NDIS_PROPERTIES'
                    Show-TablePage $properties 20
                }
            }
        }

        $unloadedMm = Send-Request -Port $port -Opcode 0x0402 -Payload (New-UnloadedDriversPayload 0 0 4) -Name 'GET_UNLOADED_DRIVERS_MM'
        Show-TablePage $unloadedMm
        $unloadedPi = Send-Request -Port $port -Opcode 0x0402 -Payload (New-UnloadedDriversPayload 1 0 4) -Name 'GET_UNLOADED_DRIVERS_PIDDB'
        Show-TablePage $unloadedPi
        if ($ClearUnloaded) {
            $clearUnloaded = Send-Request -Port $port -Opcode 0x0403 -Payload (New-UnloadedClearPayload 0) -Name 'CLEAR_UNLOADED_DRIVER_CACHE_MM'
            $afterClear = Send-Request -Port $port -Opcode 0x0402 -Payload (New-UnloadedDriversPayload 0 0 4) -Name 'GET_UNLOADED_DRIVERS_MM_AFTER_CLEAR'
            Show-TablePage $afterClear
        }

        $devices = Send-Request -Port $port -Opcode 0x0501 -Payload (New-DriverInfoPayload '\Driver\Null') -Name 'GET_DRIVER_DEVICES'
        Show-TablePage $devices
        $dispatch = Send-Request -Port $port -Opcode 0x0502 -Payload (New-DriverInfoPayload '\Driver\Null') -Name 'GET_DRIVER_IO_DISPATCH'
        Show-TablePage $dispatch
    }

    if ($Fuzz) {
        $badMagic = New-Request -Opcode 0x0004 -Payload ([byte[]]@())
        $badMagic[0] = 0
        Send-Raw -Port $port -Bytes $badMagic -Name 'bad_magic'

        Send-Raw -Port $port -Bytes (New-Object byte[] 12) -Name 'truncated_header'

        $badVersion = New-Request -Opcode 0x0004 -Payload ([byte[]]@())
        [BitConverter]::GetBytes([uint32]99).CopyTo($badVersion, 4)
        Send-Raw -Port $port -Bytes $badVersion -Name 'bad_version'

        $oversized = New-Request -Opcode 0x0201 -Payload ([byte[]]@())
        [BitConverter]::GetBytes([uint32]0x00100000).CopyTo($oversized, 24)
        Send-Raw -Port $port -Bytes $oversized -Name 'oversized_payload_len'

        $truncatedPayload = New-Request -Opcode 0x0201 -Payload (New-Object byte[] 4)
        Send-Raw -Port $port -Bytes $truncatedPayload -Name 'truncated_payload'

        $unknownOpcode = New-Request -Opcode 0x7FFF -Payload ([byte[]]@())
        Send-Raw -Port $port -Bytes $unknownOpcode -Name 'unknown_opcode'

        $self = if ($ProcessId -gt 0) { $ProcessId } else { $PID }
        $badMemoryFlags = New-Request -Opcode 0x0201 -Payload (New-MemoryPayload $self 0x1 8)
        [BitConverter]::GetBytes([uint32]1).CopyTo($badMemoryFlags, 44)
        Send-Raw -Port $port -Bytes $badMemoryFlags -Name 'nonzero_memory_flags'

        $badTableFlags = New-Request -Opcode 0x0401 -Payload (New-TablePayload 1 0 1)
        [BitConverter]::GetBytes([uint32]1).CopyTo($badTableFlags, 44)
        Send-Raw -Port $port -Bytes $badTableFlags -Name 'nonzero_table_flags'

        $badUnloadedFlags = New-Request -Opcode 0x0402 -Payload (New-UnloadedDriversPayload 0 0 1)
        [BitConverter]::GetBytes([uint32]1).CopyTo($badUnloadedFlags, 44)
        Send-Raw -Port $port -Bytes $badUnloadedFlags -Name 'nonzero_unloaded_flags'

        $truncatedUnloaded = New-Request -Opcode 0x0402 -Payload (New-Object byte[] 4)
        Send-Raw -Port $port -Bytes $truncatedUnloaded -Name 'truncated_unloaded_request'

        $badClearUnloadedFlags = New-Request -Opcode 0x0403 -Payload (New-UnloadedClearPayload 0)
        [BitConverter]::GetBytes([uint32]1).CopyTo($badClearUnloadedFlags, 44)
        Send-Raw -Port $port -Bytes $badClearUnloadedFlags -Name 'nonzero_unloaded_clear_flags'

        $unaligned = New-Request -Opcode 0x0201 -Payload (New-MemoryPayload $self 0x1 8)
        Send-Raw -Port $port -Bytes $unaligned -Name 'unaligned_address'

        $zeroSize = New-Request -Opcode 0x0201 -Payload (New-MemoryPayload $self 0x1000 0)
        Send-Raw -Port $port -Bytes $zeroSize -Name 'zero_read_size'

        $probeAfter = Send-Request -Port $port -Opcode 0x0004 -Payload ([byte[]]@()) -Name 'GET_STATUS_AFTER_FUZZ'
        Show-Status $probeAfter
    }

    $disconnect = Send-Request -Port $port -Opcode 0x0010 -Payload ([byte[]]@()) -Name 'DISCONNECT'
}
finally {
    [OsvFltPort]::Close($port)
    Write-Host 'Port closed.'
}
