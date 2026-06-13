param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$Name,

    [string]$Server = "127.0.0.1",

    [int]$Port = 53,

    [int]$TimeoutMs = 3000
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Convert-ToDnsNameBytes {
    param([string]$Domain)

    $labels = $Domain.TrimEnd(".").Split(".")
    $bytes = New-Object System.Collections.Generic.List[byte]
    foreach ($label in $labels) {
        if ([string]::IsNullOrWhiteSpace($label)) {
            throw "Invalid domain name: $Domain"
        }
        if ($label.Length -gt 63) {
            throw "DNS label too long: $label"
        }
        $bytes.Add([byte]$label.Length)
        foreach ($char in [System.Text.Encoding]::ASCII.GetBytes($label)) {
            $bytes.Add($char)
        }
    }
    $bytes.Add(0)
    return $bytes.ToArray()
}

function Read-UInt16BE {
    param(
        [byte[]]$Data,
        [int]$Offset
    )

    return [uint16]((([int]$Data[$Offset]) * 256) + [int]$Data[$Offset + 1])
}

function Read-UInt32BE {
    param(
        [byte[]]$Data,
        [int]$Offset
    )

    return [uint32](
        (([uint32]$Data[$Offset]) * 16777216) +
        (([uint32]$Data[$Offset + 1]) * 65536) +
        (([uint32]$Data[$Offset + 2]) * 256) +
        [uint32]$Data[$Offset + 3]
    )
}

function Read-DnsName {
    param(
        [byte[]]$Data,
        [int]$Offset
    )

    $labels = New-Object System.Collections.Generic.List[string]
    $pos = $Offset
    $jumped = $false
    $nextOffset = $Offset
    $jumps = 0

    while ($true) {
        if ($pos -ge $Data.Length) {
            throw "Malformed DNS packet while reading name"
        }

        $length = $Data[$pos]

        if ($length -eq 0) {
            if (-not $jumped) {
                $nextOffset = $pos + 1
            }
            break
        }

        if (($length -band 0xC0) -eq 0xC0) {
            if ($pos + 1 -ge $Data.Length) {
                throw "Malformed DNS compression pointer"
            }
            $pointer = (($length -band 0x3F) -shl 8) -bor $Data[$pos + 1]
            if (-not $jumped) {
                $nextOffset = $pos + 2
            }
            $pos = $pointer
            $jumped = $true
            $jumps++
            if ($jumps -gt 16) {
                throw "Too many DNS pointer jumps"
            }
            continue
        }

        $pos++
        if ($pos + $length -gt $Data.Length) {
            throw "Malformed DNS label"
        }

        $label = [System.Text.Encoding]::ASCII.GetString($Data[$pos..($pos + $length - 1)])
        $labels.Add($label)
        $pos += $length
        if (-not $jumped) {
            $nextOffset = $pos
        }
    }

    return [pscustomobject]@{
        Name       = ($labels -join ".")
        NextOffset = $nextOffset
    }
}

function Parse-Ipv4 {
    param([byte[]]$Bytes)
    return ($Bytes | ForEach-Object { [int]$_ }) -join "."
}

$id = Get-Random -Minimum 1 -Maximum 65535
$header = New-Object byte[] 12
$header[0] = [byte](($id -shr 8) -band 0xFF)
$header[1] = [byte]($id -band 0xFF)
$header[2] = 0x01
$header[3] = 0x00
$header[4] = 0x00
$header[5] = 0x01

$qname = Convert-ToDnsNameBytes -Domain $Name
$questionTail = [byte[]](0x00, 0x01, 0x00, 0x01)
$packet = New-Object byte[] ($header.Length + $qname.Length + $questionTail.Length)
[Array]::Copy($header, 0, $packet, 0, $header.Length)
[Array]::Copy($qname, 0, $packet, $header.Length, $qname.Length)
[Array]::Copy($questionTail, 0, $packet, $header.Length + $qname.Length, $questionTail.Length)

$client = [System.Net.Sockets.UdpClient]::new()
try {
    $client.Client.ReceiveTimeout = $TimeoutMs
    $serverAddresses = [System.Net.Dns]::GetHostAddresses($Server)
    if ($serverAddresses.Count -eq 0) {
        throw "Cannot resolve server address: $Server"
    }
    $remote = [System.Net.IPEndPoint]::new($serverAddresses[0], $Port)
    [void]$client.Send($packet, $packet.Length, $remote)

    $recvFrom = [System.Net.IPEndPoint]::new([System.Net.IPAddress]::Any, 0)
    $response = $client.Receive([ref]$recvFrom)
} catch [System.Management.Automation.MethodInvocationException] {
    if ($_.Exception.InnerException -is [System.Net.Sockets.SocketException]) {
        throw "DNS query timed out or socket failed: $($_.Exception.InnerException.Message)"
    }
    throw
} finally {
    $client.Dispose()
}

if ($response.Length -lt 12) {
    throw "DNS response too short"
}

$respId = Read-UInt16BE -Data $response -Offset 0
$flags = Read-UInt16BE -Data $response -Offset 2
$qdcount = Read-UInt16BE -Data $response -Offset 4
$ancount = Read-UInt16BE -Data $response -Offset 6
$nscount = Read-UInt16BE -Data $response -Offset 8
$arcount = Read-UInt16BE -Data $response -Offset 10
$rcode = $flags -band 0x000F

$rcodeText = switch ($rcode) {
    0 { "NOERROR" }
    1 { "FORMERR" }
    2 { "SERVFAIL" }
    3 { "NXDOMAIN" }
    4 { "NOTIMP" }
    5 { "REFUSED" }
    default { "RCODE=$rcode" }
}

$offset = 12
for ($i = 0; $i -lt $qdcount; $i++) {
    $question = Read-DnsName -Data $response -Offset $offset
    $offset = $question.NextOffset + 4
}

$answers = @()
for ($i = 0; $i -lt $ancount; $i++) {
    $rrName = Read-DnsName -Data $response -Offset $offset
    $offset = $rrName.NextOffset
    $type = Read-UInt16BE -Data $response -Offset $offset
    $class = Read-UInt16BE -Data $response -Offset ($offset + 2)
    $ttl = Read-UInt32BE -Data $response -Offset ($offset + 4)
    $rdlength = Read-UInt16BE -Data $response -Offset ($offset + 8)
    $offset += 10
    if ($offset + $rdlength -gt $response.Length) {
        throw "Malformed DNS RDATA"
    }
    $rdata = $response[$offset..($offset + $rdlength - 1)]
    $offset += $rdlength

    $value = if ($type -eq 1 -and $rdlength -eq 4) {
        Parse-Ipv4 -Bytes $rdata
    } elseif ($type -eq 5) {
        (Read-DnsName -Data $response -Offset ($offset - $rdlength)).Name
    } else {
        ($rdata | ForEach-Object { $_.ToString("X2") }) -join ""
    }

    $answers += [pscustomobject]@{
        Name  = $rrName.Name
        Type  = $type
        Class = $class
        TTL   = $ttl
        Data  = $value
    }
}

Write-Host "Server  : $Server`:$Port"
Write-Host "Query   : $Name"
Write-Host "Resp ID : $respId (sent $id)"
Write-Host ("Flags   : 0x{0:X4}" -f $flags)
Write-Host "RCode   : $rcodeText"
Write-Host "Counts  : QD=$qdcount AN=$ancount NS=$nscount AR=$arcount"

if ($answers.Count -gt 0) {
    Write-Host ""
    Write-Host "Answers:"
    $answers | Format-Table -AutoSize
}
