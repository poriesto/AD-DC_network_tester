# Test-NetServicesUdp.ps1
# Функции для проверки DNS over UDP (53) и NTP over UDP (123)

function Test-DnsOverUdp {
    param(
        [Parameter(Mandatory = $true)]
        [string]$DnsServer,

        [Parameter(Mandatory = $true)]
        [string]$QueryName,

        [int]$TimeoutMs = 2000
    )

    $udp = New-Object System.Net.Sockets.UdpClient
    $udp.Client.ReceiveTimeout = $TimeoutMs

    try {
        function Add-UInt16BE([ref]$list, [uint16]$value) {
            $bytes = [BitConverter]::GetBytes($value)
            if ([BitConverter]::IsLittleEndian) {
                [Array]::Reverse($bytes)
            }
            $list.Value.AddRange($bytes)
        }

        $id     = [uint16]0x1234
        $flags  = [uint16]0x0100  # стандартный рекурсивный запрос
        $qdcount = [uint16]1

        $packet = [System.Collections.Generic.List[byte]]::new()

        # Header
        Add-UInt16BE ([ref]$packet) $id
        Add-UInt16BE ([ref]$packet) $flags
        Add-UInt16BE ([ref]$packet) $qdcount   # QDCOUNT
        Add-UInt16BE ([ref]$packet) 0          # ANCOUNT
        Add-UInt16BE ([ref]$packet) 0          # NSCOUNT
        Add-UInt16BE ([ref]$packet) 0          # ARCOUNT

        # Question: имя домена
        foreach ($label in $QueryName.Split('.')) {
            if ([string]::IsNullOrEmpty($label)) { continue }
            $packet.Add([byte]$label.Length)
            $packet.AddRange([System.Text.Encoding]::ASCII.GetBytes($label))
        }
        $packet.Add(0)  # завершающий нулевой байт

        # QTYPE = A (1), QCLASS = IN (1)
        Add-UInt16BE ([ref]$packet) 1  # QTYPE A
        Add-UInt16BE ([ref]$packet) 1  # QCLASS IN

        $bytes = $packet.ToArray()

        $udp.Connect($DnsServer, 53)
        $null = $udp.Send($bytes, $bytes.Length)

        $remoteEP = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
        $respBytes = $udp.Receive([ref]$remoteEP)

        # Парсим флаги ответа (big-endian)
        $flagsVal = ([uint16]$respBytes[2] -shl 8) -bor [uint16]$respBytes[3]

        $qr   = ($flagsVal -band 0x8000) -shr 15  # 1 = ответ
        $rcode = $flagsVal -band 0x000F

        [pscustomobject]@{
            Service     = "DNS"
            Server      = $DnsServer
            Query       = $QueryName
            Protocol    = "UDP"
            Port        = 53
            IsReply     = $qr -eq 1
            RCode       = $rcode
            RCodeText   = switch ($rcode) {
                0 { "NoError" }
                1 { "FormErr" }
                2 { "ServFail" }
                3 { "NXDomain" }
                5 { "Refused" }
                default { "Other" }
            }
            ReplyLength = $respBytes.Length
            Status      = if ($qr -eq 1 -and $rcode -eq 0) { "OK" } else { "Error" }
        }
    }
    catch {
        [pscustomobject]@{
            Service     = "DNS"
            Server      = $DnsServer
            Query       = $QueryName
            Protocol    = "UDP"
            Port        = 53
            IsReply     = $false
            RCode       = $null
            RCodeText   = "NoResponse/Timeout"
            ReplyLength = 0
            Status      = "Error"
            Error       = $_.Exception.Message
        }
    }
    finally {
        $udp.Close()
        $udp.Dispose()
    }
}

function Test-NtpOverUdp {
    param(
        [Parameter(Mandatory = $true)]
        [string]$NtpServer,

        [int]$TimeoutMs = 2000
    )

    $udp = New-Object System.Net.Sockets.UdpClient
    $udp.Client.ReceiveTimeout = $TimeoutMs

    try {
        # 48-байтный NTP-пакет: версия 4, режим 3 (client)
        $packet = New-Object byte[] 48
        $packet[0] = 0x1B  # LI=0, VN=3, Mode=3

        $udp.Connect($NtpServer, 123)
        $null = $udp.Send($packet, $packet.Length)

        $remoteEP = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
        $resp = $udp.Receive([ref]$remoteEP)

        if ($resp.Length -lt 48) {
            throw "Короткий NTP-ответ"
        }

        # Режим ответа (нижние 3 бита)
        $mode = $resp[0] -band 0x07
        # Stratum
        $stratum = $resp[1]

        # Transmit Timestamp (байты 40–47), big-endian
        $intPart = ([uint32]$resp[40] -shl 24) -bor
                   ([uint32]$resp[41] -shl 16) -bor
                   ([uint32]$resp[42] -shl 8) -bor
                   ([uint32]$resp[43])

        $fracPart = ([uint32]$resp[44] -shl 24) -bor
                    ([uint32]$resp[45] -shl 16) -bor
                    ([uint32]$resp[46] -shl 8) -bor
                    ([uint32]$resp[47])

        $ntpEpoch = Get-Date -Year 1900 -Month 1 -Day 1 -Hour 0 -Minute 0 -Second 0
        $serverTime = $ntpEpoch.AddSeconds($intPart).AddSeconds($fracPart / [uint32]::MaxValue)

        # Локальное время в UTC без -Kind
        $localTimeUtc = (Get-Date).ToUniversalTime()

        $offsetSec = ($serverTime - $localTimeUtc).TotalSeconds

        # Статус: OK, если mode=4 (server) и stratum 1..15
        $status = if ($mode -eq 4 -and $stratum -ge 1 -and $stratum -le 15) { "OK" } else { "Error" }

        [pscustomobject]@{
            Service     = "NTP"
            Server      = $NtpServer
            Protocol    = "UDP"
            Port        = 123
            Mode        = $mode
            Stratum     = $stratum
            ServerTime  = $serverTime
            LocalTime   = $localTimeUtc
            OffsetSec   = [math]::Round($offsetSec, 3)
            ReplyLength = $resp.Length
            Status      = $status
        }
    }
    catch {
        $localTimeUtc = (Get-Date).ToUniversalTime()

        [pscustomobject]@{
            Service     = "NTP"
            Server      = $NtpServer
            Protocol    = "UDP"
            Port        = 123
            Mode        = $null
            Stratum     = $null
            ServerTime  = $null
            LocalTime   = $localTimeUtc
            OffsetSec   = $null
            ReplyLength = 0
            Status      = "Error"
            Error       = $_.Exception.Message
        }
    }
    finally {
        $udp.Close()
        $udp.Dispose()
    }
}

# Экспорт функций, если файл импортируется как модуль
if ($MyInvocation.ScriptName -like "*.psm1") {
    Export-ModuleMember -Function Test-DnsOverUdp, Test-NtpOverUdp
}

#$dnsServers = @(
#    @{ Server = "192.168.10.1"; Query = "google.com" }
#    @{ Server = "8.8.8.8";      Query = "google.com" }
#)

#$ntpServers = @(
#    "192.168.10.1"
#    "pool.ntp.org"
#)

#$dnsResults = foreach ($s in $dnsServers) {
#    Test-DnsOverUdp -DnsServer $s.Server -QueryName $s.Query
#}

#$ntpResults = foreach ($s in $ntpServers) {
#    Test-NtpOverUdp -NtpServer $s
#}

#$dnsResults | Format-Table Service, Server, Query, Status, RCodeText, Error
#$ntpResults | Format-Table Service, Server, Status, Stratum, OffsetSec, Error