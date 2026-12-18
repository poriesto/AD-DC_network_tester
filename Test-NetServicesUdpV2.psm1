<#
.SYNOPSIS
    Модуль для проверки UDP-сервисов: DNS (53), NTP (123), Syslog (514).
.DESCRIPTION
    Предоставляет функции:
      - Test-UdpPort        : базовая проверка UDP-порта с поддержкой режима без ожидания ответа
      - New-DnsQueryBytes   : формирование DNS A-запроса
      - Test-DnsOverUdp     : проверка DNS over UDP с парсингом ответа
      - Test-NtpOverUdp     : проверка NTP over UDP с расчётом оффсета времени
      - Test-SyslogUdp      : отправка тестового syslog-сообщения (без ожидания ответа)

    Все функции поддерживают:
      - TargetAddress  : явное указание цели проверки (сервера).
      - SourceAddress  : явное указание локального IP-адреса (источника) для отправки UDP.
.NOTES
    Совместим с Windows PowerShell 5.1+ и PowerShell 7+.
#>

#region Helper functions

function Add-UInt16BE {
    param(
        $List,
        [uint16]$Value
    )

    if ($null -eq $List -or $List -isnot [System.Collections.Generic.List[byte]]) {
        throw "Add-UInt16BE: -List must be a non-null List[byte]"
    }

    $bytes = [BitConverter]::GetBytes($Value)
    if ([BitConverter]::IsLittleEndian) {
        [Array]::Reverse($bytes)
    }

    $List.AddRange($bytes)
}

#endregion

#region Test-UdpPort

function Test-UdpPort {
    [CmdletBinding()]
    param(
        # Цель (сервер)
        [Parameter(Mandatory = $true)]
        [string]$TargetAddress,

        # Порт цели
        [Parameter(Mandatory = $true)]
        [ValidateRange(1, 65535)]
        [int]$Port,

        # Источник (локальный IP)
        [string]$SourceAddress,

        [Parameter(Mandatory = $true)]
        [byte[]]$Payload,

        [ValidateRange(1, 60000)]
        [int]$TimeoutMs = 2000,

        [ValidateRange(1, 65535)]
        [int]$ReceiveBytes = 4096,

        [switch]$NoWait
    )

    $udp = $null
    $sentBytes = 0
    $start = Get-Date

    try {
        if ([string]::IsNullOrWhiteSpace($SourceAddress)) {
            # Без привязки к конкретному локальному адресу
            $udp = New-Object System.Net.Sockets.UdpClient
        }
        else {
            # Привязка к конкретному локальному IP
            $localEP = New-Object System.Net.IPEndPoint(
                [System.Net.IPAddress]::Parse($SourceAddress),
                0
            )
            $udp = New-Object System.Net.Sockets.UdpClient $localEP
        }

        $udp.Client.ReceiveTimeout = $TimeoutMs
        $udp.Connect($TargetAddress, $Port)

        $sentBytes = $udp.Send($Payload, $Payload.Length)
        $elapsedMs = ((Get-Date) - $start).TotalMilliseconds

        if ($NoWait) {
            return [pscustomobject]@{
                TargetAddress   = $TargetAddress
                SourceAddress   = $SourceAddress
                Port            = $Port
                Protocol        = "UDP"
                SentBytes       = $sentBytes
                ReplyLength     = 0
                ReplyBytes      = $null
                Status          = "Sent"
                RemoteAddress   = $null
                RemotePort      = $null
                ElapsedMs       = [math]::Round($elapsedMs, 2)
                Error           = $null
            }
        }

        $remoteEP = New-Object System.Net.IPEndPoint(
            [System.Net.IPAddress]::Any,
            0
        )

        $buffer = $udp.Receive([ref]$remoteEP)

        if ($buffer.Length -gt $ReceiveBytes) {
            $buffer = $buffer[0..($ReceiveBytes - 1)]
        }

        $elapsedMs = ((Get-Date) - $start).TotalMilliseconds

        [pscustomobject]@{
            TargetAddress   = $TargetAddress
            SourceAddress   = $SourceAddress
            Port            = $Port
            Protocol        = "UDP"
            SentBytes       = $sentBytes
            ReplyLength     = $buffer.Length
            ReplyBytes      = $buffer
            Status          = "Reply"
            RemoteAddress   = $remoteEP.Address.ToString()
            RemotePort      = $remoteEP.Port
            ElapsedMs       = [math]::Round($elapsedMs, 2)
            Error           = $null
        }
    }
    catch [System.Net.Sockets.SocketException] {
        $elapsedMs = ((Get-Date) - $start).TotalMilliseconds

        [pscustomobject]@{
            TargetAddress   = $TargetAddress
            SourceAddress   = $SourceAddress
            Port            = $Port
            Protocol        = "UDP"
            SentBytes       = $sentBytes
            ReplyLength     = 0
            ReplyBytes      = $null
            Status          = if ($sentBytes -gt 0) { "Timeout" } else { "SendError" }
            RemoteAddress   = $null
            RemotePort      = $null
            ElapsedMs       = [math]::Round($elapsedMs, 2)
            Error           = $_.Exception.Message
        }
    }
    catch {
        $elapsedMs = ((Get-Date) - $start).TotalMilliseconds

        [pscustomobject]@{
            TargetAddress   = $TargetAddress
            SourceAddress   = $SourceAddress
            Port            = $Port
            Protocol        = "UDP"
            SentBytes       = $sentBytes
            ReplyLength     = 0
            ReplyBytes      = $null
            Status          = "Error"
            RemoteAddress   = $null
            RemotePort      = $null
            ElapsedMs       = [math]::Round($elapsedMs, 2)
            Error           = $_.Exception.Message
        }
    }
    finally {
        if ($null -ne $udp) {
            $udp.Close()
            $udp.Dispose()
        }
    }
}

#endregion

#region DNS functions

function New-DnsQueryBytes {
    param(
        [string]$QueryName,
        [uint16]$TransactionId = 0
    )

    if ($TransactionId -eq 0) {
        $TransactionId = [uint16](Get-Random -Minimum 1 -Maximum 65535)
    }

    foreach ($label in $QueryName.Split('.')) {
        if ([string]::IsNullOrEmpty($label)) { continue }
        if ($label.Length -gt 63) {
            throw "DNS label '$label' exceeds 63 characters"
        }
    }

    $packet = New-Object System.Collections.Generic.List[byte]

    Add-UInt16BE -List $packet -Value $TransactionId
    Add-UInt16BE -List $packet -Value 0x0100
    Add-UInt16BE -List $packet -Value 1
    Add-UInt16BE -List $packet -Value 0
    Add-UInt16BE -List $packet -Value 0
    Add-UInt16BE -List $packet -Value 0

    foreach ($label in $QueryName.Split('.')) {
        if ([string]::IsNullOrEmpty($label)) { continue }
        $packet.Add([byte]$label.Length)
        $packet.AddRange([System.Text.Encoding]::ASCII.GetBytes($label))
    }
    $packet.Add(0)

    Add-UInt16BE -List $packet -Value 1
    Add-UInt16BE -List $packet -Value 1

    $packet.ToArray()
}

function Test-DnsOverUdp {
    [CmdletBinding()]
    param(
        # Цель (DNS-сервер)
        [Parameter(Mandatory = $true)]
        [string]$TargetAddress,

        # Для совместимости
        [string]$DnsServer,

        [Parameter(Mandatory = $true)]
        [string]$QueryName,

        [string]$SourceAddress,

        [ValidateRange(1, 60000)]
        [int]$TimeoutMs = 2000
    )

    # Поддержка старого параметра -DnsServer
    if ([string]::IsNullOrWhiteSpace($TargetAddress) -and -not [string]::IsNullOrWhiteSpace($DnsServer)) {
        $TargetAddress = $DnsServer
    }

    $transactionId = [uint16](Get-Random -Minimum 1 -Maximum 65535)
    $dnsQuery = New-DnsQueryBytes -QueryName $QueryName -TransactionId $transactionId

    $result = Test-UdpPort `
        -TargetAddress $TargetAddress `
        -SourceAddress $SourceAddress `
        -Port 53 `
        -Payload $dnsQuery `
        -TimeoutMs $TimeoutMs

    if ($result.Status -ne "Reply" -or $result.ReplyLength -eq 0) {
        return [pscustomobject]@{
            Service         = "DNS"
            TargetAddress   = $TargetAddress
            SourceAddress   = $SourceAddress
            Query           = $QueryName
            Protocol        = "UDP"
            Port            = 53
            IsReply         = $false
            RCode           = $null
            RCodeText       = "NoResponse/Timeout"
            ReplyLength     = 0
            Status          = "Error"
            Error           = $result.Error
        }
    }

    $respBytes = $result.ReplyBytes

    if ($respBytes.Length -lt 12) {
        return [pscustomobject]@{
            Service         = "DNS"
            TargetAddress   = $TargetAddress
            SourceAddress   = $SourceAddress
            Query           = $QueryName
            Protocol        = "UDP"
            Port            = 53
            IsReply         = $false
            RCode           = $null
            RCodeText       = "InvalidResponse"
            ReplyLength     = $respBytes.Length
            Status          = "Error"
            Error           = "DNS response shorter than 12 bytes"
        }
    }

    # Парсим header
    $respId = ([uint16]$respBytes[0] -shl 8) -bor [uint16]$respBytes[1]
    $flagsVal = ([uint16]$respBytes[2] -shl 8) -bor [uint16]$respBytes[3]

    $qr   = ($flagsVal -band 0x8000) -shr 15
    $rcode = $flagsVal -band 0x000F
    $tc   = ($flagsVal -band 0x0200) -shr 10

    $idMatch = $respId -eq $transactionId

    [pscustomobject]@{
        Service         = "DNS"
        TargetAddress   = $TargetAddress
        SourceAddress   = $SourceAddress
        Query           = $QueryName
        Protocol        = "UDP"
        Port            = 53
        IsReply         = $qr -eq 1
        TransactionId   = $transactionId
        ResponseId      = $respId
        IdMatch         = $idMatch
        RCode           = $rcode
        RCodeText       = switch ($rcode) {
            0 { "NoError" }
            1 { "FormErr" }
            2 { "ServFail" }
            3 { "NXDomain" }
            5 { "Refused" }
            default { "Other" }
        }
        Truncated       = $tc -eq 1
        ReplyLength     = $respBytes.Length
        Status          = if ($qr -eq 1 -and $rcode -eq 0 -and $idMatch) { "OK" } else { "Error" }
        Error           = if (-not $idMatch) {
            "Transaction ID mismatch: sent 0x{0:X4}, received 0x{1:X4}" -f $transactionId, $respId
        }
        else {
            $null
        }
    }
}

#endregion

#region NTP functions

function Test-NtpOverUdp {
    [CmdletBinding()]
    param(
        # Цель (NTP-сервер)
        [Parameter(Mandatory = $true)]
        [string]$TargetAddress,

        # Для совместимости
        [string]$NtpServer,

        [string]$SourceAddress,

        [ValidateRange(1, 60000)]
        [int]$TimeoutMs = 2000
    )

    if ([string]::IsNullOrWhiteSpace($TargetAddress) -and -not [string]::IsNullOrWhiteSpace($NtpServer)) {
        $TargetAddress = $NtpServer
    }

    # 48-байтный NTP-пакет: версия 4, режим 3 (client)
    $ntpPacket = New-Object byte[] 48
    $ntpPacket[0] = 0x23  # LI=0, VN=4, Mode=3

    $result = Test-UdpPort `
        -TargetAddress $TargetAddress `
        -SourceAddress $SourceAddress `
        -Port 123 `
        -Payload $ntpPacket `
        -TimeoutMs $TimeoutMs

    $localTimeUtc = (Get-Date).ToUniversalTime()

    if ($result.Status -ne "Reply" -or $result.ReplyLength -lt 48) {
        return [pscustomobject]@{
            Service         = "NTP"
            TargetAddress   = $TargetAddress
            SourceAddress   = $SourceAddress
            Protocol        = "UDP"
            Port            = 123
            Mode            = $null
            Stratum         = $null
            LeapIndicator   = $null
            ServerTime      = $null
            LocalTime       = $localTimeUtc
            OffsetSec       = $null
            ReplyLength     = $result.ReplyLength
            Status          = "Error"
            Error           = $result.Error
        }
    }

    $resp = $result.ReplyBytes

    $mode = $resp[0] -band 0x07
    $stratum = $resp[1]
    $leapIndicator = ($resp[0] -shr 6) -band 0x03

    $intPart = ([uint32]$resp[40] -shl 24) -bor
               ([uint32]$resp[41] -shl 16) -bor
               ([uint32]$resp[42] -shl 8) -bor
               ([uint32]$resp[43])

    $fracPart = ([uint32]$resp[44] -shl 24) -bor
                ([uint32]$resp[45] -shl 16) -bor
                ([uint32]$resp[46] -shl 8) -bor
                ([uint32]$resp[47])

    $ntpEpoch = Get-Date -Year 1900 -Month 1 -Day 1 -Hour 0 -Minute 0 -Second 0
    $serverTime = $ntpEpoch.AddSeconds(
        [double]$intPart + ([double]$fracPart / 4294967296.0)
    )

    $offsetSec = ($serverTime - $localTimeUtc).TotalSeconds

    $status = if (
        $mode -eq 4 -and
        $stratum -ge 1 -and
        $stratum -le 15 -and
        $leapIndicator -ne 3
    ) {
        "OK"
    }
    else {
        "Error"
    }

    [pscustomobject]@{
        Service         = "NTP"
        TargetAddress   = $TargetAddress
        SourceAddress   = $SourceAddress
        Protocol        = "UDP"
        Port            = 123
        Mode            = $mode
        Stratum         = $stratum
        LeapIndicator   = $leapIndicator
        ServerTime      = $serverTime
        LocalTime       = $localTimeUtc
        OffsetSec       = [math]::Round($offsetSec, 3)
        ReplyLength     = $resp.Length
        Status          = $status
        Error           = $null
    }
}

#endregion

#region Syslog functions

function Test-SyslogUdp {
    [CmdletBinding()]
    param(
        # Цель (syslog-сервер)
        [Parameter(Mandatory = $true)]
        [string]$TargetAddress,

        # Для совместимости
        [string]$Server,

        [string]$SourceAddress,

        [string]$Message = "Test syslog message from PowerShell",

        [ValidateRange(1, 60000)]
        [int]$TimeoutMs = 1000
    )

    if ([string]::IsNullOrWhiteSpace($TargetAddress) -and -not [string]::IsNullOrWhiteSpace($Server)) {
        $TargetAddress = $Server
    }

    $syslogMsg = "<14>$Message"
    $payload = [System.Text.Encoding]::ASCII.GetBytes($syslogMsg)

    $result = Test-UdpPort `
        -TargetAddress $TargetAddress `
        -SourceAddress $SourceAddress `
        -Port 514 `
        -Payload $payload `
        -TimeoutMs $TimeoutMs `
        -NoWait

    [pscustomobject]@{
        Service       = "Syslog"
        TargetAddress = $TargetAddress
        SourceAddress = $SourceAddress
        Port          = 514
        Protocol      = "UDP"
        SentBytes     = $result.SentBytes
        Status        = $result.Status
        ElapsedMs     = $result.ElapsedMs
        Error         = $result.Error
        Note          = "UDP syslog обычно не отправляет ответ; доставку проверяйте на сервере"
    }
}

#endregion

# Экспорт функций при использовании как модуля
Export-ModuleMember -Function `
    Test-UdpPort,
    New-DnsQueryBytes,
    Test-DnsOverUdp,
    Test-NtpOverUdp,
    Test-SyslogUdp