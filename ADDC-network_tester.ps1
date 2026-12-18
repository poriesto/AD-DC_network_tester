<#
.SYNOPSIS
    Проверяет доступность сетевых служб контроллеров домена Active Directory.
.DESCRIPTION
    Проверяет TCP- и UDP-службы и формирует HTML-отчет с результатами.
    Межконтроллерные проверки запускаются через PowerShell Remoting (WinRM)
    с использованием текущих учетных данных.
.NOTES
    Совместим с Windows PowerShell 5.1 и PowerShell 7.
#>

#Requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$scriptDirectory = Split-Path -Parent $MyInvocation.MyCommand.Path
Import-Module (Join-Path -Path $scriptDirectory -ChildPath 'Test-NetServicesUdp.psm1') -ErrorAction Stop
Import-Module ActiveDirectory -ErrorAction Stop

function Test-UdpService {
    param (
        [Parameter(Mandatory = $true)]
        [string]$ADDC,

        [Parameter(Mandatory = $true)]
        [string]$ServiceName
    )

    switch ($ServiceName) {
        'NTP' {
            return (Test-NtpOverUdp -NtpServer $ADDC).Status
        }
        'DNS' {
            return (Test-DnsOverUdp -DnsServer $ADDC -Query 'test.local').Status
        }
        default {
            Write-Warning "UDP service '$ServiceName' is not implemented. Skipping."
            return 'Skipped'
        }
    }
}

$PortsToCheck = @(
    @{Name = 'LDAP'; Port = 389; Protocol = 'TCP'},
    @{Name = 'LDAPS'; Port = 636; Protocol = 'TCP'},
    @{Name = 'GC'; Port = 3268; Protocol = 'TCP'},
    @{Name = 'GCS'; Port = 3269; Protocol = 'TCP'},
    @{Name = 'Kerberos'; Port = 88; Protocol = 'UDP'},
    @{Name = 'Kerberos-TCP'; Port = 88; Protocol = 'TCP'},
    @{Name = 'DNS'; Port = 53; Protocol = 'UDP'},
    @{Name = 'SMB'; Port = 445; Protocol = 'TCP'},
    @{Name = 'RPC'; Port = 135; Protocol = 'TCP'},
    @{Name = 'RPC-High'; Port = 49152; Protocol = 'TCP'},
    @{Name = 'NetBIOS'; Port = 139; Protocol = 'TCP'},
    @{Name = 'HTTP'; Port = 80; Protocol = 'TCP'},
    @{Name = 'HTTPS'; Port = 443; Protocol = 'TCP'},
    @{Name = 'NTP'; Port = 123; Protocol = 'UDP'}
)

$ADDCs = @(Get-ADDomainController -Filter * | Select-Object -ExpandProperty HostName)
$ADDCResults = foreach ($ADDC in $ADDCs) {
    $results = foreach ($portInfo in $PortsToCheck) {
        if ($portInfo.Protocol -eq 'TCP') {
            $connectionResult = Test-NetConnection -ComputerName $ADDC -Port $portInfo.Port -InformationLevel Quiet
        }
        else {
            $connectionResult = Test-UdpService -ADDC $ADDC -ServiceName $portInfo.Name
        }

        [PSCustomObject]@{
            ServiceName = $portInfo.Name
            Port        = $portInfo.Port
            Protocol    = $portInfo.Protocol
            IsReachable = $connectionResult
        }
    }

    [PSCustomObject]@{
        ADDC    = $ADDC
        Results = @($results)
    }
}

function Get-StatusCssClass {
    param([string]$Status)

    switch -CaseSensitive ($Status) {
        { $_ -in @('True', 'OK', 'Success') } { 'green'; break }
        { $_ -in @('False', 'Error', 'Failed', 'Timeout', 'SendError') } { 'red'; break }
        default { 'yellow' }
    }
}

$reportPath = Join-Path -Path $scriptDirectory -ChildPath 'ADDC-Test-Report.html'
$tableRows = foreach ($domainControllerResult in $ADDCResults) {
    foreach ($portResult in $domainControllerResult.Results) {
        $status = [string]$portResult.IsReachable
        $statusClass = Get-StatusCssClass -Status $status

        $cells = @(
            [System.Net.WebUtility]::HtmlEncode([string]$domainControllerResult.ADDC)
            [System.Net.WebUtility]::HtmlEncode([string]$portResult.ServiceName)
            [System.Net.WebUtility]::HtmlEncode([string]$portResult.Port)
            [System.Net.WebUtility]::HtmlEncode([string]$portResult.Protocol)
        )

        '<tr><td>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td><td class="{4}">{5}</td></tr>' -f `
            $cells[0], $cells[1], $cells[2], $cells[3], $statusClass, [System.Net.WebUtility]::HtmlEncode($status)
    }
}

$udpModuleSource = Get-Content -Path (Join-Path -Path $scriptDirectory -ChildPath 'Test-NetServicesUdp.psm1') -Raw
$interDCResults = foreach ($sourceDC in $ADDCs) {
    $targetDCs = @($ADDCs | Where-Object { $_ -ne $sourceDC })
    if ($targetDCs.Count -eq 0) {
        continue
    }

    $remoteTestConfig = [PSCustomObject]@{
        Source          = $sourceDC
        Targets         = $targetDCs
        Ports           = $PortsToCheck
        UdpModuleSource = $udpModuleSource
    }

    try {
        Invoke-Command -ComputerName $sourceDC -ArgumentList $remoteTestConfig -ErrorAction Stop -ScriptBlock {
            param($Config)

            $udpModule = New-Module -Name 'ADDCNetworkTesterUdp' -ScriptBlock ([scriptblock]::Create($Config.UdpModuleSource))
            Import-Module $udpModule -ErrorAction Stop

            foreach ($targetDC in $Config.Targets) {
                foreach ($portInfo in $Config.Ports) {
                    $testError = $null
                    try {
                        if ($portInfo.Protocol -eq 'TCP') {
                            $connectionResult = Test-NetConnection -ComputerName $targetDC -Port $portInfo.Port -InformationLevel Quiet
                        }
                        else {
                            switch ($portInfo.Name) {
                                'NTP' {
                                    $connectionResult = (Test-NtpOverUdp -NtpServer $targetDC).Status
                                }
                                'DNS' {
                                    $connectionResult = (Test-DnsOverUdp -DnsServer $targetDC -Query 'test.local').Status
                                }
                                default {
                                    $connectionResult = 'Skipped'
                                }
                            }
                        }
                    }
                    catch {
                        $connectionResult = 'Error'
                        $testError = $_.Exception.Message
                    }

                    [PSCustomObject]@{
                        SourceDC    = $Config.Source
                        TargetDC    = $targetDC
                        ServiceName = $portInfo.Name
                        Port        = $portInfo.Port
                        Protocol    = $portInfo.Protocol
                        IsReachable = $connectionResult
                        Error       = $testError
                    }
                }
            }
        }
    }
    catch {
        $remoteError = $_.Exception.Message
        Write-Warning "Unable to run inter-DC checks from '$sourceDC': $remoteError"

        foreach ($targetDC in $targetDCs) {
            foreach ($portInfo in $PortsToCheck) {
                [PSCustomObject]@{
                    SourceDC    = $sourceDC
                    TargetDC    = $targetDC
                    ServiceName = $portInfo.Name
                    Port        = $portInfo.Port
                    Protocol    = $portInfo.Protocol
                    IsReachable = 'Error'
                    Error       = $remoteError
                }
            }
        }
    }
}

$interDCTableRows = foreach ($interDCResult in $interDCResults) {
    $status = [string]$interDCResult.IsReachable
    $statusClass = Get-StatusCssClass -Status $status
    $cells = @(
        [System.Net.WebUtility]::HtmlEncode([string]$interDCResult.SourceDC)
        [System.Net.WebUtility]::HtmlEncode([string]$interDCResult.TargetDC)
        [System.Net.WebUtility]::HtmlEncode([string]$interDCResult.ServiceName)
        [System.Net.WebUtility]::HtmlEncode([string]$interDCResult.Port)
        [System.Net.WebUtility]::HtmlEncode([string]$interDCResult.Protocol)
        [System.Net.WebUtility]::HtmlEncode([string]$interDCResult.Error)
    )

    '<tr><td>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td><td>{4}</td><td class="{5}">{6}</td><td>{7}</td></tr>' -f `
        $cells[0], $cells[1], $cells[2], $cells[3], $cells[4], $statusClass, [System.Net.WebUtility]::HtmlEncode($status), $cells[5]
}

$html = @"
<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>AD DC Network Test Report</title>
<style>
body { font-family: Arial, sans-serif; }
table { border-collapse: collapse; width: 100%; }
th, td { border: 1px solid #999; padding: 8px; text-align: left; }
.green { background-color: #d4edda; }
.red { background-color: #f8d7da; }
.yellow { background-color: #fff3cd; }
</style>
</head>
<body>
<h2>AD DC Network Test Report</h2>
<table>
<thead><tr><th>DomainController</th><th>Service</th><th>Port</th><th>Protocol</th><th>IsReachable</th></tr></thead>
<tbody>
$($tableRows -join [Environment]::NewLine)
</tbody>
</table>
<h2>Inter-DC Connectivity</h2>
<table>
<thead><tr><th>SourceDC</th><th>TargetDC</th><th>Service</th><th>Port</th><th>Protocol</th><th>IsReachable</th><th>Error</th></tr></thead>
<tbody>
$($interDCTableRows -join [Environment]::NewLine)
</tbody>
</table>
</body>
</html>
"@

$html | Out-File -FilePath $reportPath -Encoding utf8
Write-Output "HTML report generated at: $reportPath"
