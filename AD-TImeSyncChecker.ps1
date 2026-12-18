<# 
.SYNOPSIS
    Проверка согласованности службы времени Active Directory
.DESCRIPTION
    Проверятеся доступность NTP службы на котроллере домена,
    Запрашивается время с каждого контроллера,
    Производится анализ на согласованность времени
    Генерирует HTML-отчет с результатами тестов.
.NOTES
    Совместим с Windows PowerShell 5.1 и PowerShell 7. 
#>
import-module ./Test-NetServicesUdpV2.psm1
import-module ActiveDirectory

$DomainControllers = Get-ADDomainController -Filter * | Select-Object -ExpandProperty HostName

 $DomainControllers | ForEach-Object {
    $ADDC = $_
    Write-Verbose "Проверка NTP службы на контроллере домена: $ADDC"
    $NtpResult = Test-NtpOverUdp -NtpServer $ADDC
    if ($NtpResult.Status -eq "Success") {
        Write-Verbose "NTP служба доступна на контроллере домена: $ADDC"
        Write-Verbose "Время с контроллера домена ${ADDC}: $($NtpResult.Time)"
    } else {
        Write-Warning "NTP служба недоступна на контроллере домена: $ADDC"
    }
    Write-Verbose "--------------------------------------------------"
    Write-Verbose "Проверка согласованности времени на контроллере домена: $ADDC"
    Invoke-Command -ComputerName $ADDC -ScriptBlock {
        Get-Date
    }
}
