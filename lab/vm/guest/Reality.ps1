$ErrorActionPreference='Stop'
if($env:COMPUTERNAME -ne 'ZAKOPW-LAB' -or !(Test-Path C:\Lab\guest.marker)){throw 'Only the disposable guest is supported'}
Set-Location C:\Lab
$port=New-Object System.IO.Ports.SerialPort 'COM1',115200
$port.Open()
function Record-Reality([string]$line){$port.WriteLine("$(Get-Date -Format HH:mm:ss) $line")}
try {
    Record-Reality 'START REALITY'
    $nic=Get-NetAdapter|Where-Object MacAddress -eq '52-54-00-77-00-10'
    if(@($nic).Count -ne 1 -or $nic.Status -ne 'Up'){throw 'adapter'}
    if(!(Confirm-SecureBootUEFI)){throw 'secure boot'}
    if(Get-Service ProtonVPNCallout -ErrorAction SilentlyContinue){throw 'driver'}
    if(!(Get-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress 10.0.2.15 -ErrorAction SilentlyContinue)){
        New-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress 10.0.2.15 -PrefixLength 24 -DefaultGateway 10.0.2.2 -PolicyStore ActiveStore | Out-Null
    }
    if(!(Get-NetRoute -InterfaceIndex $nic.ifIndex -DestinationPrefix '::/0' -ErrorAction SilentlyContinue)){
        # A lab-only IPv6 default satisfies the dual-stack WFP preflight. All internet probes use tcp4.
        New-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress 'fd77::10' -PrefixLength 64 -DefaultGateway 'fd77::2' -PolicyStore ActiveStore | Out-Null
    }
    Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses '10.0.2.3'
    Start-Sleep -Seconds 4
    $route=Find-NetRoute -RemoteIPAddress '1.1.1.1'
    Record-Reality "NAT gateway=$('10.0.2.2' -in $route.NextHop) source=$('10.0.2.15' -in $route.IPAddress)"
    $file=@('D:\subscription.txt','E:\subscription.txt','F:\subscription.txt'|Where-Object {Test-Path -LiteralPath $_})
    if($file.Count -ne 1){throw 'input'}
    Copy-Item "$PSScriptRoot\*.exe","$PSScriptRoot\roots.pem" . -Force
    Copy-Item reality.exe selected.exe -Force
    Copy-Item reality.exe control.exe -Force
    '{"mode":"selective","resolver":"10.0.2.3","process":"C:\\Lab\\selected.exe","domains":["api4.ipify.org"]}'|Set-Content reality.json -Encoding ascii
    $inf="$PSScriptRoot\ProtonVPN.CalloutDriver.inf"
    & pnputil.exe /add-driver $inf /install > install.txt
    if(!(Test-Path HKLM:\SYSTEM\CurrentControlSet\Services\ProtonVPNCallout)){
        Start-Process rundll32.exe -ArgumentList "setupapi.dll,InstallHinfSection DefaultInstall 132 $inf" -Wait -WindowStyle Hidden
    }
    & sc.exe start ProtonVPNCallout | Out-Null
    if($LASTEXITCODE -notin 0,1056){throw 'driver start'}
    $loaded=$true
    foreach($af in 'IPv4','IPv6'){
        Set-NetIPInterface -InterfaceIndex $nic.ifIndex -AddressFamily $af -Forwarding Disabled -WeakHostSend Disabled -WeakHostReceive Disabled -PolicyStore ActiveStore
    }
    $fw=New-NetFirewallRule -DisplayName 'ZakopW guest Reality' -Program 'C:\Lab\bin\sing-box.exe' -Direction Inbound -Action Allow -LocalAddress '172.31.254.1','fd73:616b:6f70::1' -PolicyStore ActiveStore
    Record-Reality 'GUEST ready'
    if(Test-Path "$PSScriptRoot\datagram.test"){Copy-Item "$PSScriptRoot\datagram.test" .}
    if(Test-Path "$PSScriptRoot\switch.test"){Copy-Item "$PSScriptRoot\switch.test" .}
    if(Test-Path "$PSScriptRoot\RealityFaults.ps1"){
        . "$PSScriptRoot\RealityFaults.ps1"
        Test-RealityFaults $file[0]
    }elseif(Test-Path "$PSScriptRoot\RealityVoice.ps1"){
        . "$PSScriptRoot\RealityVoice.ps1"
        Test-RealityVoice $file[0]
    }else{
        & .\reality.exe $file[0] 2>$null|ForEach-Object {Record-Reality $_}
        if($LASTEXITCODE){throw 'test failed'}
    }
    if((Get-DnsClientNrptRule) -or (Test-Path C:\Lab\zakopw-nrpt.json) -or (Get-Process sing-box,zakopw,wfp-route -ErrorAction SilentlyContinue) -or (Get-NetIPAddress -IPAddress 172.31.254.1 -ErrorAction SilentlyContinue) -or (Get-NetRoute|Where-Object NextHop -in '172.31.254.2','fd73:616b:6f70::2')){throw 'cleanup'}
    Record-Reality 'PASS REALITY'
}catch{
    Record-Reality "FAILED stage=$($_.InvocationInfo.ScriptLineNumber)"
}finally{
    if($fw){Remove-NetFirewallRule -InputObject $fw -ErrorAction Continue}
    if($loaded){& sc.exe stop ProtonVPNCallout | Out-Null;Record-Reality "driver stop=$LASTEXITCODE"}
    Record-Reality 'END REALITY'
    $port.Dispose()
}
