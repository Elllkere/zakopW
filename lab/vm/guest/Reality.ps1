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
    if(Test-Path "$PSScriptRoot\Service.ps1"){
        $other=Get-NetAdapter|Where-Object MacAddress -eq '52-54-00-77-00-11'
        if(@($other).Count -ne 1 -or $other.Status -ne 'Up'){throw 'second adapter'}
        Set-NetIPInterface -InterfaceIndex $other.ifIndex -AddressFamily IPv4 -InterfaceMetric 500 -PolicyStore ActiveStore
        if(!(Get-NetIPAddress -InterfaceIndex $other.ifIndex -IPAddress 10.0.3.15 -ErrorAction SilentlyContinue)){
            New-NetIPAddress -InterfaceIndex $other.ifIndex -IPAddress 10.0.3.15 -PrefixLength 24 -DefaultGateway 10.0.3.2 -PolicyStore ActiveStore |Out-Null
        }
    }
    if(!(Confirm-SecureBootUEFI)){throw 'secure boot'}
    if((Test-Path "$PSScriptRoot\PortableBoot.ps1") -and (Test-Path C:\Lab\portable-boot.json)){
        $port.Dispose()
        & 'C:\Lab\PortableBoot.ps1' -Resume
        return
    }
    if(Get-Service ProtonVPNCallout -ErrorAction SilentlyContinue){throw 'driver'}
    if(!(Get-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress 10.0.2.15 -ErrorAction SilentlyContinue)){
        New-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress 10.0.2.15 -PrefixLength 24 -DefaultGateway 10.0.2.2 -PolicyStore ActiveStore | Out-Null
    }
    $portable=Test-Path "$PSScriptRoot\Portable.ps1"
    $trial=(Test-Path "$PSScriptRoot\CoreTrial.ps1") -or (Test-Path "$PSScriptRoot\XrayDesktop.ps1")
    if(Test-Path "$PSScriptRoot\bin\xray.exe"){
        New-Item -ItemType Directory -Force C:\Lab\bin |Out-Null
        Copy-Item "$PSScriptRoot\bin\*" C:\Lab\bin -Force
    }

    if(!$trial -and !$portable -and !(Test-Path "$PSScriptRoot\global-voice.test") -and !(Get-NetRoute -InterfaceIndex $nic.ifIndex -DestinationPrefix '::/0' -ErrorAction SilentlyContinue)){
        # A lab-only IPv6 default satisfies the dual-stack WFP preflight. All internet probes use tcp4.
        New-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress 'fd77::10' -PrefixLength 64 -DefaultGateway 'fd77::2' -PolicyStore ActiveStore | Out-Null
    }
    if($other){Set-DnsClientServerAddress -InterfaceIndex $other.ifIndex -ServerAddresses '10.0.3.3'}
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
    if($portable){
        Record-Reality "PORTABLE secureBoot=True"
    }else{
        $inf="$PSScriptRoot\ProtonVPN.CalloutDriver.inf"
        & pnputil.exe /add-driver $inf /install > install.txt
        if(!(Test-Path HKLM:\SYSTEM\CurrentControlSet\Services\ProtonVPNCallout)){
            Start-Process rundll32.exe -ArgumentList "setupapi.dll,InstallHinfSection DefaultInstall 132 $inf" -Wait -WindowStyle Hidden
        }
        & sc.exe start ProtonVPNCallout | Out-Null
        if($LASTEXITCODE -notin 0,1056){throw 'driver start'}
        $loaded=$true
    }
    foreach($af in 'IPv4','IPv6'){
        Set-NetIPInterface -InterfaceIndex $nic.ifIndex -AddressFamily $af -Forwarding Disabled -WeakHostSend Disabled -WeakHostReceive Disabled -PolicyStore ActiveStore
    }
    $clientDir='C:\Lab'
    if($trial){
        if(Get-NetRoute -DestinationPrefix '::/0' -ErrorAction SilentlyContinue){throw 'unexpected IPv6 gateway'}
        Record-Reality 'TRIAL IPv4-only firewallFixture=False'
    }elseif($portable){
        if(Get-NetRoute -DestinationPrefix '::/0' -ErrorAction SilentlyContinue){throw 'unexpected IPv6 gateway'}
        Record-Reality 'PORTABLE IPv4-only firewallFixture=False'
    }else{
        $fw=New-NetFirewallRule -DisplayName 'ZakopW guest Reality' -Program "$clientDir\bin\xray.exe" -Direction Inbound -Action Allow -LocalAddress '172.31.254.1','fd73:616b:6f70::1' -PolicyStore ActiveStore
    }
    Record-Reality 'GUEST ready'
    if(Test-Path "$PSScriptRoot\datagram.test"){Copy-Item "$PSScriptRoot\datagram.test" .}
    if(Test-Path "$PSScriptRoot\switch.test"){Copy-Item "$PSScriptRoot\switch.test" .}
    if($portable){
        . "$PSScriptRoot\RealityFaults.ps1"
        . "$PSScriptRoot\Portable.ps1"
        Test-Portable
        if($rebootPending){return}
    }elseif(Test-Path "$PSScriptRoot\Desktop.ps1"){
        . "$PSScriptRoot\RealityFaults.ps1"
        . "$PSScriptRoot\Desktop.ps1"
        if(Test-Path "$PSScriptRoot\Service.ps1"){
            . "$PSScriptRoot\Service.ps1"
            Test-ServiceDesktop $file[0]
        }else{Test-Desktop $file[0]}
    }elseif($trial -and !(Test-Path "$PSScriptRoot\RealityVoice.ps1")){
        . "$PSScriptRoot\RealityFaults.ps1"
        . "$PSScriptRoot\Overlap.ps1"
        . "$PSScriptRoot\CoreTrial.ps1"
        Test-CoreTrial $file[0]
    }elseif(!$trial -and (Test-Path "$PSScriptRoot\RealityFaults.ps1")){
        . "$PSScriptRoot\RealityFaults.ps1"
        Test-RealityFaults $file[0]
    }elseif(Test-Path "$PSScriptRoot\RealityVoice.ps1"){
        . "$PSScriptRoot\RealityVoice.ps1"
        Test-RealityVoice $file[0]
    }else{
        & .\reality.exe $file[0] 2>$null|ForEach-Object {Record-Reality $_}
        if($LASTEXITCODE){throw 'test failed'}
    }
    if((Get-DnsClientNrptRule) -or (Test-Path C:\Lab\zakopw-nrpt.json) -or (Get-Process xray,zakopw,wfp-route -ErrorAction SilentlyContinue) -or (Get-NetIPAddress -IPAddress 172.31.254.1 -ErrorAction SilentlyContinue) -or (Get-NetRoute|Where-Object NextHop -in '172.31.254.2','fd73:616b:6f70::2')){throw 'cleanup'}
    Record-Reality 'PASS REALITY'
}catch{
    if($portable){Record-Reality "PORTABLE fail type=$($_.Exception.GetType().Name) source=$([IO.Path]::GetFileName($_.InvocationInfo.ScriptName))"}
    Record-Reality "FAILED stage=$($_.InvocationInfo.ScriptLineNumber)"
}finally{
    if($fw){Remove-NetFirewallRule -InputObject $fw -ErrorAction Continue}
    if($loaded){& sc.exe stop ProtonVPNCallout | Out-Null;Record-Reality "driver stop=$LASTEXITCODE"}
    if($port.IsOpen){
        if(!$rebootPending){Record-Reality 'END REALITY'}
        $port.Dispose()
    }
}
