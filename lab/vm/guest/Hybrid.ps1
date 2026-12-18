# Isolated guest only. COM1 carries measurements, never commands.
$ErrorActionPreference='Stop'
if($env:COMPUTERNAME -ne 'ZAKOPW-LAB' -or !(Test-Path C:\Lab\guest.marker)){throw 'Guest only'}
Set-Location C:\Lab
$port=New-Object System.IO.Ports.SerialPort 'COM1',115200
$port.Open()
function Record-Hybrid([string]$line){$port.WriteLine("$(Get-Date -Format HH:mm:ss.fff) $line");Write-Host $line}
function Start-Policy([string]$name,[switch]$Immediate,[switch]$AutoGateway,[switch]$Online){
    $command=if($Online){'lab-online'}elseif($AutoGateway){'lab-failover'}else{'lab-routes'}
    if($systemDNS){$command='lab-dns'}
    $script:ctl=Start-Process C:\Lab\zakopw.exe -ArgumentList "$command hybrid-vm.json" -WorkingDirectory C:\Lab -WindowStyle Hidden -RedirectStandardError "$name.err" -RedirectStandardOutput "$name.out" -PassThru
    for($i=0;$i -lt 1000;$i++){
        Start-Sleep -Milliseconds 15
        if($ctl.HasExited){throw "Controller exited $($ctl.ExitCode)"}
        if(Select-String -Path "$name.out" -Pattern 'active routes:' -Quiet){break}
    }
    if($i -eq 1000){throw 'Controller startup timeout'}
    Get-Content "$name.out" | ForEach-Object {Record-Hybrid "$name $_"}
    if($Immediate){return}
    if($ctl.HasExited){throw "Controller stopped before measurement"}
    Assert-Paths 6
}
function Assert-Paths([int]$count){
    $rows=@(Get-NetRoute -InterfaceIndex $idx -ErrorAction SilentlyContinue | Where-Object NextHop -in '172.31.254.2','fd73:616b:6f70::2')
    Record-Hybrid "managed=$($rows.Count) prefixes=$($rows.DestinationPrefix -join ',')"
    if($rows.Count -ne $count){throw "Expected $count routes"}
    foreach($dst in $other){
        $route=Find-NetRoute -RemoteIPAddress $dst | Where-Object NextHop
        if($route.InterfaceIndex -ne $nic.ifIndex -or $route.NextHop -notin '10.77.0.2','fd77::2'){throw "Primary path lost $dst"}
    }
}
function Test-Paths([string]$phase,[string]$app,[string[]]$targets,[string]$mode='test'){
    foreach($dst in $targets){
        $address=if($dst.Contains(':')){"[$dst]:39091"}else{"$dst"+':39091'}
        & ".\$app.exe" $mode $address | ForEach-Object {Record-Hybrid "FLOW $phase $app $_"}
        if($LASTEXITCODE){throw "Probe failed $phase $app $dst"}
    }
}
function Assert-Guard {
    foreach($dst in $other){
        $ip=[Net.IPAddress]::Parse($dst)
        $src=if($dst.Contains(':')){'fd73:616b:6f70::1'}else{'172.31.254.1'}
        foreach($proto in 'Tcp','Udp'){
            $kind=if($proto -eq 'Tcp'){'Stream'}else{'Dgram'}
            $s=[Net.Sockets.Socket]::new($ip.AddressFamily,$kind,$proto)
            try{
                $s.Bind([Net.IPEndPoint]::new([Net.IPAddress]::Parse($src),0))
                $s.Connect($ip,39091)
                if($proto -eq 'Udp'){
                    # UDP sends may complete even when blocked. Require no echo
                    # and check both the TUN log and Ethernet capture offline.
                    $s.ReceiveTimeout=600
                    [void]$s.Send([Text.Encoding]::ASCII.GetBytes('zakopw-probe/1'))
                    [void]$s.Receive([byte[]]::new(32))
                }
                throw "Guard missed $proto $dst"
            }catch{
                $ex=$_.Exception.GetBaseException()
                if($ex.NativeErrorCode -ne 10013 -and !($proto -eq 'Udp' -and $ex.NativeErrorCode -eq 10060)){throw}
                Record-Hybrid "BLOCK $proto $dst code=$($ex.NativeErrorCode)"
            }finally{$s.Dispose()}
        }
    }
}
$other=@('203.0.113.21','2001:db8:77::21')
$match=@('203.0.113.20','2001:db8:77::20')
$handover=Test-Path "$PSScriptRoot\Exercise.ps1"
$outage=Test-Path "$PSScriptRoot\Fault.ps1"
$systemDNS=Test-Path "$PSScriptRoot\SystemDNS.ps1"
function Wait-PreferredIP($adapter,[string[]]$addresses){
    foreach($address in $addresses){
        for($i=0;$i -lt 80;$i++){
            if(Get-NetIPAddress -IPAddress $address -InterfaceIndex $adapter.ifIndex -AddressState Preferred -ErrorAction SilentlyContinue){break}
            Start-Sleep -Milliseconds 200
        }
        if($i -eq 80){throw "No preferred $address"}
    }
}
try{
    Record-Hybrid 'START HYBRID'
    $nic=Get-NetAdapter | Where-Object MacAddress -eq '52-54-00-77-00-10'
    if(@($nic).Count -ne 1 -or $nic.Status -ne 'Up' -or !(Confirm-SecureBootUEFI)){throw 'Guest preflight failed'}
    if(Get-Service ProtonVPNCallout -ErrorAction SilentlyContinue){throw 'Use clean guest'}
    foreach($item in @(
        @{IPAddress='10.77.0.10'; PrefixLength=24; DefaultGateway='10.77.0.2'},
        @{IPAddress='fd77::10'; PrefixLength=64; DefaultGateway='fd77::2'}
    )){
        if(!(Get-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress $item.IPAddress -ErrorAction SilentlyContinue)){
            New-NetIPAddress -InterfaceIndex $nic.ifIndex -PolicyStore ActiveStore @item | Out-Null
        }
    }
    Copy-Item "$PSScriptRoot\*.exe","$PSScriptRoot\hybrid-vm.json" . -Force
    Copy-Item .\probe.exe .\selected.exe -Force
    Copy-Item .\probe.exe .\direct.exe -Force
    $inf="$PSScriptRoot\ProtonVPN.CalloutDriver.inf"
    if(Test-Path "$PSScriptRoot\Performance.ps1"){
        . "$PSScriptRoot\Performance.ps1"
        Test-Performance
        return
    }
    & pnputil.exe /add-driver $inf /install > install.txt
    if(!(Test-Path HKLM:\SYSTEM\CurrentControlSet\Services\ProtonVPNCallout)){
        Start-Process rundll32.exe -ArgumentList "setupapi.dll,InstallHinfSection DefaultInstall 132 $inf" -Wait -WindowStyle Hidden
    }
    & sc.exe start ProtonVPNCallout | Out-Null
    if($LASTEXITCODE -notin 0,1056){throw "driver start error $LASTEXITCODE"}
    $loaded=$true
    Record-Hybrid 'SecureBoot=true driver=running'
    if(Test-Path "$PSScriptRoot\Lifecycle.ps1"){
        . "$PSScriptRoot\Lifecycle.ps1"
        Test-Lifecycle
        return
    }
    if($outage){
        . "$PSScriptRoot\Fault.ps1"
        $cfg=Get-Content hybrid-vm.json -Raw | ConvertFrom-Json
        $cfg.server='203.0.113.2:1080'
        $cfg|ConvertTo-Json|Set-Content hybrid-vm.json -Encoding ascii
    }
    if($handover){
        . "$PSScriptRoot\Exercise.ps1"
        Initialize-Handover
    }
    Wait-PreferredIP $nic @('10.77.0.10','fd77::10')
    $render='render'
    if($systemDNS){
        . "$PSScriptRoot\SystemDNS.ps1"
        Initialize-SystemDNS
        if(Test-Path "$PSScriptRoot\UpdateRules.ps1"){
            . "$PSScriptRoot\UpdateRules.ps1"
            Initialize-LiveRules
        }
        & .\zakopw.exe domain-set hybrid-vm.json | Set-Content zakopw-domains.json -Encoding ascii
        if($LASTEXITCODE){throw 'domain-set failed'}
        $render='render-dns'
        $env:ZAKOPW_CORE_SECRET=[guid]::NewGuid().ToString('N')
    }
    & .\zakopw.exe $render hybrid-vm.json | Set-Content tun.json -Encoding ascii
    if($LASTEXITCODE){throw 'render failed'}
    $core=Start-Process C:\Lab\bin\sing-box.exe -WorkingDirectory C:\Lab -ArgumentList 'run -c tun.json' -RedirectStandardError tun.err -RedirectStandardOutput tun.out -WindowStyle Hidden -PassThru
    for($i=0;$i -lt 40;$i++){
        if($core.HasExited){throw 'sing-box exited'}
        $ip=Get-NetIPAddress -IPAddress 172.31.254.1 -ErrorAction SilentlyContinue
        if($ip -and $ip.InterfaceAlias -eq 'ZakopW-Lab'){break}
        Start-Sleep 1
    }
    if(!$ip -or $ip.InterfaceAlias -ne 'ZakopW-Lab'){throw 'Missing TUN'}
    $idx=$ip.InterfaceIndex
    foreach($ix in $idx,$nic.ifIndex){
        foreach($af in 'IPv4','IPv6'){
            Set-NetIPInterface -InterfaceIndex $ix -AddressFamily $af -Forwarding Disabled -WeakHostSend Disabled -WeakHostReceive Disabled -PolicyStore ActiveStore
        }
    }
    $fw=New-NetFirewallRule -DisplayName 'ZakopW hybrid guest' -Program 'C:\Lab\bin\sing-box.exe' -Direction Inbound -Action Allow -InterfaceAlias 'ZakopW-Lab' -PolicyStore ActiveStore
    if($systemDNS){
        if(Test-Path "$PSScriptRoot\HeldEdits.ps1"){
            . "$PSScriptRoot\HeldEdits.ps1"
            Test-HeldEdits
            return
        }
        if(Test-Path "$PSScriptRoot\UpdateRules.ps1"){Test-LiveRules;return}
        Test-SystemDNS
        return
    }
    if($handover -and $outage){
        . "$PSScriptRoot\Switch.ps1"
        if(Test-Path "$PSScriptRoot\WAN.ps1"){
            Copy-Item "$PSScriptRoot\roots.pem" . -Force
            . "$PSScriptRoot\WAN.ps1"
            Test-Online
            return
        }
        Test-Failover
        return
    }
    if($handover){Test-Handover;return}
    if($outage){Test-GatewayOutage;return}
    Assert-Paths 0
    Test-Paths before selected ($other+$match)
    Start-Policy first
    $fake=@()
    foreach($type in 'dns4','dns6'){
        $addr=& .\direct.exe $type voice.example.test
        if($LASTEXITCODE -or !$addr){throw 'DNS failed'}
        $fake+=$addr
        Record-Hybrid "DNS $type $addr"
    }
    foreach($app in 'direct','selected'){
        Test-Paths active $app ($other+$match+$fake)
    }
    Start-Sleep 6
    Assert-Paths 6
    if($ctl.HasExited){throw 'Controller renewal failed'}
    $ctl.Kill()
    $ctl.WaitForExit()
    Record-Hybrid 'controller killed'
    Start-Sleep 2
    $guard=Get-Process wfp-route -ErrorAction Stop
    Record-Hybrid 'guard retained'
    Test-Paths eof selected $other
    for($i=0;$i -lt 35;$i++){
        if(!(Get-NetRoute -InterfaceIndex $idx -ErrorAction SilentlyContinue | Where-Object NextHop -in '172.31.254.2','fd73:616b:6f70::2')){break}
        Start-Sleep 1
    }
    Assert-Paths 0
    if(!$guard.WaitForExit(9000)){throw 'Guard did not expire'}
    Record-Hybrid 'guard expired'
    Test-Paths expired selected $match
    Start-Policy second
    Test-Paths restart selected $other
    Test-Paths restart direct $other
    $helper=Get-Process wfp-route
    if(@($helper).Count -ne 1 -or $helper.Path -ne 'C:\Lab\wfp-route.exe'){throw 'Unexpected helper'}
    $helper.Kill()
    if(!$ctl.WaitForExit(7000) -or $ctl.ExitCode -eq 0){throw 'Helper failure missed'}
    Record-Hybrid 'helper killed'
    Assert-Paths 0
    Test-Paths after selected ($other+$match)
    if($core.HasExited){throw 'Core did not survive tests'}
    Start-Policy third
    Assert-Guard
    $core.Kill()
    $core.WaitForExit()
    if(!$ctl.WaitForExit(9000) -or $ctl.ExitCode -eq 0){throw 'Core failure missed'}
    if(Get-Process wfp-route -ErrorAction SilentlyContinue){throw 'Orphan WFP after core failure'}
    Record-Hybrid 'core killed'
    Assert-Paths 0
    Test-Paths coreoff selected ($other+$match)
    Record-Hybrid 'PASS HYBRID'
}catch{
    Record-Hybrid "FAILED $_ at $($_.InvocationInfo.ScriptLineNumber)"
}finally{
    if($ctl -and !$ctl.HasExited){$ctl.Kill();$ctl.WaitForExit();Start-Sleep 1}
    if($fw){Remove-NetFirewallRule -InputObject $fw -ErrorAction Continue}
    if($core -and !$core.HasExited){$core.Kill();$core.WaitForExit()}
    foreach($file in 'first.err','second.err','third.err','missing.err','conflict.err','tun.err'){
        Get-Content $file -ErrorAction SilentlyContinue | ForEach-Object {Record-Hybrid "core.log $file $_"}
    }
    if($loaded){& sc.exe stop ProtonVPNCallout | Out-Null;Record-Hybrid "driver stop=$LASTEXITCODE"}
    Record-Hybrid 'END HYBRID'
    $port.Dispose()
}
