# Dot-sourced by Hybrid.ps1 on the disposable two-NIC guest only.
if($env:COMPUTERNAME -ne 'ZAKOPW-LAB' -or !(Test-Path C:\Lab\guest.marker) -or $nic.MacAddress -ne '52-54-00-77-00-10'){throw 'Guest only'}
function Set-LinkCost($adapter,[int]$cost){
    foreach($af in 'IPv4','IPv6'){
        Set-NetIPInterface -InterfaceIndex $adapter.ifIndex -AddressFamily $af -InterfaceMetric $cost -Forwarding Disabled -WeakHostSend Disabled -WeakHostReceive Disabled -PolicyStore ActiveStore
    }
}
function Add-Gateways($adapter,[int]$net){
    New-NetRoute -InterfaceIndex $adapter.ifIndex -DestinationPrefix '0.0.0.0/0' -NextHop "10.$net.0.2" -RouteMetric 20 -PolicyStore ActiveStore |Out-Null
    New-NetRoute -InterfaceIndex $adapter.ifIndex -DestinationPrefix '::/0' -NextHop ("fd"+$net+'::2') -RouteMetric 20 -PolicyStore ActiveStore |Out-Null
}
function Remove-Gateway($adapter,[string]$prefix,[string]$gateway){
    $r=Get-NetRoute -InterfaceIndex $adapter.ifIndex -DestinationPrefix $prefix -NextHop $gateway -PolicyStore ActiveStore
    if(@($r).Count -ne 1){throw 'Ambiguous route'}
    Remove-NetRoute -InputObject $r -Confirm:$false
}
function Initialize-Handover {
    $script:backup=Get-NetAdapter | Where-Object MacAddress -eq '52-54-00-78-00-10'
    if(@($backup).Count -ne 1 -or $backup.Status -ne 'Up'){throw 'Second adapter missing'}
    Set-LinkCost $nic 50
    foreach($p in '0.0.0.0/0','::/0'){
        Set-NetRoute -InterfaceIndex $nic.ifIndex -DestinationPrefix $p -RouteMetric 20 -PolicyStore ActiveStore
    }
    New-NetIPAddress -InterfaceIndex $backup.ifIndex -IPAddress 10.78.0.10 -PrefixLength 24 -PolicyStore ActiveStore | Out-Null
    New-NetIPAddress -InterfaceIndex $backup.ifIndex -IPAddress fd78::10 -PrefixLength 64 -PolicyStore ActiveStore | Out-Null
    Set-LinkCost $backup 300
    Add-Gateways $backup 78
    Wait-PreferredIP $backup @('10.78.0.10','fd78::10')
    $cfg=Get-Content .\hybrid-vm.json -Raw | ConvertFrom-Json
    $cfg.server='203.0.113.2:1080'
    $cfg|ConvertTo-Json | Set-Content hybrid-vm.json -Encoding ascii
    Record-Hybrid "LINKS A=$($nic.ifIndex) B=$($backup.ifIndex)"
}
function Assert-Link($adapter,[string]$phase){
    foreach($dst in $other+'203.0.113.2'){
        $r=Find-NetRoute -RemoteIPAddress $dst | Where-Object NextHop
        if($r.InterfaceIndex -ne $adapter.ifIndex){throw "Wrong route $phase $dst $($r.NextHop)"}
    }
    Record-Hybrid "LINK $phase $($adapter.ifIndex)"
}
function Test-Series([string]$phase){
    Test-Paths $phase selected $other
    Test-Paths $phase direct ($other+$match)
    if($ctl.HasExited){throw "Controller stopped $phase"}
}
function Test-Burst([string]$phase){
    for($i=0;$i -lt 12;$i++){
        Test-Paths $phase selected @($other[1],$other[0]) 'test-udp'
        Test-Paths $phase direct @($match[1],$match[0]) 'test-udp'
        Start-Sleep -Milliseconds 65
    }
    Record-Hybrid "burst $phase complete"
}
function Assert-Clean {
    if(Get-Process wfp-route -ErrorAction SilentlyContinue){throw 'Leftover helper'}
    if(Get-NetRoute -InterfaceIndex $idx -ErrorAction SilentlyContinue | Where-Object NextHop -in '172.31.254.2','fd73:616b:6f70::2'){throw 'Leftover TUN routes'}
}
function Test-Handover {
    Assert-Link $nic before
    Test-Paths before selected $other
    Start-Policy first -Immediate
    Test-Burst start
    Test-Series primary
    Set-LinkCost $backup 5
    Assert-Link $backup switch
    Test-Series switch
    Test-Burst moved
    Test-Series stable
    Set-LinkCost $backup 300
    Assert-Link $nic return
    Test-Series return
    Remove-Gateway $backup '0.0.0.0/0' '10.78.0.2'
    Remove-Gateway $backup '::/0' 'fd78::2'
    $timer=[Diagnostics.Stopwatch]::StartNew()
    Remove-Gateway $nic '::/0' 'fd77::2'
    if(!$ctl.WaitForExit(3000) -or $ctl.ExitCode -eq 0){throw 'IPv6 route loss missed'}
    Assert-Clean
    Record-Hybrid "LOSS v6 ms=$($timer.ElapsedMilliseconds)"
    Test-Paths v4only selected @($other[0],$match[0])
    $script:ctl=Start-Process C:\Lab\zakopw.exe -ArgumentList 'lab-routes hybrid-vm.json' -WorkingDirectory C:\Lab -WindowStyle Hidden -RedirectStandardError missing.err -PassThru
    if(!$ctl.WaitForExit(3000) -or $ctl.ExitCode -eq 0){throw 'Invalid profile started'}
    Assert-Clean
    Record-Hybrid 'REFUSED missing-v6'
    Remove-Gateway $nic '0.0.0.0/0' '10.77.0.2'
    Test-Paths local direct @('10.77.0.21','fd77::21')
    Add-Gateways $backup 78
    Assert-Link $backup restore
    Start-Policy second -Immediate
    Test-Burst restart
    Test-Series restored
    $timer.Restart()
    Remove-Gateway $backup '0.0.0.0/0' '10.78.0.2'
    if(!$ctl.WaitForExit(3000) -or $ctl.ExitCode -eq 0){throw 'IPv4 route loss missed'}
    Assert-Clean
    Record-Hybrid "LOSS v4 ms=$($timer.ElapsedMilliseconds)"
    Test-Paths v6only selected @($other[1],$match[1])
    if($core.HasExited){throw 'Core exited'}
    Record-Hybrid 'PASS HANDOVER'
}
