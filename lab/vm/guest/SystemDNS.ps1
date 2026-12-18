# Windows resolver integration on a private two-adapter VM.
if($env:COMPUTERNAME -ne 'ZAKOPW-LAB' -or !(Test-Path C:\Lab\guest.marker) -or $nic.MacAddress -ne '52-54-00-77-00-10' -or $backup.MacAddress -ne '52-54-00-78-00-10'){throw 'Guest only'}
function Read-HostIPs([string]$phase,[string]$label){
    $name=$label+'.example.test'
    $ips=@([Net.Dns]::GetHostAddresses($name+'.') | ForEach-Object {$_.IPAddressToString} | Sort-Object -Unique)
    Record-Hybrid "LOOKUP $phase $label $($ips -join ',')"
    return $ips
}
function Assert-Real($phase,$label){
    $ips=@(Read-HostIPs $phase $label)
    if(($ips -join ',') -ne '10.77.0.21,fd77::21'){throw "Expected shared real address $phase $label"}
}
function Initialize-SystemDNS {
    if((Get-DnsClientNrptRule) -or (Get-DnsClientNrptPolicy -Effective)){throw 'Use a clean fixture'}
    # Provision the private DNS fixture before starting the application.
    foreach($adapter in @($nic,$backup)){
        Set-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -ServerAddresses '10.77.0.53'
    }
    $cfg=Get-Content .\hybrid-vm.json -Raw | ConvertFrom-Json
    $cfg.domains=@('voice.example.test','*.games.example.test','.cdn.example.test')
    $cfg|ConvertTo-Json | Set-Content hybrid-vm.json -Encoding ascii
    Assert-Real before voice
}
function Test-DNSPhase($phase,$adapter){
    Assert-Link $adapter $phase
    for($i=0;$i -lt 50;$i++){
        $last=Get-Content tun.err |Where-Object {$_ -like '*network: updated default interface*'}|Select-Object -Last 1
        if($last -like "*, index $($adapter.ifIndex)"){break}
        Start-Sleep -Milliseconds 100
    }
    if($i -eq 50){throw "Core interface mismatch $phase"}
    Start-Sleep -Milliseconds 300
    if($ctl.HasExited -or $core.HasExited -or $helper.HasExited){throw "Lost component $phase"}
    Record-Hybrid "SESSION $phase $($ctl.Id)/$($helper.Id)/$($core.Id)"
    # Force fresh system lookups on the second link, then test cached answers on return.
    if($phase -eq 'switch'){Clear-DnsClientCache}
    $fake=@()
    foreach($label in 'voice','a.games','cdn','a.cdn'){
        $ips=@(Read-HostIPs $phase $label)
        $v4=@($ips|Where-Object {$_ -like '192.0.2.*'})
        $v6=@($ips|Where-Object {$_ -like '2001:2:*'})
        if($ips.Count -ne 2 -or $v4.Count -ne 1 -or $v6.Count -ne 1){throw "No dual FakeIP for $label"}
        $fake+=$v4+$v6
    }
    foreach($label in 'control','child.voice','games'){Assert-Real $phase $label}
    $mixed=@(Read-HostIPs $phase mixed)
    if($mixed.Count -ne 4 -or (Compare-Object ($match+$other) $mixed)){throw 'Incomplete CNAME address set'}
    $ordered=@(($other+$match) | ForEach-Object {$wanted=$_; $mixed | Where-Object {$_ -eq $wanted}})
    foreach($app in 'direct','selected'){
        Test-Paths $phase $app ($ordered+$fake)
    }
    Test-Paths $phase direct @('10.77.0.21','fd77::21')
}
function Test-SystemDNS {
    Start-Policy first
    $helper=Get-Process wfp-route
    Test-DNSPhase primary $nic
    Set-LinkCost $backup 5
    Test-DNSPhase switch $backup
    Set-LinkCost $backup 300
    Test-DNSPhase return $nic
    $ctl.Kill()
    $ctl.WaitForExit()
    Record-Hybrid 'controller killed'
    for($i=0;$i -lt 30;$i++){
        if(!(Get-DnsClientNrptRule)){break}
        Start-Sleep -Milliseconds 200
    }
    if($i -eq 30){throw 'NRPT not released after controller exit'}
    Start-Sleep -Milliseconds 500
    Assert-Real crash voice
    if(!$helper.WaitForExit(30000)){throw 'WFP lease survived crash'}
    Assert-Clean
    Assert-Paths 0
    Start-Policy second
    $helper=Get-Process wfp-route
    $again=@(Read-HostIPs restart voice)
    if($again.Count -ne 2 -or !($again -like '192.0.2.*') -or !($again -like '2001:2:*')){throw 'DNS restart failed'}
    $helper.Kill()
    if(!$ctl.WaitForExit(12000)){throw 'Controller failed to stop'}
    if(Get-DnsClientNrptRule){throw 'Leaked DNS rule'}
    Assert-Real after voice
    Assert-Clean
    Assert-Paths 0
    Record-Hybrid 'PASS SYSTEMDNS'
}
