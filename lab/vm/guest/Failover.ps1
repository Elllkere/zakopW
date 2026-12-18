# Called by Hybrid.ps1 on the disposable two-NIC guest only.
if($env:COMPUTERNAME -ne 'ZAKOPW-LAB' -or !(Test-Path C:\Lab\guest.marker) -or $nic.MacAddress -ne '52-54-00-77-00-10' -or $backup.MacAddress -ne '52-54-00-78-00-10'){throw 'Guest only'}

function Read-Link([string]$target){
    $r=Find-NetRoute -RemoteIPAddress $target -ErrorAction SilentlyContinue | Where-Object NextHop
    if($r.InterfaceIndex -eq $nic.ifIndex -and $r.NextHop -in '10.77.0.2','fd77::2'){return 'A'}
    if($r.InterfaceIndex -eq $backup.ifIndex -and $r.NextHop -in '10.78.0.2','fd78::2'){return 'B'}
    if(!$r){return 'X'}
    throw "Unexpected route $target $($r.NextHop)"
}
function Read-Cycle([string]$phase){
    if($ctl.HasExited -or $core.HasExited -or $helper.HasExited){throw "Lost a component $phase"}
    $a=@(Get-NetRoute -InterfaceIndex $nic.ifIndex -DestinationPrefix '0.0.0.0/0','::/0' |Where-Object NextHop -in '10.77.0.2','fd77::2')
    $b=@(Get-NetRoute -InterfaceIndex $backup.ifIndex -DestinationPrefix '0.0.0.0/0','::/0' |Where-Object NextHop -in '10.78.0.2','fd78::2')
    if($a.Count -ne 2 -or $b.Count -ne 2 -or ($a|Where-Object RouteMetric -ne 20)){throw "Default route changed or missing $phase"}
    $b4=($b|Where-Object NextHop -eq '10.78.0.2').RouteMetric
    $b6=($b|Where-Object NextHop -eq 'fd78::2').RouteMetric
    $path=(Read-Link $other[0])+(Read-Link $other[1])
    $state=Invoke-Fixture status
    $parts=$state.Split(' ')
    Record-Hybrid "SAMPLE $phase $state $path A=20/20 B=$b4/$b6 pid=$($ctl.Id)/$($helper.Id)/$($core.Id)"
    return @{state=$parts[0];ms=[int]$parts[1];path=$path;b4=$b4;b6=$b6}
}
function Test-Pongs([string]$phase,[string[]]$targets){
    foreach($address in $targets){
        $reply=Invoke-Fixture ping $address
        Record-Hybrid "ECHO $phase $address $reply"
    }
}
function Stop-LabPolicy {
    if($helper.Path -ne 'C:\Lab\wfp-route.exe'){throw 'Unexpected helper'}
    $helper.Kill()
    if(!$ctl.WaitForExit(8000)){throw 'Controller cleanup timeout'}
    Assert-Clean
}
function Test-Failover {
    # Give both trials identical initial costs: A=50+20 and B=10+300.
    foreach($p in '0.0.0.0/0','::/0'){
        Set-NetRoute -InterfaceIndex $backup.ifIndex -DestinationPrefix $p -RouteMetric 300 -PolicyStore ActiveStore
    }
    Set-LinkCost $backup 10
    Start-Policy first
    $helper=Get-Process wfp-route
    $check=@('10.78.0.2','fd78::2')
    Assert-Link $nic baseline
    Test-Pongs warm ($check+$other)
    $reply=Invoke-Fixture cut
    if($reply -notlike 'down *'){throw 'First cut not confirmed'}
    Record-Hybrid "CUT baseline $reply"
    for($i=0;$i -lt 45;$i++){
        $sample=Read-Cycle baseline
        if($sample.state -eq 'up'){break}
        Test-Pongs baseline $other
        Start-Sleep -Milliseconds 400
    }
    if($sample.state -ne 'up'){throw 'Baseline did not end'}
    Start-Sleep -Seconds 2
    Test-Pongs repaired $other
    Stop-LabPolicy
    # Provisioning boundary. The automatic controller creates its own B
    # routes with the same initial metric. No script changes costs in a trial.
    Remove-Gateway $backup '0.0.0.0/0' '10.78.0.2'
    Remove-Gateway $backup '::/0' 'fd78::2'
    Start-Policy second -AutoGateway
    $helper=Get-Process wfp-route
    Assert-Link $nic primary
    Test-Series primary
    Test-Pongs warm2 ($check+$other)
    $initial=Read-Cycle auto
    if($initial.path -ne 'AA' -or $initial.b4 -ne 300 -or $initial.b6 -ne 300){throw 'Initial metrics incorrect'}
    $reply=Invoke-Fixture repeat
    if($reply -notlike 'down *'){throw 'Second cut not confirmed'}
    Record-Hybrid "CUT auto $reply"
    $early=$false
    $late=$false
    $restored=$false
    for($i=0;$i -lt 160;$i++){
        $sample=Read-Cycle auto
        if($sample.state -eq 'down' -and $sample.path -eq 'BB' -and $sample.b4 -eq 5 -and $sample.b6 -eq 5){
            if(!$early){
                Assert-Link $backup switch
                Test-Series switch
                Test-Pongs backup ($check+$other)
                Test-Pongs silent @('10.77.0.2','fd77::2')
                $early=$true
            }elseif(!$late -and $sample.ms -ge 21000){
                Assert-Link $backup stable
                Test-Series stable
                $late=$true
            }
        }
        if($sample.state -eq 'up' -and $sample.path -eq 'AA' -and $sample.b4 -eq 300 -and $sample.b6 -eq 300){
            Assert-Link $nic return
            Test-Series return
            Test-Pongs final $other
            $restored=$true
            break
        }
        Start-Sleep -Milliseconds 250
    }
    Get-Content second.out|Where-Object {$_ -like 'AUTO *'} |ForEach-Object {Record-Hybrid $_}
    if(!$early -or !$late -or !$restored){throw 'Incomplete switch or return'}
    Start-Sleep 2
    $final=Read-Cycle auto
    if($final.path -ne 'AA'){throw 'Unstable primary'}
    Stop-LabPolicy
    if(Get-NetRoute -InterfaceIndex $backup.ifIndex -DestinationPrefix '0.0.0.0/0','::/0' -ErrorAction SilentlyContinue){throw 'Standby routes not removed'}
    Assert-Paths 0
    Record-Hybrid 'PASS FAILOVER'
}
