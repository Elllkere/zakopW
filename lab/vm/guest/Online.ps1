# Disposable guest only. There are no route edits in the fault interval.
if($env:COMPUTERNAME -ne 'ZAKOPW-LAB' -or !(Test-Path C:\Lab\guest.marker) -or $backup.MacAddress -ne '52-54-00-78-00-10'){throw 'Guest only'}
function Test-Web($phase,$adapter){
    Assert-Link $adapter $phase
    # sing-box processes the default-interface notification after Windows
    # updates the routes. Record that boundary before opening fresh sockets.
    for($i=0;$i -lt 60;$i++){
        $last=Get-Content tun.err | Where-Object {$_ -like '*network: updated default interface*'} | Select-Object -Last 1
        if($last -like "*, index $($adapter.ifIndex)"){break}
        Start-Sleep -Milliseconds 100
    }
    if($i -eq 60){throw "No core acknowledgement $phase"}
    Record-Hybrid "CORE $phase $($adapter.ifIndex)"
    Start-Sleep -Milliseconds 200
    foreach($app in 'direct','selected'){
        foreach($family in '4','6'){
            & ".\$app.exe" web $family | ForEach-Object {Record-Hybrid "WEB $phase $app $_"}
            if($LASTEXITCODE){throw "HTTPS failed $phase $app $family"}
        }
    }
}
function Test-Online {
    & .\zakopw.exe check-internet "$PSScriptRoot\internet-vm.json" | ForEach-Object {Record-Hybrid "CHECK $_"}
    if($LASTEXITCODE){throw 'Standalone path check failed'}
    Set-LinkCost $backup 10
    Remove-Gateway $backup '0.0.0.0/0' '10.78.0.2'
    Remove-Gateway $backup '::/0' 'fd78::2'
    Start-Policy first -Online
    $helper=Get-Process wfp-route
    try {
        Test-Web primary $nic
        for($i=0;$i -lt 60;$i++){
            $ok=@(Get-Content first.out | Where-Object {$_ -match '^HEALTH \d+ \S+ ok '})
            if($ok.Count -ge 8){break}
            Start-Sleep -Milliseconds 300
        }
        if($ok.Count -lt 8){throw 'Not enough successful preflight checks'}
        $initial=Read-Cycle online
        if($initial.path -ne 'AA' -or $initial.b4 -ne 300 -or $initial.b6 -ne 300){throw 'Initial metrics incorrect'}
        $reply=Invoke-Fixture cut
        if($reply -notlike 'down *'){throw 'Cut not confirmed'}
        Record-Hybrid "CUT online $reply"
        Assert-Gateway cut pong
        $early=$false
        $late=$false
        $restored=$false
        for($i=0;$i -lt 130;$i++){
            $sample=Read-Cycle online
            if($sample.state -eq 'down' -and $sample.path -eq 'BB' -and $sample.b4 -eq 5 -and $sample.b6 -eq 5){
                if(!$early){
                    Assert-Gateway switch pong
                    Test-Web switch $backup
                    $early=$true
                }elseif(!$late -and $sample.ms -ge 18500){
                    Assert-Gateway stable pong
                    Test-Web stable $backup
                    $late=$true
                }
            }
            if($sample.state -eq 'up' -and $sample.path -eq 'AA' -and $sample.b4 -eq 300 -and $sample.b6 -eq 300){
                Test-Web return $nic
                $restored=$true
                break
            }
            Start-Sleep -Milliseconds 350
        }
        if(!$early -or !$late -or !$restored){throw 'Incomplete switch or return'}
        Start-Sleep 2
        $final=Read-Cycle online
        if($final.path -ne 'AA'){throw 'Unstable primary'}
    }finally{
        Get-Content first.out | Where-Object {$_ -match '^(AUTO|HEALTH) '} | ForEach-Object {Record-Hybrid $_}
    }
    Stop-LabPolicy
    if(Get-NetRoute -InterfaceIndex $backup.ifIndex -DestinationPrefix '0.0.0.0/0','::/0' -ErrorAction SilentlyContinue){throw 'Standby routes not removed'}
    Assert-Paths 0
    Record-Hybrid 'PASS ONLINE'
}
