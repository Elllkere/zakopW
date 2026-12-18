# Invoked by Hybrid.ps1 on the disposable single-NIC WHPX guest only.
if($env:COMPUTERNAME -ne 'ZAKOPW-LAB' -or !(Test-Path C:\Lab\guest.marker) -or $nic.MacAddress -ne '52-54-00-77-00-10'){throw 'Guest only'}
function Read-Usage($tasks) {
    $cpu=0.0;$ram=0.0
    foreach($task in $tasks){
        $task.Refresh()
        if($task.HasExited){throw "Lost component $($task.Id)"}
        $cpu+=$task.TotalProcessorTime.TotalMilliseconds
        $ram+=$task.WorkingSet64
    }
    return @($cpu,$ram)
}
function Measure-Block($label,$exe,$tasks) {
    Record-Hybrid "BLOCK $label $exe"
    for($trial=1;$trial -le 3;$trial++){
        try{
            $warm=& ".\$exe.exe" "w$trial$label" warm 2> warm.err
            if($LASTEXITCODE){throw "Warmup failed $label"}
            break
        }catch{
            Record-Hybrid "WARMUP RETRY $label $trial $_"
            if($trial -eq 3){throw}
            Start-Sleep -Seconds 2
        }
    }
    $before=Read-Usage $tasks
    $watch=[Diagnostics.Stopwatch]::StartNew()
    $rows=& ".\$exe.exe" $label load 2> load.err
    $watch.Stop()
    $after=Read-Usage $tasks
    if($LASTEXITCODE -or @($rows).Count -ne 6){throw "Load failed $label"}
    $usage=@{label=$label;cpuMs=($after[0]-$before[0]);wallMs=$watch.Elapsed.TotalMilliseconds;ws0=$before[1];ws1=$after[1];tasks=@($tasks |ForEach-Object {$_.Id})}
    Record-Hybrid ("USAGE "+($usage|ConvertTo-Json -Compress))
    foreach($task in $tasks){
        Record-Hybrid "MEMORY $label $($task.ProcessName) $($task.WorkingSet64)"
    }
    if($tasks.Count -gt 0){
        $inbounds=@(Get-Content bench-core.log |Where-Object {$_ -like '*inbound/tun*capture*connection to *:443*'}).Count
        Record-Hybrid "INBOUNDS $label $inbounds"
    }
    foreach($line in $warm+$rows){Record-Hybrid $line}
}
function Test-Phase($mode,$label){
    $tasks=@()
    $runner=$null
    $client=$null
    $helper=$null
    $rule=$null
    if((Get-Process sing-box,zakopw,wfp-route -ErrorAction SilentlyContinue) -or (Get-DnsClientNrptRule) -or (Get-NetIPAddress -IPAddress 172.31.254.1 -ErrorAction SilentlyContinue)){throw 'Dirty initial state'}
    Record-Hybrid "BEGIN $label $mode"
    try{
        if($mode -ne 'direct'){
            foreach($f in 'ready.perf','stop.perf'){if(Test-Path $f){Remove-Item -LiteralPath $f}}
            $runner=Start-Process .\check.exe -ArgumentList "-perf $mode" -NoNewWindow -PassThru -RedirectStandardOutput "$label.log" -RedirectStandardError "$label.err"
            for($i=0;$i -lt 420;$i++){
                if($runner.HasExited){throw "Runner exited $label"}
                if(Test-Path ready.perf){break}
                Start-Sleep -Milliseconds 100
            }
            if($i -eq 420){throw "Not ready $label"}
            $tasks+=Get-Process sing-box
            if($mode -eq 'selective'){
                $idx=(Get-NetIPAddress -IPAddress 172.31.254.1).InterfaceIndex
                foreach($ix in $idx,$nic.ifIndex){
                    foreach($af in 'IPv4','IPv6'){
                        Set-NetIPInterface -InterfaceIndex $ix -AddressFamily $af -Forwarding Disabled -WeakHostSend Disabled -WeakHostReceive Disabled -PolicyStore ActiveStore
                    }
                }
                $rule=New-NetFirewallRule -DisplayName 'ZakopW performance guest' -Program 'C:\Lab\bin\sing-box.exe' -Direction Inbound -Action Allow -InterfaceAlias 'ZakopW-Lab' -PolicyStore ActiveStore
                $client=Start-Process C:\Lab\zakopw.exe -ArgumentList 'lab-dns performance.json' -WorkingDirectory C:\Lab -WindowStyle Hidden -RedirectStandardError bench-ctl.log -RedirectStandardOutput bench-ctl.out -PassThru
                for($i=0;$i -lt 420;$i++){
                    if($client.HasExited){throw "Controller stopped $label"}
                    if(Select-String -Quiet -Path bench-ctl.out -Pattern 'active routes:'){break}
                    Start-Sleep -Milliseconds 100
                }
                if($i -eq 420){throw 'Controller timeout'}
                $helper=Get-Process wfp-route
                $tasks+=$client
                $tasks+=$helper
                $guard=Get-CimInstance Win32_Process -Filter "Name='zakopw.exe'"|Where-Object {$_.ParentProcessId -eq $client.Id -and $_.CommandLine -like '*--dns-guard*'}
                if(@($guard).Count -ne 1 -or @(Get-DnsClientNrptRule).Count -ne 1){throw 'DNS guard missing'}
                $tasks+=Get-Process -Id $guard.ProcessId
                $fake=@([Net.Dns]::GetHostAddresses('voice.example.test.')|ForEach-Object {$_.IPAddressToString}|Sort-Object)
                Record-Hybrid "WITNESS $label $($fake -join ',')"
                if($fake.Count -ne 2 -or $fake[0] -notlike '192.0.2.*' -or $fake[1] -notlike '2001:2:*'){throw 'FakeIP check failed'}
                Test-Paths $label direct ($match+$fake)
            }
        }
        Start-Sleep -Seconds 3
        Measure-Block $label bench $tasks
        if($mode -eq 'selective'){Measure-Block ("p"+$label.Substring(1)) selected $tasks}
    }finally{
        if($helper -and !$helper.HasExited){$helper.Kill()}
        if($client -and !$client.WaitForExit(12000)){throw 'Controller cleanup timeout'}
        if($rule){Remove-NetFirewallRule -InputObject $rule}
        if($runner){
            Set-Content stop.perf stop -Encoding ascii
            if(!$runner.WaitForExit(45000)){throw "Timeout stopping $label"}
            $runner.WaitForExit()
            if($runner.ExitCode -or !(Select-String -Quiet -Path "$label.log" -Pattern ' PERF STOPPED$')){
                Select-String -Path "$label.log" -Pattern ' STOP | ERROR ' | ForEach-Object {Record-Hybrid "STOPDETAIL $($_.Line)"}
                throw "Stopped with error $label"
            }
            $log=Get-Content bench-core.log
            $incoming=@($log|Where-Object {$_ -like '*inbound/tun*capture*connection to *:443*'}).Count
            $plain=@($log|Where-Object {$_ -like '*outbound/direct*plain*connection to *:443*'}).Count
            $socks=@($log|Where-Object {$_ -like '*outbound/socks*upstream*connection to *:443*'}).Count
            Record-Hybrid "CORE $label $incoming $plain $socks"
            for($i=0;$i -lt 60;$i++){
                if(!(Get-NetIPAddress -IPAddress 172.31.254.1 -ErrorAction SilentlyContinue)){break}
                Start-Sleep -Milliseconds 100
            }
        }
    }
    Record-Hybrid "DONE $label"
    Start-Sleep -Seconds 2
}
function Test-Performance {
    Copy-Item "$PSScriptRoot\perf.pem" . -Force
    Copy-Item .\bench.exe .\selected.exe -Force
    $env:ZAKOPW_CORE_SECRET=[guid]::NewGuid().ToString('N')
    Wait-PreferredIP $nic @('10.77.0.10','fd77::10')
    Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses '203.0.113.53'
    Record-Hybrid "PERF cpu=$env:NUMBER_OF_PROCESSORS"
    & .\bin\sing-box.exe version | Select-Object -First 1 | ForEach-Object {Record-Hybrid $_}
    try{
        Test-Phase direct d1
        & pnputil.exe /add-driver $inf /install > install.txt
        if(!(Test-Path HKLM:\SYSTEM\CurrentControlSet\Services\ProtonVPNCallout)){
            Start-Process rundll32.exe -ArgumentList "setupapi.dll,InstallHinfSection DefaultInstall 132 $inf" -Wait -WindowStyle Hidden
        }
        & sc.exe start ProtonVPNCallout | Out-Null
        if($LASTEXITCODE -notin 0,1056){throw 'Driver start failed'}
        $script:loaded=$true
        Test-Phase selective s1
        & sc.exe stop ProtonVPNCallout | Out-Null
        if($LASTEXITCODE){throw 'Driver stop failed'}
        $script:loaded=$false
        Test-Phase through t1
        Test-Phase global g1
        Test-Phase global g2
        Test-Phase through t2
        & sc.exe start ProtonVPNCallout | Out-Null
        if($LASTEXITCODE -notin 0,1056){throw 'Driver restart failed'}
        $script:loaded=$true
        Test-Phase selective s2
        & sc.exe stop ProtonVPNCallout | Out-Null
        if($LASTEXITCODE){throw 'Driver stop failed'}
        $script:loaded=$false
        Test-Phase direct d2
        Record-Hybrid 'PASS PERF'
    }catch{
        $failure=$_
        foreach($file in 'warm.err','load.err','bench-ctl.log','bench-core.log','d1.log','s1.log','t1.log','g1.log','s2.log','t2.log','g2.log'){
            Get-Content $file -Tail 6 -ErrorAction SilentlyContinue|ForEach-Object {Record-Hybrid "DETAIL $file $_"}
        }
        Record-Hybrid "ERROR $failure $($failure.ScriptStackTrace)"
        throw
    }
}
