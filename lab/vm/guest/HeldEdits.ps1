# No route or adapter changes during the experiment except those owned by the client.
if($env:COMPUTERNAME -ne 'ZAKOPW-LAB' -or !(Test-Path C:\Lab\guest.marker) -or $nic.MacAddress -ne '52-54-00-77-00-10'){throw 'Guest only'}
function Test-HeldEdits {
    Start-Policy first
    # Resolve on-link neighbours before the simultaneous UDP burst. No TCP
    # or UDP echo data are sent before the measured baseline.
    foreach($peer in '10.77.0.21','fd77::21'){
        & ping.exe -n 1 -w 500 $peer | Out-Null
    }
    $helper=Get-Process wfp-route
    $guards=@(Get-CimInstance Win32_Process -Filter "Name='zakopw.exe'" |Where-Object {$_.ParentProcessId -eq $ctl.Id -and $_.CommandLine -like '*--dns-guard*'})
    if($guards.Count -ne 1){throw 'Missing DNS manager'}
    $guardProcess=Get-Process -Id $guards[0].ProcessId
    $roles=[ordered]@{p='selected';q='direct';i='probe';j='probe';d='probe';e='probe';c='probe';k='second'}
    $workers=@{}
    try{
        for($stage=0;$stage -le 6;$stage++){
            if($stage -gt 0){Wait-LiveUpdate "held$stage" $stage}
            if($ctl.HasExited -or $helper.HasExited -or $core.HasExited -or $guardProcess.HasExited){throw "Component lost $stage"}
            $answers=@(Read-HostIPs $stage voice)+@(Read-HostIPs $stage cdn)
            if($answers.Count -ne 4){throw "Missing addresses $stage"}
            $answers -join ' ' | Set-Content C:\Lab\signal.tmp -Encoding ascii
            [IO.File]::Move('C:\Lab\signal.tmp',"C:\Lab\hold-$stage.flag")
            if(!$stage){
                foreach($r in $roles.Keys){
                    $app=$roles[$r]
                    $workers[$r]=Start-Process "C:\Lab\$app.exe" -ArgumentList "hold-edits $r" -WorkingDirectory C:\Lab -WindowStyle Hidden -RedirectStandardOutput "held-$r.out" -RedirectStandardError "held-$r.err" -PassThru
                }
            }
            $ids=($roles.Keys|ForEach-Object {$workers[$_].Id}) -join '/'
            Record-Hybrid "STAGE $stage $($ctl.Id)/$($helper.Id)/$($core.Id)/$($guardProcess.Id) $ids"
            for($attempt=0;$attempt -lt 160;$attempt++){
                $finished=$true
                foreach($r in $roles.Keys){
                    if($workers[$r].HasExited -and $stage -lt 6){throw "Lost worker $r at $stage"}
                    if(@(Select-String -Path "held-$r.out" -Pattern "^DONE $stage ").Count -ne 6){$finished=$false}
                }
                if($finished){break}
                Start-Sleep -Milliseconds 100
            }
            if(!$finished){throw "Workers timed out $stage"}
            Record-Hybrid "COMPLETE $stage"
        }
        foreach($r in $workers.Keys){
            $w=$workers[$r]
            if(!$w.WaitForExit(6000) -or $w.ExitCode -or !(Select-String -Path "held-$r.out" -Pattern "^FINISHED $r$" -Quiet)){throw "Worker failed $r"}
        }
    }finally{
        foreach($r in $workers.Keys){
            if(!$workers[$r].HasExited){$workers[$r].Kill();$workers[$r].WaitForExit()}
            Get-Content "held-$r.out" | Where-Object {$_ -notlike 'DONE *'}|ForEach-Object {Record-Hybrid $_}
            Get-Content "held-$r.err" | ForEach-Object {Record-Hybrid "worker-error $r $_"}
        }
    }
    for($i=0;$i -lt 20;$i++){
        if((Get-Content first.err -Tail 1) -eq 'retirement clean'){break}
        Start-Sleep -Milliseconds 100
    }
    if($i -eq 20){throw 'Old flow filters remained'}
    Record-Hybrid 'RELEASED'
    $helper.Kill()
    if(!$ctl.WaitForExit(12000)){throw 'Controller cleanup timeout'}
    if(!$guardProcess.WaitForExit(3000) -or (Get-DnsClientNrptRule)){throw 'DNS cleanup failed'}
    Assert-Real after voice
    Assert-Clean
    Assert-Paths 0
    Record-Hybrid 'PASS HELD'
}
