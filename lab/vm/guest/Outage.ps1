# Sourced only by the single-NIC isolated guest.
if($env:COMPUTERNAME -ne 'ZAKOPW-LAB' -or !(Test-Path C:\Lab\guest.marker) -or $nic.MacAddress -ne '52-54-00-77-00-10'){throw 'Guest only'}
function Invoke-Fixture([string]$message,[string]$address='10.77.0.53'){
    $ip=[Net.IPAddress]::Parse($address)
    $u=[Net.Sockets.UdpClient]::new($ip.AddressFamily)
    try{
        $u.Client.ReceiveTimeout=600
        $u.Connect($ip,39092)
        $data=[Text.Encoding]::ASCII.GetBytes($message)
        [void]$u.Send($data,$data.Length)
        $from=$null
        [Text.Encoding]::ASCII.GetString($u.Receive([ref]$from))
    }catch{
        $ex=$_.Exception.GetBaseException()
        if($message -eq 'ping' -and $ex.NativeErrorCode -in 10060,10051,10065){return "silent"}
        throw
    }finally{$u.Dispose()}
}
function Assert-Gateway([string]$phase,[string]$expected){
    foreach($address in '10.77.0.2','fd77::2'){
        $reply=Invoke-Fixture 'ping' $address
        if($phase -eq 'after'){
            for($i=0;$i -lt 15 -and $reply -ne 'pong';$i++){
                Record-Hybrid "WAIT $address $reply"
                Start-Sleep -Milliseconds 250
                $reply=Invoke-Fixture 'ping' $address
            }
        }
        Record-Hybrid "GATEWAY $phase $address $reply"
        if($reply -ne $expected){throw "Unexpected gateway reply $reply"}
    }
}
function Assert-OutageRoutes {
    if($ctl.HasExited -or $core.HasExited -or $helper.HasExited){throw 'Routing process exited'}
    $v4=Get-NetRoute -InterfaceIndex $nic.ifIndex -DestinationPrefix '0.0.0.0/0' -NextHop '10.77.0.2'
    $v6=Get-NetRoute -InterfaceIndex $nic.ifIndex -DestinationPrefix '::/0' -NextHop 'fd77::2'
    $tunRoutes=@(Get-NetRoute -InterfaceIndex $idx | Where-Object NextHop -in '172.31.254.2','fd73:616b:6f70::2')
    if(@($v4).Count -ne 1 -or @($v6).Count -ne 1 -or $tunRoutes.Count -ne 6){throw 'Routes changed'}
    $state=Invoke-Fixture status
    Record-Hybrid "STATE $state if=$($nic.ifIndex) v4=$($v4.NextHop)/$($v4.RouteMetric) v6=$($v6.NextHop)/$($v6.RouteMetric) tun=$($tunRoutes.Count) pid=$($ctl.Id)/$($helper.Id)/$($core.Id)"
    return $state
}
function Test-GatewayOutage {
    if(Test-Path cut.flag){throw 'Use a fresh guest'}
    Start-Policy first
    $helper=Get-Process wfp-route
    if(@($helper).Count -ne 1 -or $helper.Path -ne 'C:\Lab\wfp-route.exe'){throw 'Unexpected helper'}
    if((Assert-OutageRoutes) -ne 'ready'){throw 'Fixture not ready'}
    Assert-Gateway before pong
    $jobs=@()
    try{
        foreach($app in 'direct','selected'){
            # Keep the original process handle until ExitCode has been read.
            $info=New-Object Diagnostics.ProcessStartInfo
            $info.FileName="C:\Lab\$app.exe"
            $info.WorkingDirectory='C:\Lab'
            $info.Arguments="survive $app"
            $info.UseShellExecute=$false
            $info.CreateNoWindow=$true
            $info.RedirectStandardOutput=$true
            $info.RedirectStandardError=$true
            $job=[Diagnostics.Process]::Start($info)
            $jobs+=$job
            do{
                $read=$job.StandardOutput.ReadLineAsync()
                if(!$read.Wait(10000) -or $null -eq $read.Result){throw "$app startup failed"}
                Record-Hybrid "WATCH $app.out $($read.Result)"
            }while($read.Result -ne 'READY')
        }
        $reply=Invoke-Fixture cut
        if($reply -notlike 'down *'){throw 'Outage not acknowledged'}
        New-Item cut.flag -ItemType File |Out-Null
        Record-Hybrid "CUT $reply"
        Assert-Gateway early silent
        Test-Paths lan direct @('10.77.0.21','fd77::21')
        $late=$false
        for($i=0;$i -lt 40;$i++){
            $state=Assert-OutageRoutes
            if($state -like 'up *'){break}
            if($state -notlike 'down *'){throw 'Invalid status'}
            if(!$late -and [int]($state.Split(' ')[1]) -ge 21000){
                Assert-Gateway late silent
                $late=$true
            }
            Start-Sleep -Milliseconds 950
        }
        if(!$late -or $state -notlike 'up *'){throw 'Missing automatic recovery'}
        Assert-Gateway after pong
        $lost=0
        foreach($job in $jobs){
            if(!$job.WaitForExit(36000)){throw 'Watch timeout'}
            Record-Hybrid "WATCH_EXIT $($job.Id) $($job.ExitCode)"
            if($job.ExitCode -ne 0){$lost++}
        }
        [void](Assert-OutageRoutes)
        Test-Paths after direct ($other+$match)
        Test-Paths after selected $other
        if($lost){throw "$lost watchers failed to recover"}
        Record-Hybrid 'PASS OUTAGE'
    }finally{
        foreach($job in $jobs){
            if(!$job.HasExited){$job.Kill();$job.WaitForExit()}
            $app=[IO.Path]::GetFileNameWithoutExtension($job.StartInfo.FileName)
            while(!$job.StandardOutput.EndOfStream){Record-Hybrid "WATCH $app.out $($job.StandardOutput.ReadLine())"}
            while(!$job.StandardError.EndOfStream){Record-Hybrid "WATCH $app.err $($job.StandardError.ReadLine())"}
            $job.Dispose()
        }
        if(!$helper.HasExited){$helper.Kill()}
        if(!$ctl.WaitForExit(6000)){throw 'Cleanup timeout'}
        Assert-Paths 0
    }
}
