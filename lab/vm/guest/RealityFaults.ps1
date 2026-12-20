# Temporary Windows guest only. Do not copy raw child output into the report.
if($env:COMPUTERNAME -ne 'ZAKOPW-LAB' -or !(Test-Path C:\Lab\guest.marker) -or $nic.MacAddress -ne '52-54-00-77-00-10'){throw 'Guest only'}
function Start-FaultChild([string]$name,[string]$arguments){
    $info=New-Object Diagnostics.ProcessStartInfo
    $info.FileName="C:\Lab\$name.exe"
    $info.WorkingDirectory='C:\Lab'
    $info.Arguments=$arguments
    $info.UseShellExecute=$false
    $info.RedirectStandardInput=$true
    $info.RedirectStandardOutput=$true
    $info.RedirectStandardError=$true
    if($name -eq 'zakopw' -and $arguments -like 'lab-client *'){$info.EnvironmentVariables['ZAKOPW_LAB_TRACE']='1'}
    $p=[Diagnostics.Process]::Start($info)
    if($name -eq 'zakopw'){
        # Drain the child pipe even while a dial is blocked. Raw diagnostics
        # remain in the temporary guest, never in the evidence directory.
        $script:coreLog=New-Object IO.MemoryStream
        $script:drain=$p.StandardError.BaseStream.CopyToAsync($script:coreLog)
    }else{$null=$p.StandardError.ReadToEndAsync()}
    return $p
}
function Get-FaultCounts {
    Start-Sleep -Milliseconds 250
    if($drain.IsFaulted){throw 'diagnostic pipe'}
    $log=[Text.Encoding]::UTF8.GetString($coreLog.ToArray()) -replace '\x1b\[[0-9;]*m',''
    $prefix='processing from tcp:\S+ to tcp:'
    return @{
        tcp=([regex]::Matches($log,($prefix+'1\.1\.1\.1:443\b'))).Count
        domain=([regex]::Matches($log,($prefix+'192\.0\.2\.\d+:443\b'))).Count
        udp=([regex]::Matches($log,'processing from udp:\S+ to udp:')).Count
    }
}
function Invoke-FaultCommand([string]$command,[string]$expected){
    if($command -notin 'ready','session'){$ctl.StandardInput.WriteLine($command);$ctl.StandardInput.Flush()}
    for($i=0;$i -lt 12;$i++){
        $task=$ctl.StandardOutput.ReadLineAsync()
        if(!$task.Wait(40000) -or $null -eq $task.Result){throw 'client timeout'}
        $line=$task.Result
        if($line -notmatch '^(OK|ERROR) '){continue}
        if($line -eq $expected -or ($command -eq 'session' -and $line.StartsWith("$expected "))){return}
        $reason='state'
        foreach($tag in 'already exists','DNS manager','route','core exited','WFP setup','missing source','DNS rule set','DNS activation','core not ready','unexpected TUN','unsafe TUN','wrong TUN','adapter','TUN still present','reserved endpoint','Global DNS probe failed'){
            if($line.Contains($tag)){$reason=$tag;break}
        }
        Record-Reality "FAULT command=$command reason=$reason"
        throw 'bad client state'
    }
    throw 'no response'
}
function Get-FaultProbe([string]$app,[string]$target){
    $raw=& "C:\Lab\$app.exe" probe $target 2>$null
    if($LASTEXITCODE -or !$raw){throw 'probe'}
    return ($raw|ConvertFrom-Json)
}
function Test-FaultHeld([string]$label){
    $held.StandardInput.WriteLine('check')
    $held.StandardInput.Flush()
    $task=$held.StandardOutput.ReadLineAsync()
    if(!$task.Wait(16000)){throw 'held timeout'}
    $same=($task.Result|ConvertFrom-Json).Exit -eq $baseline.Exit
    Record-Reality "HELD $label direct=$same"
    if(!$same){throw 'lost direct socket'}
}
function Get-DirectTrace([string]$label,[string]$localAddress='10.0.2.15',[ValidateSet('control','selected')][string]$app='control'){
    $result=Get-FaultProbe $app 1.1.1.1
    # Retry a missing external response only if the direct route is still
    # present. Never retry a wrong exit, a TUN socket or an unexpected route.
    if($portable -and !$result.Exit -and $result.Failure -in 'timeout','connection' -and
       (!$result.Local -or $result.Local -eq $localAddress) -and
       $localAddress -in (Find-NetRoute -RemoteIPAddress '1.1.1.1').IPAddress){
        Record-Reality "CONTROL retry $label reason=$($result.Failure) directRoute=True"
        $result=Get-FaultProbe $app 1.1.1.1
    }
    return $result
}
function Test-FaultControl([string]$label,[string]$localAddress='10.0.2.15'){
    if($portable -and (Get-NetRoute -DestinationPrefix '::/0' -ErrorAction SilentlyContinue)){throw 'unexpected IPv6 default'}
    $plain=Get-DirectTrace $label $localAddress
    $udp=Get-FaultProbe control $h3
    $tcpOK=$plain.Exit -eq $baseline.Exit -and $plain.Local -eq $localAddress
    $udpOK=$udp.Exit -eq $udpBefore.Exit -and $udp.Local -in '0.0.0.0',$localAddress -and $udp.IP -eq $udpBefore.IP
    Record-Reality "CONTROL $label tcp=$tcpOK h3=$udpOK"
    if(!$tcpOK){
        Record-Reality "CONTROL detail $label connected=$([bool]$plain.Local) directSource=$($plain.Local -eq $localAddress) response=$([bool]$plain.Exit) proxySource=$($plain.Local -eq '172.31.254.1')"
    }
    if(!$tcpOK -or !$udpOK){throw 'direct probe'}
}
function Test-FaultProxy([string]$label,[switch]$Optional){
    $via=Get-FaultProbe selected 1.1.1.1
    $udp=Get-FaultProbe selected $h3
    $domain=Get-FaultProbe control api4.ipify.org
    $tcpOK=$via.Local -eq '172.31.254.1' -and !!$via.Exit -and $via.Exit -ne $baseline.Exit
    $udpOK=$udp.Local -eq '172.31.254.1' -and !!$udp.Exit -and $udp.Exit -eq $via.Exit -and $udp.IP -eq $udpBefore.IP
    $dnsOK=$domain.IP -like '192.0.2.*' -and $domain.Local -eq '172.31.254.1' -and !!$domain.Exit -and $domain.Exit -eq $via.Exit
    Record-Reality "PROXY $label tcp=$tcpOK h3=$udpOK domain=$dnsOK"
    if($via.Exit -eq $baseline.Exit -or $udp.Exit -eq $udpBefore.Exit -or $domain.Exit -eq $baseline.Exit){throw 'unexpected direct path'}
    $ok=$tcpOK -and $udpOK -and $dnsOK
    if($Optional){return $ok}
    if(!$ok){throw 'proxy'}
}
function Get-FaultNetwork {
    $defaults=@(Get-NetRoute -InterfaceIndex $nic.ifIndex -DestinationPrefix '0.0.0.0/0','::/0' -ErrorAction SilentlyContinue|ForEach-Object {"$($_.DestinationPrefix) $($_.NextHop) $($_.RouteMetric) $($_.InterfaceMetric)"}|Sort-Object)
    $dns=@(Get-DnsClientServerAddress -InterfaceIndex $nic.ifIndex|ForEach-Object {$_.ServerAddresses})
    if(!$defaults -or !$dns){throw 'baseline missing'}
    return (($defaults+$dns) -join ',')
}
function Assert-FaultClean([string]$label,[int]$owner){
    $timer=[Diagnostics.Stopwatch]::StartNew()
    do{
        $remaining=@(Get-Process xray,zakopw,wfp-route -ErrorAction SilentlyContinue|Where-Object Id -ne $owner)
        if(!$remaining){break}
        Start-Sleep -Milliseconds 300
    }while($timer.Elapsed.TotalSeconds -lt 35)
    $dns=!(Get-DnsClientNrptRule) -and !(Test-Path "$clientDir\zakopw-nrpt.json")
    $routes=!(Get-NetRoute|Where-Object NextHop -in '172.31.254.2','fd73:616b:6f70::2')
    $tun=!(Get-NetIPAddress -IPAddress '172.31.254.1','fd73:616b:6f70::1' -ErrorAction SilentlyContinue)
    $base=(Get-FaultNetwork) -eq $network
    $app=Get-DirectTrace $label -app selected
    $udp=Get-FaultProbe selected $h3
    $domain=Get-FaultProbe control api4.ipify.org
    $direct=$app.Local -eq '10.0.2.15' -and $app.Exit -eq $baseline.Exit
    $udpOK=$udp.Local -in '10.0.2.15','0.0.0.0' -and $udp.Exit -eq $udpBefore.Exit
    $real=$domain.IP -notlike '192.0.2.*' -and $domain.Exit -eq $baseline.Exit -and $domain.Local -eq '10.0.2.15'
    Record-Reality "CLEAN $label processes=$($remaining.Count) dns=$dns routes=$routes tun=$tun baseline=$base tcp=$direct h3=$udpOK domain=$real"
    if($remaining -or !$dns -or !$routes -or !$tun -or !$base -or !$direct -or !$udpOK -or !$real){throw 'not clean'}
}
function Get-FaultCore {
    $name='xray'
    $core=@(Get-Process xray -ErrorAction SilentlyContinue)
    if($core.Count -ne 1 -or $core[0].Path -ne "$clientDir\bin\$name.exe"){throw 'unexpected core'}
    return $core[0]
}
function Test-FaultOutage([string]$protocol,[int]$generation){
    $original=Get-FaultCore
    $rule=$null
    try{
        $rule=New-NetFirewallRule -DisplayName 'ZakopW disposable proxy outage' -Program $original.Path -Direction Outbound -Action Block -InterfaceAlias $nic.Name -PolicyStore ActiveStore
        Record-Reality "BLOCK $protocol start"
        Start-Sleep 1
        Test-FaultControl "blocked-$protocol"
        Test-FaultHeld "blocked-$protocol"
        $before=Get-FaultCounts
        $via=Get-FaultProbe selected 1.1.1.1
        $udp=Get-FaultProbe selected $h3
        $domain=Get-FaultProbe control api4.ipify.org
        $after=Get-FaultCounts
        $tcpIn=$after.tcp-$before.tcp
        $udpIn=$after.udp-$before.udp
        $dnsIn=$after.domain-$before.domain
        $fake=!!([Net.Dns]::GetHostAddresses('api4.ipify.org')|Where-Object IPAddressToString -like '192.0.2.*')
        Record-Reality "CAPTURE $protocol tcp=$tcpIn h3=$udpIn domain=$dnsIn fake=$fake tcpReply=$(!!$via.Exit) domainReply=$(!!$domain.Exit) tcpSocket=$(!!$via.Local) domainSocket=$(!!$domain.Local)"
        Invoke-FaultCommand status "OK status connected $generation"
        $tcpOK=$tcpIn -gt 0 -and !$via.Exit -and $via.Failure -in 'connection','timeout' -and $via.Local -in '','172.31.254.1'
        $udpOK=$udpIn -gt 0 -and !$udp.Exit -and $udp.Local -eq '172.31.254.1'
        $dnsOK=$dnsIn -gt 0 -and $fake -and !$domain.Exit -and $domain.Failure -in 'connection','timeout' -and $domain.Local -in '','172.31.254.1'
        $same=!$original.HasExited -and (Get-FaultCore).Id -eq $original.Id
        Record-Reality "BLOCK $protocol tcpStopped=$tcpOK h3Stopped=$udpOK domainStopped=$dnsOK coreSame=$same status=connected"
        if(!$tcpOK -or !$udpOK -or !$dnsOK -or !$same){throw 'unexpected outage result'}
    }finally{
        if($rule){Remove-NetFirewallRule -InputObject $rule}
    }
    Record-Reality "BLOCK $protocol removed"
    $ok=Test-FaultProxy "resume-$protocol" -Optional
    if(!$ok){
        Start-Sleep 8
        $ok=Test-FaultProxy "retry-$protocol" -Optional
    }
    $same=!$original.HasExited -and (Get-FaultCore).Id -eq $original.Id
    Record-Reality "RESUME $protocol auto=$ok coreSame=$same"
    if(!$ok -or !$same){throw 'did not resume'}
    Test-FaultHeld "resume-$protocol"
}
function Test-RealityFaults([string]$source){
    $ctl=$null
    $held=$null
    try{
        & .\reality.exe import $source 2>$null|ForEach-Object {Record-Reality $_}
        if($LASTEXITCODE){throw 'import'}
        $items=@((.\zakopw.exe profiles reality.db list 2>$null|ConvertFrom-Json))
        if($items.Count -ne 2 -or !$items[0].Selected -or $items[1].Scheme -ne 'hysteria2'){throw 'profiles'}
        $network=Get-FaultNetwork
        $baseline=Get-FaultProbe control 1.1.1.1
        if(!$baseline.Exit -or $baseline.Local -ne '10.0.2.15'){throw 'tcp baseline'}
        foreach($site in 'one.one.one.one','www.cloudflare.com','cloudflare-quic.com'){
            $udpBefore=Get-FaultProbe control "h3|$site"
            if($udpBefore.Exit -and $udpBefore.Local -in '0.0.0.0','10.0.2.15'){break}
        }
        if(!$udpBefore.Exit){throw 'h3 baseline'}
        $h3="h3|$site="+($udpBefore.IP.Split(':')[0])
        $held=Start-FaultChild control hold
        Test-FaultHeld baseline
        Assert-FaultClean before 0
        $ctl=Start-FaultChild zakopw 'lab-client reality.json reality.db'
        Invoke-FaultCommand ready 'OK ready disconnected 0'
        Invoke-FaultCommand connect 'OK connect connected 1'
        Test-FaultProxy vless
        if(Test-Path "$PSScriptRoot\fast.test"){
            $core=Get-FaultCore
            $guard=Get-Process wfp-route -ErrorAction Stop
            $ctl.Kill()
            if(!$ctl.WaitForExit(6000) -or !$core.WaitForExit(6000)){throw 'owner survived'}
            Record-Reality "FAST start guardRunning=$(!$guard.HasExited)"
            $ctl=Start-FaultChild zakopw 'lab-client reality.json reality.db'
            Invoke-FaultCommand ready 'OK ready disconnected 0'
            Invoke-FaultCommand connect 'OK connect connected 1'
            Record-Reality "FAST connected guardRunning=$(!$guard.HasExited)"
            Test-FaultHeld quick
            Test-FaultControl quick
            $early=Test-FaultProxy quick -Optional
            if(!$guard.WaitForExit(30000)){throw 'stale guard'}
            Test-FaultProxy later
            Test-FaultHeld later
            Invoke-FaultCommand quit 'OK quit disconnected 1'
            if(!$ctl.WaitForExit(9000) -or $ctl.ExitCode){throw 'exit'}
            Assert-FaultClean after 0
            if(!$early){throw 'early path unusable'}
            Record-Reality 'PASS FAULTS'
            return
        }
        Test-FaultOutage vless 1

        $core=Get-FaultCore
        Record-Reality 'CRASH core start'
        $core.Kill()
        if(!$core.WaitForExit(6000)){throw 'kill core'}
        Invoke-FaultCommand session 'ERROR session disconnected 1'
        Invoke-FaultCommand status 'OK status disconnected 1'
        Record-Reality 'CRASH core disconnected'
        Test-FaultHeld core
        Assert-FaultClean core $ctl.Id
        Invoke-FaultCommand connect 'OK connect connected 2'
        Test-FaultProxy reconnect
        Test-FaultControl reconnect

        $core=Get-FaultCore
        Record-Reality 'CRASH client start'
        $ctl.Kill()
        if(!$ctl.WaitForExit(6000) -or !$core.WaitForExit(6000)){throw 'job still running'}
        $guard=!!(Get-Process wfp-route -ErrorAction SilentlyContinue)
        Record-Reality "CRASH client coreGone=True guard=$guard"
        Test-FaultHeld client
        Test-FaultControl client
        $immediate=Get-FaultProbe selected 1.1.1.1
        Record-Reality "GUARD direct=$($immediate.Exit -eq $baseline.Exit) reply=$(!!$immediate.Exit)"
        Assert-FaultClean client 0
        Test-FaultHeld cleaned

        $ctl=Start-FaultChild zakopw 'lab-client reality.json reality.db'
        Invoke-FaultCommand ready 'OK ready disconnected 0'
        Invoke-FaultCommand connect 'OK connect connected 1'
        Test-FaultProxy restart
        & .\zakopw.exe profiles reality.db select $items[1].ID 2>$null|Out-Null
        if($LASTEXITCODE){throw 'selection'}
        Invoke-FaultCommand reload 'OK reload connected 2'
        Test-FaultProxy hysteria2
        Test-FaultOutage hysteria2 2
        Invoke-FaultCommand quit 'OK quit disconnected 2'
        if(!$ctl.WaitForExit(9000) -or $ctl.ExitCode){throw 'exit'}
        Assert-FaultClean after 0
        Test-FaultHeld after
        Record-Reality 'PASS FAULTS'
    }catch{
        Record-Reality "FAULT failedLine=$($_.InvocationInfo.ScriptLineNumber)"
        throw
    }finally{
        foreach($child in $ctl,$held){
            if($child -and !$child.HasExited){$child.StandardInput.Close();$null=$child.WaitForExit(35000)}
        }
    }
}
