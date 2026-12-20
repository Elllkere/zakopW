if($env:COMPUTERNAME -ne 'ZAKOPW-LAB' -or !(Test-Path C:\Lab\guest.marker)){throw 'Only disposable guest'}

function Test-TrialStun([string]$label){
    $result=& .\selected.exe stun-series 2>$null
    Record-Reality "MEDIA series $label $result"
    if($LASTEXITCODE -or $result -ne 'forward=YYYY reverse=YYYY'){$script:trialFailure=$true}
    if(Test-Path "$PSScriptRoot\ordered.test"){
        $generation=if($label -eq 'explicitDomain'){2}else{1}
        $a=Get-TrialMeter $generation
        $b=Get-TrialMeter $generation
        $pairs=0
        foreach($sourceKey in $a.Peers.Keys){
            $ids=@($a.Peers[$sourceKey]|Where-Object {$_ -in $b.Peers[$sourceKey]}|Sort-Object -Unique)
            if($ids.Count -ge 2){$pairs++}
        }
        Record-Reality "METER $label sharedPorts=$pairs"
        if($pairs -lt 2){$script:trialFailure=$true}
    }
}

function Get-TrialMeter([int]$generation,[switch]$Rate){
    $cmd=if($Rate){'traffic'}else{'lab-stats'}
    $ctl.StandardInput.WriteLine($cmd)
    $ctl.StandardInput.Flush()
    $sample=@{TCP=@{};UDP=@{};Peers=@{};Rows=0}
    for($i=0;$i -lt 4100;$i++){
        $read=$ctl.StandardOutput.ReadLineAsync()
        if(!$read.Wait(4000) -or $null -eq $read.Result){throw 'meter timeout'}
        $line=$read.Result
        if($line -match "^OK traffic connected $generation (\d+) (\d+)$" -and $Rate){
            return @{Down=[long]$Matches[1];Up=[long]$Matches[2]}
        }
        if($line -match '^TOTAL (\d+) (\d+) (\d+)$'){
            $sample.Down=[long]$Matches[1];$sample.Up=[long]$Matches[2];$sample.Active=[int]$Matches[3]
        }elseif($line -match '^FLOW (tcp|udp) (\d+) (https|stun|high|other) (\d+) (\d+) ([1-9]\d*)$'){
            $sample.Rows++
            if([long]$Matches[4] -gt 0 -and [long]$Matches[5] -gt 0){
                $sample[$Matches[1]][[int]$Matches[2]]=$Matches[3]
                if($Matches[1] -eq 'udp' -and $Matches[3] -eq 'stun'){
                    $sample.Peers[$Matches[2]]+=@($Matches[6])
                }
            }
        }elseif($line -eq "OK lab-stats connected $generation" -and !$Rate -and $sample.Active -eq $sample.Rows){
            return $sample
        }else{throw 'bad meter response'}
    }
    throw 'meter response too large'
}

function Test-TrialMeter([string]$mode) {
    $held=Start-FaultChild selected hold-tun
    try{
        $first=Get-TrialMeter 1 -Rate
        $held.StandardInput.WriteLine('check')
        $held.StandardInput.Flush()
        $read=$held.StandardOutput.ReadLineAsync()
        if(!$read.Wait(16000) -or ($read.Result|ConvertFrom-Json).Exit -ne $via.Exit){throw 'held proxy'}
        $live=Get-TrialMeter 1
        $rate=Get-TrialMeter 1 -Rate
        $ports=@(Get-NetTCPConnection -OwningProcess $held.Id -State Established -RemotePort 443 -ErrorAction SilentlyContinue|ForEach-Object {[int]$_.LocalPort})
        $tcp=$ports.Count -eq 1 -and $live.TCP[$ports[0]] -eq 'https'
        $speed=$first.Down -eq 0 -and $first.Up -eq 0 -and $rate.Down -gt 0 -and $rate.Up -gt 0
    }finally{
        $held.StandardInput.Close()
        if(!$held.WaitForExit(5000)){throw 'held teardown'}
    }
    for($i=0;$i -lt 20;$i++){
        Start-Sleep -Milliseconds 100
        $after=Get-TrialMeter 1
        if(!$tcp -or !$after.TCP.ContainsKey($ports[0])){break}
    }
    $closed=$tcp -and !$after.TCP.ContainsKey($ports[0]) -and $after.Down -ge $live.Down -and $after.Up -ge $live.Up
    Record-Reality "METER $mode heldTCP=$tcp rate=$speed retired=$closed"
    if(!$closed -or !$speed){$script:trialFailure=$true}
}

function Get-TrialFake6 {
    $answers=@(Resolve-DnsName stun.cloudflare.com -Type AAAA -DnsOnly -NoHostsFile -Server '127.0.0.1' -ErrorAction SilentlyContinue|Where-Object {$_.IPAddress -like '2001:2:*'})
    if($answers.Count -ne 1){throw 'missing FakeDNS AAAA'}
    return $answers[0].IPAddress
}

function Test-OldFakeIP([string]$label){
    # First send a bare STUN request to the old literal. No host name, SNI,
    # or fresh DNS answer can help Xray reconstruct the destination.
    $prior=Get-FaultProbe control "stun|$script:savedPeer"
    $restored=$prior.Local -eq '172.31.254.1' -and !!$prior.Exit -and $prior.Exit -eq $via.Exit -and $prior.IP -eq $script:savedPeer
    $byName=Get-FaultProbe control 'stun|stun.cloudflare.com:3478'
    $same4=$byName.IP -eq $script:savedPeer -and $byName.Exit -eq $via.Exit
    $same6=(Get-TrialFake6) -eq $script:saved6
    Record-Reality "FAKEIP $label oldUDP=$restored same4=$same4 same6=$same6"
    if(!$restored -or !$same4 -or !$same6){$script:trialFailure=$true}
}

function Test-ReloadedFakeIP {
    $cfg=@{mode='selective';resolver='10.0.2.3';process='C:\Lab\selected.exe';domains=@('stun.cloudflare.com','api4.ipify.org')}
    $cfg|ConvertTo-Json -Depth 4|Set-Content fake-trial.json -Encoding ascii
    $ctl=Start-FaultChild zakopw 'lab-client fake-trial.json reality.db'
    try {
        Invoke-FaultCommand ready 'OK ready disconnected 0'
        Invoke-FaultCommand connect 'OK connect connected 1'
        $via=Get-FaultProbe selected 1.1.1.1
        if(!$via.Exit -or $via.Exit -eq $baseline.Exit){throw 'expected proxy'}
        Test-OldFakeIP controller
        Invoke-FaultCommand disconnect 'OK disconnect disconnected 1'
        Invoke-FaultCommand connect 'OK connect connected 2'
        Test-OldFakeIP reconnect
        Test-FaultControl fakeIP
        $cfg.domains=@('api4.ipify.org')
        $cfg|ConvertTo-Json -Depth 4|Set-Content fake-trial.json -Encoding ascii
        Invoke-FaultCommand reload 'OK reload connected 3'
        $offset=$coreLog.Length
        $removed=Get-FaultProbe control "stun|$script:savedPeer"
        $logBytes=$coreLog.ToArray()
        $refused=[Text.Encoding]::UTF8.GetString($logBytes,$offset,$logBytes.Length-$offset).Contains('zakopW unresolved synthetic UDP destination')
        $stale=$refused -and !$removed.Exit -and $removed.Local -eq '172.31.254.1'
        Record-Reality "FAKEIP removedRuleRefused=$stale"
        if(!$stale){$script:trialFailure=$true}
        Invoke-FaultCommand quit 'OK quit disconnected 3'
    }finally{
        $ctl.StandardInput.Close()
        if(!$ctl.WaitForExit(35000)){throw 'FakeIP teardown'}
        Assert-FaultClean fakeIP 0
    }
}

function Test-OrderedTrial {
    $cfg=@{mode='selective';resolver='10.0.2.3';domain_syntax='keyword-v1'}
    $app=@{action='proxy';processes=@('C:\Lab\SELECTED.EXE');domains=@('equal:stun.cloudflare.com')}
    $dns=@{action='direct';domains=@('keyword:ipify')}
    $deny=@{action='block';processes=@('C:\Lab\selected.exe')}
    $cfg.rules=@($dns,$deny,$app)
    $cfg|ConvertTo-Json -Depth 6|Set-Content selective.json -Encoding ascii
    Invoke-FaultCommand reload 'OK reload connected 3'
    $reset=Get-TrialMeter 3
    $rate=Get-TrialMeter 3 -Rate
    Test-FaultControl orderedBlock
    $blocked=Get-FaultProbe selected 1.1.1.1
    $direct=Get-FaultProbe selected api4.ipify.org
    $blockOK=!$blocked.Exit -and $blocked.Failure -in 'connection','timeout'
    $directOK=$direct.IP -like '192.0.2.*' -and $direct.Exit -eq $baseline.Exit -and $direct.Local -eq '172.31.254.1'
    Record-Reality "ORDERED reload=3 blockProcess=$blockOK directDomain=$directOK"
    $quiet=Get-TrialMeter 3
    $idle=Get-TrialMeter 3 -Rate
    $zero=$reset.Down -eq 0 -and $reset.Up -eq 0 -and $reset.Active -eq 0 -and $rate.Down -eq 0 -and $rate.Up -eq 0
    $excluded=$quiet.Down -eq 0 -and $quiet.Up -eq 0 -and $quiet.Active -eq 0 -and $idle.Down -eq 0 -and $idle.Up -eq 0
    Record-Reality "METER reload reset=$zero controlBlockDirectExcluded=$excluded"
    if(!$zero -or !$excluded){$script:trialFailure=$true}
    if(!$blockOK -or !$directOK){$script:trialFailure=$true}
    $deny.processes=@('SeLeCtEd.exe')
    $cfg.rules=@(@{action='direct';prefixes=@('1.1.1.1')},$app,$deny,$dns)
    $cfg|ConvertTo-Json -Depth 6|Set-Content selective.json -Encoding ascii
    Invoke-FaultCommand reload 'OK reload connected 4'
    Test-FaultControl orderedDirect
    Test-OldFakeIP reload
    $direct=Get-FaultProbe selected 1.1.1.1
    $byProc=Get-FaultProbe selected api4.ipify.org
    $byDomain=Get-FaultProbe control 'stun|stun.cloudflare.com:3478'
    $mixed=Get-TrialMeter 4
    $counted=$mixed.Up -gt 0 -and $mixed.Down -gt 0 -and $mixed.UDP.Values -contains 'stun'
    Record-Reality "METER mixed proxyUDP=$counted"
    if(!$counted){$script:trialFailure=$true}
    $ipOK=$direct.Exit -eq $baseline.Exit -and $direct.Local -eq '172.31.254.1'
    $procOK=$byProc.Exit -eq $via.Exit -and $byProc.Local -eq '172.31.254.1'
    $domainOK=$byDomain.IP -like '192.0.2.*' -and $byDomain.Exit -eq $via.Exit
    Record-Reality "ORDERED reload=4 directIP=$ipOK proxyProcess=$procOK proxyDomain=$domainOK"
    if(!$ipOK -or !$procOK -or !$domainOK){$script:trialFailure=$true}
    $cfg.rules=@($app,@{action='block';domains=@('ends:.ipify.org')})
    $cfg|ConvertTo-Json -Depth 6|Set-Content selective.json -Encoding ascii
    Invoke-FaultCommand reload 'OK reload connected 5'
    Test-FaultControl orderedOverride
    $blocked=Get-FaultProbe control api4.ipify.org
    $override=Get-FaultProbe selected api4.ipify.org
    $blockOK=$blocked.IP -like '192.0.2.*' -and !$blocked.Exit -and $blocked.Failure -in 'connection','timeout'
    $proxyOK=$override.IP -like '192.0.2.*' -and $override.Exit -eq $via.Exit
    Record-Reality "ORDERED reload=5 blockDomain=$blockOK override=$proxyOK"
    if(!$blockOK -or !$proxyOK){$script:trialFailure=$true}
    $cfg.rules=@($deny,@{action='proxy';domains=@('equal:api4.ipify.org')})
    $cfg|ConvertTo-Json -Depth 6|Set-Content selective.json -Encoding ascii
    Invoke-FaultCommand reload 'OK reload connected 6'
    Test-FaultControl orderedName
    $blocked=Get-FaultProbe selected api4.ipify.org
    $allowed=Get-FaultProbe control api4.ipify.org
    $blockOK=$blocked.IP -like '192.0.2.*' -and !$blocked.Exit -and $blocked.Failure -in 'connection','timeout'
    $proxyOK=$allowed.IP -like '192.0.2.*' -and $allowed.Exit -eq $via.Exit
    Record-Reality "ORDERED reload=6 blockName=$blockOK proxyDomain=$proxyOK"
    if(!$blockOK -or !$proxyOK){$script:trialFailure=$true}
    Invoke-FaultCommand quit 'OK quit disconnected 6'
}

function Measure-CoreTrial([string]$mode,[switch]$Comparison) {
    $timer=[Diagnostics.Stopwatch]::StartNew()
    $ctl=Start-FaultChild zakopw "lab-client $mode.json reality.db"
    try {
        Invoke-FaultCommand ready 'OK ready disconnected 0'
        Invoke-FaultCommand connect 'OK connect connected 1'
        $startup=$timer.ElapsedMilliseconds
        $running=@(Get-Process xray -ErrorAction SilentlyContinue)
        if($running.Count -ne 1 -or $running[0].Path -ne "C:\Lab\bin\$coreName.exe"){throw 'core mismatch'}
        $proc=$running[0]
        Record-Reality "TRIAL $mode core=$coreName startupMs=$startup"
        if($coreName -eq 'xray' -and (Test-Path "$PSScriptRoot\udp-dest.test")){Record-Reality "TRIAL $mode udpDest=True"}
        $via=Get-FaultProbe selected 1.1.1.1
        $path=$via.Local -eq '172.31.254.1' -and !!$via.Exit -and $via.Exit -ne $baseline.Exit
        Record-Reality "TRIAL $mode proxy=$path failure=$($via.Failure)"
        if(!$path){throw 'proxy'}
        if($Comparison){
            if(!$script:comparisonExit){$script:comparisonExit=$via.Exit}
            if($via.Exit -ne $script:comparisonExit){throw 'comparison exit changed'}
        }
        $times=@()
        $cpu=$proc.TotalProcessorTime
        for($i=0;$i -lt 7;$i++){
            $timer.Restart()
            $sample=Get-FaultProbe selected 1.1.1.1
            if($sample.Local -eq $via.Local -and $sample.Exit -eq $via.Exit){$times+=$timer.ElapsedMilliseconds}
        }
        $proc.Refresh()
        $elapsed=($proc.TotalProcessorTime-$cpu).TotalMilliseconds
        $rss=[math]::Round($proc.WorkingSet64/1MB,1)
        Record-Reality "BENCH $mode httpsMs=$($times -join ',') rssMiB=$rss cpuMs=$elapsed"
        if($times.Count -ne 7){$script:trialFailure=$true}
        if($Comparison){
            $proc.Refresh()
            $cpu=$proc.TotalProcessorTime
            $samples=@(& .\selected.exe download-trial 2>$null)
            $proc.Refresh()
            if($LASTEXITCODE -or $samples.Count -ne 3 -or ($samples -notmatch '^fourMiBms=\d+$')){throw 'comparison download'}
            $downloadCPU=($proc.TotalProcessorTime-$cpu).TotalMilliseconds
            $peak=[math]::Round($proc.PeakWorkingSet64/1MB,1)
            Record-Reality "BENCH $mode $($samples -join ',') cpuMs=$downloadCPU peakMiB=$peak"
            if($mode -eq 'selective'){
                Test-FaultControl comparison
            }else{
                $other=Get-FaultProbe control 1.1.1.1
                if($other.Local -ne $via.Local -or $other.Exit -ne $via.Exit){throw 'comparison global'}
            }
            Invoke-FaultCommand quit 'OK quit disconnected 1'
            return
        }
        $metered=Test-Path "$PSScriptRoot\ordered.test"
        if($metered){Test-TrialMeter $mode}
        if($mode -eq 'selective'){
            Test-FaultControl trial
            if(!(Test-FaultProxy trial -Optional)){$script:trialFailure=$true}
            & .\control.exe discord-gateway
            Record-Reality "TRIAL domainDiscord=$($LASTEXITCODE -eq 0)"
            if($LASTEXITCODE){$script:trialFailure=$true}
        }else{
            $other=Get-FaultProbe control 1.1.1.1
            $all=$other.Local -eq $via.Local -and $other.Exit -eq $via.Exit
            $a=@(Resolve-DnsName example.org -Type A -DnsOnly -NoHostsFile -Server '172.31.254.2' -ErrorAction SilentlyContinue|Where-Object IPAddress)
            & .\control.exe aaaa-empty
            $empty=$LASTEXITCODE -eq 0
            if(!$a){
                Record-Reality 'TRIAL global coldDNS=False'
                $script:trialFailure=$true
                $a=@(Resolve-DnsName example.org -Type A -DnsOnly -NoHostsFile -Server '172.31.254.2' -ErrorAction SilentlyContinue|Where-Object IPAddress)
            }
            $plain=@(Get-NetTCPConnection -OwningProcess $proc.Id -ErrorAction SilentlyContinue|Where-Object {$_.RemoteAddress -in '8.8.8.8','1.1.1.1' -and $_.RemotePort -eq 443})
            Record-Reality "TRIAL global both=$all A=$($a.Count) emptyAAAA=$empty directSockets=$($plain.Count)"
            if(!$all -or !$a -or !$empty -or $plain){$script:trialFailure=$true}
        }
        Test-RouterOverlap $mode
        $stun=Get-FaultProbe selected 'stun|stun.l.google.com:19302'
        $media=& .\selected.exe media 2>$null
        $udp=!!$stun.Exit -and $stun.Exit -eq $via.Exit
        Record-Reality "MEDIA $mode stunProxy=$udp $media"
        if(!$udp -or $media -notmatch 'h3=ok/ok shared=YYY'){$script:trialFailure=$true}
        if($mode -eq 'selective'){
            $peer=Get-FaultProbe selected 'stun|stun.cloudflare.com:3478'
            $fake=$peer.IP -match '^198\.(18|19)\.'
            $control=Get-FaultProbe control 'stun|stun.cloudflare.com:3478'
            Record-Reality "MEDIA selective cloudflareRouterFake=$fake singleProxy=$($peer.Exit -eq $via.Exit) controlReply=$([bool]$control.Exit)"
            if(Test-Path "$PSScriptRoot\ordered.test"){
                if(!$fake -or $peer.Exit -ne $via.Exit -or $control.IP -ne $peer.IP -or $control.Local -ne $baseline.Local){$script:trialFailure=$true}
                Record-Reality "MEDIA routerControl sameIP=$($control.IP -eq $peer.IP) originalPath=$($control.Local -eq $baseline.Local)"
                Test-TrialStun routerFake
                # No name and no cached DNS answer. Verify the actual refusal
                # inside Xray rather than interpreting a timeout as success.
                $offset=$coreLog.Length
                $unknown=Get-FaultProbe selected 'stun|198.19.254.253:3478'
                $logBytes=$coreLog.ToArray()
                $refused=[Text.Encoding]::UTF8.GetString($logBytes,$offset,$logBytes.Length-$offset).Contains('zakopW unresolved synthetic UDP destination')
                $noReply=!$unknown.Exit -and $unknown.Local -eq '172.31.254.1'
                Record-Reality "MEDIA unknownRouter refused=$refused noReply=$noReply"
                if(!$refused -or !$noReply){$script:trialFailure=$true}
            }
        }else{Test-TrialStun global}
        if($metered){$beforeDownload=Get-TrialMeter 1}
        $proc.Refresh()
        $cpu=$proc.TotalProcessorTime
        $samples=@(& .\selected.exe download-trial 2>$null)
        $proc.Refresh()
        Record-Reality "BENCH $mode $($samples -join ',') cpuMs=$(($proc.TotalProcessorTime-$cpu).TotalMilliseconds)"
        if($samples.Count -ne 3 -or $samples -contains 'download=false'){$script:trialFailure=$true}
        if($metered){
            $afterDownload=Get-TrialMeter 1
            $bytes=$afterDownload.Down-$beforeDownload.Down
            $once=$bytes -ge 12MB -and $bytes -lt 13MB -and $afterDownload.Up -gt $beforeDownload.Up
            Record-Reality "METER $mode downloadBytes=$bytes countedOnce=$once"
            if(!$once){$script:trialFailure=$true}
        }
        if($mode -eq 'selective'){
            # Compare the same datagrams after adding only the exact domain.
            Invoke-FaultCommand disconnect 'OK disconnect disconnected 1'
            $cfg=Get-Content selective.json -Raw|ConvertFrom-Json
            $cfg.domains+=@('stun.cloudflare.com')
            $cfg|ConvertTo-Json|Set-Content selective.json -Encoding ascii
            Invoke-FaultCommand connect 'OK connect connected 2'
            Test-FaultControl explicitDomain
            $via=Get-FaultProbe selected 1.1.1.1
            if(!$via.Exit -or $via.Exit -eq $baseline.Exit -or $via.Local -ne '172.31.254.1'){throw 'second proxy path'}
            $peer=Get-FaultProbe selected 'stun|stun.cloudflare.com:3478'
            $media=& .\selected.exe media 2>$null
            Record-Reality "MEDIA explicitDomain clientFake=$($peer.IP -like '192.0.2.*') stunProxy=$($peer.Exit -eq $via.Exit) $media"
            if($peer.IP -notlike '192.0.2.*' -or $peer.Exit -ne $via.Exit -or $media -notmatch 'h3=ok/ok shared=YYY'){$script:trialFailure=$true}
            Test-TrialStun explicitDomain
            if(Test-Path "$PSScriptRoot\ordered.test"){
                $script:savedPeer=$peer.IP
                $script:saved6=Get-TrialFake6
                Test-OrderedTrial
            }
            else{Invoke-FaultCommand quit 'OK quit disconnected 2'}
            return
        }
        Invoke-FaultCommand quit 'OK quit disconnected 1'
    }finally{
        $ctl.StandardInput.Close()
        if(!$ctl.WaitForExit(35000)){throw 'timeout'}
        if($drain.Wait(5000)){
            $log=[Text.Encoding]::UTF8.GetString($coreLog.ToArray())
            foreach($tag in 'failed to start','failed to load','failed to create','unknown config','invalid config','failed to listen','wintun.dll','certificate signed by unknown','no such host','address already in use','failed to set','unknown protocol','x509:','tls:','context deadline exceeded','failed to query','connection reset','timeout','failed to dial'){
                if($log.Contains($tag)){Record-Reality "DIAG $mode $tag"}
            }
        }
        Assert-FaultClean $mode 0
    }
}

function Test-TrialDNS {
    $cases=@(
        @{label='dot';mode='selective';settings=@{protocol='tls';provider='google';route='proxy'}}
        @{label='directDot';mode='selective';settings=@{protocol='tls';provider='google';route='direct'}}
        @{label='remoteName';mode='selective';settings=@{protocol='https';provider='custom:Remote';route='proxy';custom=@(
            @{name='Remote';protocol='https';address='https://cloudflare-dns.com/dns-query'})}}
        @{label='custom';mode='selective';settings=@{protocol='https';provider='custom:Fixture';route='direct';custom=@(
            @{name='Fixture';protocol='https';address='https://dns.google/dns-query';ip='8.8.8.8'})}}
        @{label='reserve';mode='selective';settings=@{protocol='tls';provider='custom:Mismatch';route='proxy';fallback=$true;backup='cloudflare';custom=@(
            @{name='Mismatch';protocol='tls';address='wrong.invalid:853';ip='8.8.8.8'})}}
        @{label='tcp';mode='selective';settings=@{protocol='tcp';provider='google';route='proxy'}}
        @{label='udp';mode='selective';settings=@{protocol='udp';provider='custom:NAT';route='direct';custom=@(
            @{name='NAT';protocol='udp';address='10.0.2.3'})}}
        @{label='globalDot';mode='global';settings=@{protocol='tls';provider='cloudflare';route='proxy'}}
        @{label='system';mode='global';settings=@{protocol='system'}}
    )
    foreach($case in $cases){
        $label=$case.label
        $cfg=@{mode=$case.mode;resolver='10.0.2.3';dns=$case.settings}
        $server='172.31.254.2'
        if($case.mode -eq 'selective'){
            $cfg.process='C:\Lab\selected.exe'
            $cfg.domains=@('api4.ipify.org')
            $server='127.0.0.1'
        }
        $cfg|ConvertTo-Json -Depth 6|Set-Content dns-trial.json -Encoding ascii
        $ctl=Start-FaultChild zakopw 'lab-client dns-trial.json reality.db'
        try {
            Invoke-FaultCommand ready 'OK ready disconnected 0'
            Invoke-FaultCommand connect 'OK connect connected 1'
            $answer=@(Resolve-DnsName example.org -Type A -DnsOnly -NoHostsFile -Server $server -ErrorAction SilentlyContinue|Where-Object IPAddress)
            $coreID=(Get-Process xray).Id
            $sockets=@(Get-NetTCPConnection -OwningProcess $coreID -ErrorAction SilentlyContinue|Where-Object {$_.RemoteAddress -in '8.8.8.8','1.1.1.1' -and $_.RemotePort -in 443,853,53})
            $diag=[Text.Encoding]::UTF8.GetString($coreLog.ToArray())
            $primary=$diag.Contains('zw-resolver-primary')
            $backup=$diag.Contains('zw-resolver-backup')
            $ok=!!$answer -and $primary -and ($backup -eq ($label -eq 'reserve')) -and ($case.settings.route -ne 'proxy' -or !$sockets)
            if($label -eq 'custom'){$ok=$ok -and !!$sockets}
            if($case.mode -eq 'selective'){
                Test-FaultControl $label
                $fake=Get-FaultProbe control api4.ipify.org
                $scope=$fake.IP -like '192.0.2.*' -and !!$fake.Exit -and $fake.Exit -ne $baseline.Exit
            }else{
                & .\control.exe aaaa-empty
                $scope=$LASTEXITCODE -eq 0
            }
            Record-Reality "DNS $label A=$($answer.Count) scope=$scope directSockets=$($sockets.Count) primary=$primary backup=$backup"
            if(!$ok -or !$scope){$script:trialFailure=$true}
            Invoke-FaultCommand quit 'OK quit disconnected 1'
        }catch{
            Record-Reality "DNS failed $label line=$($_.InvocationInfo.ScriptLineNumber)"
            $script:trialFailure=$true
        }finally{
            $ctl.StandardInput.Close()
            if(!$ctl.WaitForExit(35000)){throw 'dns timeout'}
            Assert-FaultClean $label 0
        }
    }
}

function Test-CoreTrial([string]$source){
    $coreName='xray'
    $network=Get-FaultNetwork
    $baseline=Get-FaultProbe control 1.1.1.1
    foreach($site in 'one.one.one.one','www.cloudflare.com','cloudflare-quic.com'){
        $udpBefore=Get-FaultProbe control "h3|$site"
        if($udpBefore.Exit){break}
    }
    if(!$baseline.Exit -or $baseline.Local -ne '10.0.2.15' -or !$udpBefore.Exit){throw 'baseline'}
    $h3="h3|$site="+($udpBefore.IP.Split(':')[0])
    $routerDNS=@(Resolve-DnsName gateway.discord.gg -DnsOnly -NoHostsFile -Type A -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -match '^198\.(18|19)\.' })
    Record-Reality "OVERLAP baselineRouterFake=$($routerDNS.Count -gt 0)"
    '{"mode":"selective","resolver":"10.0.2.3","process":"C:\\Lab\\selected.exe","domains":["api4.ipify.org","gateway.discord.gg"]}'|Set-Content selective.json -Encoding ascii
    if(Test-Path "$PSScriptRoot\links.test"){
        & .\reality.exe trial-links $source 2>$null |ForEach-Object {Record-Reality $_}
        $rc=$LASTEXITCODE
        Assert-FaultClean subscription 0
        if($rc){throw 'incomplete profile probe'}
        return
    }
    & .\reality.exe import-direct $source 2>$null |Out-Null
    if($LASTEXITCODE){throw 'input'}
    '{"mode":"global","resolver":"10.0.2.3"}'|Set-Content global.json -Encoding ascii
    $env:ZAKOPW_LAB_STATS='1'
    if(Test-Path "$PSScriptRoot\benchmark.test"){
        $script:comparisonExit=$null
        foreach($round in 1..4){
            foreach($mode in 'selective','global'){
                Record-Reality "BENCH round=$round mode=$mode core=$coreName"
                Measure-CoreTrial $mode -Comparison
            }
        }
        if($script:trialFailure){throw 'incomplete benchmark'}
        Record-Reality 'PASS XRAY BENCHMARK'
        return
    }
    foreach($mode in 'selective','global'){
        try{Measure-CoreTrial $mode}
        catch{
            Record-Reality "TRIAL failed $mode line=$($_.InvocationInfo.ScriptLineNumber)"
            $script:trialFailure=$true
            Assert-FaultClean $mode 0
        }
    }
    if(Test-Path "$PSScriptRoot\ordered.test"){
        if($script:savedPeer -like '192.0.2.*' -and $script:saved6){Test-ReloadedFakeIP}
        else{$script:trialFailure=$true}
        Test-TrialDNS
    }
    if(Test-Path "$PSScriptRoot\subscription.test"){
        & .\reality.exe trial-links $source 2>$null |ForEach-Object {Record-Reality $_}
        if($LASTEXITCODE){$script:trialFailure=$true}
        Assert-FaultClean subscription 0
    }
    if($script:trialFailure -or $script:overlapFailure){throw 'incomplete'}
    Record-Reality 'PASS CORE TRIAL'
}
