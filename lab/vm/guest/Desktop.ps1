if($env:COMPUTERNAME -ne 'ZAKOPW-LAB' -or !(Test-Path C:\Lab\guest.marker) -or $nic.MacAddress -ne '52-54-00-77-00-10'){throw 'Guest only'}
function Wait-UIStage([string]$name){
    $timer=[Diagnostics.Stopwatch]::StartNew()
    while(!(Test-Path "$uiRoot\ui-$name")){
        if($gui.HasExited -or (Test-Path "$uiRoot\ui-failure") -or $timer.Elapsed.TotalSeconds -gt 100){
            $marks=@('before','ready','shell','tray','staged','login','failure','boot','ru','en','subscription','manual','selected','pasted','edited','subscriptionEdit','usage','expiry','saved','connected','graph','applied','direct','reload','offline'|Where-Object {Test-Path "$uiRoot\ui-$_"})
            Record-Reality "UI failed stage=$name exit=$($gui.HasExited) code=$($gui.ExitCode) marks=$($marks -join ',') ctl=$($ctl.HasExited)"
            throw 'stage'
        }
        Start-Sleep -Milliseconds 250
    }
    Record-Reality "UI $name"
}
function Resume-UIStage([string]$name){
    New-Item -ItemType File -Path "$uiRoot\continue-$name"|Out-Null
}
function Wait-NewCore($previous){
    if(!$previous.WaitForExit(20000)){throw 'no recovery'}
    $timer=[Diagnostics.Stopwatch]::StartNew()
    do{
        Start-Sleep -Milliseconds 500
        if(Get-Process xray -ErrorAction SilentlyContinue){
            Start-Sleep 4
            if(Get-Process xray -ErrorAction SilentlyContinue){return}
        }
    }while($timer.Elapsed.TotalSeconds -lt 30)
    throw 'no new core'
}
function Test-EncryptedDNS([string]$label,[string]$listener){
    $answers=@(Resolve-DnsName example.org -Type A -DnsOnly -NoHostsFile -Server $listener -ErrorAction SilentlyContinue|Where-Object {$_.IPAddress -and $_.IPAddress -notlike '192.0.2.*'})
    $plain=@(Get-NetTCPConnection -OwningProcess $core.Id -ErrorAction SilentlyContinue|Where-Object {$_.RemoteAddress -in '1.1.1.1','8.8.8.8' -and $_.RemotePort -in 443,853})
    Record-Reality "DNS $label answers=$($answers.Count) directSockets=$($plain.Count)"
    if(!$answers -or $plain){throw 'encrypted DNS probe'}
}
function Test-Desktop([string]$source,[switch]$WithService){
  $uiRoot='C:\Lab'
  if($WithService){$uiRoot='C:\Lab\window'}
  try{
    & .\reality.exe import $source 2>$null|ForEach-Object {Record-Reality $_}
    if($LASTEXITCODE){throw 'import'}
    $network=Get-FaultNetwork
    $baseline=Get-DirectTrace baseline
    if(!$baseline.Exit -or $baseline.Local -ne '10.0.2.15'){throw 'tcp baseline'}
    foreach($site in 'one.one.one.one','www.cloudflare.com','cloudflare-quic.com'){
        $udpBefore=Get-FaultProbe control "h3|$site"
        if($udpBefore.Exit -and $udpBefore.Local -in '0.0.0.0','10.0.2.15'){break}
    }
    if(!$udpBefore.Exit){throw 'h3 baseline'}
    $h3="h3|$site="+($udpBefore.IP.Split(':')[0])
    $key='HKCU:\Software\Microsoft\Windows\CurrentVersion\App Paths\selected.exe'
    if($WithService){$key=$key.Replace("HKCU:","HKLM:")}
    New-Item -Path $key -Force -Value 'C:\Lab\selected.exe'|Out-Null
    $env:ZAKOPW_GUEST_DESKTOP='1'
    if(Test-Path 'DiscordSetup.exe'){
        $env:ZAKOPW_LAB_STATS='1'
        foreach($domain in 'updates.discord.com','cdn.discordapp.com','discord.com','gateway.discord.gg'){
            try {
                $addr=@([Net.Dns]::GetHostAddresses($domain)|Where-Object AddressFamily -eq InterNetwork)
                $router=@($addr | Where-Object IPAddressToString -Match '^198\.(18|19)\.').Count
                Record-Reality "DNS $domain ipv4=$($addr.Count) routerPool=$router"
            }catch{Record-Reality "DNS $domain failure"}
        }
    }
    if($WithService){
        $ctl=Start-GuestController
        $gui=Start-Process -FilePath 'C:\Lab\desktop-test.exe' -WorkingDirectory 'C:\Lab' -ArgumentList '-test.run=^TestGuestWindow$ -test.timeout=12m' -Credential $credential -LoadUserProfile -WindowStyle Hidden -PassThru
        Wait-UIStage standard
    }else{
        $ctl=Start-FaultChild zakopw 'lab-desktop'
        $gui=Start-FaultChild desktop-test '-test.run=^TestGuestWindow$ -test.timeout=35m'
        $null=$gui.StandardOutput.ReadToEndAsync()
    }
    if($WithService){Wait-UIStage tray}
    Wait-UIStage boot
    if($WithService){
        Wait-UIStage staged
        Record-Reality "UI shellRegistered=$(Test-Path "$uiRoot\ui-shell")"
        if(!$gui.WaitForExit(15000) -or !(Test-Path "$uiRoot\ui-closed")){throw 'first window'}
        # Leave time between the initial import and the simulated due refresh.
        Start-Sleep 20
        $gui=Start-Process -FilePath 'C:\Lab\desktop-test.exe' -WorkingDirectory 'C:\Lab' -ArgumentList '-test.run=^TestGuestWindow$ -test.timeout=12m' -Credential $credential -LoadUserProfile -WindowStyle Hidden -PassThru
        Wait-UIStage login
        Record-Reality "UI shellRegistered=$(Test-Path "$uiRoot\ui-shell")"
    }
    Wait-UIStage connected
    $failure=@('selection','rate','certificate','other','timeout','format' | Where-Object {Test-Path "$uiRoot\ui-failure-$_"})
    Record-Reality "UI interval=$(Test-Path "$uiRoot\ui-interval") refreshFailure=$($failure -join ',')"
    Record-Reality "UI scheduled=$(Test-Path "$uiRoot\ui-scheduled") deferred=$(Test-Path "$uiRoot\ui-deferred") scheduleEdited=$(Test-Path "$uiRoot\ui-scheduleEdited")"
    Record-Reality "UI settingsFile=$(Test-Path "$uiRoot\ui-settingsFile")"
    Record-Reality "UI paste=$(Test-Path "$uiRoot\ui-pasted") edit=$(Test-Path "$uiRoot\ui-edited") subscriptionEdit=$(Test-Path "$uiRoot\ui-subscriptionEdit") usage=$(Test-Path "$uiRoot\ui-usage") expiry=$(Test-Path "$uiRoot\ui-expiry")"
    Record-Reality "UI firstRu=$(Test-Path "$uiRoot\ui-ru") subscription=$(Test-Path "$uiRoot\ui-subscription") manual=$(Test-Path "$uiRoot\ui-manual")"
    Record-Reality "UI retryTLS=$(Test-Path "$uiRoot\ui-certificate") timeout=$(Test-Path "$uiRoot\ui-timeout") format=$(Test-Path "$uiRoot\ui-format") other=$(Test-Path "$uiRoot\ui-other")"
    Test-FaultControl active
    Start-Sleep 2
    Record-Reality "UI graphBeforeProxy=$(Test-Path "$uiRoot\ui-graph")"
    Test-FaultProxy active
    New-Item -ItemType Directory -Path C:\Lab\moved |Out-Null
    Move-Item -LiteralPath 'C:\Lab\selected.exe' -Destination 'C:\Lab\moved\selected.exe'
    Set-Item -Path $key -Value 'C:\Lab\moved\selected.exe'
    Start-Sleep 8
    $moved=Get-FaultProbe 'moved\selected' 1.1.1.1
    $captured=$moved.Exit -and $moved.Exit -ne $baseline.Exit -and $moved.Local -eq '172.31.254.1'
    Record-Reality "UI moved=$captured"
    if(!$captured){throw 'move'}
    Move-Item -LiteralPath 'C:\Lab\moved\selected.exe' -Destination 'C:\Lab\selected.exe'
    Set-Item -Path $key -Value 'C:\Lab\selected.exe'
    Start-Sleep 7
    Record-Reality "UI graphAfterProxy=$(Test-Path "$uiRoot\ui-graph")"
    if(Test-Path 'DiscordSetup.exe'){
        $fake=!!([Net.Dns]::GetHostAddresses('updates.discord.com')|Where-Object IPAddressToString -like '192.0.2.*')
        $short=!!([Net.Dns]::GetHostAddresses('dis.gd')|Where-Object IPAddressToString -like '192.0.2.*')
        $cdn=!!([Net.Dns]::GetHostAddresses('cdn.discordapp.com')|Where-Object IPAddressToString -like '192.0.2.*')
        Record-Reality "DNS updateFake=$fake shortFake=$short cdnFake=$cdn"
        if(!$fake -or !$short -or !$cdn){throw 'discord keyword DNS'}
        & .\control.exe discord-gateway 2>$null
        $gatewayOK=$LASTEXITCODE -eq 0
        Record-Reality "DISCORD gatewayHello=$gatewayOK"
        if(!$gatewayOK){throw 'discord gateway unavailable'}
        Test-DesktopVoice $source
    }
    $core=Get-FaultCore
    Resume-UIStage connected
    if($WithService){
        Wait-UIStage grouped
        Wait-UIStage httpsVL
        Wait-UIStage httpsHY
        Wait-UIStage latency
        foreach($stage in 'alternate','restored'){
            Wait-UIStage $stage
            if(!$core.WaitForExit(5000)){throw 'old core still running'}
            $core=Get-FaultCore
            Test-FaultControl $stage
            Test-FaultProxy $stage
            Resume-UIStage $stage
        }
        Wait-UIStage wake
        Wait-NewCore $core
        Test-FaultControl resume
        Test-FaultProxy resume
        Resume-UIStage wake
        Wait-UIStage network
        $core=Get-FaultCore
        $saved=@(Get-NetRoute -InterfaceIndex $nic.ifIndex -DestinationPrefix '0.0.0.0/0' -PolicyStore ActiveStore)
        if($saved.Count -ne 1 -or $saved[0].NextHop -ne '10.0.2.2'){throw 'unexpected NAT'}
        try{
            Remove-NetRoute -InterfaceIndex $nic.ifIndex -DestinationPrefix '0.0.0.0/0' -NextHop '10.0.2.2' -PolicyStore ActiveStore -Confirm:$false -ErrorAction Stop
            Start-Sleep 6
            if(Get-NetRoute -InterfaceIndex $nic.ifIndex -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue){throw 'route remained'}
            Record-Reality 'UI guest primary IPv4 default absent'
            Wait-NewCore $core
            $route=Find-NetRoute -RemoteIPAddress '1.1.1.1'
            if('10.0.3.2' -notin $route.NextHop -or '10.0.3.15' -notin $route.IPAddress){throw 'second network'}
            Test-FaultControl secondAdapter '10.0.3.15'
            Test-FaultProxy secondAdapter
            $core=Get-FaultCore
        }finally{
            if(!(Get-NetRoute -InterfaceIndex $nic.ifIndex -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue)){
                New-NetRoute -InterfaceIndex $nic.ifIndex -DestinationPrefix '0.0.0.0/0' -NextHop '10.0.2.2' -RouteMetric $saved[0].RouteMetric -PolicyStore ActiveStore -ErrorAction Stop|Out-Null
            }
        }
        Wait-NewCore $core
        Test-FaultControl routeRestored
        Test-FaultProxy routeRestored
        $core=Get-FaultCore
        Resume-UIStage network
        Wait-UIStage googleDNS
        Wait-NewCore $core
        $core=Get-FaultCore
        Test-EncryptedDNS 'GoogleDoH-selective' '127.0.0.1'
        Test-FaultControl googleDNS
        Test-FaultProxy googleDNS
        Resume-UIStage googleDNS
        Wait-UIStage global
        Wait-NewCore $core
        if(Get-Process wfp-route -ErrorAction SilentlyContinue){throw 'unexpected WFP helper'}
        $core=Get-FaultCore
        $tunNic=(Get-NetIPAddress -IPAddress '172.31.254.1').InterfaceIndex
        $dnsServers=@(Get-DnsClientServerAddress -InterfaceIndex $tunNic|ForEach-Object {$_.ServerAddresses})
        $dual=@(Get-NetRoute -InterfaceIndex $tunNic -DestinationPrefix '0.0.0.0/0','::/0').Count -eq 2
        Record-Reality "GLOBAL dualRoutes=$dual dnsServers=$($dnsServers.Count)"
        if(!$dual -or !$dnsServers.Count){throw 'global adapter'}
        $tcp=Get-FaultProbe control 1.1.1.1
        $udp=Get-FaultProbe control $h3
        $domain=Get-FaultProbe control api4.ipify.org
        $via=Get-FaultProbe selected 1.1.1.1
        $tcpOK=!!$tcp.Exit -and $tcp.Exit -ne $baseline.Exit -and $tcp.Local -eq '172.31.254.1'
        # QUIC opens a wildcard listener before its first send. Check Windows'
        # selected interface for the pinned peer together with the actual exit.
        $path=Find-NetRoute -RemoteIPAddress ($udpBefore.IP.Split(':')[0])
        $udpOK=!!$udp.Exit -and $udp.Exit -eq $tcp.Exit -and $udp.Exit -ne $udpBefore.Exit -and $udp.IP -eq $udpBefore.IP -and '172.31.254.1' -in $path.IPAddress
        $dnsOK=!!$domain.Exit -and $domain.Exit -eq $tcp.Exit -and $domain.Local -eq '172.31.254.1' -and $domain.IP -notlike '192.0.2.*'
        $same=!!$via.Exit -and $via.Exit -eq $tcp.Exit -and $via.Local -eq '172.31.254.1'
        Record-Reality "GLOBAL domainSocket=$(!!$domain.Local) domainFailure=$($domain.Failure) fake=$($domain.IP -like '192.0.2.*') udpReply=$(!!$udp.Exit) wildcard=$($udp.Local -eq '0.0.0.0')"
        Record-Reality "GLOBAL controlTcp=$tcpOK h3=$udpOK domain=$dnsOK selected=$same"
        if(!$dnsOK){
            foreach($s in $dnsServers){
                $answer=@(Resolve-DnsName example.com -Server $s -Type A -DnsOnly -NoHostsFile -QuickTimeout -ErrorAction SilentlyContinue|Where-Object IPAddress)
                Record-Reality "GLOBAL resolver IPv6=$($s.Contains(':')) answers=$($answer.Count)"
            }
        }
        if(!$tcpOK -or !$udpOK -or !$dnsOK -or !$same){throw 'global routing'}
        Test-EncryptedDNS 'GoogleDoH-global' '172.31.254.2'
        Resume-UIStage global
        Wait-UIStage cloudDNS
        Wait-NewCore $core
        $core=Get-FaultCore
        Test-EncryptedDNS 'CloudflareDoT-global' '172.31.254.2'
        Resume-UIStage cloudDNS
        Wait-UIStage selectiveBack
        Wait-NewCore $core
        Test-EncryptedDNS 'CloudflareDoT-selective' '127.0.0.1'
        Test-FaultControl selectiveBack
        Test-FaultProxy selectiveBack
        $core=Get-FaultCore
        Resume-UIStage selectiveBack
    }
    Wait-UIStage applied
    $blocked=Get-FaultProbe control 1.1.1.1
    Record-Reality "UI blocked=$(!$blocked.Exit) newCore=$($core.HasExited)"
    if($blocked.Exit -or !$core.HasExited){throw 'block'}
    Resume-UIStage applied
    Wait-UIStage direct
    Test-FaultControl priority
    $core=Get-FaultCore
    Resume-UIStage direct
    Wait-UIStage reload
    if(!$core.HasExited){throw 'reload'}
    Test-FaultControl reload
    Resume-UIStage reload
    Wait-UIStage crash
    $ctl.Kill()
    $null=$ctl.WaitForExit(5000)
    Resume-UIStage crash
    Wait-UIStage offline
    Assert-FaultClean crash 0
    if($WithService){$ctl=Start-GuestController}else{$ctl=Start-FaultChild zakopw 'lab-desktop'}
    Resume-UIStage offline
    if($WithService){
        Wait-UIStage reconnected
        Test-FaultControl serviceRestart
        Stop-Service -Name ZakopWNetwork -ErrorAction Stop
        Assert-FaultClean serviceStop 0
        Resume-UIStage reconnected
        Wait-UIStage stopped
        $ctl=Start-GuestController
        Resume-UIStage stopped
    }
    Wait-UIStage finished
    Record-Reality "UI trayGlobal=$(Test-Path "$uiRoot\ui-trayGlobal") traySelective=$(Test-Path "$uiRoot\ui-traySelective") trayOff=$(Test-Path "$uiRoot\ui-trayOff")"
    Assert-FaultClean disconnect $ctl.Id
    Record-Reality 'PASS DESKTOP'
  }catch{
    Record-Reality "UI failedLine=$($_.InvocationInfo.ScriptLineNumber)"
    throw
  }finally{
    if($gui -and !$gui.WaitForExit(3000)){$gui.Kill()}
    if($WithService){
        Stop-Service -Name ZakopWNetwork -ErrorAction SilentlyContinue
    }elseif($ctl -and !$ctl.HasExited){$ctl.Kill();$null=$ctl.WaitForExit(5000)}
  }
}
function Test-DesktopVoice([string]$source){
    . "$PSScriptRoot\RealityVoice.ps1"
    $exe=Install-VoiceApp
    $result=Measure-VoiceApp $source $exe $baseline {
        $raw=[Text.Encoding]::UTF8.GetString($coreLog.ToArray())
        $samples=[regex]::Matches($raw,'(?s)BEGIN FLOW\n(.*?)END FLOW\n')
        if($samples.Count){$samples[$samples.Count-1].Groups[1].Value.Split([char]10)}
    }
    Assert-VoiceResult $result
}
