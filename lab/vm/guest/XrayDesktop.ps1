if($env:COMPUTERNAME -ne 'ZAKOPW-LAB' -or !(Test-Path C:\Lab\guest.marker) -or !(Test-Path C:\Lab\service.test)){throw 'Only disposable service guest'}

function Test-RecordDNS([string]$label,[string]$listener){
    $txt=@(Resolve-DnsName _dmarc.google.com -Type TXT -Server $listener -DnsOnly -NoHostsFile -ErrorAction SilentlyContinue|Where-Object Strings)
    $srv=@()
    foreach($name in '_xmpp-server._tcp.jabber.org','_sip._tcp.sip2sip.info','_xmpp-server._tcp.xmpp.jp'){
        $srv=@(Resolve-DnsName $name -Type SRV -Server $listener -DnsOnly -NoHostsFile -TcpOnly -ErrorAction SilentlyContinue|Where-Object Port)
        if($srv){break}
    }
    Record-Reality "DNS records $label txt=$([bool]$txt) srvTCP=$([bool]$srv)"
    if(!$txt -or !$srv){throw 'missing non-IP answers'}
}

function Get-DesktopXray {
    $running=@(Get-Process xray -ErrorAction SilentlyContinue)
    if($peers){
        if($peerHost.HasExited -or $peerChild -notin $running.Id){throw 'fixture stopped'}
        $running=@($running|Where-Object Id -ne $peerChild)
    }
    if($running.Count -ne 1 -or $running[0].Path -ne 'C:\Lab\bin\xray.exe'){throw 'unexpected core'}
    $child=Get-CimInstance Win32_Process -Filter "ProcessId=$($running[0].Id)"
    if($child.ParentProcessId -ne $ctl.Id){throw 'unexpected parent'}
    return $running[0]
}

function Stop-ProtocolPeers {
    if(!$peerHost){return}
    if(!(Test-Path C:\Lab\peers.stop)){New-Item -ItemType File -Path C:\Lab\peers.stop|Out-Null}
    if(!$peerHost.WaitForExit(15000) -or $peerHost.ExitCode -or (Test-Path C:\Lab\peer.token) -or
        (Test-Path C:\Lab\peer.pid) -or (Get-FileHash C:\Lab\roots.pem).Hash -ne $bundle){throw 'fixture cleanup'}
    Record-Reality 'PROFILE peersStopped=True trustRestored=True'
}

function Test-NativeXray {
    $native=Start-Process -FilePath 'C:\Lab\zakopW-Desktop.exe' -WorkingDirectory C:\Lab -Credential $credential -LoadUserProfile -WindowStyle Hidden -PassThru
    $timer=[Diagnostics.Stopwatch]::StartNew()
    do{
        if($native.HasExited -or $timer.Elapsed.TotalSeconds -gt 55){throw 'native startup'}
        Start-Sleep 1
    }while(!(Get-Process xray -ErrorAction SilentlyContinue))
    Start-Sleep 4
    $null=Get-DesktopXray
    Test-FaultControl native
    Test-FaultProxy native
    $env:ZAKOPW_WINDOW_PID=$native.Id
    & .\desktop-test.exe '-test.run=^TestCloseInstalledWindow$' 2>$null |Out-Null
    if($LASTEXITCODE -or !$native.WaitForExit(20000) -or $native.ExitCode){throw 'native exit'}
    Record-Reality 'UI native resume=True exit=True'
}

function Test-XrayDesktop {
    $uiRoot='C:\Lab\window'
    $network=Get-FaultNetwork
    $baseline=Get-FaultProbe control 1.1.1.1
    foreach($site in 'one.one.one.one','www.cloudflare.com','cloudflare-quic.com'){
        $udpBefore=Get-FaultProbe control "h3|$site"
        if($udpBefore.Exit){break}
    }
    if(!$baseline.Exit -or $baseline.Local -ne '10.0.2.15' -or !$udpBefore.Exit){throw 'baseline'}
    $h3="h3|$site="+($udpBefore.IP.Split(':')[0])
    $peerHost=$null
    $peers=Test-Path "$PSScriptRoot\protocols.test"
    try{
        $ctl=Start-GuestController
        $profiles=Test-Path "$PSScriptRoot\links.test"
        if($profiles){New-Item -ItemType File -Path C:\Lab\links.test | Out-Null}
        if($peers){
            New-Item -ItemType File -Path C:\Lab\protocols.test | Out-Null
            $env:ZAKOPW_PEER_INTERFACE=$nic.Name
            $bundle=(Get-FileHash C:\Lab\roots.pem).Hash
            $peerHost=Start-FaultChild desktop-test '-test.run=^TestGuestProtocolPeers$ -test.timeout=9m'
            $null=$peerHost.StandardOutput.ReadToEndAsync()
            $timer=[Diagnostics.Stopwatch]::StartNew()
            while(!(Test-Path C:\Lab\peer.pid)){
                if($peerHost.HasExited -or $timer.Elapsed.TotalSeconds -gt 30){throw 'peer launch'}
                Start-Sleep -Milliseconds 250
            }
            Start-Sleep 1
            $peerChild=[int](Get-Content C:\Lab\peer.pid -Raw)
            $child=Get-CimInstance Win32_Process -Filter "ProcessId=$peerChild"
            if($child.ParentProcessId -ne $peerHost.Id -or $child.ExecutablePath -ne 'C:\Lab\bin\xray.exe'){throw 'peer process'}
            Record-Reality 'PROFILE peerServer=True'
        }
        $gui=Start-Process -FilePath 'C:\Lab\desktop-test.exe' -WorkingDirectory 'C:\Lab' -ArgumentList '-test.run=^TestGuestWindow$ -test.timeout=10m' -Credential $credential -LoadUserProfile -WindowStyle Hidden -PassThru
        if($profiles -or $peers){
            foreach($stage in 'standard','tray','boot'){Wait-UIStage $stage}
            if($peers){
                Wait-UIStage manual
                $stages='hy2','trojan','ss','socks','salamander'
            }else{
                Wait-UIStage subscription
                $stages='xhttp','grpc','mask'
            }
            $ok=$true
            foreach($stage in $stages){
                Wait-UIStage $stage
                $found=Test-Path "$uiRoot\ui-$($stage)Found"
                $https=Test-Path "$uiRoot\ui-$($stage)HTTPS"
                Record-Reality "PROFILE $stage found=$found https=$https"
                if($https){
                    $core=Get-DesktopXray
                    Test-FaultControl $stage
                    if(!(Test-FaultProxy $stage -Optional)){$ok=$false}
                }else{$ok=$false}
                Resume-UIStage $stage
                if($https){
                    $label=$stage+'Global'
                    Wait-UIStage $label
                    if(!$core.WaitForExit(10000)){throw 'old core remains'}
                    $null=Get-DesktopXray
                    $a=Get-FaultProbe selected 1.1.1.1
                    $b=Get-FaultProbe control 1.1.1.1
                    $udp=Get-FaultProbe control $h3
                    $both=!!$a.Exit -and $a.Local -eq '172.31.254.1' -and $a.Exit -ne $baseline.Exit -and $b.Exit -eq $a.Exit -and $b.Local -eq $a.Local
                    # ListenUDP records the wildcard address before the first
                    # send. Verify the pinned peer's route and actual H3 exit.
                    $path=Find-NetRoute -RemoteIPAddress ($udpBefore.IP.Split(':')[0])
                    $routed='172.31.254.1' -in $path.IPAddress
                    $quic=$routed -and !!$udp.Exit -and $udp.Exit -eq $a.Exit -and $udp.Exit -ne $udpBefore.Exit -and $udp.IP -eq $udpBefore.IP
                    Record-Reality "PROFILE $label both=$both h3=$quic routed=$routed wildcard=$($udp.Local -eq '0.0.0.0')"
                    if(!$both -or !$quic){$ok=$false}
                    Resume-UIStage $label
                }
            }
            Wait-UIStage finished
            if($profiles){
                Wait-UIStage edited
                Wait-UIStage refreshed
            }
            if(!$gui.WaitForExit(20000) -or $gui.ExitCode){throw 'guest UI exit'}
            if($peers){Stop-ProtocolPeers; $peerHost=$null}
            Assert-FaultClean uiExit $ctl.Id
            Stop-Service -Name ZakopWNetwork -ErrorAction Stop
            Assert-FaultClean serviceStop 0
            if(!$ok){throw 'profile failure'}
            if($peers){Record-Reality 'PASS XRAY DESKTOP PROTOCOLS'}else{Record-Reality 'PASS XRAY DESKTOP PROFILES'}
            return
        }
        foreach($stage in 'standard','tray','boot','manual','selected','saved','connected'){Wait-UIStage $stage}
        $core=Get-DesktopXray
        Test-FaultControl active
        Test-FaultProxy active
        & .\selected.exe download-trial 2>$null |Out-Null
        Wait-UIStage graph
        Resume-UIStage connected
        Wait-UIStage httpsVL
        foreach($stage in 'applied','restored','reload','googleDNS','global','cloudDNS','selectiveBack'){
            Wait-UIStage $stage
            if(!$core.WaitForExit(10000)){throw 'old core remains'}
            $core=Get-DesktopXray
            if($stage -eq 'applied'){
                Test-FaultControl applied
                $blocked=Get-FaultProbe control api4.ipify.org
                if($blocked.IP -notlike '192.0.2.*' -or $blocked.Exit -or $blocked.Failure -notin 'connection','timeout'){throw 'expected blocked domain'}
                Record-Reality 'UI activeBlock=True'
            }elseif($stage -in 'global','cloudDNS'){
                $a=Get-FaultProbe selected 1.1.1.1
                $b=Get-FaultProbe control 1.1.1.1
                $both=!!$a.Exit -and $a.Local -eq '172.31.254.1' -and $a.Exit -ne $baseline.Exit -and $b.Exit -eq $a.Exit -and $b.Local -eq $a.Local
                & .\control.exe aaaa-empty
                if(!$both -or $LASTEXITCODE){throw 'global routing'}
                Test-EncryptedDNS $stage '172.31.254.2'
                Test-RecordDNS $stage '172.31.254.2'
                Record-Reality "UI $stage both=True emptyAAAA=True"
            }else{
                Test-FaultControl $stage
                Test-FaultProxy $stage
                if($stage -in 'googleDNS','selectiveBack'){
                    Test-EncryptedDNS $stage '127.0.0.1'
                    Test-RecordDNS $stage '127.0.0.1'
                }
            }
            Resume-UIStage $stage
        }
        Wait-UIStage offline
        Assert-FaultClean trayOff $ctl.Id
        Resume-UIStage offline
        Wait-UIStage finished
        if(!$gui.WaitForExit(20000) -or $gui.ExitCode){throw 'guest UI exit'}
        Assert-FaultClean uiExit $ctl.Id
        Stop-Service -Name ZakopWNetwork -ErrorAction Stop
        Assert-FaultClean serviceStop 0
        $ctl=Start-GuestController
        Test-NativeXray
        Assert-FaultClean nativeExit $ctl.Id
        Record-Reality 'PASS XRAY DESKTOP'
    }catch{
        if($profiles){
            foreach($category in 'rate','certificate','timeout','format','other'){
                if(Test-Path "$uiRoot\ui-failure-$category"){Record-Reality "PROFILE subscription failure=$category"}
            }
        }
        Record-Reality "UI error source=$([IO.Path]::GetFileName($_.InvocationInfo.ScriptName)) line=$($_.InvocationInfo.ScriptLineNumber)"
        throw
    }finally{
        Stop-Service -Name ZakopWNetwork -ErrorAction SilentlyContinue
        if($peerHost){Stop-ProtocolPeers}
    }
}
