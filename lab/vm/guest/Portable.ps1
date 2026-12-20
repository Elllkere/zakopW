if($env:COMPUTERNAME -ne 'ZAKOPW-LAB' -or !(Test-Path C:\Lab\guest.marker)){throw 'Only disposable guest'}
function Invoke-PortableStep([string]$step){
    $env:ZAKOPW_PORTABLE_TEST=$step
    Record-Reality "PORTABLE begin=$step found=$(Test-Path -LiteralPath "$folder\portable-test.exe")"
    $process=Start-Process -FilePath "$folder\portable-test.exe" -ArgumentList '-test.run TestPortableGuest -test.timeout 95s -test.v -test.parallel 3' -WindowStyle Hidden -Wait -PassThru -RedirectStandardOutput C:\Lab\test.out -RedirectStandardError C:\Lab\test.err
    $log=Get-Content C:\Lab\test.out,C:\Lab\test.err
    if(($null -ne $process.ExitCode -and $process.ExitCode -ne 0) -or 'PASS' -notin $log){
        $kind='unknown'
        foreach($key in 'panic:','flag provided','unknown flag','[signal','runtime:','CreateProcess','timeout','setup','driver','access denied'){
            if(($log -join ' ').Contains($key)){$kind=$key}
        }
        Record-Reality "PORTABLE test status=$($process.ExitCode) kind=$kind service=$(!!(Get-Service ZakopWNetwork -ErrorAction SilentlyContinue)) driver=$(!!(Get-Service ProtonVPNCallout -ErrorAction SilentlyContinue))"
        $line=@($log | Where-Object {$_ -match 'portable_windows_test.go:\d+'})|Select-Object -First 1
        $pos=[regex]::Match("$line",'go:\d+').Value
        Record-Reality "PORTABLE error step=$step location=$pos"
        throw 'portable stage'
    }
    if($step -eq 'sites'){
        foreach($row in $log){
            if($row -match '(LOCATION (global|selective) found=(true|false)|SITE (global|selective) [a-z]+ state=[a-z]+ path=[a-z]* http=\d+ region=(true|false))$'){Record-Reality $Matches[1]}
        }
    }
    Record-Reality "PORTABLE $step passed"
}
function Assert-PortableDriver([bool]$running){
    $item=Get-Service ProtonVPNCallout -ErrorAction SilentlyContinue
    $image=Test-Path "$env:SystemRoot\System32\drivers\ProtonVPN.CalloutDriver.sys"
    $store=!!(Get-ChildItem "$env:SystemRoot\System32\DriverStore\FileRepository\protonvpn.calloutdriver.inf_*" -ErrorAction SilentlyContinue)
    Record-Reality "PORTABLE driver=$($item.Status) image=$image store=$store"
    if($running){
        if(!$item -or $item.Status -ne 'Running'){throw 'driver not running'}
    }elseif($item -or $image -or $store){throw 'driver remains'}
}
function Test-RouterOverlap([string]$mode) {
    $app=if($mode -eq 'global'){'control'}else{'selected'}
    $via=Get-FaultProbe $app 1.1.1.1
    $fake=Get-FaultProbe $app 'www.cloudflare.com=198.18.39.51'
    $quic=Get-FaultProbe $app "h3|$site=198.19.39.52"
    $tcpOK=$fake.Local -eq '172.31.254.1' -and !!$fake.Exit -and $fake.Exit -eq $via.Exit -and $via.Exit -ne $baseline.Exit
    if(!$tcpOK){
        Record-Reality "OVERLAP-TCP $mode path=$($fake.Local -eq '172.31.254.1') via=$([bool]$via.Exit) response=$([bool]$fake.Exit) failure=$($fake.Failure)"
    }
    # ListenUDP(nil) is wildcard-bound before the first send. WFP binds the
    # selected process, Global instead uses Windows' preferred TUN route.
    $globalRoute=$mode -eq 'global' -and '172.31.254.1' -in (Find-NetRoute -RemoteIPAddress '198.19.39.52').IPAddress
    $pathOK=if($mode -eq 'global'){$globalRoute -and $quic.Local -in '0.0.0.0','172.31.254.1'}else{$quic.Local -eq '172.31.254.1'}
    $sameExit=!!$quic.Exit -and $quic.Exit -eq $via.Exit -and $via.Exit -ne $baseline.Exit
    $udpOK=$pathOK -and $sameExit -and $quic.IP -eq '198.19.39.52:443'
    Record-Reality "OVERLAP-UDP $mode path=$pathOK proxyExit=$sameExit wildcard=$($quic.Local -eq '0.0.0.0')"
    & "C:\Lab\$app.exe" discord-cached
    $discord=$LASTEXITCODE -eq 0
    $normal=if($mode -eq 'global'){'discord-global'}elseif($mode -eq 'process'){'discord-global'}else{'discord-gateway'}
    & "C:\Lab\$app.exe" $normal
    $hello=$LASTEXITCODE -eq 0
    Record-Reality "OVERLAP $mode tcp=$tcpOK quic=$udpOK cachedDiscord=$discord freshDiscord=$hello"
    if(!$tcpOK -or !$udpOK -or !$discord -or !$hello){$script:overlapFailure=$true}
}
function Test-ChromeMedia([string]$dns) {
    $chrome='C:\Lab\Chrome\chrome.exe'
    if(!(Test-Path $chrome)){return}
    $html='<html><body>'
    foreach($hostName in 'i.ytimg.com','i1.ytimg.com','i9.ytimg.com'){
        $html+="<img src='https://$hostName/vi/dQw4w9WgXcQ/hqdefault.jpg' onload='if(this.naturalWidth>100)this.setAttribute(""data-ok"",1)'>"
    }
    ($html+'</body></html>')|Set-Content C:\Lab\images.html -Encoding ascii
    foreach($page in 'https://www.youtube.com/','file:///C:/Lab/images.html'){
        $psi=New-Object Diagnostics.ProcessStartInfo
        $psi.FileName=$chrome
        $psi.Arguments="--headless --no-first-run --no-default-browser-check --user-data-dir=C:\Lab\profile-$dns --timeout=15000 --dump-dom $page"
        $psi.UseShellExecute=$false
        $psi.RedirectStandardOutput=$true
        $psi.RedirectStandardError=$true
        for($attempt=1;$attempt -le 2;$attempt++){
            $proc=[Diagnostics.Process]::Start($psi)
            $dom=$proc.StandardOutput.ReadToEndAsync()
            $errors=$proc.StandardError.ReadToEndAsync()
            if(!$proc.WaitForExit(35000) -or !$dom.Wait(3000)){
                $script:chromeFailure=$true
                Record-Reality "CHROME $dns timeout"
                return
            }
            if($dom.Result.Length -gt 0 -or $proc.ExitCode -ne 0){break}
            Record-Reality "CHROME $dns emptyDOM attempt=$attempt"
            Start-Sleep 1
        }
        if($page.StartsWith('https')){
            $rendered=$dom.Result -match '<ytd-app[ >]'
            if(!$rendered){$script:chromeFailure=$true}
            $err=[regex]::Match($dom.Result,'ERR_[A-Z_]{4,45}').Value
            Record-Reality "CHROME $dns page=$rendered exit=$($proc.ExitCode) size=$($dom.Result.Length) error=$err"
        }else{
            $images=[regex]::Matches($dom.Result,'data-ok="1"').Count
            if($images -ne 3){$script:chromeFailure=$true}
            Record-Reality "CHROME $dns images=$images size=$($dom.Result.Length) exit=$($proc.ExitCode)"
        }
    }
}
function Test-GlobalMedia {
    if(Test-Path "$PSScriptRoot\chrome-lab.zip"){
        Expand-Archive -LiteralPath "$PSScriptRoot\chrome-lab.zip" -DestinationPath C:\Lab\Chrome
    }
    $viaMedia=Get-FaultProbe control 1.1.1.1
    if(!$viaMedia.Exit -or $viaMedia.Exit -eq $baseline.Exit){$script:mediaFailure=$true}
    foreach($dns in 'auto','system','https','tls'){
        if($dns -ne 'auto'){Invoke-PortableStep $dns}
        Test-ChromeMedia $dns
        $media=& C:\Lab\control.exe media
        $udp=Get-FaultProbe control 'stun|stun.l.google.com:19302'
        & C:\Lab\control.exe discord-global
        if($LASTEXITCODE -ne 0 -or !$udp.Exit -or $udp.Exit -ne $viaMedia.Exit -or $media -notmatch 'youtube=[4R]-ok images=[4R]-ok,[4R]-ok,[4R]-ok .*h3=ok/ok shared=YYY'){$script:mediaFailure=$true}
        Record-Reality "MEDIA $dns $media stun=$([bool]$udp.Exit) proxy=$($udp.Exit -eq $viaMedia.Exit -and !!$udp.Exit) gateway=$($LASTEXITCODE -eq 0)"
        $series=& C:\Lab\control.exe stun-series
        if($LASTEXITCODE -or $series -notmatch '^forward=[A-Z]{4} reverse=[A-Z]{4}$'){throw 'invalid STUN series'}
        Record-Reality "MEDIA series $dns $series"
        if($series -ne 'forward=YYYY reverse=YYYY'){$script:mediaFailure=$true}
    }
    Invoke-PortableStep auto
    if(Test-Path "$PSScriptRoot\media-pair.test"){
        Invoke-PortableStep alternate
        foreach($dns in 'auto','system'){
            Invoke-PortableStep $dns
            $media=& C:\Lab\control.exe media
            $udp=Get-FaultProbe control 'stun|stun.l.google.com:19302'
            & C:\Lab\control.exe discord-global
            Record-Reality "MEDIA alternate $dns $media stun=$([bool]$udp.Exit) gateway=$($LASTEXITCODE -eq 0)"
        }
        Invoke-PortableStep auto
        Invoke-PortableStep restore
    }
}
function Test-Portable{
    if(Test-Path "$PSScriptRoot\portable-profiles.test"){
        $folder='C:\Lab'
        try{
            Invoke-PortableStep profiles
        }finally{
            foreach($row in Get-Content C:\Lab\test.out){
                if($row -match '(PROFILE (tcp|ws|xhttp|grpc|finalmask) index=\d+ https=(true|false))$'){Record-Reality $Matches[1]}
            }
        }
        if(Get-Service ZakopWNetwork -ErrorAction SilentlyContinue){throw 'profile service remains'}
        return
    }
    if(Test-Path "$PSScriptRoot\subscription.test"){
        $env:ZAKOPW_CHECK_SUBSCRIPTION='1'
        Record-Reality 'PORTABLE subscription rename and manual refresh enabled'
    }
    $clientDir="$env:ProgramFiles\zakopW Network"
    $network=Get-FaultNetwork
    $baseline=Get-FaultProbe control 1.1.1.1
    foreach($site in 'one.one.one.one','www.cloudflare.com','cloudflare-quic.com'){
        $udpBefore=Get-FaultProbe control "h3|$site"
        if($udpBefore.Exit){break}
    }
    if(!$baseline.Exit -or !$udpBefore.Exit){throw 'baseline'}
    $h3="h3|$site="+($udpBefore.IP.Split(':')[0])
    $folder='C:\Lab\Portable'
    Expand-Archive -LiteralPath "$PSScriptRoot\zakopW-Portable-x64.zip" -DestinationPath $folder
    Copy-Item C:\Lab\portable-test.exe $folder
    Record-Reality "PORTABLE unpacked=$(Test-Path "$folder\zakopW-Desktop.exe")"
    if(Test-Path "$PSScriptRoot\previous-network.msi"){
        $old=Start-Process -FilePath "$env:SystemRoot\System32\msiexec.exe" -ArgumentList "/i $PSScriptRoot\previous-network.msi /qn /norestart" -WindowStyle Hidden -Wait -PassThru
        if($old.ExitCode -or !(Test-Path "$clientDir\bin\xray.exe")){throw 'previous service'}
        $previous=Get-ItemPropertyValue HKLM:\Software\zakopW\Network ProductCode
        $env:ZAKOPW_UPGRADE_TEST='1'
    }
    Invoke-PortableStep install
    if($previous){
        if((Get-ItemPropertyValue HKLM:\Software\zakopW\Network ProductCode) -eq $previous -or (Test-Path "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\$previous")){throw 'old product remains'}
        Record-Reality 'PORTABLE upgrade=True oldRemoved=True'
    }
    foreach($part in 'xray.exe','wintun.dll','roots.pem','Xray-LICENSE.txt','Wintun-LICENSE.txt'){
        if(!(Test-Path "$clientDir\bin\$part" -PathType Leaf)){throw 'incomplete Xray install'}
    }
    if(@(Get-ChildItem -LiteralPath "$clientDir\bin" -File -Filter "*.exe").Count -ne 1){throw 'unexpected second core'}
    Record-Reality 'PORTABLE xrayOnly=True'
    if($env:ZAKOPW_CHECK_SUBSCRIPTION){Record-Reality 'PORTABLE renamed=True refreshWithoutService=True'}
    Assert-PortableDriver $false
    $new='C:\Lab\New '+[char]0x422+[char]0x435+[char]0x441+[char]0x442
    Copy-Item -LiteralPath $folder -Destination $new -Recurse
    $folder=$new
    $routerDNS=@(Resolve-DnsName gateway.discord.gg -DnsOnly -NoHostsFile -Type A -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -match '^198\.(18|19)\.' })
    Record-Reality "OVERLAP baselineRouterFake=$($routerDNS.Count -gt 0)"
    Invoke-PortableStep stage
    $start=[Diagnostics.Stopwatch]::StartNew()
    Restart-Service ZakopWNetwork -ErrorAction Stop
    Invoke-PortableStep connect
    Record-Reality "PORTABLE serviceRestartAndAutoConnectMs=$($start.ElapsedMilliseconds)"
    if($env:ZAKOPW_CHECK_SUBSCRIPTION){Record-Reality 'PORTABLE refreshWhileConnected=True sameSession=True'}
    Assert-PortableDriver $true
    Test-FaultControl portable
    Test-FaultProxy portable
    if(!(Test-Path "$clientDir\client-runtime\fakeip4.bin")){throw 'FakeIP missing'}
    if(Test-Path "$PSScriptRoot\PortableBoot.ps1"){
        . "$PSScriptRoot\PortableBoot.ps1"
        Start-PortableBoot
        return
    }
    Test-RouterOverlap selective
    Invoke-PortableStep off
    Invoke-PortableStep idle
    if(Test-Path "$PSScriptRoot\sites.test"){Invoke-PortableStep sites}
    Invoke-PortableStep global
    Assert-PortableDriver $false
    Start-Sleep 3
    $core=Get-FaultCore
    $answers=@(Resolve-DnsName example.org -Type A -DnsOnly -NoHostsFile -Server '172.31.254.2' -ErrorAction SilentlyContinue|Where-Object {$_.IPAddress})
    $plain=@(Get-NetTCPConnection -OwningProcess $core.Id -ErrorAction Stop|Where-Object {$_.RemoteAddress -in '8.8.8.8','1.1.1.1' -and $_.RemotePort -eq 443})
    Record-Reality "PORTABLE global GoogleDoH answers=$($answers.Count) directSockets=$($plain.Count)"
    if(!$answers -or $plain){throw 'DoH'}
    Test-RouterOverlap global
    if(Test-Path "$PSScriptRoot\sites.test"){Invoke-PortableStep sites}
    if(Test-Path "$PSScriptRoot\media.test"){Test-GlobalMedia}
    Invoke-PortableStep selective
    Assert-PortableDriver $true
    Test-FaultControl back
    Test-FaultProxy back
    & C:\Lab\control.exe discord-gateway
    Record-Reality "OVERLAP domainDiscord=$($LASTEXITCODE -eq 0)"
    if($LASTEXITCODE -ne 0){$script:overlapFailure=$true}
    Invoke-PortableStep process
    Test-RouterOverlap process
    Test-FaultControl process
    Invoke-PortableStep disconnect
    Record-Reality 'PORTABLE selectedRemoval=reconnected lastRemoval=disconnected reimport=True'
    Assert-PortableDriver $false
    $owner=(Get-Process zakopw).Id
    Assert-FaultClean portable $owner
    Invoke-PortableStep remove
    if(Test-Path "$clientDir\client-runtime\fakeip*"){throw 'FakeIP residue'}
    if((Get-Service ZakopWNetwork -ErrorAction SilentlyContinue) -or (Test-Path "$clientDir\zakopw.exe")){throw 'service remains'}
    if($script:mediaFailure){throw 'Global media'}
    if($script:chromeFailure){throw 'Chrome media'}
    if($script:overlapFailure){throw 'router overlap'}
    Record-Reality 'PASS PORTABLE'
}
