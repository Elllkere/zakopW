# Invoked only inside the disposable two-NIC guest after Initialize-SystemDNS.
if($env:COMPUTERNAME -ne 'ZAKOPW-LAB' -or !(Test-Path C:\Lab\guest.marker) -or $nic.MacAddress -ne '52-54-00-77-00-10'){throw 'Guest only'}
function Write-LiveProfile($stage){
    $cfg=Get-Content .\hybrid-vm.json -Raw | ConvertFrom-Json
    $cfg.PSObject.Properties.Remove('process')
    $cfg.PSObject.Properties.Remove('processes')
    $apps=@('C:\Lab\selected.exe','C:\Lab\second.exe')
    $cfg.domains=@('voice.example.test')
    $cfg.prefixes=@('203.0.113.20','2001:db8:77::20')
    if($stage -in 'held1','held2','held3','held4','held5'){$apps=@('C:\Lab\direct.exe','C:\Lab\second.exe')}
    if($stage -in 'held2','held3','held4'){$cfg.prefixes=@('203.0.113.21','2001:db8:77::21')}
    if($stage -eq 'held3'){$cfg.domains=@('.cdn.example.test')}
    if($stage -eq 'changed'){
        $apps=@('C:\Lab\direct.exe','C:\Lab\second.exe')
        $cfg.domains=@('.cdn.example.test')
        $cfg.prefixes=@('203.0.113.21','2001:db8:77::21')
    }
    if($stage -eq 'bad'){$apps=@('C:\Lab\missing.exe')}
    if($stage -eq 'empty'){
        $apps=@()
        $cfg.domains=@()
        $cfg.prefixes=@()
    }
    if($stage -in 'ips','domains'){$cfg.prefixes=@('203.0.113.21','2001:db8:77::21')}
    if($stage -eq 'domains'){$cfg.domains=@('.cdn.example.test')}
    if($stage -in 'apps','ips','domains'){
        $cfg | Add-Member -NotePropertyName process -NotePropertyValue 'C:\Lab\second.exe'
    }else{
        $cfg | Add-Member -NotePropertyName processes -NotePropertyValue $apps
    }
    $cfg|ConvertTo-Json -Depth 6 |Set-Content .\draft.json -Encoding ascii
    [IO.File]::Replace('C:\Lab\draft.json','C:\Lab\hybrid-vm.json','C:\Lab\previous.json')
}
function Initialize-LiveRules {
    Copy-Item .\probe.exe .\second.exe -Force
    Write-LiveProfile initial
}
# This experiment holds the TUN open while the NRPT guard switches
# namespaces. Only the names in the active set are sent to loopback.
function Initialize-LiveDNSFixtures {
    $coreConfig=Get-Content tun.json -Raw |ConvertFrom-Json
    $fake=$coreConfig.dns.servers[0]
    if($fake.address -ne 'fakedns'){throw 'Expected FakeDNS'}
    $profile=Get-Content hybrid-vm.json -Raw |ConvertFrom-Json
    foreach($variant in 'empty','cdn'){
        $profile.domains=@()
        if($variant -eq 'cdn'){$profile.domains=@('.cdn.example.test')}
        $profile|ConvertTo-Json -Depth 6|Set-Content variant.json -Encoding ascii
        $json=& .\zakopw.exe render-dns variant.json
        if($LASTEXITCODE){throw 'DNS fixture rejected'}
        $candidate=($json -join [Environment]::NewLine)|ConvertFrom-Json
        $fake.domains+=@($candidate.dns.servers[0].domains)
    }
    $coreConfig|ConvertTo-Json -Depth 32|Set-Content tun.json -Encoding ascii
    $env:ZAKOPW_LAB_PRELOADED_DNS='1'
}
function Wait-LiveUpdate($stage,[int]$version){
    Write-LiveProfile $stage
    for($i=0;$i -lt 160;$i++){
        if($ctl.HasExited){throw "Controller stopped $stage"}
        if($stage -eq 'bad'){
            if(Select-String -Path first.err -Pattern 'keeping previous policy:.*missing.exe' -Quiet){Record-Hybrid 'REJECT missing';return}
        }else{
            $updates=@(Get-Content first.out|Where-Object {$_ -like 'UPDATED *'})
            if($updates.Count -eq $version){Record-Hybrid "$stage $($updates[-1])";return}
        }
        Start-Sleep -Milliseconds 100
    }
    throw "Update timeout $stage"
}
function Test-LivePhase($stage,$label,$count){
    if($ctl.HasExited -or $core.HasExited -or $helper.HasExited -or $guardProcess.HasExited){throw "Component restarted $stage"}
    $names=@(Get-DnsClientNrptRule)
    if($names.Count -ne $count){throw "NRPT count $stage $($names.Count)"}
    Record-Hybrid "LIVE $stage $($ctl.Id)/$($helper.Id)/$($core.Id)/$($guardProcess.Id) names=$count"
    $fake=@()
    foreach($site in 'voice','cdn','a.cdn'){
        if($site -eq $label -or ($label -eq 'cdn' -and $site -eq 'a.cdn')){
            $ips=@(Read-HostIPs $stage $site)
            if($ips.Count -ne 2 -or $ips[0] -notlike '192.0.2.*' -or $ips[1] -notlike '2001:2:*'){throw "No FakeIP $stage $site"}
            $fake+=$ips
        }else{Assert-Real $stage $site}
    }
    foreach($app in 'selected','second','direct'){
        Test-Paths $stage $app ($match+$other+$fake)
    }
    if($stage -eq 'changed'){Test-Paths $stage selected $other 'test-reuse'}
    if($stage -eq 'domains'){Test-Paths $stage direct @($fake[-2],$fake[-1]) 'test-reuse'}
}
function Test-LiveRules {
    # A third-party namespace must block activation and remain unchanged.
    $foreign=Add-DnsClientNrptRule -Namespace 'other.example.test' -NameServers '10.77.0.53' -Comment 'Lab conflict fixture' -PassThru
    try {
        $blocked=Start-Process C:\Lab\zakopw.exe -ArgumentList 'lab-dns hybrid-vm.json' -WorkingDirectory C:\Lab -WindowStyle Hidden -RedirectStandardError conflict.err -RedirectStandardOutput conflict.out -PassThru
        if(!$blocked.WaitForExit(20000)){
            $blocked.Kill()
            throw 'Unexpected activation with foreign NRPT'
        }
        $rules=@(Get-DnsClientNrptRule)
        if($blocked.ExitCode -eq 0 -or !(Select-String -Quiet -Path conflict.err -Pattern 'existing effective DNS policy|unexpected NRPT rule count') -or $rules.Count -ne 1 -or $rules[0].Name -ne $foreign.Name -or ($rules[0].Namespace -join ',') -ne 'other.example.test' -or ($rules[0].NameServers -join ',') -ne '10.77.0.53'){throw 'Conflict check failed'}
        Record-Hybrid 'CONFLICT refused, foreign NRPT preserved'
    } finally {
        Remove-DnsClientNrptRule -Name $foreign.Name -Force -Confirm:$false
    }
    Start-Policy first
    $helper=Get-Process wfp-route
    $guards=@(Get-CimInstance Win32_Process -Filter "Name='zakopw.exe'" |Where-Object {$_.ParentProcessId -eq $ctl.Id -and $_.CommandLine -like '*--dns-guard*'})
    if($guards.Count -ne 1){throw 'Missing DNS manager'}
    $guardProcess=Get-Process -Id $guards[0].ProcessId
    Test-LivePhase initial voice 1
    Assert-Guard
    Wait-LiveUpdate changed 1
    Test-LivePhase changed cdn 2
    Wait-LiveUpdate bad 1
    Test-LivePhase rejected cdn 2
    Wait-LiveUpdate empty 2
    Test-LivePhase empty none 0
    Assert-Guard
    Wait-LiveUpdate restored 3
    Test-LivePhase restored voice 1
    Wait-LiveUpdate apps 4
    Test-LivePhase apps voice 1
    Wait-LiveUpdate ips 5
    Test-LivePhase ips voice 1
    Wait-LiveUpdate domains 6
    Test-LivePhase domains cdn 2
    $helper.Kill()
    if(!$ctl.WaitForExit(12000)){throw 'Controller cleanup timeout'}
    if(!$guardProcess.WaitForExit(3000) -or (Get-DnsClientNrptRule)){throw 'DNS cleanup failed'}
    Assert-Real after voice
    Assert-Clean
    Assert-Paths 0
    Record-Hybrid 'PASS LIVE'
}
