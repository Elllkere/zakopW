# No administrative privileges, TAP, bridge, host routes, virtual switches or port forwarding.
param([switch]$Compare,[switch]$Internet,[switch]$Fresh,[switch]$Check,[ValidatePattern('^run[0-9]+$')][string]$Measure,[switch]$Emulate,[switch]$Hybrid,[switch]$Handover,[switch]$Outage,[switch]$Failover,[switch]$OnlineFailover,[switch]$SystemDNS,[switch]$LiveRules,[switch]$HeldEdits,[switch]$Performance,[switch]$Lifecycle,[switch]$Profiles)
$ErrorActionPreference='Stop'
$root=(Resolve-Path "$PSScriptRoot\..\..").Path
$dir=Join-Path $root '.tools\vm'
$bin=Join-Path $root '.tools\qemu'
$exe=Join-Path $bin 'qemu-system-x86_64.exe'
$peerExe=Join-Path $root 'bin\lab-peer.exe'
$extra=@{}
if($Profiles){$Lifecycle=$true}
if($Lifecycle){
    if(!$Measure -or $Internet -or $Performance -or $Hybrid -or $Handover -or $SystemDNS -or $LiveRules -or $HeldEdits -or $Failover -or $OnlineFailover -or $Outage){throw 'Use Lifecycle with Measure alone'}
    $Hybrid=$true
}
if($Performance){
    if(!$Measure -or $Internet -or $LiveRules -or $SystemDNS -or $Handover -or $HeldEdits -or $Failover -or $Outage -or $OnlineFailover){throw 'Use Performance with Measure alone'}
    $Hybrid=$true
    $peerExe=Join-Path $root 'bin\perf-peer.exe'
    $extra.ArgumentList=@('-perf',"$Measure/guest/perf.pem")
}
if($HeldEdits){$LiveRules=$true}
if($LiveRules){$SystemDNS=$true}
if($SystemDNS){
    if(!$Measure -or $Internet -or $Outage -or $Failover -or $OnlineFailover){throw 'Use SystemDNS with Measure alone'}
    $Handover=$true
}
if($OnlineFailover){
    if($Internet -or $Outage -or $Failover -or !$Measure){throw 'Use OnlineFailover with Measure alone'}
    $peerExe=Join-Path $root 'bin/live-peer.exe'
    $extra.ArgumentList=@('-online-failover')
    $Handover=$true
}
if($Failover){
    if($Internet -or $Outage){throw 'Failover requires the isolated dual-NIC fixture'}
    $Handover=$true
    $extra.ArgumentList=@('-failover')
}
if($Outage){
    if($Handover -or $Internet){throw 'Use Outage only on the single-NIC isolated fixture'}
    $Hybrid=$true
    $extra.ArgumentList=@('-outage')
}
if($Handover){$Hybrid=$true}
if($Hybrid){
    if(!$Measure -or $Internet){throw 'Hybrid requires isolated Measure'}
    $evidence="$root/.tools/evidence/win-app"
    & "$PSScriptRoot/check-driver.ps1" $evidence
}
if($Compare -and !$Internet){throw 'Compare requires Internet'}
if($Internet){
    if(!$Measure){throw "Internet requires a new measurement disk"}
    $peerExe=Join-Path $root 'bin/live-peer.exe'
    $extra.ArgumentList=@('-internet')
}
$log=Join-Path $dir 'traffic.log'
if($Check){$log=Join-Path $dir 'preflight.log'}
$addrFile=Join-Path $dir 'peer.addr'
Push-Location $dir
$guard=$null
$peer=$null
try {
    $guard=[IO.File]::Open("$dir\launch.lock",'OpenOrCreate','ReadWrite','None')
    if($Measure){
        if($Check -or $Fresh){throw 'Use Measure alone'}
        $run=New-Item -ItemType Directory -Path $Measure
        $payload=New-Item -ItemType Directory -Path "$Measure/guest"
        & "$PSScriptRoot/stage-lab.ps1" $payload.FullName
        Copy-Item "$PSScriptRoot/guest/1.cmd","$root/bin/zakopw.exe" $payload.FullName
        if($Hybrid){
            if($Lifecycle){Copy-Item "$PSScriptRoot/guest/Lifecycle.ps1" $payload.FullName}
            if($Profiles){New-Item "$Measure/guest/profiles.txt" -ItemType File|Out-Null}
            if($Performance){Copy-Item "$PSScriptRoot/guest/Performance.ps1","$root/bin/bench.exe","$root/bin/check.exe" $payload.FullName}
            Copy-Item "$PSScriptRoot/guest/Hybrid.ps1" "$Measure/guest/Measure.ps1"
            Copy-Item "$root/bin/wfp-route.exe","$root/bin/probe.exe","$root/examples/hybrid-vm.json","$evidence/ProtonVPN.CalloutDriver.*" $payload.FullName
            if($Handover){Copy-Item "$PSScriptRoot/guest/Handover.ps1" "$Measure/guest/Exercise.ps1"}
            if($HeldEdits){Copy-Item "$PSScriptRoot/guest/HeldEdits.ps1" $payload.FullName}
            if($LiveRules){Copy-Item "$PSScriptRoot/guest/UpdateRules.ps1" $payload.FullName}
            if($SystemDNS){Copy-Item "$PSScriptRoot/guest/SystemDNS.ps1" $payload.FullName}
            if($Outage -or $Failover -or $OnlineFailover){Copy-Item "$PSScriptRoot/guest/Outage.ps1" "$Measure/guest/Fault.ps1"}
            if($Failover -or $OnlineFailover){Copy-Item "$PSScriptRoot/guest/Failover.ps1" "$Measure/guest/Switch.ps1"}
            if($OnlineFailover){
                Copy-Item "$PSScriptRoot/guest/Online.ps1" "$Measure/guest/WAN.ps1"
                Copy-Item "$root/examples/internet-vm.json" $payload.FullName
            }
        }else{
            Copy-Item "$PSScriptRoot/guest/Measure.ps1","$root/bin/check.exe" $payload.FullName
        }
        if($Compare){New-Item "$Measure/guest/compare.txt" -ItemType File | Out-Null}
        if($Internet -or $OnlineFailover){Copy-Item 'C:/Program Files/Git/mingw64/etc/ssl/certs/ca-bundle.crt' "$Measure/guest/roots.pem"}
        Copy-Item baseline.json "$Measure/state.json"
        & "$bin/qemu-img.exe" create -f qcow2 -F qcow2 -b ../baseline.qcow2 "$Measure/disk.qcow2"
        if($LASTEXITCODE){throw 'Cannot create measurement overlay'}
        $log=Join-Path $run.FullName 'traffic.log'
    }elseif(!$Check){
        if(!(Test-Path 'baseline.qcow2') -or !(Test-Path 'baseline.json')){throw 'The guest has not completed provisioning.'}
        if($Fresh -or !(Test-Path work.qcow2)){
            $tag=Get-Date -Format 'yyyyMMdd-HHmmss-fff'
            foreach($item in 'work.qcow2','work.json','traffic.log','work.serial.log'){
                if(Test-Path $item){Rename-Item -LiteralPath $item -NewName "$tag-$item"}
            }
            & "$bin\qemu-img.exe" create -f qcow2 -F qcow2 -b baseline.qcow2 work.qcow2
            if($LASTEXITCODE){throw 'Cannot create work disk'}
            Copy-Item baseline.json work.json
        }
        if(!(Test-Path work.json)){throw 'Missing UEFI state for this work disk'}
    }
    $peer=Start-Process @extra -FilePath $peerExe -WorkingDirectory $dir -WindowStyle Hidden -PassThru -RedirectStandardOutput $addrFile -RedirectStandardError $log
    $addr=''
    for($i=0;$i -lt 100;$i++){
        Start-Sleep -Milliseconds 100
        if($peer.HasExited){throw "Lab peer stopped, see $log"}
        $addr=Get-Content $addrFile -First 1
        if($addr -match '^127\.0\.0\.1:[0-9]{1,5}$'){break}
    }
    if($addr -notmatch '^127\.0\.0\.1:[0-9]{1,5}$'){throw 'Invalid lab link address'}
    $opt=@(
        '-name','ZakopW-Lab','-machine','q35','-m','6144','-smp','4,sockets=1,cores=4,threads=1',
        '-uuid','3b7be653-0765-4afa-94d1-a7e18cb8eba1',
        '-bios','../ovmf/usr/share/edk2/ovmf/OVMF.qemuvars.fd',
        '-rtc','base=localtime','-boot','order=c,strict=on',
        '-netdev',"socket,id=peer,connect=$addr",
        '-netdev','hubport,id=peerPort,hubid=0,netdev=peer',
        '-netdev','hubport,id=lab,hubid=0',
        '-device','e1000e,netdev=lab,mac=52:54:00:77:00:10,romfile=',
        '-device','qemu-xhci','-device','usb-tablet','-vga','std',
        '-drive','file=fat:../../lab/vm/guest,format=raw,if=none,id=labtools,readonly=on',
        '-device','usb-storage,drive=labtools,removable=on'
    )
    $opt+=& "$PSScriptRoot/cpu.ps1" -Emulate:$Emulate
    if($Handover){
        $opt+=@('-netdev','hubport,id=second,hubid=0','-device','e1000e,netdev=second,mac=52:54:00:78:00:10,romfile=')
    }
    if($Measure){
        $opt=$opt -replace 'file=fat:../../lab/vm/guest,format=raw,if=none,id=labtools,readonly=on',"file=fat:$Measure/guest,format=raw,if=none,id=labtools,readonly=on"
        $opt+=@('-device',"uefi-vars-x64,jsonfile=$Measure/state.json,force-secure-boot=on",
                '-drive',"file=$Measure/disk.qcow2,if=none,id=osdisk,format=qcow2",
                '-device','ide-hd,drive=osdisk,bus=ide.0,bootindex=1',
                '-object',"filter-dump,id=wire,netdev=peer,file=$Measure/ethernet.pcap",
                '-serial',"file:$Measure/serial.log",'-display','none','-qmp','stdio')
        & "$PSScriptRoot/monitor.ps1" -Exe $exe -Options $opt -RunDir $run.FullName
    }elseif($Check){
        $qmp=@('{"execute":"qmp_capabilities"}','{"execute":"human-monitor-command","arguments":{"command-line":"info network"}}','{"execute":"quit"}')
        $report=$qmp | ForEach-Object { "    $_" } | & $exe @opt -display none -S -qmp stdio
        $report
        if($report -match '"error"' -or !($report -match 'peerPort')){throw 'Unexpected QMP response'}
        if($LASTEXITCODE){throw 'QEMU preflight failed'}
    }else{
        $opt+=@('-device','uefi-vars-x64,jsonfile=work.json,force-secure-boot=on',
            '-drive','file=work.qcow2,if=none,id=osdisk,format=qcow2',
            '-device','ide-hd,drive=osdisk,bus=ide.0,bootindex=1',
            '-serial','file:work.serial.log','-monitor','none','-display','gtk')
        Write-Host "Private lab traffic log: $log"
        & $exe @opt
        if($LASTEXITCODE){throw "QEMU failed with exit code $LASTEXITCODE"}
    }
} finally {
    if($peer -and !$peer.HasExited -and !$peer.WaitForExit(2000)){$peer.Kill()}
    if($guard){$guard.Dispose()}
    Pop-Location
}

