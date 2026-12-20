# Disposable WHPX guest with user-mode NAT. No packet dumps, screenshots or host forwarding.
param([Parameter(Mandatory)][ValidatePattern('^run[0-9]+$')][string]$Run,[switch]$Datagram,[switch]$Discord,[switch]$SwitchProtocols,[switch]$Faults,[switch]$FastRestart,[switch]$Desktop,[switch]$Service,[switch]$Portable,[switch]$SubscriptionCheck,[switch]$Media,[switch]$MediaPair,[switch]$GlobalVoice,[switch]$Chrome,[switch]$Sites,[switch]$ProfileProbe,
    [switch]$Candidate,[switch]$Reboot,[string]$PreviousNetwork,[switch]$ProtocolProbe,[switch]$Benchmark,[ValidateSet('xray','xray-udp','xray-rules','xray-desktop')][string]$CoreTrial)
if($PreviousNetwork){
    if(!$Reboot){throw 'Use -PreviousNetwork with -Reboot'}
    $previousMsi=(Resolve-Path -LiteralPath $PreviousNetwork -ErrorAction Stop).Path
}
$ErrorActionPreference='Stop'
if(($Candidate -or $Reboot) -and !$Portable){throw 'Use -Candidate and -Reboot with Portable'}
if($Reboot -and ($Media -or $Chrome -or $MediaPair -or $Sites -or $SubscriptionCheck -or $ProfileProbe)){throw 'Use a separate reboot run'}
if($ProtocolProbe -and ($CoreTrial -ne 'xray-desktop' -or $ProfileProbe)){throw 'Use -ProtocolProbe only with Xray Desktop'}
if($Benchmark -and ($CoreTrial -ne 'xray-rules' -or ($PSBoundParameters.Keys|Where-Object {$_ -notin 'Run','CoreTrial','Benchmark'}))){throw 'Use only -CoreTrial xray-rules -Benchmark'}
if($CoreTrial -and ($PSBoundParameters.Keys|Where-Object {$_ -notin 'Run','CoreTrial','SubscriptionCheck','Discord','GlobalVoice','ProfileProbe','ProtocolProbe','Benchmark'})){throw 'Use a separate core trial'}
$trialXray=$CoreTrial -in 'xray','xray-udp','xray-rules','xray-desktop'
if($CoreTrial -eq 'xray-desktop'){
    if($PSBoundParameters.Keys|Where-Object {$_ -notin 'Run','CoreTrial','ProfileProbe','ProtocolProbe'}){throw 'Use Xray Desktop on its own or with one probe'}
    $Service=$true
}
if($CoreTrial -and $ProfileProbe -and (!$trialXray -or $Discord -or $GlobalVoice)){throw 'Use a separate Xray profile trial'}
if($SubscriptionCheck -and $CoreTrial -and (!$trialXray -or $Discord -or $GlobalVoice)){throw 'Use a separate Xray subscription trial'}
if($GlobalVoice){$Discord=$true}
if($Chrome -or $MediaPair){$Media=$true}
if($Media -and !$Portable){throw 'Use media checks with -Portable'}
if($GlobalVoice -and ($Desktop -or $Service)){throw 'Use -GlobalVoice on its own'}
if($SubscriptionCheck -and !$Portable -and !$CoreTrial){throw 'Use -SubscriptionCheck with -Portable or -CoreTrial xray'}
if($Portable -and ($Desktop -or $Service -or $Discord -or $Faults)){throw "Use -Portable on its own"}
if($Service){
    if($Discord){throw 'Use a separate standard account run'}
    $Desktop=$true
}
if($Desktop -and ($Datagram -or $Faults -or $FastRestart -or $SwitchProtocols)){throw 'Use a separate desktop run'}
if($FastRestart){$Faults=$true}
if($Faults -and ($Datagram -or $Discord -or $SwitchProtocols)){throw 'Use a separate fault run'}
if($SwitchProtocols){$Datagram=$true}
$root=(Resolve-Path "$PSScriptRoot/../..").Path
$dir="$root/.tools/vm"
$bin="$root/.tools/qemu"
$evidence="$root/.tools/evidence/win-app"
$inputFolder='reality'
if($ProfileProbe){
    if((!$Portable -and !$CoreTrial) -or $SubscriptionCheck -or $Sites -or $Media){throw 'Use -ProfileProbe with -Portable or -CoreTrial xray alone'}
    $inputFolder='format-probe'
}
$private=Get-Item -LiteralPath "$root/.tools/private/$inputFolder"
$files=@(Get-ChildItem -LiteralPath $private.FullName -Force)
if($private.Attributes -band [IO.FileAttributes]::ReparsePoint -or $files.Count -ne 1 -or $files[0].Name -ne 'subscription.txt' -or $files[0].Attributes -band [IO.FileAttributes]::ReparsePoint -or $files[0].PSIsContainer -or $files[0].Length -lt 1 -or $files[0].Length -gt 65536){throw 'Expected one regular subscription input file'}
Push-Location $dir
try{
    $lock=[IO.File]::Open("$dir/launch.lock",'OpenOrCreate','ReadWrite','None')
    if(Test-Path $Run){throw 'Use a new run number'}
    & "$PSScriptRoot/check-driver.ps1" $evidence
    $payload=New-Item -ItemType Directory -Path "$Run/guest" -Force
    $build="$root/bin"
    if($CoreTrial){
        $build+="/core-trial/$CoreTrial"
        $trialBin=New-Item -ItemType Directory -Path "$Run/guest/bin"
        $components=@('xray.exe','wintun.dll')
        foreach($component in $components){Copy-Item -LiteralPath "$build/bin/$component" -Destination $trialBin.FullName}
        & "$PSScriptRoot/check-trial-core.ps1" $CoreTrial $trialBin.FullName
        if($Benchmark){
            # Benchmark the Desktop core with the console controller.
            Copy-Item "$root/bin/core-trial/xray-desktop/bin/xray.exe" $trialBin.FullName -Force
            & "$PSScriptRoot/check-trial-core.ps1" xray-desktop $trialBin.FullName
            New-Item -ItemType File -Path "$Run/guest/benchmark.test" |Out-Null
        }
        if($CoreTrial -eq 'xray-desktop'){
            if($ProtocolProbe){New-Item -ItemType File -Path "$Run/guest/protocols.test"|Out-Null}
            Copy-Item "$PSScriptRoot/guest/XrayDesktop.ps1","$build/zakopW-Desktop.exe" $payload.FullName
        }else{
            Copy-Item "$PSScriptRoot/guest/CoreTrial.ps1","$PSScriptRoot/guest/RealityFaults.ps1" $payload.FullName
        }
        if($Discord -and $trialXray){Copy-Item "$PSScriptRoot/guest/TrialVoice.ps1" $payload.FullName}
        if($CoreTrial -in 'xray-udp','xray-rules'){New-Item -ItemType File -Path "$Run/guest/udp-dest.test" |Out-Null}
        if($CoreTrial -eq 'xray-rules'){New-Item -ItemType File -Path "$Run/guest/ordered.test" |Out-Null}
        Copy-Item "$PSScriptRoot/guest/Portable.ps1" "$Run/guest/Overlap.ps1"
        if($ProfileProbe){New-Item -ItemType File -Path "$Run/guest/links.test" |Out-Null}
        if($SubscriptionCheck){New-Item -ItemType File -Path "$Run/guest/subscription.test" |Out-Null}
    }
    if(!$CoreTrial -and !$Portable){
        & "$PSScriptRoot/stage-lab.ps1" $payload.FullName
    }
    Copy-Item "$PSScriptRoot/guest/1.cmd","$build/zakopw.exe","$root/bin/wfp-route.exe","$build/reality.exe" $payload.FullName
    if($Portable){
        $portableDir=if($Candidate){"$root/bin/xray-candidate"}else{"$root/bin"}
        if($Reboot){
            Copy-Item "$PSScriptRoot/guest/PortableBoot.ps1" $payload.FullName
            if($PreviousNetwork){
                if((Get-FileHash -LiteralPath $previousMsi).Hash -ne '03260E98DC3E51D96A2D6F18E90F4770AAD91CB3439F00E165D4820838CBD314'){throw 'Expected tested 0.18.0 Xray Network MSI'}
                Copy-Item -LiteralPath $previousMsi -Destination "$Run/guest/previous-network.msi"
            }
        }
        if($ProfileProbe){
            New-Item -ItemType File -Path "$Run/guest/portable-profiles.test" |Out-Null
        }
        if($Sites){New-Item -ItemType File -Path "$Run/guest/sites.test" |Out-Null}
        if($Media){New-Item -ItemType File -Path "$Run/guest/media.test" |Out-Null}
        if($Chrome){Copy-Item chrome-lab.zip $payload.FullName}
        if($MediaPair){New-Item -ItemType File -Path "$Run/guest/media-pair.test" |Out-Null}
        if($SubscriptionCheck){New-Item -ItemType File -Path "$Run/guest/subscription.test" |Out-Null}
        Copy-Item "$portableDir/portable-test.exe","$portableDir/zakopW-Portable-x64.zip","$PSScriptRoot/guest/Portable.ps1","$PSScriptRoot/guest/RealityFaults.ps1" $payload.FullName
    }else{Copy-Item "$evidence/ProtonVPN.CalloutDriver.*" $payload.FullName}
    Copy-Item "$PSScriptRoot/guest/Reality.ps1" "$Run/guest/Measure.ps1"
    if($Desktop){
        Copy-Item "$build/desktop-test.exe","$PSScriptRoot/guest/Desktop.ps1","$PSScriptRoot/guest/RealityFaults.ps1" $payload.FullName
        if($Service){Copy-Item "$PSScriptRoot/guest/Service.ps1" $payload.FullName}
    }
    if($Faults){
        Copy-Item "$PSScriptRoot/guest/RealityFaults.ps1" $payload.FullName
        if($FastRestart){New-Item -ItemType File -Path "$Run/guest/fast.test" |Out-Null}
        New-Item -ItemType File -Path "$Run/guest/switch.test" |Out-Null
    }
    if($Datagram){New-Item -ItemType File -Path "$Run/guest/datagram.test" |Out-Null}
    if($SwitchProtocols){New-Item -ItemType File -Path "$Run/guest/switch.test" |Out-Null}
    $display='none'
    if($Discord){
        if($GlobalVoice){New-Item -ItemType File -Path "$Run/guest/global-voice.test" |Out-Null}
        if($Datagram){throw 'Use separate runs'}
        if((Get-FileHash DiscordPrevious.exe).Hash -ne 'C3CC0F95105EFD8698425D7D92CED95D7AE0A1D9A55CE443D36FB9D776E1AFE0'){throw 'Discord hash mismatch'}
        Copy-Item DiscordPrevious.exe "$Run/guest/DiscordSetup.exe"
        Copy-Item "$PSScriptRoot/guest/RealityVoice.ps1" $payload.FullName
        $display='gtk'
    }
    Copy-Item 'C:/Program Files/Git/mingw64/etc/ssl/certs/ca-bundle.crt' "$Run/guest/roots.pem"
    Copy-Item baseline.json "$Run/state.json"
    $osDisk='file=baseline.qcow2,if=none,id=osdisk,format=qcow2,snapshot=on'
    if($Reboot){
        # A WHPX warm reset may fault in the virtual firmware. Let Windows
        # reboot, exit QEMU on reset, and cold-start on the same private disk.
        $overlay=Join-Path $payload.Parent.FullName 'reboot.qcow2'
        if($overlay -ne (Join-Path (Join-Path $dir $Run) 'reboot.qcow2') -or (Test-Path -LiteralPath $overlay)){throw 'unexpected overlay'}
        & "$bin/qemu-img.exe" create -q -f qcow2 -F qcow2 -b "$dir/baseline.qcow2" $overlay
        if($LASTEXITCODE){throw 'overlay creation failed'}
        $ownedDisk=$overlay
        $osDisk="file=$Run/reboot.qcow2,if=none,id=osdisk,format=qcow2"
    }
    $opt=@(
        '-name','ZakopW Reality Lab','-machine','q35','-m','6144','-smp','4,sockets=1,cores=4,threads=1',
        '-uuid','3b7be653-0765-4afa-94d1-a7e18cb8eba1',
        '-bios','../ovmf/usr/share/edk2/ovmf/OVMF.qemuvars.fd',
        '-rtc','base=localtime','-boot','order=c,strict=on',
        '-netdev','user,id=nat,ipv6=off','-device','e1000e,netdev=nat,mac=52:54:00:77:00:10,romfile=',
        '-device','qemu-xhci','-device','usb-tablet','-vga','std',
        '-drive',"file=fat:$Run/guest,format=raw,if=none,id=labtools,readonly=on",
        '-device','usb-storage,drive=labtools,removable=on',
        '-drive',"file=fat:../private/$inputFolder,format=raw,if=none,id=labinput,readonly=on",
        '-device','usb-storage,drive=labinput,removable=on,id=privateinput',
        '-device',"uefi-vars-x64,jsonfile=$Run/state.json,force-secure-boot=on",
        '-drive',$osDisk,
        '-device','ide-hd,drive=osdisk,bus=ide.0,bootindex=1',
        '-serial',"file:$Run/serial.log",'-display',$display,'-qmp','stdio')
    if($Service){
        $opt+=@('-netdev','user,id=other,net=10.0.3.0/24,ipv6=off','-device','e1000e,netdev=other,mac=52:54:00:77:00:11,romfile=')
    }
    if($Discord){$opt+=@('-audiodev','none,id=audio0','-device','ich9-intel-hda','-device','hda-duplex,audiodev=audio0')}
    $opt+=& "$PSScriptRoot/cpu.ps1"
    if($Reboot){$opt+='-no-reboot'}
    & "$PSScriptRoot/monitor.ps1" -Exe "$bin/qemu-system-x86_64.exe" -Options $opt -RunDir "$dir/$Run" -PrivateRun
    if(($Reboot) -and !(Test-Path "$Run/powerdown") -and (Select-String -Quiet -Path "$Run/serial.log" -Pattern 'PORTABLE reboot requested')){
        $opt[$opt.IndexOf("file:$Run/serial.log")]="file:$Run/boot.log"
        & "$PSScriptRoot/monitor.ps1" -Exe "$bin/qemu-system-x86_64.exe" -Options $opt -RunDir "$dir/$Run" -PrivateRun
    }
}finally{
    if($ownedDisk){Remove-Item -LiteralPath $ownedDisk -ErrorAction Stop}
    if($lock){$lock.Dispose()}
    Pop-Location
}
