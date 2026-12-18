# Disposable WHPX guest with user-mode NAT. No packet dumps, screenshots or host forwarding.
param([Parameter(Mandatory)][ValidatePattern('^run[0-9]+$')][string]$Run,[switch]$Datagram,[switch]$Discord,[switch]$SwitchProtocols,[switch]$Faults,[switch]$FastRestart)
$ErrorActionPreference='Stop'
if($FastRestart){$Faults=$true}
if($Faults -and ($Datagram -or $Discord -or $SwitchProtocols)){throw 'Use a separate fault run'}
if($SwitchProtocols){$Datagram=$true}
$root=(Resolve-Path "$PSScriptRoot/../..").Path
$dir="$root/.tools/vm"
$bin="$root/.tools/qemu"
$evidence="$root/.tools/evidence/win-app"
$private=Get-Item -LiteralPath "$root/.tools/private/reality"
$files=@(Get-ChildItem -LiteralPath $private.FullName -Force)
if($private.Attributes -band [IO.FileAttributes]::ReparsePoint -or $files.Count -ne 1 -or $files[0].Name -ne 'subscription.txt' -or $files[0].Attributes -band [IO.FileAttributes]::ReparsePoint -or $files[0].PSIsContainer -or $files[0].Length -lt 1 -or $files[0].Length -gt 65536){throw 'Expected one regular subscription input file'}
Push-Location $dir
try{
    $lock=[IO.File]::Open("$dir/launch.lock",'OpenOrCreate','ReadWrite','None')
    if(Test-Path $Run){throw 'Use a new run number'}
    & "$PSScriptRoot/check-driver.ps1" $evidence
    $payload=New-Item -ItemType Directory -Path "$Run/guest" -Force
    Copy-Item "$PSScriptRoot/guest/1.cmd","$root/bin/zakopw.exe","$root/bin/wfp-route.exe","$root/bin/reality.exe","$evidence/ProtonVPN.CalloutDriver.*" $payload.FullName
    Copy-Item "$PSScriptRoot/guest/Reality.ps1" "$Run/guest/Measure.ps1"
    if($Faults){
        Copy-Item "$PSScriptRoot/guest/RealityFaults.ps1" $payload.FullName
        if($FastRestart){New-Item -ItemType File -Path "$Run/guest/fast.test" |Out-Null}
        New-Item -ItemType File -Path "$Run/guest/switch.test" |Out-Null
    }
    if($Datagram){New-Item -ItemType File -Path "$Run/guest/datagram.test" |Out-Null}
    if($SwitchProtocols){New-Item -ItemType File -Path "$Run/guest/switch.test" |Out-Null}
    $display='none'
    if($Discord){
        if($Datagram){throw 'Use separate runs'}
        if((Get-FileHash DiscordPrevious.exe).Hash -ne 'C3CC0F95105EFD8698425D7D92CED95D7AE0A1D9A55CE443D36FB9D776E1AFE0'){throw 'Discord hash mismatch'}
        Copy-Item DiscordPrevious.exe "$Run/guest/DiscordSetup.exe"
        Copy-Item "$PSScriptRoot/guest/RealityVoice.ps1" $payload.FullName
        $display='gtk'
    }
    Copy-Item 'C:/Program Files/Git/mingw64/etc/ssl/certs/ca-bundle.crt' "$Run/guest/roots.pem"
    Copy-Item baseline.json "$Run/state.json"
    $opt=@(
        '-name','ZakopW Reality Lab','-machine','q35','-m','6144','-smp','4,sockets=1,cores=4,threads=1',
        '-uuid','3b7be653-0765-4afa-94d1-a7e18cb8eba1',
        '-bios','../ovmf/usr/share/edk2/ovmf/OVMF.qemuvars.fd',
        '-rtc','base=localtime','-boot','order=c,strict=on',
        '-netdev','user,id=nat,ipv6=off','-device','e1000e,netdev=nat,mac=52:54:00:77:00:10,romfile=',
        '-device','qemu-xhci','-device','usb-tablet','-vga','std',
        '-drive',"file=fat:$Run/guest,format=raw,if=none,id=labtools,readonly=on",
        '-device','usb-storage,drive=labtools,removable=on',
        '-drive','file=fat:../private/reality,format=raw,if=none,id=labinput,readonly=on',
        '-device','usb-storage,drive=labinput,removable=on,id=privateinput',
        '-device',"uefi-vars-x64,jsonfile=$Run/state.json,force-secure-boot=on",
        '-drive','file=baseline.qcow2,if=none,id=osdisk,format=qcow2,snapshot=on',
        '-device','ide-hd,drive=osdisk,bus=ide.0,bootindex=1',
        '-serial',"file:$Run/serial.log",'-display',$display,'-qmp','stdio')
    if($Discord){$opt+=@('-audiodev','none,id=audio0','-device','ich9-intel-hda','-device','hda-duplex,audiodev=audio0')}
    $opt+=& "$PSScriptRoot/cpu.ps1"
    & "$PSScriptRoot/monitor.ps1" -Exe "$bin/qemu-system-x86_64.exe" -Options $opt -RunDir "$dir/$Run" -PrivateRun
}finally{
    if($lock){$lock.Dispose()}
    Pop-Location
}
