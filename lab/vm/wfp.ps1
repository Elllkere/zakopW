# Clean Windows baseline. All driver/Discord installation is confined to this overlay.
param([Parameter(Mandatory)][ValidatePattern('^wfp[0-9]+$')][string]$Run)
$ErrorActionPreference='Stop'
$root=(Resolve-Path "$PSScriptRoot/../..").Path
$dir="$root/.tools/vm"
$bin="$root/.tools/qemu"
$evidence="$root/.tools/evidence/win-app"
Push-Location $dir
try{
    $lock=[IO.File]::Open("$dir/launch.lock",'OpenOrCreate','ReadWrite','None')
    if(Test-Path $Run){throw 'Use a new run number'}
    & "$PSScriptRoot/check-driver.ps1" $evidence
    $payload=New-Item -ItemType Directory -Path "$Run/guest" -Force
    Copy-Item "$PSScriptRoot/wfp/*","$PSScriptRoot/voice/relay.json","$root/bin/wfp-route.exe","$root/bin/processprobe.exe","$evidence/ProtonVPN.CalloutDriver.*" $payload.FullName
    & "$root/bin/zakopw.exe" render "$root/examples/wfp-vm.json" |Set-Content "$Run/guest/tun.json" -Encoding utf8NoBOM
    if($LASTEXITCODE){throw 'render failed'}
    $cfg=Get-Content "$Run/guest/tun.json" -Raw |ConvertFrom-Json
    $cfg.inbounds[0].stack='gvisor'
    $cfg|ConvertTo-Json -Depth 20|Set-Content "$Run/guest/tun.json" -Encoding utf8NoBOM
    if((Get-FileHash DiscordPrevious.exe).Hash -ne 'C3CC0F95105EFD8698425D7D92CED95D7AE0A1D9A55CE443D36FB9D776E1AFE0'){throw 'Discord hash mismatch'}
    Copy-Item DiscordPrevious.exe "$Run/guest/DiscordSetup.exe"
    Copy-Item baseline.json "$Run/state.json"
    & "$bin/qemu-img.exe" create -f qcow2 -F qcow2 -b ../baseline.qcow2 "$Run/disk.qcow2"
    if($LASTEXITCODE){throw 'Cannot create WFP layer'}
    $opt=@(
        '-name','ZakopW WFP Lab','-machine','q35','-m','6144','-smp','4,sockets=1,cores=4,threads=1',
        '-uuid','3b7be653-0765-4afa-94d1-a7e18cb8eba1',
        '-bios','../ovmf/usr/share/edk2/ovmf/OVMF.qemuvars.fd',
        '-rtc','base=localtime','-boot','order=c,strict=on',
        '-netdev','user,id=nat,ipv6=off','-device','e1000e,netdev=nat,mac=52:54:00:77:00:10,romfile=',
        '-device','qemu-xhci','-device','usb-tablet','-vga','std',
        '-audiodev','none,id=audio0','-device','ich9-intel-hda','-device','hda-duplex,audiodev=audio0',
        '-drive',"file=fat:$Run/guest,format=raw,if=none,id=labtools,readonly=on",
        '-device','usb-storage,drive=labtools,removable=on',
        '-device',"uefi-vars-x64,jsonfile=$Run/state.json,force-secure-boot=on",
        '-drive',"file=$Run/disk.qcow2,if=none,id=osdisk,format=qcow2",
        '-device','ide-hd,drive=osdisk,bus=ide.0,bootindex=1',
        '-object',"filter-dump,id=wire,netdev=nat,maxlen=42,file=$Run/headers-wfp.pcap",
        '-serial',"file:$Run/serial.log",'-display','gtk','-qmp','stdio')
    $opt+=& "$PSScriptRoot/cpu.ps1"
    & "$PSScriptRoot/monitor.ps1" -Exe "$bin/qemu-system-x86_64.exe" -Options $opt -RunDir "$dir/$Run" -Interactive
}finally{
    if($lock){$lock.Dispose()}
    Pop-Location
}
