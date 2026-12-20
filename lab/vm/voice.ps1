# Interactive VM. No incoming forwarded ports, no TAP. Audio defaults to silence.
param([switch]$Resume,[switch]$Audio,[switch]$Recovery,[switch]$Emulate,[switch]$Manual)
$ErrorActionPreference='Stop'
$root=(Resolve-Path "$PSScriptRoot\..\..").Path
$dir=Join-Path $root '.tools\vm'
$bin=Join-Path $root '.tools\qemu'
$run=Join-Path $dir 'voice'
Push-Location $dir
try{
    $lock=[IO.File]::Open("$dir\launch.lock",'OpenOrCreate','ReadWrite','None')
    if($Resume -and $Recovery){throw 'Use Recovery only to create a fresh disk'}
    if(!$Resume){
        if(Test-Path $run){throw 'Voice disk already exists. Use -Resume.'}
        $setup=if($Recovery){'DiscordPrevious.exe'}else{'Discord64.exe'}
        $hash=(Get-FileHash $setup).Hash
        if($Recovery){
            if($hash -ne 'C3CC0F95105EFD8698425D7D92CED95D7AE0A1D9A55CE443D36FB9D776E1AFE0'){throw 'Expected verified Discord 1.0.9273 x64 installer'}
        }else{
        if($hash -ne '8CD197B8FDC0620DBF7AA15484BDD68F63536BCE7CE6E290E301742DE47BCB1E'){throw 'Expected verified Discord 1.0.9274 x64 installer'}
        }
        $payload=New-Item -ItemType Directory -Path "$run/guest" -Force
        Copy-Item $setup "$run/guest/DiscordSetup.exe"
        $hash|Set-Content "$run/guest/sha.txt" -Encoding ascii
        Copy-Item baseline.json "$run/state.json"
        & "$bin/qemu-img.exe" create -f qcow2 -F qcow2 -b ../baseline.qcow2 voice/disk.qcow2
        if($LASTEXITCODE){throw 'Disk creation failed'}
    }
    if(Test-Path "$run/powerdown"){Rename-Item -LiteralPath "$run/powerdown" -NewName ("stop-"+[DateTime]::UtcNow.Ticks)}
    if(Test-Path "$run/preview"){throw 'Turn off the boot preview before resuming the Discord VM'}
    if(!(Test-Path "$run/disk.qcow2")){throw 'Missing voice disk'}
    Copy-Item "$PSScriptRoot/voice/*","$root/bin/zakopw.exe","$root/examples/discord-vm.json" "$run/guest" -Force
    $json=& "$root/bin/zakopw.exe" render "$run/guest/discord-vm.json"
    if($LASTEXITCODE){throw 'render failed'}
    $cfg=($json -join [Environment]::NewLine)|ConvertFrom-Json
    & "$PSScriptRoot/stage-lab.ps1" "$run/guest"
    $cfg.inbounds[1].port=53
    [IO.File]::WriteAllText("$run/guest/voice.json",($cfg | ConvertTo-Json -Depth 20))
    $audioDriver=if($Audio){'dsound'}else{'none'}
    $tag=Get-Date -Format 'yyyyMMdd-HHmmss'
    $opt=@(
        '-name','ZakopW Discord Lab','-machine','q35','-m','6144','-smp','4,sockets=1,cores=4,threads=1',
        '-uuid','3b7be653-0765-4afa-94d1-a7e18cb8eba1',
        '-bios','../ovmf/usr/share/edk2/ovmf/OVMF.qemuvars.fd',
        '-rtc','base=localtime','-boot','order=c,strict=on',
        '-netdev','user,id=nat,ipv6=off','-device','e1000e,netdev=nat,mac=52:54:00:77:00:10,romfile=',
        '-device','qemu-xhci','-device','usb-tablet','-vga','std',
        '-audiodev',"$audioDriver,id=audio0",'-device','ich9-intel-hda','-device','hda-duplex,audiodev=audio0',
        '-drive','file=fat:voice/guest,format=raw,if=none,id=labtools,readonly=on',
        '-device','usb-storage,drive=labtools,removable=on',
        '-device','uefi-vars-x64,jsonfile=voice/state.json,force-secure-boot=on',
        '-drive','file=voice/disk.qcow2,if=none,id=osdisk,format=qcow2',
        '-device','ide-hd,drive=osdisk,bus=ide.0,bootindex=1',
        '-object',"filter-dump,id=wire,netdev=nat,maxlen=42,file=voice/headers-$tag.pcap",
        '-serial',"file:voice/serial-$tag.log",'-display','gtk')
    $opt+=& "$PSScriptRoot/cpu.ps1" -Emulate:$Emulate
    if($Manual){
        # Double-click launch has no automation, screenshots or remote monitor.
        & "$bin/qemu-system-x86_64.exe" @opt -monitor none
        if($LASTEXITCODE){throw "QEMU failed with exit code $LASTEXITCODE"}
        return
    }
    $opt+=@('-qmp','stdio')
    & "$PSScriptRoot/monitor.ps1" -Exe "$bin/qemu-system-x86_64.exe" -Options $opt -RunDir $run -Interactive
}finally{
    if($lock){$lock.Dispose()}
    Pop-Location
}
