# Run the shipping ZIP on an offline, disposable Windows desktop. No private input.
param([Parameter(Mandatory)][ValidatePattern('^run[0-9]+$')][string]$Run)
$ErrorActionPreference='Stop'
$root=(Resolve-Path "$PSScriptRoot/../..").Path
$dir="$root/.tools/vm"
Push-Location $dir
try{
    $lock=[IO.File]::Open("$dir/launch.lock",'OpenOrCreate','ReadWrite','None')
    if(Test-Path $Run){throw 'Use a new run number'}
    $payload=New-Item -ItemType Directory -Path "$Run/guest" -Force
    Copy-Item "$PSScriptRoot/guest/1.cmd","$root/bin/zakopW-Portable-x64.zip" $payload.FullName
    Copy-Item "$PSScriptRoot/guest/UAC.ps1" "$Run/guest/Measure.ps1"
    Copy-Item baseline.json "$Run/state.json"
    # Disposable fixture only, generated afresh for each offline boot.
    $pin= -join (1..15 | ForEach-Object {Get-Random -Maximum 10})
    $pin | Set-Content "$Run/guest/fixture.txt" -Encoding ascii
    $opt=@(
        '-name','ZakopW Offline UAC','-machine','q35','-m','6144','-smp','4,sockets=1,cores=4,threads=1',
        '-uuid','3b7be653-0765-4afa-94d1-a7e18cb8eba1','-bios','../ovmf/usr/share/edk2/ovmf/OVMF.qemuvars.fd',
        '-rtc','base=localtime','-boot','order=c,strict=on','-nic','none','-device','qemu-xhci','-device','usb-tablet','-vga','std',
        '-drive',"file=fat:$Run/guest,format=raw,if=none,id=labtools,readonly=on",
        '-device','usb-storage,drive=labtools,removable=on',
        '-device',"uefi-vars-x64,jsonfile=$Run/state.json,force-secure-boot=on",
        '-drive','file=baseline.qcow2,if=none,id=osdisk,format=qcow2,snapshot=on',
        '-device','ide-hd,drive=osdisk,bus=ide.0,bootindex=1',
        '-serial',"file:$Run/serial.log",'-display','none','-qmp','stdio')
    $opt+=& "$PSScriptRoot/cpu.ps1"
    & "$PSScriptRoot/monitor.ps1" -Exe "$root/.tools/qemu/qemu-system-x86_64.exe" -Options $opt -RunDir "$dir/$Run" -Interactive -OfflineUI
}finally{
    if($payload){[IO.File]::Delete((Join-Path $payload.FullName 'fixture.txt'))}
    if($lock){$lock.Dispose()}
    Pop-Location
}
