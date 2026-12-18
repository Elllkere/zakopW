# Initial provisioning only. Use Start-Lab.cmd for the prepared VM.
param(
    [ValidateSet('bootstrap','verify')][string]$Layer='verify',
    [switch]$Headless,
    [switch]$Emulate
)
$ErrorActionPreference='Stop'
Set-Location "$PSScriptRoot\..\..\.tools\vm"
if (!(Test-Path "$Layer.qcow2") -or !(Test-Path "$Layer.json")) {throw 'Disk or firmware state not found'}
$opt=@(
 '-name','ZakopW-Lab','-machine','q35','-m','6144','-smp','4,sockets=1,cores=4,threads=1',
 '-uuid','3b7be653-0765-4afa-94d1-a7e18cb8eba1',
 '-bios','../ovmf/usr/share/edk2/ovmf/OVMF.qemuvars.fd',
 '-device',"uefi-vars-x64,jsonfile=$Layer.json,force-secure-boot=on",
 '-rtc','base=localtime','-boot','order=c,strict=on',
 '-drive',"file=$Layer.qcow2,if=none,id=osdisk,format=qcow2",
 '-device','ide-hd,drive=osdisk,bus=ide.0,bootindex=1',
 '-netdev','user,id=lab,restrict=on,net=10.77.0.0/24,host=10.77.0.1,dhcpstart=10.77.0.10,ipv6-prefix=fd77::,ipv6-prefixlen=64',
 '-device','e1000e,netdev=lab,mac=52:54:00:77:00:10,romfile=',
 '-device','qemu-xhci','-device','usb-tablet',
 '-serial',"file:$Layer.serial.log",'-vga','std'
)
$opt+=& "$PSScriptRoot/cpu.ps1" -Emulate:$Emulate
$exe=(Resolve-Path '..\qemu\qemu-system-x86_64.exe').Path
if(!$Headless){
    & $exe @opt -display gtk -monitor none
    exit $LASTEXITCODE
}
$opt+=@('-display','none','-qmp','stdio')
$info=[Diagnostics.ProcessStartInfo]::new($exe)
$info.WorkingDirectory=$PWD.Path
$info.UseShellExecute=$false
$info.CreateNoWindow=$true
$info.RedirectStandardInput=$true
$info.RedirectStandardOutput=$true
$info.RedirectStandardError=$true
foreach($arg in $opt){$info.ArgumentList.Add($arg)}
$p=[Diagnostics.Process]::Start($info)
$out=$p.StandardOutput.ReadToEndAsync()
$stderr=$p.StandardError.ReadToEndAsync()
function Send-LabQMP([string]$json){
    if(!$p.HasExited){$p.StandardInput.WriteLine("    "+$json);$p.StandardInput.Flush()}
}
Send-LabQMP '{"execute":"qmp_capabilities"}'
while(!$p.WaitForExit(6000)){
    Send-LabQMP ('{"execute":"screendump","arguments":{"filename":"'+$Layer+'.png","format":"png"}}')
    if(Test-Path "$Layer.powerdown"){Send-LabQMP '{"execute":"system_powerdown"}'}
    if(Test-Path "$Layer.stop"){Send-LabQMP '{"execute":"quit"}'}
}
$out.Result | Set-Content "$Layer.qmp.log"
$stderr.Result | Set-Content "$Layer.stderr.log"
exit $p.ExitCode

