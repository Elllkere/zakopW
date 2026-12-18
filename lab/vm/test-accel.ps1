# Standalone offline probe. Only disposable overlays from the clean baseline.
param(
    [ValidateSet('default','lab','tcg')]
    [string[]]$Profile=@('lab'),
    [ValidateRange(15,600)][int]$Seconds=55
)
$ErrorActionPreference='Stop'
$dir=(Resolve-Path "$PSScriptRoot/../../.tools/vm").Path
$bin=(Resolve-Path "$dir/../qemu").Path
Push-Location $dir
try {
    $lock=[IO.File]::Open("$dir/launch.lock",'OpenOrCreate','ReadWrite','None')
    foreach($kind in $Profile){
        $run="accel-$kind-$(Get-Date -Format yyyyMMdd-HHmmss-fff)"
        New-Item -ItemType Directory -Path $run | Out-Null
        Copy-Item baseline.json "$run/state.json"
        & "$bin/qemu-img.exe" create -q -f qcow2 -F qcow2 -b ../baseline.qcow2 "$run/disk.qcow2"
        if($LASTEXITCODE){throw 'Overlay creation failed'}
        $cpu=if($kind -eq 'default'){@('-accel','whpx')}else{& "$PSScriptRoot/cpu.ps1" -Emulate:($kind -eq 'tcg')}
        $opt=@('-machine','q35','-smp','4,sockets=1,cores=4,threads=1','-m','6144',
            '-uuid','3b7be653-0765-4afa-94d1-a7e18cb8eba1','-nic','none','-display','none','-qmp','stdio',
            '-bios','../ovmf/usr/share/edk2/ovmf/OVMF.qemuvars.fd','-rtc','base=localtime','-boot','order=c,strict=on',
            '-device','qemu-xhci','-device','usb-tablet','-vga','std',
            '-device',"uefi-vars-x64,jsonfile=$run/state.json,force-secure-boot=on",
            '-drive',"file=$run/disk.qcow2,if=none,id=osdisk,format=qcow2",
            '-device','ide-hd,drive=osdisk,bus=ide.0,bootindex=1','-serial',"file:$run/serial.log")+$cpu
        $info=[Diagnostics.ProcessStartInfo]::new("$bin/qemu-system-x86_64.exe")
        $info.WorkingDirectory=$dir
        $info.UseShellExecute=$false
        $info.CreateNoWindow=$true
        $info.RedirectStandardInput=$true
        $info.RedirectStandardOutput=$true
        $info.RedirectStandardError=$true
        foreach($item in $opt){$info.ArgumentList.Add($item)}
        $opt -join ' ' |Set-Content "$run/options.txt"
        Write-Host "Testing $run"
        $p=[Diagnostics.Process]::Start($info)
        $out=[Text.StringBuilder]::new()
        $line=$p.StandardOutput.ReadLineAsync()
        $err=$p.StandardError.ReadToEndAsync()
        $watch=[Diagnostics.Stopwatch]::StartNew()
        try {
            $p.StandardInput.WriteLine('    {"execute":"qmp_capabilities"}')
            while(!$p.WaitForExit(3000)){
                $sec=[int]$watch.Elapsed.TotalSeconds
                while($line.IsCompleted -and $null -ne $line.Result){
                    [void]$out.AppendLine($line.Result)
                    $line=$p.StandardOutput.ReadLineAsync()
                }
                if($out.ToString() -match '"event": "STOP"'){
                    $p.StandardInput.WriteLine('    {"execute":"human-monitor-command","arguments":{"command-line":"info registers"}}')
                    break
                }
                $p.StandardInput.WriteLine('    {"execute":"query-status"}')
                $p.StandardInput.WriteLine('    {"execute":"screendump","arguments":{"filename":"'+$run+'/'+$sec+'.png","format":"png"}}')
                if($sec -ge $Seconds -or (Test-Path "$run/stop")){break}
            }
        }finally{
            if(!$p.HasExited){
                $p.StandardInput.WriteLine('    {"execute":"quit"}')
                if(!$p.WaitForExit(6000)){$p.Kill(); $p.WaitForExit()}
            }
            [void]$out.AppendLine($line.Result)
            [void]$out.AppendLine($p.StandardOutput.ReadToEnd())
            $out.ToString() | Set-Content "$run/qmp.log"
            $err.Result | Set-Content "$run/stderr.log"
            Write-Host "Exit $($p.ExitCode) after $([math]::Round($watch.Elapsed.TotalSeconds,1)) s"
            Get-Content "$run/stderr.log" -Tail 4
            $p.Dispose()
        }
    }
}finally{
    if($lock){$lock.Dispose()}
    Pop-Location
}
