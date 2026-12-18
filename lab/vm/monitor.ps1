# QMP is private to this process (stdio). Only the lab guest receives keys.
param([string]$Exe,[string[]]$Options,[string]$RunDir,[switch]$Interactive,[switch]$PrivateRun)
$info=[Diagnostics.ProcessStartInfo]::new($Exe)
$info.WorkingDirectory=$PWD.Path
$info.UseShellExecute=$false
$info.CreateNoWindow=$true
$info.RedirectStandardInput=$true
$info.RedirectStandardOutput=$true
$info.RedirectStandardError=$true
foreach($arg in $Options){$info.ArgumentList.Add($arg)}
$p=[Diagnostics.Process]::Start($info)
$out=$p.StandardOutput.ReadToEndAsync()
$stderr=$p.StandardError.ReadToEndAsync()
function Send-LabQMP([string]$json){
    if(!$p.HasExited){$p.StandardInput.WriteLine("    "+$json);$p.StandardInput.Flush()}
}
function Send-LabKey([string]$key) {
    $msg=@{execute='human-monitor-command';arguments=@{'command-line'="sendkey $key 90"}}
    Send-LabQMP ($msg | ConvertTo-Json -Compress)
    Start-Sleep -Milliseconds 350
}
$prefix=Split-Path $RunDir -Leaf
Send-LabQMP '{"execute":"qmp_capabilities"}'
while(!$p.WaitForExit(3000)){
    if(!$PrivateRun -and (!$Interactive -or (Test-Path "$RunDir/preview"))){
    Send-LabQMP ('{"execute":"screendump","arguments":{"filename":"'+$prefix+'/screen.png","format":"png"}}')
    }
    if(Test-Path "$RunDir/keys.txt"){
        $keys=Get-Content "$RunDir/keys.txt" -First 1
        Rename-Item "$RunDir/keys.txt" ("keys-"+[DateTime]::UtcNow.Ticks+".txt")
        foreach($k in $keys.Split(' ')){
            if($k -eq 'wait'){Start-Sleep -Seconds 3}
            elseif($k -match '^[a-z0-9_-]+$'){Send-LabKey $k}
        }
    }
    if($PrivateRun -and (Test-Path "$RunDir/finish-voice")){
        Rename-Item "$RunDir/finish-voice" 'finishing'
        Send-LabQMP '{"execute":"device_del","arguments":{"id":"privateinput"}}'
    }
    if(Test-Path "$RunDir/powerdown"){Send-LabQMP '{"execute":"system_powerdown"}'}
}
$out.Result | Set-Content "$RunDir/qmp.log"
$stderr.Result | Set-Content "$RunDir/stderr.log"
if($p.ExitCode){throw $stderr.Result}
