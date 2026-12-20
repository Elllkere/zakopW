# QMP is private to this process (stdio). Only the lab guest receives keys.
param([string]$Exe,[string[]]$Options,[string]$RunDir,[switch]$Interactive,[switch]$PrivateRun,[switch]$OfflineUI)
if($OfflineUI -and ($PrivateRun -or 'none' -notin $Options -or '-nic' -notin $Options -or '-netdev' -in $Options)){throw 'Offline UI lab only'}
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
while(!$p.WaitForExit($(if($OfflineUI){500}else{3000}))){
    if($OfflineUI -and (Test-Path "$RunDir/click.txt")){
        $xy=Get-Content "$RunDir/click.txt" -First 1
        Rename-Item "$RunDir/click.txt" ("click-"+[DateTime]::UtcNow.Ticks+".txt")
        if($xy -match '^(\d{1,5}) (\d{1,5}) (left|wheel-down|wheel-up)$'){
            $x=[int]$Matches[1]
            $y=[int]$Matches[2]
            $button=$Matches[3]
            if($x -le 32767 -and $y -le 32767){
                $move=@(@{type='abs';data=@{axis='x';value=$x}},@{type='abs';data=@{axis='y';value=$y}})
                Send-LabQMP (@{execute='input-send-event';arguments=@{events=$move}}|ConvertTo-Json -Compress -Depth 7)
                foreach($down in $true,$false){
                    Start-Sleep -Milliseconds 180
                    $btn=@{type='btn';data=@{button=$button;down=$down}}
                    Send-LabQMP (@{execute='input-send-event';arguments=@{events=@($btn)}}|ConvertTo-Json -Compress -Depth 7)
                }
            }
        }
    }
    if(!$PrivateRun -and (!$Interactive -or (Test-Path "$RunDir/preview"))){
    Send-LabQMP ('{"execute":"screendump","arguments":{"filename":"'+$prefix+'/screen.png","format":"png"}}')
    }
    if(Test-Path "$RunDir/keys.txt"){
        $keys=Get-Content "$RunDir/keys.txt" -First 1
        Rename-Item "$RunDir/keys.txt" ("keys-"+[DateTime]::UtcNow.Ticks+".txt")
        foreach($k in $keys.Split(' ')){
            if($k -eq 'wait'){Start-Sleep -Seconds 3}
            elseif($OfflineUI -and $k -eq 'fixture'){
                $pin=Get-Content "$RunDir/guest/fixture.txt" -First 1
                if($pin -match '^[0-9]{15}$'){
                    foreach($digit in $pin.ToCharArray()){Send-LabKey ([string]$digit)}
                }
            }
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
