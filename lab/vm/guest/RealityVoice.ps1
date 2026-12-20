# Runs only in the temporary Windows guest. Raw core messages never go to COM1.
if($env:COMPUTERNAME -ne 'ZAKOPW-LAB' -or !(Test-Path C:\Lab\guest.marker)){throw 'Guest only'}
function Invoke-VoiceCommand([string]$command){
    if($command -ne 'ready'){$ctl.StandardInput.WriteLine($command);$ctl.StandardInput.Flush()}
    while($true){
        $task=$ctl.StandardOutput.ReadLineAsync()
        if(!$task.Wait(40000) -or $null -eq $task.Result){throw 'client timeout'}
        $line=$task.Result
        if($line.StartsWith("OK $command ")){return}
        if($line.StartsWith('ERROR ')){throw 'client refused'}
        if($line.StartsWith('FLOW ')){$line}
    }
}
function Install-VoiceApp {
    $folder="$env:LOCALAPPDATA\Discord"
    if((Test-Path $folder) -or (Get-FileHash C:\Lab\DiscordSetup.exe).Hash -ne 'C3CC0F95105EFD8698425D7D92CED95D7AE0A1D9A55CE443D36FB9D776E1AFE0'){throw 'setup mismatch'}
    Record-Reality 'DISCORD installing'
    $setup=Start-Process C:\Lab\DiscordSetup.exe -ArgumentList '-s' -PassThru
    if(!$setup.WaitForExit(90000)){throw 'setup timeout'}
    if(!(Get-Process Discord -ErrorAction SilentlyContinue)){Start-Process "$folder\Update.exe" -ArgumentList '--processStart Discord.exe'}
    for($i=0;$i -lt 100;$i++){
        $exe=Get-ChildItem "$folder\app-*\Discord.exe" -ErrorAction SilentlyContinue|Sort-Object { [version]($_.Directory.Name.Substring(4)) } -Descending|Select-Object -First 1
        $mods=@(Get-ChildItem "$($exe.DirectoryName)\modules" -Directory -ErrorAction SilentlyContinue)
        if($i%5 -eq 0){Record-Reality "DISCORD modules=$($mods.Count)"}
        if($mods.Count -ge 12 -and $mods.Name -like 'discord_voice*' -and $mods.Name -like 'discord_desktop_core*'){break}
        Start-Sleep 2
    }
    if(!$exe -or !($mods.Name -like 'discord_voice*') -or !($mods.Name -like 'discord_desktop_core*')){throw 'modules'}
    Start-Sleep 4
    Get-Process Discord -ErrorAction SilentlyContinue |Where-Object {$_.Path -like "$folder\app-*\Discord.exe"}|Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep 2
    return $exe
}
function Measure-VoiceApp([string]$source,$exe,$baseline,[scriptblock]$readFlows,$expectedGlobal=$null) {
    Start-Process -FilePath $exe.FullName -WorkingDirectory $exe.DirectoryName
    Record-Reality 'DISCORD started'
    $checks=0;$tcpSeen=0;$active=0;$tick=0;$miss=0
    $last=@{}
    while((Test-Path -LiteralPath $source)){
        Start-Sleep 4
        $apps=@(Get-Process Discord -ErrorAction SilentlyContinue|Where-Object {$_.Path -eq $exe.FullName})
        $udp=@(Get-NetUDPEndpoint -ErrorAction SilentlyContinue|Where-Object {$_.OwningProcess -in $apps.Id})
        $tcp=@(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue|Where-Object {$_.OwningProcess -in $apps.Id -and $_.RemotePort -eq 443})
        $plain=@($tcp|Where-Object LocalAddress -eq '10.0.2.15').Count
        if($plain){$miss++}
        $rows=@(& $readFlows)
        $both=0;$web=0;$other=0;$stun=0;$high=0;$up=0L;$down=0L
        $now=@{}
        foreach($row in $rows){
            if($row -notmatch '^FLOW (tcp|udp) (\d+) (https|stun|high|other) (\d+) (\d+) ([1-9]\d*)$'){continue}
            $network=$Matches[1];$local=[int]$Matches[2];$kind=$Matches[3];$tx=[long]$Matches[4];$rx=[long]$Matches[5]
            if($network -eq 'tcp'){
                if($local -in $tcp.LocalPort -and $rx -gt 0 -and $tx -gt 0){$web++}
                continue
            }
            if($local -notin $udp.LocalPort -or $kind -eq 'https'){continue}
            $key="$local-$kind-$($Matches[6])"
            $now[$key]=@($tx,$rx)
            if($kind -eq 'stun'){$stun++;continue}
            if($kind -eq 'high'){$high++}else{$other++}
            if($last.ContainsKey($key) -and $tx -gt $last[$key][0] -and $rx -gt $last[$key][1]){
                $up+=($tx-$last[$key][0]);$down+=($rx-$last[$key][1]);$both++
            }
        }
        $last=$now
        if($web){$tcpSeen++}
        if($both){$active++}
        if(($tick%3) -eq 0){
            $control=(& .\control.exe probe 1.1.1.1 2>$null)|ConvertFrom-Json
            $expected=if($expectedGlobal){$expectedGlobal}else{$baseline}
            if($control.Local -eq $expected.Local -and $control.Exit -eq $expected.Exit){$checks++}else{$miss++}
        }
        Record-Reality "VOICE apps=$($apps.Count) tcp=$web plain=$plain udp=$($udp.Count) stun=$stun high=$high other=$other both=$both up=$up down=$down checks=$checks"
        $tick++
    }
    return @{active=$active;web=$tcpSeen;checks=$checks;misses=$miss}
}
function Assert-VoiceResult($result){
    Record-Reality "VOICE active=$($result.active) web=$($result.web) checks=$($result.checks) misses=$($result.misses)"
    if(!$result.web -or $result.active -lt 2 -or $result.checks -lt 2 -or $result.misses){throw 'incomplete'}
}
function Test-RealityVoice([string]$source){
  try{
    $trialVoice=Test-Path "$PSScriptRoot\TrialVoice.ps1"
    if($trialVoice){
        . "$PSScriptRoot\RealityFaults.ps1"
        . "$PSScriptRoot\TrialVoice.ps1"
        & .\reality.exe import-direct $source 2>$null |Out-Null
    }else{& .\reality.exe import $source 2>$null | ForEach-Object {Record-Reality $_}}
    if($LASTEXITCODE){throw 'import'}
    $baseline=(& .\control.exe probe 1.1.1.1 2>$null)|ConvertFrom-Json
    if(!$baseline.Exit -or $baseline.Local -ne '10.0.2.15'){throw 'baseline'}
    $globalVoice=Test-Path "$PSScriptRoot\global-voice.test"
    if(!$globalVoice){
        $exe=Install-VoiceApp
        $cfg=@{mode='selective';resolver='10.0.2.3';processes=@($exe.FullName,'C:\Lab\selected.exe');domains=@('.discord.com','.discord.gg','.discordapp.com','.discordapp.net','.discord.media','.discordcdn.com','.discord.co')}
    }else{$cfg=@{mode='global';resolver='10.0.2.3'}}
    [IO.File]::WriteAllText('C:\Lab\voice.json',($cfg|ConvertTo-Json),(New-Object System.Text.UTF8Encoding($false)))
    $psi=New-Object Diagnostics.ProcessStartInfo
    $psi.FileName='C:\Lab\zakopw.exe'
    $psi.WorkingDirectory='C:\Lab'
    $psi.Arguments='lab-client voice.json reality.db'
    $psi.UseShellExecute=$false
    $psi.RedirectStandardInput=$true
    $psi.RedirectStandardOutput=$true
    $psi.RedirectStandardError=$true
    $psi.EnvironmentVariables['ZAKOPW_LAB_STATS']='1'
    $ctl=[Diagnostics.Process]::Start($psi)
    if($trialVoice){
        $coreLog=New-Object IO.MemoryStream
        $log=$ctl.StandardError.BaseStream.CopyToAsync($coreLog)
    }else{$log=$ctl.StandardError.ReadToEndAsync()}
    Invoke-VoiceCommand ready
    Invoke-VoiceCommand connect
    $via=(& .\selected.exe probe 1.1.1.1 2>$null)|ConvertFrom-Json
    if(!$via.Exit -or $via.Local -ne '172.31.254.1' -or $via.Exit -eq $baseline.Exit){throw 'proxy'}
    Record-Reality 'VOICE proxyExit=true'
    $expectedGlobal=$null
    if($globalVoice){
        $expectedGlobal=$via
        $exe=Install-VoiceApp
        & .\control.exe discord-global
        Record-Reality "VOICE global auto gateway=$($LASTEXITCODE -eq 0)"
    }
    $metered=!$trialVoice -or (Test-Path "$PSScriptRoot\ordered.test")
    if($metered){
        $result=Measure-VoiceApp $source $exe $baseline {Invoke-VoiceCommand lab-stats} $expectedGlobal
    }else{
        $result=Measure-TrialVoice $source $exe $baseline $expectedGlobal
    }
    Invoke-VoiceCommand quit
    if(!$ctl.WaitForExit(30000) -or !$log.Wait(10000) -or $ctl.ExitCode){throw 'teardown'}
    if($metered){Assert-VoiceResult $result}
    elseif(!$result){throw 'incomplete voice trial'}
  }catch{
    Record-Reality "VOICE failedLine=$($_.InvocationInfo.ScriptLineNumber)"
    throw
  }finally{
    if($ctl -and !$ctl.HasExited){$ctl.StandardInput.Close();$null=$ctl.WaitForExit(30000)}
  }
}
