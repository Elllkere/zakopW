# Offline assertions for the dedicated WFP/Discord lab. No mutations or network access.
param([Parameter(Mandatory)][ValidatePattern('^wfp[0-9]+$')][string]$Run)
$ErrorActionPreference='Stop'
$root="$PSScriptRoot/../../.tools/vm/$Run"
$log=Get-Content "$root/serial.log"
if(!($log -match 'SecureBoot=True') -or !($log -match 'SELECTOR Discord.exe .*READY') -or
   ($log -match 'FAILED|otherPath=[1-9]') -or !($log -match 'END WFP')){throw 'Missing setup, selector, cleanup or stable path'}
if(!(Select-String -Quiet -Path "$root/qmp.log" -Pattern 'guest-shutdown')){throw 'Incomplete guest shutdown'}
$rows=@(& "$PSScriptRoot/wfp-check.ps1" -Run $Run -WarningAction Stop)
$control=@($rows|Where-Object Image -eq direct)
$discord=@($rows|Where-Object Image -eq Discord)
$probe=@($rows|Where-Object Image -eq selected)
$userPath=@($rows|Where-Object Image -eq extra)
if($probe.Count -ne 12 -or $userPath.Count -ne 3 -or $control.Count -lt 6){throw 'Missing process probes'}
if(@($rows|Where-Object {$_.Image -ne 'Discord' -and !$_.OK}).Count){throw 'Failed TLS or UDP exchange'}
for($i=0;$i -lt 12;$i++){
    $expected=if($i%6 -lt 3){'Ethernet'}else{'TUN+SOCKS'}
    if($probe[$i].Path -ne $expected){throw "Wrong path in probe $i"}
}
if(($control.Path -ne 'Ethernet') -or ($userPath.Path -ne 'TUN+SOCKS') -or ($discord.Path -ne 'TUN+SOCKS')){throw 'Unexpected application path'}
$shared=@($control|Where-Object Proto -eq 'tcp').Peer
if(!($discord|Where-Object {$_.Proto -eq 'tcp' -and $_.Peer -in $shared})){throw 'Missing same-target TCP comparison'}
$flows=& "$PSScriptRoot/voice-flows.ps1" -Run $Run -All
$ports=@(foreach($line in $log){if($line -match 'RELAY UDP \d+ 0\.0\.0\.0 (\d+)$'){[int]$Matches[1]}})
$verified=@()
foreach($group in ($discord|Where-Object {$_.Proto -eq 'udp' -and $_.Port -ne 443}|Group-Object Peer,Port)){
    $sample=$group.Group[0]
    $wire=@($flows|Where-Object {$_.Proto -eq 'udp' -and $_.Peer -eq $sample.Peer -and $_.Port -eq $sample.Port})
    if($wire|Where-Object {$_.LocalPort -in $group.Group.LocalPort}){throw 'Discord UDP port visible on Ethernet'}
    $active=@($wire|Where-Object {$_.LocalPort -in $ports -and $_.Sent -gt 3 -and $_.Received -gt 3})
    if(!$active.Count){continue}
    $overlap=@($control|Where-Object {$_.Time -ge $sample.Time -and $_.Time -le [DateTimeOffset]::FromUnixTimeSeconds(($active.Last|Measure-Object -Maximum).Maximum).ToLocalTime().ToString('HH:mm:ss')})
    if($overlap.Proto -contains 'tcp' -and $overlap.Proto -contains 'udp'){
        $verified+=$active
    }
}
if(!$verified.Count){throw 'No sustained relay UDP exchange with concurrent direct probes'}
"PASS probes=$($probe.Count+$userPath.Count) direct=$($control.Count) sampledDiscord=$($discord.Count) relayUDP=$($verified.Count)"
$verified |Select-Object LocalPort,Peer,Port,Sent,Received
