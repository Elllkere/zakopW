# Windows guest only. Do not copy a user's browser or Discord data to the serial log.
$ErrorActionPreference='Stop'
if($env:COMPUTERNAME -ne 'ZAKOPW-LAB' -or !(Test-Path C:\Lab\guest.marker)){throw 'Guest only'}
Set-Location C:\Lab
$com=New-Object System.IO.Ports.SerialPort 'COM1',115200
$com.Open()
function Record-ProcessLab([string]$line){$com.WriteLine("$(Get-Date -Format HH:mm:ss) $line");Write-Host $line}
function Start-ProcessCore($name){
    Start-Process -FilePath 'C:\Lab\bin\xray.exe' -WorkingDirectory C:\Lab -ArgumentList "run -c $name.json" -RedirectStandardError "C:\Lab\$name.err" -RedirectStandardOutput "C:\Lab\$name.out" -WindowStyle Hidden -PassThru
}
function Stop-Selector {
    if($script:selector -and !$script:selector.HasExited){
        $script:selector.StandardInput.Close()
        if(!$script:selector.WaitForExit(3000)){$script:selector.Kill();$script:selector.WaitForExit()}
    }
}
function Start-Selector([string]$path){
    $info=New-Object Diagnostics.ProcessStartInfo
    $info.FileName='C:\Lab\wfp-route.exe'
    $info.Arguments='"'+$path+'"'
    $info.UseShellExecute=$false
    $info.CreateNoWindow=$true
    $info.RedirectStandardInput=$true
    $info.RedirectStandardOutput=$true
    $script:selector=[Diagnostics.Process]::Start($info)
    $response=$script:selector.StandardOutput.ReadLineAsync()
    if(!$response.Wait(15000)){throw 'WFP setup timeout'}
    Record-ProcessLab "SELECTOR $([IO.Path]::GetFileName($path)) $($response.Result)"
    if($response.Result -notlike '*READY *'){throw 'WFP setup failed'}
}
function Test-PathPair($name,[switch]$Captured) {
    $path=if($name -eq 'extra'){"$env:LOCALAPPDATA\processprobe.exe"}else{"C:\Lab\$name.exe"}
    $rows=@(& $path $target)
    foreach($line in $rows){Record-ProcessLab "$name $line"}
    if($rows.Count -ne 3 -or ($rows -notmatch ' <nil>$')){throw "Probe failure $name"}
    if($Captured -and ($rows -notmatch 'local=172\.31\.254\.1:')){throw "Process rule missed $name"}
    if(!$Captured -and ($rows -notmatch 'local=(10\.0\.2\.15|0\.0\.0\.0):')){throw "Direct probe redirected $name"}
}
function Read-CoreLog {
    foreach($file in 'tun.err','tun.out'){
        Get-Content $file -Tail 160 -ErrorAction SilentlyContinue |ForEach-Object {
            if($_ -match 'from (tcp|udp):172\.31\.254\.1:(\d+) accepted \1:([0-9.]+:\d+) \[capture (?:->|>>|==>) upstream\]' -and !$seen[$_]){
                $seen[$_]=$true
                Record-ProcessLab "XRAY $($Matches[1]) $($Matches[2]) $($Matches[3]) upstream"
            }
        }
    }
}
function Report-Sockets {
    $apps=@(Get-Process Discord -ErrorAction SilentlyContinue)
    $ids=@($apps.Id)
    foreach($u in (Get-NetUDPEndpoint -ErrorAction SilentlyContinue)){
        if($u.OwningProcess -in $ids){$label='DISCORD'}elseif($u.OwningProcess -eq $relay.Id){$label='RELAY'}else{continue}
        $key="$label UDP $($u.OwningProcess) $($u.LocalAddress) $($u.LocalPort)"
        if(!$seen[$key]){$seen[$key]=$true;Record-ProcessLab $key}
    }
    foreach($t in (Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue)){
        if($t.OwningProcess -in $ids -and $t.RemotePort -eq 443){
            $key="DISCORD TCP $($t.OwningProcess) $($t.LocalAddress):$($t.LocalPort) -> $($t.RemoteAddress):443"
            if(!$seen[$key]){$seen[$key]=$true;Record-ProcessLab $key}
        }
    }
}
$seen=@{}
try{
    Record-ProcessLab 'BEGIN WFP'
    $nic=Get-NetAdapter|Where-Object MacAddress -eq '52-54-00-77-00-10'
    if(!$nic -or !(Get-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress 10.0.2.15 -ErrorAction SilentlyContinue)){throw 'Guest network mismatch'}
    if(Get-Service ProtonVPNCallout -ErrorAction SilentlyContinue){throw 'Use a fresh lab layer without an existing callout service'}
    if(Test-Path C:\Lab\stop.wfp){throw 'Use a fresh layer'}
    if(!(Confirm-SecureBootUEFI)){throw 'Secure Boot required'}
    Record-ProcessLab 'SecureBoot=True'
    $folder="$env:LOCALAPPDATA\Discord"
    if(Test-Path $folder){throw 'Expected fresh lab disk'}
    $target=[Net.Dns]::GetHostAddresses('discord.com')|Where-Object AddressFamily -eq InterNetwork|Select-Object -First 1
    if(!$target){throw 'Discord DNS failed'}
    Record-ProcessLab "DHCP DNS target=$target"
    Copy-Item "$PSScriptRoot\bin\*" C:\Lab\bin -Force
    Copy-Item "$PSScriptRoot\roots.pem" C:\Lab -Force
    Copy-Item "$PSScriptRoot\*.exe","$PSScriptRoot\*.json" C:\Lab -Force
    Copy-Item .\processprobe.exe .\selected.exe -Force
    Copy-Item .\processprobe.exe .\direct.exe -Force
    $inf="$PSScriptRoot\ProtonVPN.CalloutDriver.inf"
    & pnputil.exe /add-driver $inf /install > C:\Lab\install.txt
    Record-ProcessLab "pnputil exit=$LASTEXITCODE"
    if(!(Test-Path HKLM:\SYSTEM\CurrentControlSet\Services\ProtonVPNCallout)){
        Start-Process rundll32.exe -ArgumentList "setupapi.dll,InstallHinfSection DefaultInstall 132 $inf" -Wait -WindowStyle Hidden
    }
    & sc.exe start ProtonVPNCallout | Out-Null
    if($LASTEXITCODE -notin 0,1056){throw "driver start error $LASTEXITCODE"}
    $loaded=$true
    Record-ProcessLab 'ProtonVPNCallout started'
    $relay=Start-ProcessCore relay
    $core=Start-ProcessCore tun
    for($i=0;$i -lt 40;$i++){
        if($core.HasExited -or $relay.HasExited){throw 'xray exited'}
        $ip=Get-NetIPAddress -AddressFamily IPv4 -IPAddress 172.31.254.1 -ErrorAction SilentlyContinue
        if($ip -and $ip.InterfaceAlias -eq 'ZakopW-Lab'){break}
        Start-Sleep 1
    }
    if(!$ip -or $ip.InterfaceAlias -ne 'ZakopW-Lab'){throw 'Missing TUN'}
    $idx=$ip.InterfaceIndex
    foreach($ifIndex in $idx,$nic.ifIndex){
        Set-NetIPInterface -InterfaceIndex $ifIndex -AddressFamily IPv4 -Forwarding Disabled -WeakHostSend Disabled -WeakHostReceive Disabled -PolicyStore ActiveStore
        $iface=Get-NetIPInterface -InterfaceIndex $ifIndex -AddressFamily IPv4
        Record-ProcessLab "INTERFACE $ifIndex forwarding=$($iface.Forwarding) weak=$($iface.WeakHostSend) ignoreDefault=$($iface.IgnoreDefaultRoutes)"
    }
    $firewall=New-NetFirewallRule -DisplayName 'ZakopW guest TUN only' -Program 'C:\Lab\bin\xray.exe' -Direction Inbound -Action Allow -InterfaceAlias 'ZakopW-Lab' -PolicyStore ActiveStore
    $base=Get-NetRoute -InterfaceIndex $nic.ifIndex -DestinationPrefix '0.0.0.0/0'
    if($base.NextHop -ne '10.0.2.2' -or ($base.RouteMetric+$base.InterfaceMetric) -gt 1000){throw 'Unexpected primary route'}
    Record-ProcessLab "PRIMARY if=$($nic.ifIndex) gateway=$($base.NextHop) metric=$($base.RouteMetric) tun=$idx"
    Test-PathPair selected
    Start-Selector C:\Lab\selected.exe
    $route=New-NetRoute -DestinationPrefix '0.0.0.0/0' -InterfaceIndex $idx -NextHop '172.31.254.2' -RouteMetric 9000 -PolicyStore ActiveStore -ValidLifetime ([TimeSpan]::FromMinutes(3)) -PreferredLifetime ([TimeSpan]::FromMinutes(3))
    if((Find-NetRoute -RemoteIPAddress $target.IPAddressToString |Where-Object NextHop).NextHop -ne '10.0.2.2'){throw 'Physical route lost'}
    Record-ProcessLab 'SECONDARY TUN metric=9000 primary=Ethernet'
    $bound=Find-NetRoute -LocalIPAddress '172.31.254.1' -RemoteIPAddress $target.IPAddressToString |Where-Object NextHop
    Record-ProcessLab "Bound if=$($bound.InterfaceIndex) via=$($bound.NextHop)"
    if($bound.InterfaceIndex -ne $idx){throw 'Source routing is not isolated'}
    Test-PathPair selected -Captured
    Test-PathPair direct
    Read-CoreLog
    Stop-Selector
    Test-PathPair selected
    Start-Selector C:\Lab\selected.exe
    Test-PathPair selected -Captured
    Read-CoreLog
    Stop-Selector
    $extra="$env:LOCALAPPDATA\processprobe.exe"
    Copy-Item .\processprobe.exe $extra
    Start-Selector $extra
    Test-PathPair extra -Captured
    Read-CoreLog
    Stop-Selector
    Record-ProcessLab 'Installing Discord'
    if((Get-FileHash .\DiscordSetup.exe).Hash -ne 'C3CC0F95105EFD8698425D7D92CED95D7AE0A1D9A55CE443D36FB9D776E1AFE0'){throw 'Discord setup mismatch'}
    $setup=Start-Process C:\Lab\DiscordSetup.exe -ArgumentList '-s' -PassThru
    if(!$setup.WaitForExit(60000)){throw 'Setup timeout'}
    Record-ProcessLab "Discord setup $($setup.ExitCode)"
    if(!(Get-Process Discord -ErrorAction SilentlyContinue)){Start-Process "$folder\Update.exe" -ArgumentList '--processStart Discord.exe'}
    $previous=''
    for($i=0;$i -lt 100;$i++){
        $exe=Get-ChildItem "$folder\app-*\Discord.exe" -ErrorAction SilentlyContinue|Sort-Object { [version]($_.Directory.Name.Substring(4)) } -Descending|Select-Object -First 1
        $mods=@(Get-ChildItem "$($exe.DirectoryName)\modules" -Directory -ErrorAction SilentlyContinue)
        $state="$($exe.Directory.Name) modules=$($mods.Count)"
        if($previous -ne $state){Record-ProcessLab $state;$previous=$state}
        if($mods.Count -ge 12 -and $mods.Name -like 'discord_voice*' -and $mods.Name -like 'discord_desktop_core*'){break}
        Start-Sleep 2
    }
    if(!$exe -or !($mods.Name -like 'discord_voice*')){throw 'Discord voice module unavailable'}
    Start-Sleep 4
    Get-Process Discord -ErrorAction SilentlyContinue |Where-Object {$_.Path -like "$folder\app-*\Discord.exe"}|Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep 2
    Set-NetRoute -InputObject $route -ValidLifetime ([TimeSpan]::FromMinutes(3)) -PreferredLifetime ([TimeSpan]::FromMinutes(3))
    Start-Selector $exe.FullName
    Start-Process -FilePath $exe.FullName -WorkingDirectory $exe.DirectoryName
    Record-ProcessLab 'DISCORD STARTED'
    $last=Get-Date
    $tick=0
    while(!(Test-Path C:\Lab\stop.wfp)){
        if($core.HasExited -or $relay.HasExited -or $selector.HasExited){throw 'worker stopped'}
        if(((Get-Date)-$last).TotalSeconds -ge 35){
            if(!(Get-NetRoute -InterfaceIndex $nic.ifIndex -NextHop '10.0.2.2' -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue)){throw 'Ethernet down'}
            Set-NetRoute -InputObject $route -ValidLifetime ([TimeSpan]::FromMinutes(3)) -PreferredLifetime ([TimeSpan]::FromMinutes(3))
            Test-PathPair direct
            $last=Get-Date
        }
        Read-CoreLog
        Report-Sockets
        if($tick%10 -eq 0){
            $apps=@(Get-Process Discord -ErrorAction SilentlyContinue)
            $miss=@($apps|Where-Object {$_.Path -ne $exe.FullName})
            Record-ProcessLab "Discord=$($apps.Count) otherPath=$($miss.Count) filters=True"
            if($miss.Count){throw 'Discord executable changed'}
        }
        $tick++
        Start-Sleep 2
    }
}catch{Record-ProcessLab "FAILED line=$($_.InvocationInfo.ScriptLineNumber) $_";throw}
finally{
    if($route){Remove-NetRoute -InputObject $route -Confirm:$false -ErrorAction Continue}
    Stop-Selector
    foreach($p in $core,$relay){if($p -and !$p.HasExited){$p.Kill();$p.WaitForExit()}}
    if($firewall){Remove-NetFirewallRule -InputObject $firewall -ErrorAction Continue}
    if($loaded){& sc.exe stop ProtonVPNCallout | Out-Null}
    Record-ProcessLab 'END WFP'
    $com.Dispose()
}
