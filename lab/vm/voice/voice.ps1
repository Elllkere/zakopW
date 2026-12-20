# Windows guest only. COM1 contains operational status and endpoint metadata.
$ErrorActionPreference='Stop'
if ($env:COMPUTERNAME -ne 'ZAKOPW-LAB' -or !(Test-Path C:\Lab\guest.marker)){throw 'Guest only'}
Set-Location C:\Lab
$com=New-Object System.IO.Ports.SerialPort 'COM1',115200
$com.Open()
function Record-Voice([string]$s){$com.WriteLine("$(Get-Date -Format HH:mm:ss) $s");Write-Host $s}
function Start-VoiceProcess($file,$arguments,$label){
    Start-Process -FilePath $file -ArgumentList $arguments -WorkingDirectory C:\Lab -RedirectStandardOutput "C:\Lab\$label.out" -RedirectStandardError "C:\Lab\$label.err" -WindowStyle Hidden -PassThru
}
function Report-VoiceLog($label){
    Get-Content ".\$label.err",".\$label.out" -Tail 4 -ErrorAction SilentlyContinue | ForEach-Object {Record-Voice "$label $_"}
}
try{
    Record-Voice 'BEGIN'
    $nic=[Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | Where-Object {$_.GetPhysicalAddress().ToString() -eq '525400770010'}
    if(!$nic -or '10.0.2.15' -notin @($nic.GetIPProperties().UnicastAddresses.Address.IPAddressToString)){throw 'Unexpected guest NIC or DHCP lease'}
    Record-Voice "NIC $($nic.Name) 10.0.2.15"
    $existing=Get-ChildItem "$env:LOCALAPPDATA\Discord\app-*\Discord.exe" -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    $installer=$null
    if(!$existing){
    Copy-Item "$PSScriptRoot\DiscordSetup.exe" C:\Lab\DiscordSetup.exe -Force
    if((Get-FileHash .\DiscordSetup.exe).Hash -ne (Get-Content "$PSScriptRoot\sha.txt" -First 1)){throw 'Discord hash mismatch'}
    Record-Voice 'Verified DiscordSetup copy, starting silent install'
    $installer=Start-Process -FilePath C:\Lab\DiscordSetup.exe -ArgumentList '-s' -WindowStyle Hidden -PassThru
    }else{Record-Voice "Installed Discord $($existing.VersionInfo.ProductVersion)"}
    Copy-Item "$PSScriptRoot\bin\*" C:\Lab\bin -Force
    Copy-Item "$PSScriptRoot\roots.pem" C:\Lab -Force
    Copy-Item "$PSScriptRoot\*.json","$PSScriptRoot\zakopw.exe" C:\Lab -Force
    $relay=Start-VoiceProcess '.\bin\xray.exe' 'run -c relay.json' 'relay'
    $core=Start-VoiceProcess '.\bin\xray.exe' 'run -c voice.json' 'tun'
    for($i=0;$i -lt 120;$i++){
        if($core.HasExited -or $relay.HasExited){Report-VoiceLog relay; Report-VoiceLog tun;throw 'xray exit'}
        if([Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces().Name -contains 'ZakopW-Lab'){break}
        Start-Sleep 2
    }
    Start-Sleep 6
    $ctrl=Start-VoiceProcess '.\zakopw.exe' 'lab-routes discord-vm.json' 'routes'
    Start-Sleep 5
    if($ctrl.HasExited){Report-VoiceLog routes;throw 'route controller exited'}
    Report-VoiceLog routes
    $idx=$nic.GetIPProperties().GetIPv4Properties().Index
    Set-DnsClientServerAddress -InterfaceIndex $idx -ServerAddresses '127.0.0.1'
    Clear-DnsClientCache
    Record-Voice 'Guest DNS active'
    foreach($name in 'discord.com','www.microsoft.com','www.cloudflare.com'){
        try{
            $ip=[Net.Dns]::GetHostAddresses($name) | Where-Object AddressFamily -eq InterNetwork | Select-Object -First 1
            if(!$ip){throw 'no IPv4'}
            $client=[Net.Sockets.TcpClient]::new()
            $client.Connect($ip,443)
            Record-Voice "CONTROL $name $($client.Client.LocalEndPoint) -> $($client.Client.RemoteEndPoint)"
            $client.Dispose()
        }catch{Record-Voice "CONTROL failed $name $_"}
    }
    Get-NetRoute -InterfaceIndex $idx | Where-Object DestinationPrefix -eq '0.0.0.0/0' | ForEach-Object {Record-Voice "default via $($_.NextHop) if=$idx"}
    $seen=@{}
    $voiceHosts=@{}
    $lastState=''
    $launched=$false
    $tick=0
    $oldBuild=''
    while($true){
        $apps=@(Get-Process -Name Discord -ErrorAction SilentlyContinue)
        $binary=Get-ChildItem "$env:LOCALAPPDATA\Discord\app-*\Discord.exe" -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
        $builds=@(Get-ChildItem "$env:LOCALAPPDATA\Discord\app-*" -Directory -ErrorAction SilentlyContinue | ForEach-Object {
            $modules=@(Get-ChildItem "$($_.FullName)\modules" -Directory -ErrorAction SilentlyContinue)
            "$($_.Name) modules=$($modules.Count) core=$([bool]($modules.Name -like 'discord_desktop_core*')) voice=$([bool]($modules.Name -like 'discord_voice*'))"
        }) -join '; '
        if($builds -ne $oldBuild){Record-Voice "BUILDS $builds";$oldBuild=$builds}
        if((!$installer -or $installer.HasExited) -and !$launched){
            if($installer){Record-Voice "Setup status $($installer.ExitCode) binary $($binary.FullName)"}
            if($binary -and !$apps){
                $updater="$env:LOCALAPPDATA\Discord\Update.exe"
                if(Test-Path $updater){Start-Process -FilePath $updater -ArgumentList '--processStart Discord.exe'}
                else{Start-Process -FilePath $binary.FullName -WorkingDirectory $binary.DirectoryName}
                Record-Voice 'Discord launched'
            }
            if(!$binary){Get-Content "$env:LOCALAPPDATA\SquirrelTemp\SquirrelSetup.log" -Tail 5 -ErrorAction SilentlyContinue | ForEach-Object {Record-Voice "$_"}}
            $launched=$true
        }
        $state="Discord processes=$($apps.Count) window=$(@($apps|Where-Object MainWindowHandle -ne 0).Count) TUN=$(!$core.HasExited) routes=$(!$ctrl.HasExited) relay=$(!$relay.HasExited)"
        if($state -ne $lastState -or $tick%20 -eq 0){
            Record-Voice $state
            $lastState=$state
            if($ctrl.HasExited){Report-VoiceLog routes}
        }
        if($apps){
            Get-NetUDPEndpoint -ErrorAction SilentlyContinue | Where-Object {$_.OwningProcess -in $apps.Id} | ForEach-Object {
                $k="$($_.OwningProcess) $($_.LocalAddress) $($_.LocalPort)"
                if(!$seen[$k]){Record-Voice "DISCORD UDP $k";$seen[$k]=$true}
            }
            Get-DnsClientCache -ErrorAction SilentlyContinue | Where-Object {$_.Entry -match '^[a-zA-Z0-9.-]+\.discord\.media$'} | ForEach-Object {
                $name=$_.Entry
                if(!$voiceHosts[$name]){
                    $voiceHosts[$name]=$true
                    $answers=Resolve-DnsName $name -Type A -Server 10.0.2.3 -DnsOnly -ErrorAction SilentlyContinue
                    foreach($a in $answers){
                        if($a.IPAddress){Record-Voice "VOICE DNS $($a.IPAddress)"}
                    }
                }
            }
        }
        foreach($file in 'tun.err','tun.out','relay.err','relay.out'){
            Get-Content $file -Tail 30 -ErrorAction SilentlyContinue | ForEach-Object {
                if($_ -match 'accepted (tcp|udp):\S+:(\d+) \[capture (?:->|>>|==>) upstream\]' -and !$seen[$_]){
                    $seen[$_]=$true
                    Record-Voice "XRAY $($Matches[1]) port=$($Matches[2]) upstream"
                }
            }
        }
        if($tick%3 -eq 0){
            Get-NetUDPEndpoint -ErrorAction SilentlyContinue | Where-Object {$_.OwningProcess -eq $relay.Id} | ForEach-Object {
                $k="RELAY UDP $($_.LocalAddress) $($_.LocalPort)"
                if(!$seen[$k]){Record-Voice $k;$seen[$k]=$true}
            }
        }
        $tick++
        Start-Sleep 4
    }
}catch{Record-Voice "FAILED $_ line $($_.InvocationInfo.ScriptLineNumber)";throw}finally{$com.Dispose()}
