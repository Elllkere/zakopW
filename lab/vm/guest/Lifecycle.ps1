# Single-NIC disposable guest. All activation and cleanup belongs to zakopw.exe.
if($env:COMPUTERNAME -ne 'ZAKOPW-LAB' -or !(Test-Path C:\Lab\guest.marker) -or $nic.MacAddress -ne '52-54-00-77-00-10'){throw 'Guest only'}
function Start-LifecycleClient {
    $psi=New-Object Diagnostics.ProcessStartInfo
    $psi.FileName='C:\Lab\zakopw.exe'
    $psi.WorkingDirectory='C:\Lab'
    $psi.Arguments='lab-client hybrid-vm.json'
    if($withProfiles){$psi.Arguments+=' profiles.db'}
    $psi.UseShellExecute=$false
    $psi.RedirectStandardInput=$true
    $psi.RedirectStandardError=$true
    $psi.RedirectStandardOutput=$true
    $script:ctl=[Diagnostics.Process]::Start($psi)
    $script:logTask=$ctl.StandardError.ReadToEndAsync()
    Invoke-LifeCommand ready 'OK ready disconnected 0'
}
function Invoke-LifeCommand($command,$expected) {
    if($command -ne 'ready'){$ctl.StandardInput.WriteLine($command);$ctl.StandardInput.Flush()}
    for($i=0;$i -lt 12;$i++){
        $line=$ctl.StandardOutput.ReadLineAsync()
        if(!$line.Wait(45000)){throw "Timeout $command"}
        if($null -eq $line.Result){throw "Lost client $command"}
        Record-Hybrid "CLIENT $($ctl.Id) $($line.Result)"
        if($line.Result.StartsWith($expected)){return}
        if($line.Result -match '^(OK|ERROR) '){throw "Unexpected $command reply"}
    }
    throw "No response $command"
}
function Get-LifeLog {
    if(!$logTask.Wait(32000)){throw 'Child log still open'}
    foreach($line in $logTask.Result.Split([char]10)){if($line.Trim()){Record-Hybrid "core.log client $($line.Trim())"}}
}
function Assert-LifeClean($label){
    if((Get-DnsClientNrptRule) -or (Test-Path C:\Lab\zakopw-nrpt.json) -or (Get-Process sing-box,wfp-route -ErrorAction SilentlyContinue) -or (Get-Process zakopw -ErrorAction SilentlyContinue |Where-Object Id -ne $ctl.Id)){throw "Residual processes or DNS $label"}
    if((Get-NetIPAddress -IPAddress 172.31.254.1 -ErrorAction SilentlyContinue) -or (Get-NetRoute |Where-Object NextHop -in '172.31.254.2','fd73:616b:6f70::2')){throw "Residual TUN $label"}
    $real=@([Net.Dns]::GetHostAddresses('voice.example.test.')|ForEach-Object {$_.IPAddressToString}|Sort-Object)
    if(($real -join ',') -ne '10.77.0.21,fd77::21'){throw "DNS not restored $label"}
    Record-Hybrid "CLEAN $label"
    Test-Paths $label selected $other
}
function Test-LifeActive($label) {
    $idx=(Get-NetIPAddress -IPAddress 172.31.254.1).InterfaceIndex
    Assert-Paths 6
    $fake=@([Net.Dns]::GetHostAddresses('voice.example.test.')|ForEach-Object {$_.IPAddressToString}|Sort-Object)
    if($fake.Count -ne 2 -or $fake[0] -notlike '192.0.2.*' -or $fake[1] -notlike '2001:2:*' -or @(Get-DnsClientNrptRule).Count -ne 1 -or !(Test-Path C:\Lab\zakopw-nrpt.json)){throw 'Missing DNS policy'}
    $core=Get-Process sing-box
    $guard=Get-Process zakopw|Where-Object Id -ne $ctl.Id
    $helper=Get-Process wfp-route
    Record-Hybrid "ACTIVE $label $($ctl.Id)/$($core.Id)/$($helper.Id)/$($guard.Id) $($fake -join ',')"
    Test-Paths $label direct ($other+$match+$fake)
    Test-Paths $label selected $other
}
function Test-Lifecycle {
    $withProfiles=Test-Path "$PSScriptRoot\profiles.txt"
    Wait-PreferredIP $nic @('10.77.0.10','fd77::10')
    foreach($af in 'IPv4','IPv6'){
        Set-NetIPInterface -InterfaceIndex $nic.ifIndex -AddressFamily $af -Forwarding Disabled -WeakHostSend Disabled -WeakHostReceive Disabled -PolicyStore ActiveStore
    }
    Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses '10.77.0.53'
    $script:fw=New-NetFirewallRule -DisplayName 'ZakopW lifecycle guest' -Program 'C:\Lab\bin\sing-box.exe' -Direction Inbound -Action Allow -LocalAddress '172.31.254.1','fd73:616b:6f70::1' -PolicyStore ActiveStore
    try {
        if($withProfiles){
            $rules=Get-Content hybrid-vm.json -Raw|ConvertFrom-Json
            $rules.PSObject.Properties.Remove('server')
            $rules|ConvertTo-Json|Set-Content hybrid-vm.json -Encoding ascii
            $hash=(Get-FileHash hybrid-vm.json).Hash
            $links="socks5://10.77.0.2:1080#Alpha"+[char]10+"socks5://203.0.113.2:1080#Beta"
            [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes($links))| .\zakopw.exe profiles profiles.db import sample
            if($LASTEXITCODE){throw 'Import failed'}
            $items= .\zakopw.exe profiles profiles.db list | ConvertFrom-Json
            if($items.Count -ne 2 -or !$items[0].Selected){throw 'Initial selection failed'}
            $id=$items[1].ID
            Record-Hybrid 'PROFILE first Alpha'
        }
        Start-LifecycleClient
        Assert-LifeClean before
        Invoke-LifeCommand connect 'OK connect connected 1'
        Test-LifeActive first
        $old=Get-Process sing-box
        if($withProfiles){
            & .\zakopw.exe profiles profiles.db select none
            if($LASTEXITCODE){throw 'Deselect failed'}
        }else{Set-Content hybrid-vm.json '{}' -Encoding ascii}
        Invoke-LifeCommand reload 'ERROR reload connected 1'
        if($old.HasExited){throw 'Invalid reload ended session'}
        if($withProfiles){
            & .\zakopw.exe profiles profiles.db select $id
            if($LASTEXITCODE){throw 'Selection failed'}
            "socks5://203.0.113.2:1080#Renamed"| .\zakopw.exe profiles profiles.db import sample
            if($LASTEXITCODE){throw 'Replace failed'}
            $new= .\zakopw.exe profiles profiles.db list|ConvertFrom-Json
            if($new.Count -ne 1 -or $new[0].ID -ne $id -or !$new[0].Selected){throw 'Lost selection'}
            Record-Hybrid 'PROFILE replace Beta'
        }else{Copy-Item "$PSScriptRoot\hybrid-vm.json" . -Force}
        Invoke-LifeCommand reload 'OK reload connected 2'
        if(!$old.HasExited){throw 'Old core still running'}
        Test-LifeActive reload
        Invoke-LifeCommand disconnect 'OK disconnect disconnected 2'
        Assert-LifeClean stopped
        Invoke-LifeCommand connect 'OK connect connected 3'
        Test-LifeActive crash
        # Simultaneous loss of the owner and guards. Only target this VM test tree.
        & taskkill.exe /PID $ctl.Id /T /F |Out-Null
        if(!$ctl.WaitForExit(6000)){throw 'Client still running'}
        Get-LifeLog
        if(!(Test-Path C:\Lab\zakopw-nrpt.json) -or @(Get-DnsClientNrptRule).Count -ne 1){throw 'Crash did not leave a DNS rule to recover'}
        Record-Hybrid 'CRASH stale rule confirmed'
        Start-LifecycleClient
        Assert-LifeClean recovered
        Invoke-LifeCommand connect 'OK connect connected 1'
        Test-LifeActive restart
        Invoke-LifeCommand quit 'OK quit disconnected 1'
        if(!$ctl.WaitForExit(5000) -or $ctl.ExitCode){throw 'Unclean exit'}
        Get-LifeLog
        $script:logTask=$null
        Assert-LifeClean after
        if($withProfiles){
            if((Get-FileHash hybrid-vm.json).Hash -ne $hash){throw 'Rules changed'}
            Record-Hybrid 'PROFILE preserved rules'
        }
        Record-Hybrid 'PASS LIFECYCLE'
    }catch{
        $failure=$_
        Record-Hybrid "ERROR $failure $($failure.ScriptStackTrace)"
        if($ctl -and !$ctl.HasExited){$ctl.StandardInput.Close();$ctl.WaitForExit(40000)|Out-Null}
        if($logTask -and $logTask.IsCompleted){Get-LifeLog}
        throw
    }
}
