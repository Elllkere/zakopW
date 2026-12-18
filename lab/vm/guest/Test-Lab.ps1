# Guest only. Interactive functional check against the isolated Ethernet peer.
$ErrorActionPreference='Stop'
if ($env:COMPUTERNAME -ne 'ZAKOPW-LAB' -or !(Test-Path C:\Lab\guest.marker)) { throw 'Wrong machine' }
Set-Location C:\Lab
$adapter='ZakopW-Lab'
$targets='10.77.0.20','10.77.0.21','fd77::20','fd77::21'
$logDir="C:\Lab\run-$(Get-Date -Format yyyyMMdd-HHmmss)"
New-Item -ItemType Directory -Path $logDir | Out-Null
Start-Transcript -Path "$logDir\test.log"
function Test-LabEndpoint([string]$ip) {
    $endpoint = if ($ip.Contains(':')) { "[$ip]:39091" } else { "${ip}:39091" }
    & .\bin\probe.exe test $endpoint
    if($LASTEXITCODE){throw "Probe failed for $endpoint"}
}
function Test-LabRoutes([bool]$active){
    foreach($ip in $targets){
        $route=Find-NetRoute -RemoteIPAddress $ip | Where-Object DestinationPrefix | Select-Object -First 1
        if(!$route){throw "No route for $ip"}
        Write-Host "$ip via $($route.InterfaceAlias) $($route.DestinationPrefix)"
        $expected=$active -and $ip.EndsWith('20')
        if(($route.InterfaceAlias -eq $adapter) -ne $expected){throw "Unexpected route for $ip"}
    }
}
function Save-LabState([string]$phase) {
    & .\lab\snapshot.ps1 -Name $phase -Targets $targets
    Get-ChildItem "$phase-*.csv" | ForEach-Object {Copy-Item $_.FullName $logDir}
}
try {
    if(Get-NetAdapter -Name $adapter -ErrorAction SilentlyContinue){throw 'TUN already present'}
    $nic=Get-NetAdapter | Where-Object MacAddress -eq '52-54-00-77-00-10'
    if(@($nic).Count -ne 1 -or $nic.Status -ne 'Up'){throw 'Missing private guest link'}
    # The lab peer owns both gateway addresses and cannot forward to any external network.
    foreach($item in @(
        @{IPAddress='10.77.0.10'; PrefixLength=24; DefaultGateway='10.77.0.2'},
        @{IPAddress='fd77::10'; PrefixLength=64; DefaultGateway='fd77::2'}
    )){
        if(!(Get-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress $item.IPAddress -ErrorAction SilentlyContinue)){
            New-NetIPAddress -InterfaceIndex $nic.ifIndex -PolicyStore ActiveStore @item | Out-Null
        }
    }
    Start-Sleep -Seconds 4
    Write-Host 'Direct baseline'
    Save-LabState before
    Test-LabRoutes $false
    foreach($ip in $targets){ Test-LabEndpoint $ip }
    & .\bin\zakopw.exe render .\examples\vm.json | Set-Content -Encoding ASCII .\bin\vm.json
    if($LASTEXITCODE){throw 'render failed'}
    & .\bin\sing-box.exe check -c .\bin\vm.json
    if($LASTEXITCODE){throw 'check failed'}
    $answer=Read-Host 'Start Selective TUN and add temporary routes in the guest? [y/N]'
    if($answer -ne 'y'){return}
    Write-Host 'Stop the route controller FIRST with Ctrl+C, then sing-box with Ctrl+C.'
    $core=Start-Process -FilePath C:\Lab\bin\sing-box.exe -ArgumentList 'run','-c','C:\Lab\bin\vm.json' -WorkingDirectory C:\Lab -PassThru
    for($i=0;$i -lt 60;$i++){
        if($core.HasExited){throw 'sing-box stopped'}
        if(Get-NetIPAddress -IPAddress 'fd73:616b:6f70::1' -ErrorAction SilentlyContinue){break}
        Start-Sleep -Seconds 1
    }
    if(!(Get-NetAdapter -Name $adapter -ErrorAction SilentlyContinue)){throw 'TUN not ready'}
    $ctrl=Start-Process -FilePath C:\Lab\bin\zakopw.exe -ArgumentList 'lab-routes','C:\Lab\examples\vm.json' -WorkingDirectory C:\Lab -PassThru
    for($i=0;$i -lt 30;$i++){
        Start-Sleep -Seconds 1
        if($ctrl.HasExited){throw 'Route controller stopped'}
        if(Get-NetRoute -DestinationPrefix 'fd77::20/128' -InterfaceAlias $adapter -ErrorAction SilentlyContinue){break}
    }
    Save-LabState active
    Test-LabRoutes $true
    foreach($ip in $targets){ Test-LabEndpoint $ip }
    foreach($name in 'plain.example.test','control.example.test','voice.example.test'){
        $ip=& .\bin\probe.exe dns4 $name
        if($LASTEXITCODE -or !$ip){throw "DNS failed: $name"}
        Write-Host "$name -> $ip"
        Test-LabEndpoint $ip
    }
    Write-Host 'Compare the traffic.log on the host. A successful echo alone does not prove routing.'
} finally {
    if($ctrl -and !$ctrl.HasExited){
        Read-Host 'Press Ctrl+C in the zakopw window, then Enter here'
        if(!$ctrl.WaitForExit(30000)){Write-Warning 'Controller still running'}
    }
    if($core -and !$core.HasExited){
        Read-Host 'Press Ctrl+C in the sing-box window, then Enter here'
        if(!$core.WaitForExit(30000)){Write-Warning 'Core still running'}
    }
    Stop-Transcript
}
Save-LabState after
Test-LabRoutes $false
Write-Host "Snapshots: $logDir"
