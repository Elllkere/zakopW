# Disposable guest only. Windows starts the actual Portable EXE via Run.
param([switch]$Resume)
$ErrorActionPreference='Stop'
if($env:COMPUTERNAME -ne 'ZAKOPW-LAB' -or !(Test-Path C:\Lab\guest.marker) -or !(Confirm-SecureBootUEFI)){throw 'guest only'}
$run='HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$once='HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce'
function Get-PortableAddress6 {
    $ips=@(Resolve-DnsName stun.cloudflare.com -Type AAAA -DnsOnly -NoHostsFile -Server '127.0.0.1' -ErrorAction SilentlyContinue|Where-Object {$_.IPAddress -like '2001:2:*'})
    if($ips.Count -ne 1){throw 'no FakeIP6'}
    return $ips[0].IPAddress
}
function Start-PortableBoot {
    Copy-Item "$PSScriptRoot\PortableBoot.ps1","$PSScriptRoot\Portable.ps1","$PSScriptRoot\RealityFaults.ps1" C:\Lab
    Invoke-PortableStep prepareBoot
    $peer=Get-FaultProbe control 'stun|stun.cloudflare.com:3478'
    $via=Get-FaultProbe selected 1.1.1.1
    if(!$peer.Exit -or $peer.Exit -ne $via.Exit -or $via.Exit -eq $baseline.Exit -or $peer.IP -notmatch '^192\.0\.2\.\d+:3478$'){throw 'initial STUN'}
    $state=@{boot=(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.Ticks;folder=$folder
        peer=$peer.IP;six=Get-PortableAddress6;baseline=$baseline;udp=$udpBefore;h3=$h3;network=$network}
    Invoke-PortableStep exit
    Assert-PortableDriver $false
    foreach($file in 'fakeip4.bin','fakeip6.bin'){
        if((Get-Item "$clientDir\client-runtime\$file").Length -lt 32){throw 'missing protected snapshot'}
    }
    $state|ConvertTo-Json -Depth 4|Set-Content C:\Lab\portable-boot.json -Encoding UTF8
    New-Item -ItemType File -Path C:\Lab\service.test |Out-Null
    if(!(Test-Path $run)){New-Item $run |Out-Null}
    New-ItemProperty $run -Name zakopW -PropertyType String -Value ('"'+$folder+'\zakopW-Desktop.exe" --tray') |Out-Null
    if(!(Test-Path $once)){New-Item $once|Out-Null}
    New-ItemProperty $once -Name ZakopLabCheck -PropertyType String -Value 'powershell.exe -NoProfile -WindowStyle Hidden -File C:\Lab\PortableBoot.ps1 -Resume' |Out-Null
    Record-Reality 'PORTABLE reboot requested'
    & "$env:SystemRoot\System32\shutdown.exe" /r /t 5 /f
    if($LASTEXITCODE){throw 'reboot'}
    $script:rebootPending=$true
}
if(!$Resume){return}
Set-Location C:\Lab
$port=New-Object System.IO.Ports.SerialPort 'COM1',115200
$port.Open()
function Record-Reality([string]$line){$port.WriteLine("$(Get-Date -Format HH:mm:ss) $line")}
try {
    $state=Get-Content C:\Lab\portable-boot.json -Raw -Encoding UTF8|ConvertFrom-Json
    if((Get-CimInstance Win32_OperatingSystem).LastBootUpTime.Ticks -le $state.boot){throw 'no reboot'}
    Record-Reality 'BOOT newWindowsSession=True'
    $nic=Get-NetAdapter|Where-Object MacAddress -eq '52-54-00-77-00-10'
    if(@($nic).Count -ne 1){throw 'wrong guest'}
    $portable=$true
    $folder=$state.folder
    $clientDir="$env:ProgramFiles\zakopW Network"
    $baseline=$state.baseline
    $udpBefore=$state.udp
    $h3=$state.h3
    $network=$state.network
    . C:\Lab\RealityFaults.ps1
    . C:\Lab\Portable.ps1
    if(!(Get-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress 10.0.2.15 -ErrorAction SilentlyContinue)){
        New-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress 10.0.2.15 -PrefixLength 24 -DefaultGateway 10.0.2.2 -PolicyStore ActiveStore |Out-Null
    }
    for($i=0;$i -lt 100;$i++){
        $app=@(Get-Process zakopW-Desktop -ErrorAction SilentlyContinue |Where-Object Path -eq "$folder\zakopW-Desktop.exe")
        if($app.Count -eq 1 -and (Get-Process xray -ErrorAction SilentlyContinue) -and (Get-DnsClientNrptRule)){break}
        Start-Sleep 1
    }
    if($app.Count -ne 1 -or (Get-CimInstance Win32_Process -Filter "ProcessId=$($app[0].Id)").CommandLine -notmatch '\s--tray$'){throw 'unexpected startup'}
    Start-Sleep 3
    $null=Get-FaultCore
    Assert-PortableDriver $true
    Record-Reality 'LOGIN reboot tray=True xray=True'
    # No DNS, SNI or hostname on the first UDP request to the old literal.
    $prior=Get-FaultProbe control "stun|$($state.peer)"
    $via=Get-FaultProbe selected 1.1.1.1
    $restored=$prior.Local -eq '172.31.254.1' -and !!$prior.Exit -and $prior.Exit -eq $via.Exit -and $prior.IP -eq $state.peer -and $via.Exit -ne $baseline.Exit
    $same4=(Get-FaultProbe control 'stun|stun.cloudflare.com:3478').IP -eq $state.peer
    $same6=(Get-PortableAddress6) -eq $state.six
    Record-Reality "FAKEIP reboot oldUDP=$restored same4=$same4 same6=$same6"
    Test-FaultControl reboot
    Test-FaultProxy reboot
    $env:ZAKOPW_WINDOW_PID=$app[0].Id
    & "$folder\portable-test.exe" '-test.run=^TestCloseInstalledWindow$' |Out-Null
    if($LASTEXITCODE -or !$app[0].WaitForExit(20000)){throw 'window close'}
    Remove-ItemProperty $run -Name zakopW
    Assert-PortableDriver $false
    Assert-FaultClean reboot (Get-Process zakopw).Id
    Invoke-PortableStep remove
    if((Get-Service ZakopWNetwork -ErrorAction SilentlyContinue) -or (Test-Path $clientDir)){throw 'service residue'}
    if(!$restored -or !$same4 -or !$same6){throw 'FakeIP recovery'}
    Record-Reality 'PASS PORTABLE REBOOT'
    Record-Reality 'PASS REALITY'
}catch{
    Record-Reality "FAILED reboot source=$([IO.Path]::GetFileName($_.InvocationInfo.ScriptName)) line=$($_.InvocationInfo.ScriptLineNumber)"
}finally{
    Record-Reality 'END REALITY'
    $port.Dispose()
}
