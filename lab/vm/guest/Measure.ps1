# Guest-only. The serial port exposes the observations, not a command channel.
$ErrorActionPreference='Stop'
if ($env:COMPUTERNAME -ne 'ZAKOPW-LAB' -or !(Test-Path C:\Lab\guest.marker)) { throw 'Wrong machine' }
Set-Location C:\Lab
$port=New-Object System.IO.Ports.SerialPort 'COM1',115200
$port.Open()
function Record-LabLine([string]$line) {
    $port.WriteLine($line)
    Write-Host $line
}
try {
    Record-LabLine "START $env:COMPUTERNAME $(Get-Date -Format o)"
    $nic=Get-NetAdapter | Where-Object MacAddress -eq '52-54-00-77-00-10'
    if(@($nic).Count -ne 1 -or $nic.Status -ne 'Up'){throw 'Guest adapter missing'}
    foreach($item in @(
        @{IPAddress='10.77.0.10'; PrefixLength=24; DefaultGateway='10.77.0.2'},
        @{IPAddress='fd77::10'; PrefixLength=64; DefaultGateway='fd77::2'}
    )){
        if(!(Get-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress $item.IPAddress -ErrorAction SilentlyContinue)){
            New-NetIPAddress -InterfaceIndex $nic.ifIndex -PolicyStore ActiveStore @item | Out-Null
        }
    }
    Start-Sleep -Seconds 5
    Get-NetIPAddress -InterfaceIndex $nic.ifIndex | ForEach-Object {Record-LabLine "NIC $($_.IPAddress) $($_.AddressState)"}
    Copy-Item "$PSScriptRoot\bin\*" C:\Lab\bin -Force
    Copy-Item "$PSScriptRoot\roots.pem" C:\Lab -Force
    Copy-Item "$PSScriptRoot\check.exe" .\check.exe -Force
    Copy-Item "$PSScriptRoot\zakopw.exe" .\zakopw.exe -Force
    $options=@()
    if(Test-Path "$PSScriptRoot\roots.pem"){
        Copy-Item "$PSScriptRoot\roots.pem" .\roots.pem -Force
        $options=@('-internet')
        if(Test-Path "$PSScriptRoot\compare.txt"){$options+='-compare'}
    }
    & .\check.exe @options | ForEach-Object {Record-LabLine "$_"}
    Record-LabLine "EXIT $LASTEXITCODE"
} catch {
    Record-LabLine "FAILED $_ at $($_.InvocationInfo.ScriptLineNumber)"
    throw
} finally {
    $port.Dispose()
}
