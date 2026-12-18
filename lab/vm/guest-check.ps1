# Guest-only readiness check. Never start the TUN or add filters automatically.
$ErrorActionPreference='Stop'
if ($env:COMPUTERNAME -ne 'ZAKOPW-LAB' -or !(Test-Path C:\Lab\guest.marker)) { throw 'Wrong machine' }
Set-Location C:\Lab
if (Test-Path .\checked.txt) { return }
$log = 'C:\Lab\check.txt'
function Write-LabStatus([string]$line) {
    Add-Content -Path $log -Value $line -Encoding UTF8
    try { $port.WriteLine($line) } catch {}
}
$port = New-Object System.IO.Ports.SerialPort 'COM1',115200
try {
    try { $port.Open() } catch {}
    Write-LabStatus "GUEST $env:COMPUTERNAME $([Environment]::OSVersion.Version)"
    $nic = Get-NetAdapter | Where-Object MacAddress -eq '52-54-00-77-00-10'
    if (!$nic) { throw 'Missing QEMU NIC' }
    Write-LabStatus "NIC $($nic.InterfaceDescription) $($nic.Status)"
    try { $sb=Confirm-SecureBootUEFI; Write-LabStatus "SecureBoot=$sb" } catch { Write-LabStatus 'SecureBoot=unknown' }
    foreach($app in 'zakopw','probe','wfp','sing-box') {
        if (!(Test-Path "bin\$app.exe")) { throw "missing $app" }
    }
    & .\bin\zakopw.exe render examples\vm.json | Set-Content -Encoding ASCII bin\vm.json
    if ($LASTEXITCODE) { throw 'render failed' }
    & .\bin\sing-box.exe check -c bin\vm.json
    if ($LASTEXITCODE) { throw 'sing-box check failed' }
    & .\bin\wfp.exe id C:\Lab\bin\probe.exe
    if ($LASTEXITCODE) { throw 'wfp id failed' }
    Write-LabStatus 'READY render, sing-box check, WFP AppID'
    Copy-Item $log .\checked.txt
} catch {
    Write-LabStatus "FAILED $_"
} finally {
    $port.Dispose()
}
# One-time clean shutdown so the host can freeze a reusable baseline.
shutdown.exe /s /t 15
