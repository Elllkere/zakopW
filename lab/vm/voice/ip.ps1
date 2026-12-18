# Explicit single UDP peer from the user's current call only.
param([string]$Address)
$ErrorActionPreference='Stop'
if ($env:COMPUTERNAME -ne 'ZAKOPW-LAB' -or !(Test-Path C:\Lab\guest.marker)){throw 'Guest only'}
Set-Location C:\Lab
$cfg=Get-Content .\discord-vm.json -Raw | ConvertFrom-Json
$cfg.prefixes=@()
if($Address -ne 'clear'){
    $ip=[ipaddress]::Parse($Address)
    if($ip.AddressFamily -ne 'InterNetwork' -or $ip.ToString() -ne $Address -or $Address -match '^(0|10|127|169\.254|172\.(1[6-9]|2\d|3[01])|192\.168|198\.(18|19))\.'){throw 'Need a public IPv4'}
    $cfg.prefixes=@("$Address/32")
}
$cfg | ConvertTo-Json -Depth 6 | Set-Content -Encoding Ascii .\new-voice.json
& .\zakopw.exe plan new-voice.json | Out-Null
if($LASTEXITCODE){throw 'Rejected'}
[IO.File]::Replace('C:\Lab\new-voice.json','C:\Lab\discord-vm.json','C:\Lab\last-voice.json')
