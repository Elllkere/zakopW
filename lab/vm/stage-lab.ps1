param([Parameter(Mandatory)][string]$Destination)
$ErrorActionPreference='Stop'
$source="$PSScriptRoot/../../bin/lab/bin"
& "$PSScriptRoot/check-trial-core.ps1" xray-desktop $source
$dir=New-Item -ItemType Directory -Force "$Destination/bin"
foreach($part in 'xray.exe','wintun.dll','LICENSE','LICENSE-Wintun'){
    Copy-Item -LiteralPath "$source/$part" -Destination $dir.FullName -Force
}
Copy-Item -LiteralPath "$source/roots.pem" -Destination $Destination -Force
