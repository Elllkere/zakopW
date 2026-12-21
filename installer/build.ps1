# Internal service payload embedded in Portable. No standalone desktop installer.
param([switch]$Candidate,[string]$Version,[string]$XrayDirectory='E:\v2rayN\bin\xray')
$ErrorActionPreference='Stop'
Push-Location (Split-Path -Parent $PSScriptRoot)
try {
    if(!$Version){$Version=(Get-Content desktop/package.json -Raw|ConvertFrom-Json).version}
    $out=if($Candidate){'bin/xray-candidate'}else{'bin'}
    $driver=(Resolve-Path .tools/evidence/win-app).Path
    & ./installer/check-driver.ps1 $driver
    if((Get-FileHash "$driver/LICENSE").Hash -ne '8B1BA204BB69A0ADE2BFCF65EF294A920F6BB361B317DBA43C7EF29D96332B9B'){throw 'Unexpected driver license'}
    $env:DOTNET_CLI_HOME="$PWD\.tools\dotnet"
    $env:NUGET_PACKAGES="$PWD\.tools\nuget"
    $env:DOTNET_CLI_TELEMETRY_OPTOUT='1'
    $env:DOTNET_GENERATE_ASPNET_CERTIFICATE='false'
    $env:DOTNET_ROLL_FORWARD='Major'
    if(!(Test-Path .tools/wix/wix.exe)){
        dotnet tool install wix --version 5.0.2 --tool-path .tools/wix --configfile installer/nuget.config
        if($LASTEXITCODE){throw 'WiX installation failed'}
    }
    if((& .tools/wix/wix.exe --version) -notlike '5.0.2+*'){throw 'Expected WiX 5.0.2'}
    $payload="$out/network"
    New-Item -ItemType Directory -Force $payload |Out-Null
    go build -tags 'pilot,portable' -trimpath -o "$payload/zakopw.exe" ./cmd/zakopw
    if($LASTEXITCODE){throw 'Portable service build failed'}
    & ./installer/stage-xray.ps1 -Payload $payload -XrayDirectory $XrayDirectory -Installed
    & .\installer\folder.cmd
    if($LASTEXITCODE){throw 'Helper build failed'}
    Copy-Item -LiteralPath 'bin/portable-tools/wfp-route.exe','bin/portable-tools/zakop-folder.dll' -Destination $payload
    $output="$payload/network.msi"
    New-Item -ItemType Directory -Force .tools/wix-obj |Out-Null
    & .tools/wix/wix.exe build installer/zakopW.wxs -culture ru-RU -arch x64 -d "AppVersion=$Version" -d "Payload=$payload" -d "Driver=$driver" -intermediateFolder .tools/wix-obj -o $output
    if($LASTEXITCODE){throw 'MSI build failed'}
    Get-Item $output
} finally {
    Pop-Location
}
