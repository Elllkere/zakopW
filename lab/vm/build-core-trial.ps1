# Closed, guest-only trial. No installer, profile or archive.
param([ValidateSet('xray','xray-udp','xray-rules','xray-desktop')][string]$Core='xray',
      [string]$XrayDirectory='E:\v2rayN\bin\xray')
$ErrorActionPreference='Stop'
Push-Location "$PSScriptRoot/../.."
try {
    $env:PATH="$PWD\.tools\go\bin;$env:PATH"
    $env:GOPATH="$PWD\.tools\gp"
    $env:GOCACHE="$PWD\.tools\cache"
    $env:GOMODCACHE="$PWD\.tools\modules"
    $env:GOTELEMETRY='off'
    $env:GOFLAGS='-buildvcs=false'
    $out="bin/core-trial/$Core"
    New-Item -ItemType Directory -Force "$out/bin" |Out-Null
    $tags='coretrial'
    $tags+=',xraylab'
    Copy-Item -LiteralPath "$XrayDirectory/wintun.dll","$XrayDirectory/LICENSE-Wintun" -Destination "$out/bin" -Force
    if($Core -in 'xray-udp','xray-rules','xray-desktop'){
        if($Core -ne 'xray-udp'){$tags+=',xrayrules'}
        if($Core -eq 'xray-desktop'){$tags+=',xraydesktop'}
        & "$PSScriptRoot/../xray/build.ps1" -Destination "$out/bin" -Rules:($Core -ne 'xray-udp') -Desktop:($Core -eq 'xray-desktop')
    }else{
        Copy-Item -LiteralPath "$XrayDirectory/xray.exe","$XrayDirectory/LICENSE" -Destination "$out/bin" -Force
    }
    & "$PSScriptRoot/check-trial-core.ps1" $Core "$out/bin"
    if($Core -eq 'xray-desktop'){
        & ./desktop/build.ps1 -XrayDesktop
        go test -c -tags "$tags,desktop,production" -o "$out/desktop-test.exe" ./desktop
        if($LASTEXITCODE){throw 'Xray guest test build failed'}
    }
    foreach($part in 'cmd/zakopw','lab/reality'){
        $name=Split-Path $part -Leaf
        go build -tags $tags -trimpath -ldflags '-s -w' -o "$out/$name.exe" "./$part"
        if($LASTEXITCODE){throw "Build failed $part"}
    }
}finally{Pop-Location}
