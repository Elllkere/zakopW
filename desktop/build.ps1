param([string]$Version,[switch]$Portable,[switch]$Lab,[switch]$XrayDesktop,[switch]$Candidate,[string]$XrayDirectory='E:\v2rayN\bin\xray')
$ErrorActionPreference = 'Stop'
if($Lab -and $Portable){throw 'Select one desktop edition'}
if($XrayDesktop -and ($Portable -or $Lab)){throw 'Build Xray Desktop separately'}
if(!$Lab -and !$XrayDesktop){$Portable=$true}
if($Candidate -and !$Portable){throw 'Candidate output requires Portable'}
Push-Location (Split-Path -Parent $PSScriptRoot)
try {
    if(!$Version){$Version=(Get-Content desktop/package.json -Raw|ConvertFrom-Json).version}
    if($Version -cnotmatch '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$' -or [int]$Matches[1] -gt 255 -or [int]$Matches[2] -gt 255 -or [int]$Matches[3] -gt 65535){throw 'Expected X.Y.Z compatible with MSI'}
    $resdir=New-Item -ItemType Directory -Force -Path bin/portable-tools
    $manifest=Join-Path $resdir.FullName 'app.manifest'
    ((Get-Content desktop/app.manifest -Raw) -replace 'assemblyIdentity version="[^"]+"',('assemblyIdentity version="'+$Version+'.0"'))|Set-Content -LiteralPath $manifest -Encoding utf8 -NoNewline
    if (Test-Path .tools/go/bin/go.exe) {
        $env:PATH = "$PWD\.tools\go\bin;$env:PATH"
        $env:GOPATH = "$PWD\.tools\gp"
        $env:GOCACHE = "$PWD\.tools\cache"
        $env:GOMODCACHE = "$PWD\.tools\modules"
    }
    if (!(Test-Path desktop/node_modules)) {
        npm --prefix desktop ci
        if ($LASTEXITCODE) { throw 'npm ci failed' }
    }
    npm --prefix desktop run icons
    if ($LASTEXITCODE) { throw 'Icon generation failed' }
    npm --prefix desktop run build
    if ($LASTEXITCODE) { throw 'Vue build failed' }
    $resource = Join-Path (go env GOPATH) 'bin\rsrc.exe'
    if (!(Test-Path $resource)) {
        go install github.com/akavel/rsrc@v0.10.2
        if ($LASTEXITCODE) { throw 'rsrc install failed' }
    }
    & $resource -arch amd64 -ico 'desktop/assets/zakopW.ico,desktop/assets/selective.ico,desktop/assets/global.ico' -manifest $manifest -o desktop/rsrc_windows_amd64.syso
    if ($LASTEXITCODE) { throw 'rsrc failed' }
    node desktop/window-icon.mjs
    if ($LASTEXITCODE) { throw 'Wails icon mapping failed' }
    if($XrayDesktop){
        $out="bin/core-trial/xray-desktop"
        New-Item -ItemType Directory -Force $out | Out-Null
        go build -tags 'coretrial,xraylab,xrayrules,xraydesktop,desktop,production' -trimpath -ldflags "-s -w -H windowsgui -X main.appVersion=$Version" -o "$out/zakopW-Desktop.exe" ./desktop
        if($LASTEXITCODE){throw 'Xray Desktop build failed'}
        return
    }
    if($Portable){
        $out=if($Candidate){'bin/xray-candidate'}else{'bin'}
        & ./installer/build.ps1 -Version $Version -Candidate:$Candidate -XrayDirectory $XrayDirectory
        Copy-Item -LiteralPath "$out/network/network.msi" -Destination desktop/network.msi
        go build -tags 'portable,pilot,desktop,production' -trimpath -ldflags "-s -w -H windowsgui -X main.appVersion=$Version" -o "$out/zakopW-Desktop.exe" ./desktop
        if($LASTEXITCODE){throw 'Portable UI build failed'}
        Copy-Item -LiteralPath LICENSE -Destination "$out/LICENSE.txt"
        Copy-Item -LiteralPath .tools/evidence/win-app/LICENSE -Destination "$out/Proton-GPLv3.txt"
        Copy-Item -LiteralPath "$out/network/bin/LICENSE" -Destination "$out/Xray-LICENSE.txt"
        Copy-Item -LiteralPath "$out/network/bin/LICENSE-Wintun" -Destination "$out/Wintun-LICENSE.txt"
        Compress-Archive -LiteralPath "$out/zakopW-Desktop.exe","$out/LICENSE.txt","$out/Proton-GPLv3.txt","$out/Xray-LICENSE.txt","$out/Wintun-LICENSE.txt",notices/simple-icons.txt -DestinationPath "$out/zakopW-Portable-x64.zip" -Force
        return
    }
    New-Item -ItemType Directory -Force bin/lab |Out-Null
    go build -tags 'desktop,production' -trimpath -ldflags "-s -w -H windowsgui -X main.appVersion=$Version" -o bin/lab/zakopW-Desktop.exe ./desktop
    if ($LASTEXITCODE) { throw 'Desktop build failed' }
    go test -count=1 -tags 'desktop,production' -run '^TestBuiltIcon$' ./desktop
    if ($LASTEXITCODE) { throw 'Embedded icon check failed' }
    go build -trimpath -o bin/lab/zakopw.exe ./cmd/zakopw
    if ($LASTEXITCODE) { throw 'Controller build failed' }
    # Legacy VM scripts also use the standalone command-line controller.
    & ./installer/stage-xray.ps1 -Payload bin/lab -XrayDirectory $XrayDirectory
    Copy-Item -LiteralPath bin/lab/zakopw.exe -Destination bin/zakopw.exe
} finally {
    Pop-Location
}
