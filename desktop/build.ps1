$ErrorActionPreference = 'Stop'
Push-Location (Split-Path -Parent $PSScriptRoot)
try {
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
    & $resource -arch amd64 -ico desktop/assets/zakopW.ico -manifest desktop/app.manifest -o desktop/rsrc_windows_amd64.syso
    if ($LASTEXITCODE) { throw 'rsrc failed' }
    node desktop/window-icon.mjs
    if ($LASTEXITCODE) { throw 'Wails icon mapping failed' }
    go build -tags 'desktop,production' -trimpath -ldflags '-s -w -H windowsgui' -o bin/zakopW-Desktop.exe ./desktop
    if ($LASTEXITCODE) { throw 'Desktop build failed' }
    go test -count=1 -tags 'desktop,production' -run '^TestBuiltIcon$' ./desktop
    if ($LASTEXITCODE) { throw 'Embedded icon check failed' }
    go build -trimpath -o bin/zakopw.exe ./cmd/zakopw
    if ($LASTEXITCODE) { throw 'Controller build failed' }
} finally {
    Pop-Location
}
