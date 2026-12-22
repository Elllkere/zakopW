# Run from the repository root with the same local Go environment as Lab.
param([Parameter(Mandatory)][string]$Destination,[switch]$Rules,[switch]$Desktop,[switch]$Installed)
$ErrorActionPreference='Stop'
if($Desktop -and !$Rules){throw 'Desktop requires the rules build'}
if($Installed -and !$Desktop){throw 'Installed requires the desktop build'}
$version='v1.260327.1-0.20261109052709-676eaf66f8f0'
$module="github.com/xtls/xray-core@$version"
$source=go mod download -json $module | ConvertFrom-Json
if($LASTEXITCODE -or $source.Sum -cne 'h1:p2uoadP+ulClbJ9dn+QioF2SfBqRly6VoKJosHqwcRo=' -or
  (Get-FileHash -LiteralPath $source.Zip).Hash -ne '9F50F855C16AEF90E6095823803586F66A0ECAC9AC5D254098E88096043C8C01'){
    throw 'Xray source mismatch'
}
$out=(Resolve-Path -LiteralPath $Destination).Path
# Patch only a fresh copy. Keep the module cache and upstream EXE intact.
$parent=(Resolve-Path .tools).Path
$leaf='xray-'+[IO.Path]::GetRandomFileName()
$temp=New-Item -ItemType Directory -Path (Join-Path $parent $leaf)
$oldCeiling=$env:GIT_CEILING_DIRECTORIES
try{
    # Apply patches at the extracted module root even inside a Git checkout.
    # Otherwise git apply silently skips paths outside the checkout prefix.
    $env:GIT_CEILING_DIRECTORIES=$temp.FullName
    [IO.Compression.ZipFile]::ExtractToDirectory($source.Zip,$temp.FullName)
    Push-Location (Join-Path $temp.FullName $module)
    try{
        git apply --no-index --ignore-space-change "$PSScriptRoot/udp-dest.patch"
        if($LASTEXITCODE){throw 'Xray UDP patch no longer applies'}
        Copy-Item -LiteralPath "$PSScriptRoot/udp_flow_test.go.txt" -Destination proxy/tun/zakopw_test.go
        go test -mod=readonly -count=1 -run '^(TestZakopW|TestPacketQueue|TestUDPAndICMP)' ./proxy/tun
        if($LASTEXITCODE){throw 'UDP regression tests failed'}
        $variant='udp'
        if($Rules){
            $variant='rules'
            git apply --no-index --ignore-space-change "$PSScriptRoot/domain-exclusions.patch"
            if($LASTEXITCODE){throw 'Xray domain exclusions patch no longer applies'}
            Copy-Item -LiteralPath "$PSScriptRoot/domain_exclusions_test.go.txt" -Destination common/geodata/zakopw_test.go
            if($Desktop){
                $variant='desktop'
                git apply --no-index --ignore-space-change "$PSScriptRoot/trace.patch"
                if($LASTEXITCODE){throw 'Xray desktop trace patch no longer applies'}
                Copy-Item -LiteralPath "$PSScriptRoot/trace_windows.go.txt" -Destination main/zakopw_trace_windows.go
            }
            git apply --no-index --ignore-space-change "$PSScriptRoot/windows-process.patch"
            if($LASTEXITCODE){throw 'Xray process patch no longer applies'}
            git apply --no-index --ignore-space-change "$PSScriptRoot/router-udp.patch"
            if($LASTEXITCODE){throw 'Xray router patch no longer applies'}
            git apply --no-index --ignore-space-change "$PSScriptRoot/meter.patch"
            if($LASTEXITCODE){throw 'Xray meter patch no longer applies'}
            git apply --no-index --ignore-space-change "$PSScriptRoot/dns-fallback.patch"
            if($LASTEXITCODE){throw 'Xray DNS patch no longer applies'}
            git apply --no-index --ignore-space-change "$PSScriptRoot/dns-records.patch"
            if($LASTEXITCODE){throw 'Xray DNS record patch no longer applies'}
            Copy-Item -LiteralPath "$PSScriptRoot/dns_records.go.txt" -Destination app/dns/zakopw_records.go
            git apply --no-index --ignore-space-change "$PSScriptRoot/fakeip.patch"
            if($LASTEXITCODE){throw 'Xray FakeIP patch no longer applies'}
            $fake=New-Item -ItemType Directory -Path internal/zakopwfake
            Copy-Item -LiteralPath "$PSScriptRoot/fakeip/store_windows.go" -Destination $fake.FullName
            Copy-Item -LiteralPath "$PSScriptRoot/dns_fallback_test.go.txt" -Destination app/dns/zakopw_test.go
            $meter=New-Item -ItemType Directory -Path internal/zakopwmeter
            Copy-Item -LiteralPath "$PSScriptRoot/meter/meter.go" -Destination $meter.FullName
            Copy-Item -LiteralPath "$PSScriptRoot/meter_windows.go.txt" -Destination app/dispatcher/meter_windows.go
            Copy-Item -LiteralPath "$PSScriptRoot/meter_windows_test.go.txt" -Destination app/dispatcher/meter_windows_test.go
            $cache=New-Item -ItemType Directory -Path internal/zakopwdns
            Copy-Item -LiteralPath "$PSScriptRoot/../../internal/dnsmanager/wmi_windows.go" -Destination $cache.FullName
            foreach($file in 'router_cache_windows.go','router_cache_windows_test.go'){
                Copy-Item -LiteralPath "$PSScriptRoot/$file.txt" -Destination (Join-Path $cache.FullName $file)
            }
            Copy-Item -LiteralPath "$PSScriptRoot/router_sniff_windows.go.txt" -Destination app/dispatcher/zakopw_windows.go
            Copy-Item -LiteralPath "$PSScriptRoot/process_windows_test.go.txt" -Destination app/router/zakopw_windows_test.go
            if($Installed){
                $variant='installed'
                $install=New-Item -ItemType Directory -Path internal/zakopwinstall
                Copy-Item -LiteralPath "$PSScriptRoot/installed_windows.go.txt" -Destination "$($install.FullName)/installed_windows.go"
                git apply --no-index --ignore-space-change "$PSScriptRoot/installed.patch"
                if($LASTEXITCODE){throw 'Xray MSI registration patch no longer applies'}
            }
            go test -mod=readonly -count=1 -run 'TestZakopW|^TestFakeDNSMulti$|^TestFakeDnsHolderCreateMapping$' ./common/geodata ./app/router ./internal/zakopwdns ./app/dispatcher ./app/dns ./app/dns/fakedns
            if($LASTEXITCODE){throw 'Xray rules regression tests failed'}
        }
        go build -mod=readonly -trimpath -ldflags "-s -w -X github.com/xtls/xray-core/core.build=676eaf6-zakopW-$variant" -o "$out/xray.exe" ./main
        if($LASTEXITCODE){throw 'Xray compilation failed'}
        Copy-Item -LiteralPath LICENSE -Destination $out -Force
    }finally{Pop-Location}
}finally{
    $env:GIT_CEILING_DIRECTORIES=$oldCeiling
    if($leaf -like 'xray-*' -and $temp.FullName -eq (Join-Path $parent $leaf) -and
       !($temp.Attributes -band [IO.FileAttributes]::ReparsePoint)){
        Remove-Item -LiteralPath $temp.FullName -Recurse -Force
    }
}
