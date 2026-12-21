# Windows release job. Download only versioned sources and verify before use.
param([string]$WintunDirectory)
$ErrorActionPreference='Stop'
Push-Location (Split-Path -Parent $PSScriptRoot)
try {
    $release=New-Item -ItemType Directory -Force -Path .tools/release
    $driver=New-Item -ItemType Directory -Force -Path .tools/evidence/win-app
    function Get-ReleaseInput([string]$Url,[string]$Path,[string]$Hash) {
        if(!(Test-Path -LiteralPath $Path)){
            curl.exe --proto '=https' --proto-redir '=https' --fail --location --silent --show-error --retry 2 --max-time 120 --output "$Path.download" $Url
            if($LASTEXITCODE){throw "Failed to download $Url"}
            if($Hash -and (Get-FileHash -LiteralPath "$Path.download").Hash -ne $Hash){throw "Unexpected download from $Url"}
            Move-Item -LiteralPath "$Path.download" -Destination $Path
        }
        if($Hash -and (Get-FileHash -LiteralPath $Path).Hash -ne $Hash){throw "Unexpected $Path"}
    }
    function Copy-ReleaseMember([string]$Zip,[string]$Member,[string]$Name){
        $archive=[IO.Compression.ZipFile]::OpenRead($Zip)
        try{
            $file=$archive.GetEntry($Member)
            if(!$file){throw "Missing $Member"}
            [IO.Compression.ZipFileExtensions]::ExtractToFile($file,(Join-Path $release.FullName $Name),$true)
        }finally{$archive.Dispose()}
    }
    $base='https://raw.githubusercontent.com/ProtonVPN/win-app/52b9967ae9b196117adce7a52774dc148672b72c'
    foreach($name in 'ProtonVPN.CalloutDriver.inf','ProtonVPN.CalloutDriver.sys','protonvpn.calloutdriver.cat'){
        Get-ReleaseInput "$base/Setup/Native/x64/$name" "$driver/$name" ''
    }
    # Git stores this INF with LF. Restore the exact CRLF bytes expected by
    # the signed catalog, then run the same checks as a local build.
    $inf=Join-Path $driver.FullName 'ProtonVPN.CalloutDriver.inf'
    if((Get-FileHash -LiteralPath $inf).Hash -eq '96D0C5AC0114BB2EFA31EC435F1EAA62438B45E9B0CCC9E39F3426DAF30066D5'){
        [IO.File]::WriteAllText($inf,[IO.File]::ReadAllText($inf).Replace("`n","`r`n"))
    }
    & ./installer/check-driver.ps1 $driver.FullName
    Get-ReleaseInput "$base/LICENSE" "$driver/LICENSE" '8B1BA204BB69A0ADE2BFCF65EF294A920F6BB361B317DBA43C7EF29D96332B9B'
    $git='MinGit-2.53.0.2-64-bit.zip'
    Get-ReleaseInput "https://github.com/git-for-windows/git/releases/download/v2.53.0.windows.2/$git" "$release/$git" 'D4BF83D6A860CCAE9AF44E508E1E00A39F09DB6FA78A9BA5543B94D87CA22A29'
    Copy-ReleaseMember "$release/$git" 'mingw64/etc/ssl/certs/ca-bundle.crt' 'roots.pem'
    if($WintunDirectory){
        Copy-Item -LiteralPath "$WintunDirectory/wintun.dll","$WintunDirectory/LICENSE-Wintun" -Destination $release.FullName -Force
    }else{
        $zip='wintun-0.14.1.zip'
        Get-ReleaseInput "https://www.wintun.net/builds/$zip" "$release/$zip" '07C256185D6EE3652E09FA55C0B673E2624B565E02C4B9091C79CA7D2F24EF51'
        Copy-ReleaseMember "$release/$zip" 'wintun/bin/amd64/wintun.dll' 'wintun.dll'
        Copy-ReleaseMember "$release/$zip" 'wintun/LICENSE.txt' 'LICENSE-Wintun'
    }
    # stage-xray.ps1 checks the individual hashes of all three payload files.
}finally{Pop-Location}
