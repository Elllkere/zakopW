# Run from the repository root. Lab keeps the guest-only Xray checks.
param([Parameter(Mandatory)][string]$Payload,[string]$XrayDirectory='E:\v2rayN\bin\xray',[switch]$Installed)
$ErrorActionPreference='Stop'
$coreDir=New-Item -ItemType Directory -Force "$payload/bin"
& ./internal/xray/build.ps1 -Destination $coreDir.FullName -Rules -Desktop -Installed:$Installed
Copy-Item -LiteralPath "$XrayDirectory/wintun.dll","$XrayDirectory/LICENSE-Wintun" -Destination $coreDir.FullName -Force
$bundle=if(Test-Path -LiteralPath "$XrayDirectory/roots.pem"){"$XrayDirectory/roots.pem"}else{'C:/Program Files/Git/mingw64/etc/ssl/certs/ca-bundle.crt'}
Copy-Item -LiteralPath $bundle -Destination "$payload/bin/roots.pem" -Force
$hashes=@{
    'xray.exe'=$(if($Installed){'A3CBC03317AF55953D3F81061D01D5DE006002A48FB8B8FE710A5B9F47C36B70'}else{'245393D60EF3313F69DC315F40C6F5077DF76D3484D2F6C366E43C8A30D8A26D'})
    'wintun.dll'='E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE'
    'LICENSE-Wintun'='183ADAC21E7D96C508C8FD34D394B7B6708BC81564AD1BAD61AB66143A008CD2'
    'roots.pem'='3E68A959493625DE324485C7E0314E68688AF96B6EFDFD80FB7F99E804493459'
}
foreach($file in $hashes.Keys){
    if((Get-FileHash -LiteralPath "$payload/bin/$file").Hash -ne $hashes[$file]){throw "Unexpected $file"}
}
