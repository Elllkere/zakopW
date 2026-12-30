# Run from the repository root. Lab keeps the guest-only Xray checks.
param([Parameter(Mandatory)][string]$Payload,[string]$XrayDirectory='E:\v2rayN\bin\xray',[switch]$Installed)
$ErrorActionPreference='Stop'
$coreDir=New-Item -ItemType Directory -Force "$payload/bin"
& ./internal/xray/build.ps1 -Destination $coreDir.FullName -Rules -Desktop -Installed:$Installed
Copy-Item -LiteralPath "$XrayDirectory/wintun.dll","$XrayDirectory/LICENSE-Wintun" -Destination $coreDir.FullName -Force
$bundle=if(Test-Path -LiteralPath "$XrayDirectory/roots.pem"){"$XrayDirectory/roots.pem"}else{'C:/Program Files/Git/mingw64/etc/ssl/certs/ca-bundle.crt'}
Copy-Item -LiteralPath $bundle -Destination "$payload/bin/roots.pem" -Force
$hashes=@{
    'xray.exe'=$(if($Installed){'7F80895F485BACB6A84FEAFDFA728DECC9EEE25F0E0AD8009729701990D812BE'}else{'07AACA78D1DB0C893A8AE6F898F2F6077ECBFEEF29B74EFCF0E2BAC3F0D37246'})
    'wintun.dll'='E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE'
    'LICENSE-Wintun'='183ADAC21E7D96C508C8FD34D394B7B6708BC81564AD1BAD61AB66143A008CD2'
    'roots.pem'='3E68A959493625DE324485C7E0314E68688AF96B6EFDFD80FB7F99E804493459'
}
foreach($file in $hashes.Keys){
    if((Get-FileHash -LiteralPath "$payload/bin/$file").Hash -ne $hashes[$file]){throw "Unexpected $file"}
}
