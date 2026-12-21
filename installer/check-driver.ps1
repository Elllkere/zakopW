param([Parameter(Mandatory)][string]$evidence)
$ErrorActionPreference='Stop'
$expected=@{
    'sys'='BA788FFDC1BD95DD4AA0ECCB1B43A5E512EAE09FB2D8D623E7266BDE65D79E00'
    'inf'='9DD563293C24DF9D52CD29EF87F59498E507828B0C425BDB3674F8D5BB47AFE9'
    'cat'='D241CCF64212232D9FAD0B775B63F93298B3621ABA097A0551945C73782EB9E8'
}
foreach($ext in $expected.Keys){
    if((Get-FileHash "$evidence/ProtonVPN.CalloutDriver.$ext").Hash -ne $expected[$ext]){throw "Driver $ext mismatch"}
}
