param([Parameter(Mandatory)][ValidateSet('xray','xray-udp','xray-rules','xray-desktop')][string]$Core,
      [Parameter(Mandatory)][string]$Directory)
$ErrorActionPreference='Stop'
$files=@{'xray.exe'='1CA7A2CF61BA2C5D20B21A80D405B57933939751081CB289F07BD8DDF7CC3185'
      'wintun.dll'='E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE'}
if($Core -eq 'xray-udp'){$files['xray.exe']='EB0E18BD0F894606C8A522A3D26D7AEA454B62F54209029F8A4D1FF98F6576C5'}
if($Core -eq 'xray-rules'){$files['xray.exe']='EBFFCAF94737284165FADDEF349E70F4120A65762A930EAFCF584158DDD3636F'}
if($Core -eq 'xray-desktop'){$files['xray.exe']='57D207AFC3D87F867F22FEADB9275DA62AF031CCFEBF873DABE425AC9D36691C'}
foreach($file in $files.Keys){
    if((Get-FileHash -LiteralPath "$Directory/$file").Hash -ne $files[$file]){throw "Unexpected trial component $file"}
}
