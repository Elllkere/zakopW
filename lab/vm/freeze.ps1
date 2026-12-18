# Freeze only after a successful automated guest shutdown. Never replace a baseline.
$ErrorActionPreference='Stop'
Push-Location "$PSScriptRoot\..\..\.tools\vm"
try {
    foreach ($item in 'baseline.json','baseline.qcow2','work.qcow2','work.json'){
        if (Test-Path $item){throw "Already exists: $item"}
    }
    $status=Get-Content verify.serial.log -Raw
    if($status -notmatch 'READY render, sing-box check, WFP AppID' -or $status -notmatch 'SecureBoot=True' -or
       (Get-Content verify.qmp.log -Raw) -notmatch 'guest-shutdown'){throw 'Not ready for freeze'}
    & ..\qemu\qemu-img.exe check verify.qcow2
    if($LASTEXITCODE){throw 'Image check failed'}
    Rename-Item -LiteralPath 'verify.qcow2' -NewName 'baseline.qcow2'
    Rename-Item -LiteralPath 'verify.json' -NewName 'baseline.json'
    & ..\qemu\qemu-img.exe create -f qcow2 -F qcow2 -b baseline.qcow2 work.qcow2
    if($LASTEXITCODE){throw 'Working layer creation failed'}
    Copy-Item baseline.json work.json
    & ..\qemu\qemu-img.exe check work.qcow2
    if($LASTEXITCODE){throw 'Working layer check failed'}
} finally {
    Pop-Location
}
