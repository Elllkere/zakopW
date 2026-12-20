# Run once as admin. Only a NEW file-backed disk is eligible for partitioning.
$ErrorActionPreference='Stop'
Set-Location "$PSScriptRoot\..\.."
$root=(Get-Location).Path
$dir=Join-Path $root '.tools\vm'
$iso='E:\_install\Win11_25H2_Russian_x64.iso'
$disk=Join-Path $dir 'windows.vhdx'
if(Test-Path $disk){throw 'Refusing to overwrite an existing VHDX'}
if((Get-FileHash $iso).Hash -ne 'E1EFE78F43A1E059912FC600BBCECAC349A33F8BB7B1562B0A2966C31E9674BC'){throw 'Unexpected ISO'}
New-Item -ItemType Directory -Force $dir | Out-Null
if((Get-Item $dir).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Unexpected directory link'}
$already=(Get-DiskImage -ImagePath $iso).Attached
$attached=$false
try {
    if(!$already){Mount-DiskImage -ImagePath $iso -Access ReadOnly | Out-Null}
    $dvd=(Get-DiskImage -ImagePath $iso | Get-Volume).DriveLetter
    $wim="${dvd}:\sources\install.wim"
    if(!(Test-Path $wim)){throw 'no install.wim'}
    "create vdisk file=`"$disk`" maximum=81920 type=expandable" | Set-Content "$dir\create.txt" -Encoding ASCII
    diskpart.exe /s "$dir\create.txt"
    if($LASTEXITCODE -or !(Test-Path $disk)){throw 'create VHDX failed'}
    Mount-DiskImage -ImagePath $disk -NoDriveLetter | Out-Null
    $attached=$true
    $d=Get-DiskImage -ImagePath $disk | Get-Disk
    if(@($d).Count -ne 1 -or $d.BusType -ne 'File Backed Virtual' -or $d.Size -ne 80GB -or $d.IsBoot -or $d.IsSystem -or $d.PartitionStyle -ne 'RAW'){
        $d | Format-List Number,Size,BusType,IsBoot,IsSystem,PartitionStyle
        throw 'Virtual disk safety check failed'
    }
    $d | Initialize-Disk -PartitionStyle GPT
    function New-LabVolume([string]$kind,[string]$fs,[string]$label) {
        $current=Get-DiskImage -ImagePath $disk | Get-Disk
        if($current.Number -ne $d.Number -or $current.IsBoot -or $current.IsSystem -or $current.Size -ne 80GB){throw 'unexpected disk'}
        $opts=@{DiskNumber=$d.Number;AssignDriveLetter=$true;GptType=$kind}
        if($fs -eq 'FAT32'){$opts.Size=300MB}else{$opts.UseMaximumSize=$true}
        $part=New-Partition @opts
        if(!$part.DriveLetter -or $part.DiskNumber -ne $d.Number){throw 'Unexpected volume'}
        $v=$part | Format-Volume -FileSystem $fs -NewFileSystemLabel $label -Confirm:$false
        if(!$v.DriveLetter -or $v.FileSystemLabel -ne $label){throw 'format failed'}
        return "$($v.DriveLetter):"
    }
    $efi=New-LabVolume '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}' FAT32 LABEFI
    $os=New-LabVolume '{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}' NTFS ZAKOPWLAB
    function Confirm-LabDisk {
        foreach($vol in $os,$efi){
            $partition=Get-Partition -DriveLetter $vol[0]
            if($partition.DiskNumber -ne (Get-DiskImage -ImagePath $disk | Get-Disk).Number -or $partition.IsBoot -or $partition.IsSystem -or $vol -eq $env:SystemDrive){throw 'Volume mismatch'}
        }
    }
    Confirm-LabDisk
    "Applying Windows 11 Pro to $os, EFI $efi"
    dism.exe /English /Apply-Image "/ImageFile:$wim" /Index:4 "/ApplyDir:$os\" /CheckIntegrity "/LogPath:$dir\dism.log" > "$dir\apply.log"
    if($LASTEXITCODE){throw 'DISM apply failed'}
    Confirm-LabDisk
    bcdboot.exe "$os\Windows" /s $efi /f UEFI
    if($LASTEXITCODE -or !(Test-Path "$efi\EFI\Boot\bootx64.efi")){throw 'Boot file creation failed'}
    $lab="$os\Lab"
    New-Item -ItemType Directory -Force $lab,"$os\Windows\Panther" | Out-Null
    New-Item -ItemType Directory -Force "$lab\bin","$lab\examples" |Out-Null
    Copy-Item -LiteralPath bin\lab\zakopw.exe,bin\probe.exe,bin\wfp.exe -Destination "$lab\bin"
    Copy-Item -LiteralPath examples\vm.json -Destination "$lab\examples"
    Copy-Item -LiteralPath "$PSScriptRoot\guest\Test-Lab.ps1" -Destination $lab
    & "$PSScriptRoot/stage-lab.ps1" $lab
    Copy-Item "$PSScriptRoot\guest-check.ps1" $lab
    Copy-Item "$PSScriptRoot\unattend.xml" "$os\Windows\Panther\unattend.xml"
    Set-Content "$lab\guest.marker" 'ZakopW-Lab'
    Get-ChildItem "$lab\bin" | Select-Object Name,Length
} finally {
    if($attached){Dismount-DiskImage -ImagePath $disk | Out-Null}
    if(!$already){Dismount-DiskImage -ImagePath $iso | Out-Null}
}
