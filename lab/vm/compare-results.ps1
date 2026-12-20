# Summarize only a complete -Benchmark run. Do not copy raw guest logs.
param([Parameter(Mandatory)][ValidatePattern('^run[0-9]+$')][string]$Run)
$ErrorActionPreference='Stop'
$dir="$PSScriptRoot/../../.tools/vm/$Run"
$log=Get-Content -LiteralPath "$dir/serial.log"
foreach($marker in 'PASS XRAY BENCHMARK','PASS REALITY','driver stop=0','END REALITY'){
    if(!($log -match "^\d\d:\d\d:\d\d $marker$")){throw 'Incomplete benchmark'}
}
if(!(Select-String -Quiet -LiteralPath "$dir/qmp.log" -Pattern 'guest-shutdown') -or
   ($log -match '^\d\d:\d\d:\d\d FAILED') -or
   @($log -match ' CLEAN (global|selective) processes=0 dns=True routes=True tun=True baseline=True tcp=True h3=True domain=True$').Count -ne 8){
    throw 'Check cleanup and guest shutdown'
}
function Get-TrialMedian([double[]]$Values){
    $sorted=@($Values|Sort-Object)
    $middle=[math]::Floor($sorted.Count/2)
    if($sorted.Count%2){return $sorted[$middle]}
    return ($sorted[$middle-1]+$sorted[$middle])/2
}
$rows=@{}
$key=''
foreach($line in $log){
    if($line -match ' BENCH round=([1-4]) mode=(selective|global) core=(xray)$'){
        if($key){throw 'Missing samples'}
        $pair,$mode,$core=$Matches[1],$Matches[2],$Matches[3]
        $key="$pair-$mode-$core"
        if($rows.ContainsKey($key)){throw 'Duplicate comparison'}
        $sample=@{}
    }elseif($key -and $line -match " TRIAL $mode core=$core startupMs=(\d+)$"){
        $sample.Start=[int]$Matches[1]
    }elseif($key -and $line -match " BENCH $mode httpsMs=([0-9,]+) rssMiB=([0-9.]+) cpuMs=([0-9.]+)$"){
        $sample.HTTPS=[int[]]($Matches[1] -split ',')
        $sample.RSS=[double]$Matches[2]
        $sample.HttpsCPU=[double]$Matches[3]
    }elseif($key -and $line -match " BENCH $mode fourMiBms=(\d+),fourMiBms=(\d+),fourMiBms=(\d+) cpuMs=([0-9.]+) peakMiB=([0-9.]+)$"){
        if($sample.HTTPS.Count -ne 7 -or !$sample.Start){throw 'Incomplete sample'}
        $sample.Download=[int[]]@($Matches[1],$Matches[2],$Matches[3])
        $sample.CPU=[double]$Matches[4]
        $sample.Peak=[double]$Matches[5]
        $rows[$key]=$sample
        $key=''
    }
}
if($key -or $rows.Count -ne 8){throw 'Expected 8 sessions'}
foreach($mode in 'selective','global'){
    $core='xray'
        $set=foreach($pair in 1..4){$rows["$pair-$mode-$core"]}
        [pscustomobject]@{
            Mode=$mode
            Core=$core
            StartupMs=Get-TrialMedian $set.Start
            HttpsMs=Get-TrialMedian $set.HTTPS
            WorkingSetMiB=Get-TrialMedian $set.RSS
            Download4MiBMs=Get-TrialMedian $set.Download
            Cpu7HttpsMs=Get-TrialMedian $set.HttpsCPU
            Cpu3DownloadsMs=Get-TrialMedian $set.CPU
            PeakMiB=Get-TrialMedian $set.Peak
        }
}
