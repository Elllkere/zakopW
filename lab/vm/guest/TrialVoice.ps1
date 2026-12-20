# Called only from the private QEMU guest. Access lines stay in guest memory.
# Port correlation is separate from the adapter-wide byte deltas.
if($env:COMPUTERNAME -ne 'ZAKOPW-LAB' -or !(Test-Path C:\Lab\guest.marker)){throw 'Only disposable guest'}

function Get-TrialTraffic {
    $nicTrial=[Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()|Where-Object Name -eq 'ZakopW-Lab'
    $counter=$nicTrial.GetIPStatistics()
    return @{SentBytes=$counter.BytesSent;ReceivedBytes=$counter.BytesReceived}
}
function Measure-TrialVoice($source,$exe,$baseline,$expectedGlobal){
    $previous=Get-TrialTraffic
    $expected=if($expectedGlobal){$expectedGlobal}else{$baseline}
    Start-Process -FilePath $exe.FullName -WorkingDirectory $exe.DirectoryName
    Record-Reality 'DISCORD started'
    $checks=0;$miss=0;$active=0;$tick=0;$web=0
    while(Test-Path -LiteralPath $source){
        Start-Sleep 4
        try{
            $apps=@(Get-Process Discord -ErrorAction SilentlyContinue|Where-Object Path -eq $exe.FullName)
            $udp=@(Get-NetUDPEndpoint -ErrorAction SilentlyContinue|Where-Object {$_.OwningProcess -in $apps.Id})
            $tcp=@(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue|Where-Object {$_.OwningProcess -in $apps.Id -and $_.RemotePort -eq 443})
            $plain=@($tcp|Where-Object LocalAddress -eq '10.0.2.15').Count
            $tun=@($tcp|Where-Object LocalAddress -eq '172.31.254.1').Count
            if($tun){$web++}
            if($plain){$miss++}
            $text=[Text.Encoding]::UTF8.GetString($coreLog.ToArray())
            $ports=@{}
            foreach($flow in [regex]::Matches($text,'(?m)172\.31\.254\.1:(\d+)\s+accepted\s+udp:\S+:(\d+)\s+\[capture (?:->|>>) upstream\]')){
                $local=[int]$flow.Groups[1].Value
                $remote=[int]$flow.Groups[2].Value
                if($local -in $udp.LocalPort -and $remote -notin 443,3478,19302,19304,53){$ports[$local]=$true}
            }
            $stats=Get-TrialTraffic
            $up=$stats.SentBytes-$previous.SentBytes
            $down=$stats.ReceivedBytes-$previous.ReceivedBytes
            $previous=$stats
            if($ports.Count -and $up -gt 0 -and $down -gt 0){$active++}
            if(($tick%3) -eq 0){
                $control=Get-FaultProbe control 1.1.1.1
                if($control.Local -eq $expected.Local -and $control.Exit -eq $expected.Exit){$checks++}else{$miss++}
            }
            Record-Reality "VOICE apps=$($apps.Count) tcpTun=$tun plain=$plain udp=$($udp.Count) upstream=$($ports.Count) tunUp=$up tunDown=$down checks=$checks misses=$miss"
            $tick++
        }catch{Record-Reality "VOICE samplingFailedLine=$($_.InvocationInfo.ScriptLineNumber)"}
    }
    Record-Reality "VOICE intervals=$active web=$web checks=$checks misses=$miss"
    return ($active -ge 2 -and $web -and $checks -ge 2 -and !$miss)
}
