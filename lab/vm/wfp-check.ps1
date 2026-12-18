# Compare one lab run's guest sockets, TUN connection IDs and Ethernet tuples.
param([Parameter(Mandatory)][ValidatePattern('^wfp[0-9]+$')][string]$Run)
$ErrorActionPreference='Stop'
$lines=Get-Content "$PSScriptRoot/../../.tools/vm/$Run/serial.log"
$flows=& "$PSScriptRoot/voice-flows.ps1" -Run $Run -All
$leaks=@($flows|Where-Object LocalIP -eq '172.31.254.1')
if($leaks.Count){Write-Warning "Ethernet contains $($leaks.Count) flows with the TUN source address"}
$from=@{}
$to=@{}
$socks=@{}
foreach($line in $lines){
    if($line -match 'tun.err (\d+) inbound/tun from 172\.31\.254\.1:(\d+)'){$from[$Matches[2]]=$Matches[1]}
    if($line -match 'tun.err (\d+) inbound/tun to (\S+)'){$to[$Matches[1]]=$Matches[2]}
    if($line -match 'tun.err (\d+) outbound/socks to (\S+)'){$socks[$Matches[1]]=$Matches[2]}
}
foreach($line in $lines){
    if($line -match '^(\d\d:\d\d:\d\d) (direct|selected|extra) (tcp|udp).*local=[0-9.]+:(\d+) peer=([0-9.]+):(\d+) (DNS|TLS) (.*)$'){
        $time,$name,$proto,$local,$peer,$port,$result=$Matches[1],$Matches[2],$Matches[3],$Matches[4],$Matches[5],$Matches[6],$Matches[8]
    }elseif($line -match '^(\S+) DISCORD TCP \d+ [0-9.]+:(\d+) -> ([0-9.]+):(\d+)'){
        $time,$name,$proto,$local,$peer,$port,$result=$Matches[1],'Discord','tcp',$Matches[2],$Matches[3],$Matches[4],'<nil>'
    }elseif($line -match '^(\S+) DISCORD UDP \d+ [0-9.]+ (\d+)'){
        $time,$name,$proto,$local,$result=$Matches[1],'Discord','udp',$Matches[2],'unknown'
        $id=$from[$local]
        if($id -and $to[$id]){$peer,$port=$to[$id] -split ':'}
        else{
            $udp=@($flows|Where-Object {$_.Proto -eq 'UDP' -and $_.LocalPort -eq $local})
            if($udp.Count -ne 1){Write-Warning "UDP $local unresolved";continue}
            $peer,$port=$udp[0].Peer,$udp[0].Port
        }
    }else{continue}
    $id=$from[$local]
    $tun=$id -and $to[$id] -eq "${peer}:$port" -and $socks[$id] -eq $to[$id]
    $wire=@($flows|Where-Object {$_.Proto -eq $proto -and $_.LocalPort -eq $local -and $_.Peer -eq $peer -and $_.Port -eq $port -and $_.Sent -gt 0})
    $path=if($wire.LocalIP -contains '172.31.254.1'){'LEAK'}elseif($wire.Count -and $tun){'BOTH'}elseif($wire.Count -and $wire[0].Received){'Ethernet'}elseif($tun){'TUN+SOCKS'}else{'unconfirmed'}
    [pscustomobject]@{Time=$time;Image=$name;Proto=$proto;LocalPort=$local;Peer=$peer;Port=$port;Path=$path;OK=if($result -ne 'unknown'){$result -eq '<nil>'}}
}
