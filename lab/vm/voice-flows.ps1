# Summarize only the guest Ethernet header capture. No host interfaces.
param([int]$Seconds=0,[switch]$All,[switch]$Details,[ValidatePattern('^(voice|wfp[0-9]+)$')][string]$Run='voice')
$dir=Join-Path $PSScriptRoot "..\..\.tools\vm\$Run"
$trace=Get-ChildItem "$dir\headers-*.pcap" | Sort-Object Name -Descending | Select-Object -First 1
if(!$trace){throw 'No QEMU header capture'}
$stream=[IO.File]::Open($trace.FullName,'Open','Read','ReadWrite')
$br=[IO.BinaryReader]::new($stream)
$flows=@{}
$start=if($Seconds){[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()-$Seconds}else{0}
try{
    if($br.ReadUInt32() -ne 2712847316){throw 'Invalid trace'}
    $stream.Position=16
    if($br.ReadUInt32() -ne 42 -or $br.ReadUInt32() -ne 1){throw 'Not a lab header-only trace'}
    $limit=$stream.Length
    while($stream.Position+16 -le $limit){
        $t=$br.ReadUInt32()
        $us=$br.ReadUInt32()
        $size=$br.ReadUInt32()
        $wire=$br.ReadUInt32()
        if($size -gt 42){throw 'Invalid record'}
        if($stream.Position+$size -gt $limit){break}
        if($t -lt $start -or $size -lt 38){$stream.Position+=$size;continue}
        $b=$br.ReadBytes($size)
        if($b[12] -ne 8 -or $b[13] -ne 0 -or $b[14] -ne 69 -or $b[23] -notin 6,17 -or ($b[20] -band 31) -or $b[21]){continue}
        $src=$b[26..29] -join '.'
        $dst=$b[30..33] -join '.'
        $sp=[int]$b[34]*256+$b[35]
        $dp=[int]$b[36]*256+$b[37]
        $udp=$b[23] -eq 17
        if($src -in '10.0.2.15','172.31.254.1'){$send=$true;$localIP=$src}
        elseif($dst -in '10.0.2.15','172.31.254.1'){$send=$false;$localIP=$dst;$dst=$src;$sp,$dp=$dp,$sp}
        else{continue}
        if(!$All -and (!$udp -or $dp -in 53,67,123,137,138,5353,5355)){continue}
        $proto=if($udp){'UDP'}else{'TCP'}
        if($Details){
            [pscustomobject]@{
                Time=[DateTimeOffset]::FromUnixTimeSeconds($t).AddTicks(10L*$us).ToLocalTime().ToString('HH:mm:ss.fff')
                Proto=$proto;LocalIP=$localIP;LocalPort=$sp;Peer=$dst;Port=$dp
                Direction=if($send){'out'}else{'in'}
                WireBytes=$wire
            }
            continue
        }
        $key="$proto/$localIP/$sp/$dst/$dp"
        if(!$flows.ContainsKey($key)){
            $flows[$key]=[pscustomobject]@{Proto=$proto;LocalIP=$localIP;LocalPort=$sp;Peer=$dst;Port=$dp;Sent=0;Received=0;Last=0}
        }
        $f=$flows[$key]
        if($send){$f.Sent++}else{$f.Received++}
        $f.Last=$t
    }
}finally{$br.Dispose()}
$flows.Values|Sort-Object Last -Descending
