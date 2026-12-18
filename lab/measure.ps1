# Run in a lab client. The label records the externally selected scenario.
param(
    [Parameter(Mandatory)][ValidateSet("direct","selective","control","global")][string]$Scenario,
    [Parameter(Mandatory)][uri]$Url,
    [ValidateRange(1,10000)][int]$Count = 30,
    [int[]]$ProcessIds = @(),
    [string]$Output = "measure.csv"
)
$ErrorActionPreference = 'Stop'
if ($Url.Scheme -ne 'https') { throw 'Use an HTTPS test origin' }
function Get-LabResourceUsage {
    $cpu = 0.0
    $ram = 0
    foreach ($processId in $ProcessIds) {
        $p = Get-Process -Id $processId
        $cpu += $p.TotalProcessorTime.TotalSeconds
        $ram += $p.WorkingSet64
    }
    [pscustomobject]@{CPU=$cpu; RAM=$ram}
}
for ($i=1; $i -le $Count; $i++) {
    $before = Get-LabResourceUsage
    $json = & curl.exe -q --noproxy '*' --http1.1 --silent --show-error --max-time 30 --output NUL --write-out '%{json}' --url $Url.AbsoluteUri
    $exitCode = $LASTEXITCODE
    $after = Get-LabResourceUsage
    if (!$json) { throw "No curl result (exit $exitCode)" }
    $r = $json | ConvertFrom-Json
    [pscustomobject]@{
        utc=[DateTime]::UtcNow.ToString('o')
        scenario=$Scenario
        run=$i
        exit_code=$exitCode
        status=$r.http_code
        remote=$r.remote_ip
        local=$r.local_ip
        dns_ms=1000*$r.time_namelookup
        tcp_ms=1000*($r.time_connect-$r.time_namelookup)
        tls_ms=1000*($r.time_appconnect-$r.time_connect)
        ttfb_ms=1000*$r.time_starttransfer
        total_ms=1000*$r.time_total
        download_Bps=$r.speed_download
        cpu_ms=1000*($after.CPU-$before.CPU)
        working_set_bytes=$after.RAM
    } | Export-Csv -NoTypeInformation -Append -Path $Output
}
