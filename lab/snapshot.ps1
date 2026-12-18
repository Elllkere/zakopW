param(
    [Parameter(Mandatory)][string]$Name,
    [Parameter(Mandatory)][ipaddress[]]$Targets
)
$ErrorActionPreference = "Stop"
if ($Name -notmatch '^[a-zA-Z0-9_-]+$') { throw 'Use a simple snapshot name' }
Get-NetRoute -PolicyStore ActiveStore |
    Select-Object InterfaceIndex,InterfaceAlias,DestinationPrefix,NextHop,RouteMetric,InterfaceMetric,Protocol |
    Sort-Object DestinationPrefix,InterfaceIndex,NextHop |
    Export-Csv -NoTypeInformation "$Name-routes.csv"
Get-DnsClientServerAddress |
    Select-Object InterfaceIndex,InterfaceAlias,AddressFamily,@{n='Servers';e={$_.ServerAddresses -join ','}} |
    Export-Csv -NoTypeInformation "$Name-dns.csv"
foreach ($target in $Targets) {
    Find-NetRoute -RemoteIPAddress $target.IPAddressToString |
        Select-Object @{n='Target';e={$target.IPAddressToString}},InterfaceIndex,InterfaceAlias,IPAddress,DestinationPrefix,NextHop |
        Export-Csv -NoTypeInformation -Append "$Name-best.csv"
}
