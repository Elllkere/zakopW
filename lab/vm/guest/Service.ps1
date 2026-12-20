# Disposable WHPX guest only. A second account exercises per-user DPAPI
# and the ACL using a non-elevated native WebView2 process.
if($env:COMPUTERNAME -ne 'ZAKOPW-LAB' -or !(Test-Path C:\Lab\guest.marker) -or $nic.MacAddress -ne '52-54-00-77-00-10'){throw 'Guest only'}
function Start-GuestController {
    if((Get-Service ZakopWNetwork).Status -ne 'Running'){Start-Service -Name ZakopWNetwork}
    $svc=Get-CimInstance Win32_Service -Filter "Name='ZakopWNetwork'"
    if(!$svc.ProcessId -or $svc.State -ne 'Running' -or $svc.StartName -ne 'LocalSystem'){throw 'service not running'}
    $process=Get-Process -Id $svc.ProcessId
    if($process.Path -ne "$clientDir\zakopw.exe"){throw 'unexpected service process'}
    # This process runs as the bootstrap account, not the authorized UI SID.
    $pipe='zakopW-network-v2'
    $probe=New-Object System.IO.Pipes.NamedPipeClientStream('.',$pipe,[IO.Pipes.PipeDirection]::In)
    $denied=$false
    try{$probe.Connect(2000)}catch [UnauthorizedAccessException]{$denied=$true}finally{$probe.Dispose()}
    if(!$denied){throw 'wrong owner admitted'}
    Record-Reality 'SERVICE otherAccountDenied=True'
    Record-Reality 'SERVICE running system=True'
    return $process
}
function Test-ServiceDesktop([string]$source){
    # Run the icon test as the owner of the shell. The service test below
    # runs under a second, non-elevated SID on the same desktop.
    $env:ZAKOPW_DESKTOP_SMOKE='1'
    $smoke=Start-FaultChild desktop-test '-test.run=^TestNativeWindow$ -test.timeout=30s'
    $result=$smoke.StandardOutput.ReadToEndAsync()
    if(!$smoke.WaitForExit(35000)){$smoke.Kill();throw 'tray timeout'}
    if($smoke.ExitCode -ne 0){
        foreach($tag in 'tray registration failed','tray did not restore window','window remained visible','no reply from WebView','Vue did not load'){
            if($result.Result.Contains($tag)){Record-Reality "UI $tag"}
        }
        throw 'owner tray'
    }
    Record-Reality 'UI owner tray registered and window closed to tray'
    $step='prepare'
    $account='ZakopDesktopTest'
    if((Get-Service ZakopWNetwork -ErrorAction SilentlyContinue) -or (Get-LocalUser -Name $account -ErrorAction SilentlyContinue)){throw 'unexpected existing service or account'}
    try{
        $password=ConvertTo-SecureString (([guid]::NewGuid().ToString('N'))+'Aa2!') -AsPlainText -Force
        $user=New-LocalUser -Name $account -Password $password
        $owner=$user.SID.Value
        $credential=New-Object Management.Automation.PSCredential("$env:COMPUTERNAME\$account",$password)
        $users=Get-LocalGroup -SID 'S-1-5-32-545'
        if(!(Get-LocalGroupMember -Group $users | Where-Object SID -eq $user.SID)){Add-LocalGroupMember -Group $users -Member $user}
        $step='files'
        # No unprivileged writers to the service, helper or runtime folder.
        & icacls.exe 'C:\Lab' /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' "*$($owner):(OI)(CI)RX" | Out-Null
        if($LASTEXITCODE){throw 'lab acl'}
        New-Item -ItemType Directory -Path C:\Lab\window|Out-Null
        & icacls.exe 'C:\Lab\window' /grant:r "*$($owner):(OI)(CI)M" | Out-Null
        if($LASTEXITCODE){throw 'window acl'}
        New-Item -ItemType File -Path C:\Lab\service.test|Out-Null
        $step='install'
        & .\zakopw.exe lab-install-service $owner 2>$null
        if($LASTEXITCODE){throw 'service install'}
        Record-Reality 'SERVICE installed manual=True'
        $installed=$true
        $step='desktop'
        if(Test-Path "$PSScriptRoot\XrayDesktop.ps1"){
            . "$PSScriptRoot\XrayDesktop.ps1"
            Test-XrayDesktop
        }else{Test-Desktop $source -WithService}
        $step='remove'
        & .\zakopw.exe lab-remove-service $owner 2>$null
        if($LASTEXITCODE){throw 'remove'}
        $installed=$false
        if(Get-Service ZakopWNetwork -ErrorAction SilentlyContinue){throw 'still registered'}
        Record-Reality 'PASS SERVICE removed=True'
    }catch{
        Record-Reality "SERVICE failed step=$step line=$($_.InvocationInfo.ScriptLineNumber)"
        throw
    }finally{
        if($installed){
            Stop-Service ZakopWNetwork -ErrorAction SilentlyContinue
            & .\zakopw.exe lab-remove-service $owner 2>$null
        }
        if($user){Remove-LocalUser -SID $user.SID -ErrorAction SilentlyContinue}
    }
}
