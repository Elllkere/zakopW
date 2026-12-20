# Fresh offline snapshot only. Do not mount real user data in this fixture.
$ErrorActionPreference='Stop'
if($env:COMPUTERNAME -ne 'ZAKOPW-LAB' -or !(Test-Path C:\Lab\guest.marker) -or @(Get-NetAdapter -Physical).Count){throw 'Offline lab only'}
$port=New-Object System.IO.Ports.SerialPort 'COM1',115200
$port.Open()
function Record-UAC([string]$line){$port.WriteLine("$(Get-Date -Format HH:mm:ss) $line")}
try {
    Record-UAC 'START UAC'
    $policy=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    Record-UAC "UAC enabled=$($policy.EnableLUA) secure=$($policy.PromptOnSecureDesktop) userPrompt=$($policy.ConsentPromptBehaviorUser) secureBoot=$(Confirm-SecureBootUEFI)"
    if($policy.EnableLUA -ne 1 -or $policy.PromptOnSecureDesktop -ne 1 -or !$policy.ConsentPromptBehaviorUser){throw 'UAC policy'}
    if(Get-Service ZakopWNetwork -ErrorAction SilentlyContinue){throw 'installation exists'}
    $password=ConvertTo-SecureString (Get-Content "$PSScriptRoot\fixture.txt" -First 1) -AsPlainText -Force
    $admin=New-LocalUser -Name 'LabElevate' -Password $password
    Add-LocalGroupMember -SID 'S-1-5-32-544' -Member $admin
    $userPassword=ConvertTo-SecureString (([guid]::NewGuid().ToString('N'))+'Aa2!') -AsPlainText -Force
    $user=New-LocalUser -Name 'LabDesktop' -Password $userPassword
    $owner=$user.SID.Value
    if(!(Get-LocalGroupMember -SID 'S-1-5-32-545' | Where-Object SID -eq $user.SID)){Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $user}
    if(Get-LocalGroupMember -SID 'S-1-5-32-544' | Where-Object SID -eq $user.SID){throw 'not a standard user'}
    $cred=New-Object Management.Automation.PSCredential("$env:COMPUTERNAME\LabDesktop",$userPassword)
    $folder='C:\Lab\Portable 0151'
    Expand-Archive -LiteralPath "$PSScriptRoot\zakopW-Portable-x64.zip" -DestinationPath $folder
    & icacls.exe $folder /grant:r "*$($owner):(OI)(CI)M" | Out-Null
    if($LASTEXITCODE){throw 'ACL'}
    $app=Start-Process -FilePath "$folder\zakopW-Desktop.exe" -WorkingDirectory $folder -LoadUserProfile -Credential $cred -PassThru
    $running=Get-CimInstance Win32_Process -Filter "ProcessId=$($app.Id)"
    if((Invoke-CimMethod -InputObject $running -MethodName GetOwnerSid).Sid -ne $owner){throw 'wrong owner'}
    Record-UAC 'UI standardUser=True'
    $last=''
    while(!$app.HasExited){
        $prompt=!!(Get-Process consent -ErrorAction SilentlyContinue)
        $svc=Get-Service ZakopWNetwork -ErrorAction SilentlyContinue
        $sid=(Get-ItemProperty HKLM:\Software\zakopW\Network -ErrorAction SilentlyContinue).OwnerSID
        $driver=!!(Get-Service ProtonVPNCallout -ErrorAction SilentlyContinue)
        $state="prompt=$prompt service=$($svc.Status) correctOwner=$($owner -eq $sid) driver=$driver"
        if($state -ne $last){Record-UAC $state;$last=$state}
        Start-Sleep -Milliseconds 350
    }
    Record-UAC "END UAC removed=$(!(Get-Service ZakopWNetwork -ErrorAction SilentlyContinue)) filesGone=$(!(Test-Path "$env:ProgramFiles\zakopW Network\zakopw.exe"))"
}catch{
    Record-UAC "FAILED line=$($_.InvocationInfo.ScriptLineNumber) type=$($_.Exception.GetType().Name)"
}finally{$port.Dispose()}
