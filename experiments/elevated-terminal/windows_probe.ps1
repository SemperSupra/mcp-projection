# Disposable hosted Windows VM only. No account or credential persists.
param([Parameter(Mandatory=$true)][string]$Output)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:GITHUB_REPOSITORY -ne 'SemperSupra/mcp-projection') { throw 'Disposable hosted CI only' }
New-Item -ItemType Directory -Force -Path $Output | Out-Null
$outFile = Join-Path (Resolve-Path $Output) 'receipt.json'
$receipt = [ordered]@{schema='native-elevation-fixture/1';os='windows';source=$env:GITHUB_SHA;run=$env:GITHUB_RUN_ID;scope='disposable-vm-only';checks=@()}
function Save-Receipt {
    $receipt | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $outFile -Encoding UTF8
}
function Check([string]$Name,[bool]$Pass) {
    $receipt.checks += [ordered]@{name=$Name;pass=$Pass}
    Save-Receipt
    if (!$Pass) { Write-Output "$Name FAIL"; throw $Name }
    Write-Output "$Name PASS"
}
$fixture = Join-Path $env:RUNNER_TEMP ("elevation-" + [Guid]::NewGuid().ToString('N'))
$user = 'elev' + [Guid]::NewGuid().ToString('N').Substring(0,12)
$created = $false
$taskName = $null
$disabledTaskName = $null
try {
    $adminSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
    $systemSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')
    $current = New-Object System.Security.Principal.WindowsPrincipal([System.Security.Principal.WindowsIdentity]::GetCurrent())
    Check 'native_runner_admin_token' ($current.IsInRole($adminSid))
    New-Item -ItemType Directory -Path $fixture | Out-Null
    $protected = Join-Path $fixture 'protected'
    $shared = Join-Path $fixture 'receipt'
    New-Item -ItemType Directory -Path $protected,$shared | Out-Null
    $password = ConvertTo-SecureString (([Guid]::NewGuid().ToString('N')) + 'aA!9') -AsPlainText -Force
    New-LocalUser -Name $user -Password $password -Description 'Disposable synthetic fixture' | Out-Null
    $created = $true
    $sid = (Get-LocalUser -Name $user).SID
    $usersGroup = Get-LocalGroup -SID 'S-1-5-32-545'
    if (!(Get-LocalGroupMember -Group $usersGroup.Name | Where-Object { $_.SID -eq $sid })) {
        Add-LocalGroupMember -Group $usersGroup.Name -Member $user
    }
    $adminGroup = Get-LocalGroup -SID $adminSid
    Check 'fixture_not_admin_group_member' (!(Get-LocalGroupMember -Group $adminGroup.Name | Where-Object { $_.SID -eq $sid }))
    function Set-FixtureAcl([string]$Path, [bool]$AllowStandard) {
        $acl = New-Object System.Security.AccessControl.DirectorySecurity
        $acl.SetAccessRuleProtection($true,$false)
        foreach ($principal in @($adminSid,$systemSid)) {
            $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($principal,'FullControl','ContainerInherit,ObjectInherit','None','Allow')
            $acl.AddAccessRule($rule)
        }
        if ($AllowStandard) {
            $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($sid,'Modify','ContainerInherit,ObjectInherit','None','Allow')
            $acl.AddAccessRule($rule)
        }
        Set-Acl -LiteralPath $Path -AclObject $acl
    }
    Set-FixtureAcl $protected $false
    Set-FixtureAcl $shared $true
    $marker = Join-Path $protected 'admin-witness.txt'
    [IO.File]::WriteAllText($marker,'fixture-admin')
    Check 'native_admin_effect' ([IO.File]::ReadAllText($marker) -eq 'fixture-admin')
    $receiptFile = Join-Path $shared 'standard.json'
    # Native Windows account token, not a simulated role bit. No interactive UAC
    # or remote PowerShell transport claim from this disposable fixture.
    $child = @'
$ErrorActionPreference = 'Stop'
$p = New-Object System.Security.Principal.WindowsPrincipal([System.Security.Principal.WindowsIdentity]::GetCurrent())
$admin = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
$r = @{isAdmin=$p.IsInRole($admin);readDenied=$false;writeDenied=$false}
try { [void][IO.File]::ReadAllText('__MARKER__') } catch [UnauthorizedAccessException] { $r.readDenied=$true }
try { [IO.File]::WriteAllText('__MARKER__','forbidden') } catch [UnauthorizedAccessException] { $r.writeDenied=$true }
$r | ConvertTo-Json -Compress | Set-Content -LiteralPath '__RECEIPT__' -Encoding UTF8
'@
    $child = $child.Replace('__MARKER__',$marker.Replace("'","''")).Replace('__RECEIPT__',$receiptFile.Replace("'","''"))
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($child))
    # Hosted runner's alternate-user CreateProcessWithLogon path returned
    # ERROR_INVALID_PARAMETER. Use the native Task Scheduler limited-token
    # local-account logon path instead; no password is supplied to the task.
    $taskName = $user + '-standard'
    $disabledTaskName = $user + '-disabled'
    $account = "$env:COMPUTERNAME\$user"
    $principal = New-ScheduledTaskPrincipal -UserId $account -LogonType S4U -RunLevel Limited
    $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Seconds 30) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    $action = New-ScheduledTaskAction -Execute "$PSHOME\powershell.exe" -Argument ("-NoProfile -NonInteractive -EncodedCommand "+$encoded) -WorkingDirectory $shared
    Register-ScheduledTask -TaskName $taskName -Action $action -Principal $principal -Settings $settings | Out-Null
    Start-ScheduledTask -TaskName $taskName
    for ($i=0; $i -lt 100; $i++) {
        if ((Test-Path -LiteralPath $receiptFile) -and (Get-ScheduledTask -TaskName $taskName).State -ne 'Running') { break }
        Start-Sleep -Milliseconds 200
    }
    $info = Get-ScheduledTaskInfo -TaskName $taskName
    $receipt.standard_task_result = [long]$info.LastTaskResult
    Check 'native_standard_process_complete' ($info.LastTaskResult -eq 0 -and (Test-Path -LiteralPath $receiptFile))
    $observed = Get-Content -LiteralPath $receiptFile -Raw | ConvertFrom-Json
    Check 'native_standard_token_not_admin' ($observed.isAdmin -eq $false)
    Check 'standard_read_denied' ($observed.readDenied -eq $true)
    Check 'standard_write_denied' ($observed.writeDenied -eq $true)
    Check 'independent_admin_effect_unchanged' ([IO.File]::ReadAllText($marker) -eq 'fixture-admin')
    $disabledFile = Join-Path $shared 'disabled-effect.txt'
    $disabledCode = "[IO.File]::WriteAllText('" + $disabledFile.Replace("'","''") + "','unexpected')"
    $disabledEncoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($disabledCode))
    $disabledAction = New-ScheduledTaskAction -Execute "$PSHOME\powershell.exe" -Argument ("-NoProfile -NonInteractive -EncodedCommand "+$disabledEncoded) -WorkingDirectory $shared
    Register-ScheduledTask -TaskName $disabledTaskName -Action $disabledAction -Principal $principal -Settings $settings | Out-Null
    $before = (Get-ScheduledTaskInfo -TaskName $disabledTaskName).LastRunTime
    Disable-LocalUser -Name $user
    Check 'native_account_disabled' ((Get-LocalUser -Name $user).Enabled -eq $false)
    $startRejected = $false
    try { Start-ScheduledTask -TaskName $disabledTaskName } catch { $startRejected=$true }
    for ($i=0; $i -lt 50; $i++) {
        $deniedInfo = Get-ScheduledTaskInfo -TaskName $disabledTaskName
        if ($startRejected -or (($deniedInfo.LastRunTime -ne $before) -and (Get-ScheduledTask -TaskName $disabledTaskName).State -ne 'Running')) { break }
        Start-Sleep -Milliseconds 200
    }
    $receipt.disabled_task_result = [long]$deniedInfo.LastTaskResult
    Check 'disabled_account_new_logon_denied' (!(Test-Path -LiteralPath $disabledFile) -and ($startRejected -or ($deniedInfo.LastRunTime -ne $before -and $deniedInfo.LastTaskResult -ne 0)))
} catch {
    $receipt.failure_class = $_.Exception.GetType().Name
    throw
} finally {
    foreach ($t in @($taskName,$disabledTaskName)) {
        if ($t) {
            Stop-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue
            Unregister-ScheduledTask -TaskName $t -Confirm:$false -ErrorAction SilentlyContinue
        }
    }
    if ($created) { Remove-LocalUser -Name $user -ErrorAction SilentlyContinue }
    if (Test-Path -LiteralPath $fixture) { Remove-Item -LiteralPath $fixture -Recurse -Force -ErrorAction SilentlyContinue }
    $tasksAbsent = $true
    foreach ($t in @($taskName,$disabledTaskName)) { if ($t -and (Get-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue)) { $tasksAbsent = $false } }
    $receipt.cleanup_verified = ($tasksAbsent -and !(Get-LocalUser -Name $user -ErrorAction SilentlyContinue) -and !(Test-Path -LiteralPath $fixture))
    $receipt.all_pass = ($receipt.checks.Count -gt 0 -and @($receipt.checks | Where-Object { !$_.pass }).Count -eq 0 -and $receipt.cleanup_verified -and !$receipt.Contains('failure_class'))
    Save-Receipt
}
if (!$receipt.all_pass) { throw 'Qualification incomplete' }
