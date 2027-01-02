<#
Installs Arkham for the current user and starts it at every sign-in.
Run from a trusted checkout, as administrator, on the account to be monitored:

    powershell -ExecutionPolicy Bypass -File tools\install.ps1
    powershell -ExecutionPolicy Bypass -File tools\install.ps1 -Uninstall

Run it again to update. Arkham runs as administrator, so it and its own copy of
Python go in Program Files, where other programs cannot change them without
administrator rights. Its data stays in %LOCALAPPDATA%\Arkham, which programs on
this account can still change. Uninstalling keeps that data.
#>
param([switch]$Uninstall)
$ErrorActionPreference = 'Stop'

$task = 'Arkham'
$app = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Arkham'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$admin = [Security.Principal.WindowsBuiltInRole]::Administrator
if (-not ([Security.Principal.WindowsPrincipal]$identity).IsInRole($admin)) {
    throw 'Open PowerShell with "Run as administrator" and try again.'
}

function Stop-Arkham {
    if (Get-ScheduledTask -TaskName $task -TaskPath '\' -ErrorAction SilentlyContinue) {
        Disable-ScheduledTask -TaskName $task | Out-Null
        Stop-ScheduledTask -TaskName $task
        Start-Sleep 3
    }
}

if ($Uninstall) {
    Stop-Arkham
    Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $app) { Remove-Item -LiteralPath $app -Recurse -Force }
    'Arkham was removed. Its data was kept.'
    return
}

# Build and check everything before touching a copy that already works.
$python = (Get-Command python).Source
$base = & $python -I -c 'import sys; print(sys.base_prefix)'
$version = & $python -I -c 'import sys; print(*sys.version_info[:2], sep=str())'
if (-not $base -or -not (Test-Path -LiteralPath "$base\pythonw.exe")) {
    throw "Cannot copy the Python at $python, pythonw.exe was not found."
}
$built = Join-Path $env:TEMP "arkham-$([guid]::NewGuid()).pyz"
& $python -B (Join-Path $PSScriptRoot 'build_endpoint.py') $built
if ($LASTEXITCODE -ne 0) { throw 'Arkham could not be packaged.' }

Stop-Arkham
New-Item -ItemType Directory -Path $app -Force | Out-Null
robocopy $base "$app\python" /MIR /XD site-packages __pycache__ Scripts /R:2 /W:2 /NFL /NDL /NJH /NJS /NP | Out-Null
if ($LASTEXITCODE -ge 8) { throw "Copying Python failed (robocopy $LASTEXITCODE)." }
# With this file Python ignores environment and registry settings, which could
# otherwise point it at code in the user's folders.
Set-Content -LiteralPath "$app\python\python$version._pth" -Value 'Lib', 'DLLs' -Encoding ascii
Copy-Item -LiteralPath $built -Destination "$app\Arkham.pyz" -Force
Remove-Item -LiteralPath $built

& "$app\python\python.exe" -I -B "$app\Arkham.pyz" --help | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'The installed copy does not run.' }

$action = New-ScheduledTaskAction -Execute "$app\python\pythonw.exe" `
    -Argument "-I -B `"$app\Arkham.pyz`" watch" -WorkingDirectory $app
# The second trigger starts Arkham again within five minutes if it stops.
$triggers = @(
    (New-ScheduledTaskTrigger -AtLogOn -User $identity.Name),
    (New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 5))
)
$settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew `
    -ExecutionTimeLimit ([TimeSpan]::Zero) -StartWhenAvailable `
    -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
$principal = New-ScheduledTaskPrincipal -UserId $identity.Name -LogonType Interactive -RunLevel Highest
Register-ScheduledTask -TaskName $task -Action $action -Trigger $triggers `
    -Settings $settings -Principal $principal -Force | Out-Null
Start-ScheduledTask -TaskName $task
Start-Sleep 10
$state = (Get-ScheduledTask -TaskName $task -TaskPath '\').State
if ($state -ne 'Running') { throw "Arkham was installed but is not running ($state)." }
"Arkham is running for $($identity.Name) from $app"
