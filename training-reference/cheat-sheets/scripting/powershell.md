# PowerShell Scripting Cheat Sheet

PowerShell is a shell and scripting language built on .NET. Commands emit objects, and scripts combine those objects with functions, pipelines, and error handling. This sheet focuses on writing and running scripts. For Windows administration cmdlets, see the [PowerShell for Cybersecurity cheat sheet](../windows/powershell.md).

> Run scripts only on systems you own or are authorized to administer. Review a script before executing it, and prefer signed scripts over changing policy to allow unsigned code.

## Contents

- [Shells and script files](#shells-and-script-files)
- [Help and discovery](#help-and-discovery)
- [Variables and types](#variables-and-types)
- [Objects and the pipeline](#objects-and-the-pipeline)
- [Filtering, sorting, and formatting](#filtering-sorting-and-formatting)
- [Operators](#operators)
- [Control flow](#control-flow)
- [Functions and parameters](#functions-and-parameters)
- [Error handling](#error-handling)
- [Files, CSV, and JSON](#files-csv-and-json)
- [Modules](#modules)
- [Jobs](#jobs)
- [Remoting](#remoting)
- [Script structure](#script-structure)
- [Common mistakes](#common-mistakes)
- [Resources](#resources)

## Shells and script files

Windows includes Windows PowerShell 5.1 (`powershell.exe`). PowerShell 7 (`pwsh`) is the current cross-platform release.

```powershell
$PSVersionTable
pwsh
powershell
Get-ExecutionPolicy -List
.\Get-ServiceLog.ps1 -ServiceName WinRM
pwsh -File .\Get-ServiceLog.ps1 -ServiceName WinRM
```

| Item | Meaning |
|------|---------|
| `.ps1` | PowerShell script |
| `.psm1` | Script module |
| `.psd1` | Module manifest or data file |
| `.\script.ps1` | Run a script in the current directory |
| `#Requires -Version 7.0` | Fail unless the required engine is present |

On Windows, the default execution policy blocks scripts. `RemoteSigned` allows local scripts and requires a signature for scripts downloaded from the internet. Execution policy is a safety control, not a security boundary.

PowerShell does not run a script by name alone from the current directory. Use `.\script.ps1`.

## Help and discovery

```powershell
Get-Help Get-Process
Get-Help Get-Process -Examples
Get-Help Get-Process -Full
Get-Help about_Functions
Get-Command *csv*
Get-Command -Verb Get -Noun Service
Get-Member -InputObject (Get-Process | Select-Object -First 1)
Update-Help
```

| Command | Purpose |
|---------|---------|
| `Get-Help` | Show cmdlet, function, or about-topic help |
| `Get-Command` | Find commands by name, verb, or noun |
| `Get-Member` | List properties and methods of an object |
| `Get-Alias` | Show aliases such as `ls` or `cat` |

Aliases are convenient in the interactive shell. Prefer full cmdlet names in scripts.

## Variables and types

```powershell
$name = 'alice'
[int]$count = 3
$enabled = $true
$ports = 22, 80, 443
$user = @{
    Name = 'alice'
    Role = 'analyst'
}

$PSVersionTable.PSVersion
$env:USERNAME
$PWD.Path
$HOME
$null
```

| Syntax | Meaning |
|--------|---------|
| `$name` | Variable |
| `'text'` | Literal string |
| `"Hello $name"` | Expandable string |
| `@(1, 2, 3)` | Array |
| `@{ Key = 'Value' }` | Hashtable |
| `[datetime]'2026-12-27'` | Cast to a type |
| `$env:PATH` | Environment variable |

Variable names are case-insensitive. `$Name` and `$name` are the same variable.

## Objects and the pipeline

PowerShell pipes objects. The next command receives properties and methods.

```powershell
Get-Service |
    Where-Object Status -eq 'Running' |
    Select-Object Name, Status |
    Sort-Object Name
```

Pipeline binding happens by value or by property name:

```powershell
'WinRM', 'wuauserv' | Get-Service
Get-Service | Stop-Service -WhatIf
Get-Process | Get-Member
```

Use `Get-Member` when a pipeline fails. The receiving command may expect a different type or property name.

`$_` and `$PSItem` are the current pipeline object:

```powershell
Get-ChildItem | Where-Object { $_.Length -gt 1MB }
```

## Filtering, sorting, and formatting

```powershell
Get-Process | Where-Object CPU -gt 10
Get-Process | Sort-Object CPU -Descending
Get-Process | Select-Object -First 5 Name, Id, CPU
Get-Service | Group-Object Status
Get-ChildItem | Measure-Object -Property Length -Sum
Get-Process | Format-Table Name, Id -AutoSize
Get-Process | Format-List Name, Id, Path
Get-Process | Out-GridView
```

| Command | Purpose |
|---------|---------|
| `Where-Object` | Keep matching objects |
| `Sort-Object` | Order objects |
| `Select-Object` | Choose properties or a subset |
| `Group-Object` | Group by a property |
| `Measure-Object` | Count, sum, or average |
| `Format-Table` / `Format-List` | Display only |

Format cmdlets produce display objects. Do not pipe formatted output into another processing command. Filter and select first, then format at the end.

## Operators

```powershell
5 -eq 5
'PowerShell' -like 'Power*'
'abc123' -match '\d+'
'alpha' -in 'alpha', 'beta'
Get-Service | Where-Object Name -notin 'WinRM'
-not $enabled
$a -and $b
$ports -contains 443
```

| Operator | Meaning |
|----------|---------|
| `-eq` / `-ne` | Equal / not equal |
| `-gt` / `-ge` / `-lt` / `-le` | Comparisons |
| `-like` / `-notlike` | Wildcard match |
| `-match` / `-notmatch` | Regular expression match |
| `-contains` / `-in` | Collection membership |
| `-and` / `-or` / `-not` | Logical operators |
| `-replace` | Replace with a regex |
| `-split` / `-join` | Split or join strings |

PowerShell comparison operators are case-insensitive by default. Use the `c` prefix, such as `-ceq` or `-clike`, when case matters.

## Control flow

```powershell
if ($count -gt 0) {
    'Items found'
} elseif ($count -eq 0) {
    'No items'
} else {
    'Invalid count'
}

switch ($status) {
    'Running' { 'Service is up' }
    'Stopped' { 'Service is down' }
    default   { "Unknown status: $status" }
}

foreach ($port in $ports) {
    "Port $port"
}

for ($i = 0; $i -lt 3; $i++) {
    $i
}

while ($count -gt 0) {
    $count--
}
```

`break` leaves a loop. `continue` skips to the next iteration. In a pipeline, prefer `Where-Object` and `ForEach-Object` when you are transforming a stream of objects.

```powershell
Get-ChildItem -File | ForEach-Object {
    $_.FullName
}
```

## Functions and parameters

```powershell
function Get-LargeFile {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Path,

        [int]$MinimumMB = 10
    )

    Get-ChildItem -Path $Path -File -Recurse |
        Where-Object Length -gt ($MinimumMB * 1MB)
}

Get-LargeFile -Path C:\Temp -MinimumMB 50
```

| Feature | Purpose |
|---------|---------|
| `param()` | Declare inputs |
| `[CmdletBinding()]` | Enable common parameters such as `-Verbose` |
| `Mandatory` | Require a parameter |
| `ValidateSet()` | Restrict allowed values |
| `begin` / `process` / `end` | Pipeline-aware function blocks |
| `return` | Exit the function; other output is still emitted |

Use approved verbs from `Get-Verb`. Name functions in `Verb-Noun` form so they behave like cmdlets.

Scripts take parameters the same way:

```powershell
param(
    [string]$ComputerName = $env:COMPUTERNAME
)
```

## Error handling

```powershell
$ErrorActionPreference = 'Stop'

try {
    Get-Item -Path C:\missing.txt -ErrorAction Stop
} catch {
    Write-Error "Failed: $($_.Exception.Message)"
} finally {
    Write-Verbose 'Cleanup complete'
}

Get-Item -Path C:\Temp -ErrorAction SilentlyContinue
```

| Setting | Effect |
|---------|--------|
| `-ErrorAction Stop` | Turn a non-terminating error into a terminating error |
| `-ErrorAction Continue` | Report the error and keep going |
| `-ErrorAction SilentlyContinue` | Suppress the error and keep going |
| `$LASTEXITCODE` | Exit code of the last native command |
| `$?` | `$true` if the last command succeeded |

`try` / `catch` only catches terminating errors unless you set `-ErrorAction Stop`. Check native executables with `$LASTEXITCODE`, not only `$?`.

## Files, CSV, and JSON

```powershell
Get-ChildItem -Path C:\Logs -Filter *.log
Get-Content -Path .\notes.txt
Get-Content -Path .\notes.txt -Tail 20
Set-Content -Path .\out.txt -Value 'done'
Add-Content -Path .\out.txt -Value 'more'
Copy-Item .\a.txt .\b.txt
Move-Item .\b.txt .\archive\
Remove-Item .\scratch.txt
Test-Path .\out.txt

Import-Csv .\hosts.csv
Get-Service | Export-Csv .\services.csv -NoTypeInformation
Get-Content .\config.json | ConvertFrom-Json
$user | ConvertTo-Json
```

| Command | Purpose |
|---------|---------|
| `Get-Content` | Read a file |
| `Set-Content` / `Add-Content` | Write or append text |
| `Import-Csv` / `Export-Csv` | Work with CSV objects |
| `ConvertFrom-Json` / `ConvertTo-Json` | Work with JSON |
| `Test-Path` | Check whether a path exists |

`Import-Csv` returns objects, so you can filter on column names:

```powershell
Import-Csv .\hosts.csv | Where-Object Role -eq 'web'
```

## Modules

```powershell
Get-Module -ListAvailable
Import-Module Microsoft.PowerShell.Management
Get-Command -Module Microsoft.PowerShell.Utility
Find-Module Pester
Install-Module Pester -Scope CurrentUser
```

A script module is a `.psm1` file, often paired with a `.psd1` manifest. Put reusable functions in a module instead of copying them between scripts.

```powershell
# Tools.psm1
function Get-ToolsVersion { '1.0.0' }
Export-ModuleMember -Function Get-ToolsVersion
```

Install modules from a trusted repository, and pin versions in automation when repeatability matters.

## Jobs

```powershell
Start-Job -ScriptBlock { Get-Process | Measure-Object }
Get-Job
Receive-Job -Id 1 -Keep
Wait-Job -Id 1
Remove-Job -Id 1

Get-Service | ForEach-Object -Parallel {
    $_.Name
} -ThrottleLimit 4
```

Jobs run work in the background. `ForEach-Object -Parallel` requires PowerShell 7. Collect results explicitly; background jobs do not print to the current console until you receive them.

## Remoting

```powershell
Test-WSMan server01
Invoke-Command -ComputerName server01 -ScriptBlock { Get-Service WinRM }
Invoke-Command -ComputerName server01, server02 -FilePath .\Get-ServiceLog.ps1
Enter-PSSession -ComputerName server01
```

Remoting requires configuration, authentication, and authorization on the target. Use it only on systems you administer. Prefer `Invoke-Command` with a script block or file over copying commands into an interactive session.

## Script structure

```powershell
#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$Path
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Write-Log {
    param([string]$Message)
    $stamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    "$stamp $Message"
}

try {
    if (-not (Test-Path -Path $Path)) {
        throw "Path not found: $Path"
    }

    Get-ChildItem -Path $Path -File |
        ForEach-Object { Write-Log $_.FullName }
} catch {
    Write-Error $_
    exit 1
}
```

Useful habits:

- Start with `[CmdletBinding()]` and a `param()` block
- Turn on strict mode while developing
- Use `Write-Verbose` and `Write-Warning` for operator messages
- Return objects, not formatted text
- Sign production scripts
- Keep credentials out of source files; use `Get-Credential` or a secret store

## Common mistakes

| Mistake | Better approach |
|---------|-----------------|
| Running `script.ps1` from the current directory | Use `.\script.ps1` |
| Piping `Format-Table` into `Export-Csv` | Export the objects, then format for display |
| Comparing with `=` | Use `-eq` |
| Expecting `catch` to handle every error | Add `-ErrorAction Stop` |
| Using aliases in shared scripts | Write full cmdlet names |
| Treating PowerShell like Bash text pipelines | Inspect objects with `Get-Member` |
| Storing passwords in a `.ps1` file | Prompt or retrieve secrets at runtime |
| Changing execution policy to `Unrestricted` | Sign scripts and use `RemoteSigned` or `AllSigned` |

## Resources

- [PowerShell documentation](https://learn.microsoft.com/en-us/powershell/)
- [about_Scripts](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_scripts)
- [about_Functions](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_functions)
- [about_Pipelines](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_pipelines)
- [about_Execution_Policies](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_execution_policies)
- [PowerShell for Cybersecurity](../windows/powershell.md)
- [Regular Expressions](./regex.md)
