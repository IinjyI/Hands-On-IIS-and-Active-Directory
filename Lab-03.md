# Lab 03: PowerShell Refresher for Administrators

IIS, Active Directory and NTFS are all administered through PowerShell, and every lab in this series is written in it. This lab is a refresher on the handful of PowerShell ideas the rest of the series leans on — and on the traps that catch people who treat it like a text shell.

We will cover the following topics:

- Objects, not text: why PowerShell output is not a string
- Exchanging objects as JSON, and three serialization traps
- Filter left, format right
- Terminating and non-terminating errors, and native exit codes
- Native programs: aliases, command lines and encoded commands
- Idempotent scripts: running the same change twice safely
- Modules, including the series' own

## 1. Objects, Not Text

Classic command-line tools print text, and scripts parse that text. PowerShell cmdlets emit **.NET objects**; what you see on screen is just one rendering of them. Compare the two ways of asking about the Print Spooler service:

```powershell
Import-Module .\WinLab.psm1 -Force

sc.exe query Spooler
Get-Service Spooler | Select-Object Name, DisplayName, Status, StartType | Format-List
```

```text
SERVICE_NAME: Spooler
        TYPE               : 110  WIN32_OWN_PROCESS  (interactive)
        STATE              : 4  RUNNING
                                (STOPPABLE, NOT_PAUSABLE, IGNORES_SHUTDOWN)
        WIN32_EXIT_CODE    : 0  (0x0)
        SERVICE_EXIT_CODE  : 0  (0x0)
        CHECKPOINT         : 0x0
        WAIT_HINT          : 0x0

Name        : Spooler
DisplayName : Print Spooler
Status      : Running
StartType   : Automatic
```

Note the `.exe`: in PowerShell, `sc` on its own is an alias for `Set-Content`, so `sc query Spooler` would quietly write a file called `query`. More on aliases in section 5.

To get the state out of `sc.exe`'s output you would have to find the line that starts with `STATE`, split it, and hope the format never changes. With PowerShell you ask for the `Status` property, which is not even a string, but a typed value you can compare. The object carries far more than either rendering shows:

```powershell
$spooler = Get-Service Spooler
"Status is a $($spooler.Status.GetType().FullName); running: $($spooler.Status -eq 'Running')"
''
(Get-Member -InputObject $spooler -MemberType Property).Name -join ', '
```

```text
Status is a System.ServiceProcess.ServiceControllerStatus; running: True

CanPauseAndContinue, CanShutdown, CanStop, Container, DependentServices, DisplayName, MachineName, ServiceHandle, ServiceName, ServicesDependedOn, ServiceType, Site, StartType, Status
```

## 2. Exchanging Objects as JSON

Objects stay objects only inside PowerShell. To hand them to anything else — a REST API, a configuration file, a monitoring system, another language — the usual bridge is JSON, with `ConvertTo-Json` and `ConvertFrom-Json`. It works well, with three traps worth seeing once.

**Trap 1: enumerations become numbers.** Windows PowerShell 5.1 serialises enum values as their underlying integers:

```powershell
Get-Service Spooler, W32Time | Select-Object Name, Status, StartType | ConvertTo-Json
```

```text
[
    {
        "Name":  "Spooler",
        "Status":  4,
        "StartType":  2
    },
    {
        "Name":  "W32Time",
        "Status":  1,
        "StartType":  3
    }
]
```

`"Status": 4` is `Running` and `"StartType": 2` is `Automatic` — meaningful only if you know the enum. The fix is to convert to strings before serialising, with a calculated property:

```powershell
Get-Service Spooler, W32Time |
    Select-Object Name, @{ n = 'Status'; e = { "$($_.Status)" } }, @{ n = 'StartType'; e = { "$($_.StartType)" } } |
    ConvertTo-Json -Compress
```

```text
[{"Name":"Spooler","Status":"Running","StartType":"Automatic"},{"Name":"W32Time","Status":"Stopped","StartType":"Manual"}]
```

**Trap 2: one result is not a list.** `ConvertTo-Json` turns a single object into a JSON object, and two or more into a JSON array — so code on the other side that loops over the result works until the day the query returns exactly one item:

```powershell
"one : " + (Get-Service Spooler | Select-Object Name | ConvertTo-Json -Compress)
"two : " + (Get-Service Spooler, W32Time | Select-Object Name | ConvertTo-Json -Compress)
"safe: " + (ConvertTo-Json -Compress -InputObject @(Get-Service Spooler | Select-Object Name)) + "   <- -InputObject @(...) is always a list"
```

```text
one : {"Name":"Spooler"}
two : [{"Name":"Spooler"},{"Name":"W32Time"}]
safe: [{"Name":"Spooler"}]   <- -InputObject @(...) is always a list
```

PowerShell itself has the same trap. A pipeline that returns one object gives you that object, not a one-element array, and indexing into a single string picks a *character*:

```powershell
$names = (Get-Service Spooler).Name
"one result, [0]      : $($names[0])"
$names = @((Get-Service Spooler).Name)
"wrapped in @(), [0]  : $($names[0])"
```

```text
one result, [0]      : S
wrapped in @(), [0]  : Spooler
```

The labs wrap results in `@(...)` whenever the count matters.

**Trap 3: depth.** `ConvertTo-Json` stops at a depth of 2 by default, and in Windows PowerShell 5.1 it does so silently, turning anything deeper into its type name:

```powershell
$config = [pscustomobject]@{ site = @{ pool = @{ identity = @{ type = 'ApplicationPoolIdentity' } } } }
"default depth : " + ($config | ConvertTo-Json -Compress)
"-Depth 5      : " + ($config | ConvertTo-Json -Compress -Depth 5)
```

```text
default depth : {"site":{"pool":{"identity":"System.Collections.Hashtable"}}}
-Depth 5      : {"site":{"pool":{"identity":{"type":"ApplicationPoolIdentity"}}}}
```

With all three handled, here is every service on this machine, counted by state and start type and drawn with .NET's built-in charting through the module's `Save-LabChart`:

```powershell
$services = Get-Service | Select-Object Name, @{ n = 'Status'; e = { "$($_.Status)" } }, @{ n = 'StartType'; e = { "$($_.StartType)" } }
"$($services.Count) services"
$services | Group-Object StartType, Status | Sort-Object Count -Descending | Format-Table Count, Name -AutoSize

$types = 'Automatic', 'Manual', 'Disabled'
$count = { param($type, $status) @($services | Where-Object { $_.StartType -eq $type -and $_.Status -eq $status }).Count }
Save-LabChart -Path Misc/lab03_services.png -Type StackedBar -Labels -Height 260 -Category $types `
    -Title 'Services on this machine, by start type' -YTitle 'services' -Series @(
        @{ Name = 'Running'; Color = '#55A868'; Values = @($types | ForEach-Object { & $count $_ 'Running' }) }
        @{ Name = 'Stopped'; Color = '#C44E52'; Values = @($types | ForEach-Object { & $count $_ 'Stopped' }) })
```

```text
316 services

Count Name
----- ----
  150 Manual, Stopped
   89 Automatic, Running
   58 Manual, Running
   11 Disabled, Stopped
    7 Automatic, Stopped
    1 , Stopped

saved Misc/lab03_services.png
```

![Services on this machine, by start type](Misc/lab03_services.png)

## 3. Filter Left, Format Right

Two rules of thumb that are really one: do the filtering as early as possible in the pipeline, and do the formatting as late as possible.

**Filter left.** Many cmdlets accept a filter that is applied *by the provider*, before any objects are created. `Where-Object` filters after every object has been built and sent down the pipeline. On a large folder the difference is measurable:

```powershell
$dir = Join-Path $env:SystemRoot 'System32'
$left = Measure-Command { Get-ChildItem $dir -Filter *.dll | Out-Null }
$right = Measure-Command { Get-ChildItem $dir | Where-Object Name -like '*.dll' | Out-Null }
'{0,6:N0} ms with -Filter' -f $left.TotalMilliseconds
'{0,6:N0} ms with Where-Object' -f $right.TotalMilliseconds
```

```text
    61 ms with -Filter
   131 ms with Where-Object
```

The same rule matters even more against Active Directory: `Get-ADUser -Filter "Department -eq 'Finance'"` makes the domain controller do the filtering, while `Get-ADUser -Filter * | Where-Object Department -eq 'Finance'` downloads every user first.

**Format right.** `Format-Table` and `Format-List` do not return your objects; they return *formatting instructions*. Anything after them in the pipeline receives the instructions, not the data:

```powershell
Get-Service Spooler | Format-Table Name, Status | ForEach-Object { $_.GetType().Name }
```

```text
FormatStartData
GroupStartData
FormatEntryData
GroupEndData
FormatEndData
```

Those five objects describe table headers, column widths and where each group starts and ends — the service itself is gone. Use `Select-Object` to choose properties, and keep `Format-*` (and `Out-String`) for the very end, only when a human will read the result.

## 4. Errors and Exit Codes

PowerShell has two kinds of errors, and they behave very differently in scripts:

- **Non-terminating** errors are reported and the command carries on with the next item. Most cmdlet errors (a missing file, an inaccessible folder) are this kind.
- **Terminating** errors stop the command and can be caught with `try`/`catch`.

`-ErrorAction Stop` turns the first kind into the second, which is almost always what a deployment script wants:

```powershell
try   { Get-Item 'C:\does\not\exist' -ErrorAction SilentlyContinue; 'no exception: execution just carried on' }
catch { 'caught (never printed)' }
try   { Get-Item 'C:\does\not\exist' -ErrorAction Stop; 'not reached' }
catch { "caught: $($_.Exception.GetType().Name)" }
```

```text
no exception: execution just carried on
caught: ItemNotFoundException
```

Native programs such as `icacls`, `appcmd` and `setspn` do not throw at all: they set an **exit code**, which PowerShell puts in `$LASTEXITCODE`, and a script that does not check it will happily continue after a failed permission change. Not even `$ErrorActionPreference = 'Stop'` changes that in Windows PowerShell 5.1.

```powershell
$output = icacls.exe 'C:\does\not\exist' /grant '*S-1-5-32-545:(R)' 2>&1
"exit code: $LASTEXITCODE"
$output | ForEach-Object { "$_" }
```

```text
exit code: 3
C:\does\not\exist: The system cannot find the path specified.
Successfully processed 0 files; Failed processing 1 files
```

`2>&1` merges the program's error stream into its output, so both lines are captured: the error message came on stderr, the summary on stdout.

## 5. Native Programs and Command Lines

**Aliases.** Windows PowerShell 5.1 ships aliases that shadow well-known programs. `sc` you have met; two more catch people copying commands from Linux documentation:

```powershell
Get-Alias sc, curl, wget | Format-Table Name, Definition -AutoSize
```

```text
Name Definition
---- ----------
sc   Set-Content
curl Invoke-WebRequest
wget Invoke-WebRequest
```

`curl` and `wget` run `Invoke-WebRequest`, which takes different parameters. Write `curl.exe`, `sc.exe` and `where.exe` to get the programs.

**Passing a script through another parser.** Sooner or later a PowerShell command has to travel as a single command line through something else: `cmd.exe`, a scheduled task, a remote execution tool, a deployment system. Then characters like `|` and `&` belong to *that* parser first:

```powershell
$script = "Write-Output 'pipes | and & ampersands'"
$run = { param($line) (cmd.exe /c $line 2>&1 | ForEach-Object { "$_" }) -join ' / ' }

"as -Command        : " + (& $run "powershell -NoProfile -Command $script")

$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($script))
"as -EncodedCommand : " + (& $run "powershell -NoProfile -EncodedCommand $encoded")
"the encoded line   : powershell -NoProfile -EncodedCommand $($encoded.Substring(0, 32))..."
```

```text
as -Command        : 'and' is not recognized as an internal or external command, / operable program or batch file.
as -EncodedCommand : pipes | and & ampersands
the encoded line   : powershell -NoProfile -EncodedCommand VwByAGkAdABlAC0ATwB1AHQAcAB1AHQA...
```

`cmd.exe` split the line at the `|`, and tried to run `and` as a program. The encoded version arrives intact: `-EncodedCommand` takes the script as base64 of its UTF-16 text, and base64 contains no characters any parser cares about. It is the dependable way to hand a script to `powershell.exe` from anywhere — and, for the same reason, a favourite of malware, which is why security tools log and flag it. Lab 18 comes back to that.

## 6. Idempotent Scripts

A provisioning script for a web server will be run more than once: after a partial failure, on a second server, when someone is not sure whether it ran. An **idempotent** script describes the *desired state* and only changes what differs from it, so running it twice is the same as running it once.

The pattern is always the same: test, then act only if needed, and report which happened.

```powershell
function Set-SiteFolder([string]$Path) {
    if (Test-Path -LiteralPath $Path) { "unchanged: $Path already exists" }
    else { $null = New-Item -ItemType Directory -Path $Path; "created:   $Path" }
}

$root = New-LabFolder 'winlab-03'
$target = Join-Path $root 'site\uploads'
foreach ($attempt in 1, 2) { "run ${attempt}: $(Set-SiteFolder $target)" }
Remove-LabFolder $root
```

```text
run 1: created:   C:\Users\me\AppData\Local\Temp\winlab-03\site\uploads
run 2: unchanged: C:\Users\me\AppData\Local\Temp\winlab-03\site\uploads already exists
```

Every provisioning script in this series — creating application pools in Lab 09, setting folder permissions in Lab 11, building the capstone in Lab 19 — follows this shape.

## 7. Modules

The cmdlets for each technology live in **modules**. These are the ones this series meets, and whether this machine has them:

```powershell
$modules = @(
    @{ Name = 'WebAdministration';                  Manages = 'IIS: the IIS: drive and *-Web* cmdlets';  Labs = '09-11' }
    @{ Name = 'IISAdministration';                  Manages = 'IIS: the newer *-IIS* cmdlets';           Labs = '09-11' }
    @{ Name = 'ActiveDirectory';                    Manages = 'AD users, groups and ACLs (part of RSAT)'; Labs = '14-17' }
    @{ Name = 'Microsoft.PowerShell.LocalAccounts'; Manages = 'local users and groups';                  Labs = '04' }
    @{ Name = 'Microsoft.PowerShell.Security';      Manages = 'Get-Acl, Set-Acl, certificates';          Labs = '06, 13' }
)
foreach ($m in $modules) {
    [pscustomobject]@{
        Here    = if (Get-Module -ListAvailable -Name $m.Name) { 'yes' } else { 'no' }
        Module  = $m.Name
        Manages = $m.Manages
        Labs    = $m.Labs
    }
}
```

```text
Here Module                             Manages                                  Labs
---- ------                             -------                                  ----
no   WebAdministration                  IIS: the IIS: drive and *-Web* cmdlets   09-11
no   IISAdministration                  IIS: the newer *-IIS* cmdlets            09-11
no   ActiveDirectory                    AD users, groups and ACLs (part of RSAT) 14-17
yes  Microsoft.PowerShell.LocalAccounts local users and groups                   04
yes  Microsoft.PowerShell.Security      Get-Acl, Set-Acl, certificates           06, 13
```

The series' own module, `WinLab.psm1`, is an ordinary script module: a `.psm1` file of functions and variables, loaded with `Import-Module`. Each function's comment-based help names the lab that builds it by hand:

```powershell
foreach ($name in 'New-LabFolder', 'Test-LabAccess', 'Start-LabListener', 'Search-LabDirectory') {
    $synopsis = ((Get-Help $name).Synopsis -replace '\s+', ' ')
    [pscustomobject]@{ Command = $name; 'Built in' = [regex]::Match($synopsis, 'Labs? [\d-]+').Value; Purpose = ($synopsis -split '[.(]')[0] }
}
```

```text
Command             Built in   Purpose
-------             --------   -------
New-LabFolder       Lab 06     A fresh folder under %TEMP% for a lab, optionally with a protected DACL from...
Test-LabAccess      Lab 06     Decide whether -Token gets -Desired access to an object protected by -Securi...
Start-LabListener   Lab 08     A tiny web server in its own background PowerShell process
Search-LabDirectory Labs 14-19 An LDAP search on an in-memory directory: base, scope, filter, attributes
```

`Get-Help New-LabFolder -Full`, or reading `WinLab.psm1` itself, shows the rest. The execution policy from Lab 02 applies to modules as well as scripts. As a reminder of what it is and is not: Microsoft describes it as a safety feature, not a security boundary. Any user can bypass it for their own process with `-ExecutionPolicy Bypass`, or avoid it entirely by not using a script file — which is exactly what `-EncodedCommand` does. Control what runs on a server with application control (such as App Control for Business or AppLocker) and with permissions, not with execution policy.

## 8. Experiment: Try It Yourself

You can experiment with:
- Serialising a `Get-Process` object with `ConvertTo-Json` at depth 1, 2 and 4, and comparing the output size and the time it takes
- Writing `Set-FolderReadAccess`, an idempotent function that grants `Users` read access to a folder only if that access is not already there
- Running the `cmd.exe` example with a script that contains `%PATH%`, and with one that contains `^`
- Timing `-Filter` against `Where-Object` on a folder with tens of thousands of files

Try modifying the code above and observe how the results change.

## 9. Conclusion

In this lab, you revisited how PowerShell represents data, exchanged objects as JSON safely, saw why filtering and formatting have a right place in the pipeline, handled both kinds of errors and native exit codes, passed a script safely through another parser, and wrote a script that is safe to run twice.

Key takeaways:
- PowerShell pipelines carry objects. Select properties; do not parse text.
- `ConvertTo-Json` in PowerShell 5.1 turns enums into integers, single results into non-lists and deep objects into type names — convert enums to strings, use `-InputObject @(...)`, and set `-Depth`.
- Filter left (in the provider or on the server), format right (and only for humans).
- Use `-ErrorAction Stop` with `try`/`catch`, and always check `$LASTEXITCODE` after native tools.
- Watch for aliases that shadow programs (`sc`, `curl`, `wget`), and use `-EncodedCommand` when a command must pass through `cmd.exe` or another parser.
- Execution policy is not a security boundary.
- Provisioning scripts should be idempotent: test, act only if needed, report which.

In the next lab, we will start on the Windows security model with the most basic object of all: the security identifier.
