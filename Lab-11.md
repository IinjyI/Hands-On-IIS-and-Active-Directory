# Lab 11: Application Pools and Identities

Every line of code in an IIS application runs inside a worker process, and every worker process runs *as someone*. That identity decides what the application can read and write on disk, which databases and shares it can reach, and how much damage a compromised application can do to its neighbours on the same server. Choosing it, and granting it exactly the access it needs, is the most important security decision in IIS administration.

This lab sets up the same two-site server three ways on real folders — permissive, shared-group, and per-pool — and measures, with the access check from Lab 06, what each application pool can reach under each design. It also looks at the other jobs of an application pool: recycling, idle shutdown and rapid-fail protection.

We will cover the following topics:

- The identity types, and how each looks on the machine and on the network
- `ApplicationPoolIdentity`: virtual accounts and the `IIS_IUSRS` group
- Three permission designs, measured on real folders
- The anonymous user: `IUSR`, or the pool identity
- Recycling, idle timeout and rapid-fail protection on a simulated timeline

## 1. The Identity Types

![](Misc/lab11_identity.svg)

An application pool's `processModel.identityType` is one of:

| Identity type | Local account | On the network | Password | Notes |
|---|---|---|---|---|
| `ApplicationPoolIdentity` | `IIS AppPool\<pool>`, a virtual account unique to the pool | the computer account, `CONTOSO\WEB01$` | none (managed by Windows) | the default since IIS 7.5; the right choice for most pools |
| `NetworkService` | `NT AUTHORITY\NETWORK SERVICE` | the computer account | none | shared with many Windows services |
| `LocalService` | `NT AUTHORITY\LOCAL SERVICE` | anonymous | none | cannot authenticate to other machines at all |
| `LocalSystem` | `NT AUTHORITY\SYSTEM` | the computer account | none | full control of the machine: never for web applications |
| `SpecificUser` | a local or domain account | that account | stored encrypted in `applicationHost.config` | needed when the application must reach resources as a specific domain identity; prefer a gMSA (Lab 17) |

The middle column is a common source of confusion. A pool running as `ApplicationPoolIdentity` reads local files as `IIS AppPool\IntranetApp`, but when it connects to a file share or a SQL Server on another machine, it authenticates as the **computer account**. That remote resource must therefore grant access to `WEB01$`, and *every* pool on that server that uses a built-in identity gets the same access there.

## 2. ApplicationPoolIdentity

Lab 04 showed where the pool's SID comes from: `S-1-5-82-` followed by the SHA-1 of the pool name in lower case. No account object exists anywhere; Windows recognises the SID when WAS starts the worker process. Microsoft's documentation adds one more detail that matters for permissions: **when IIS creates a worker process's token, it adds the `IIS_IUSRS` group to it at runtime** ([Understanding Built-In User and Group Accounts in IIS](https://learn.microsoft.com/en-us/iis/get-started/planning-for-security/understanding-built-in-user-and-group-accounts-in-iis)). Every pool is therefore in `IIS_IUSRS`, without being made a member of anything.

The module's `Get-LabPoolToken` builds the token model used since Lab 05:

```powershell
Import-Module .\WinLab.psm1 -Force

# The groups a worker process token typically carries; whoami /groups inside an application shows the exact set:
# Everyone, Authenticated Users, SERVICE, Users, IIS_IUSRS
$WorkerGroups = @('S-1-1-0', 'S-1-5-11', 'S-1-5-6', 'S-1-5-32-545', 'S-1-5-32-568')

function Get-LabPoolToken([string]$Pool) {
    New-LabToken -User (Get-LabAppPoolSid $Pool) -Groups $WorkerGroups -Name "IIS AppPool\$Pool"
}
```

```powershell
foreach ($name in 'IntranetApp', 'ReportsApp') {
    $token = Get-LabPoolToken $name
    '{0,-24} {1}' -f $token.Name, $token.User
}
"`ngroups in both tokens: $(($WorkerGroups | Resolve-LabSid) -join ', ')"
$named = foreach ($n in 'IntranetApp', 'ReportsApp') { $r = Resolve-LabSid (Get-LabAppPoolSid $n); if ($r) { $r } else { '(no name)' } }
"can Windows name the pool SIDs here? $($named -join ', ')"
```

```text
IIS AppPool\IntranetApp  S-1-5-82-3152846379-4061207315-1484892531-3676177521-726460046
IIS AppPool\ReportsApp   S-1-5-82-2119061514-1790962730-847438435-1602049390-1276944709

groups in both tokens: Everyone, NT AUTHORITY\Authenticated Users, NT AUTHORITY\SERVICE, BUILTIN\Users, BUILTIN\IIS_IUSRS
can Windows name the pool SIDs here? (no name), (no name)
```

The pools differ only in their user SID; their groups are the same. That observation is the whole of the next section: **any permission granted to a group is granted to every pool on the server**.

## 3. Three Permission Designs, Measured

The server hosts two sites, each with its own pool:

```
Sites\Intranet\    default.htm, web.config, App_Data\intranet.db     pool IntranetApp
Sites\Reports\     default.htm, web.config, App_Data\reports.db      pool ReportsApp
Sites\Logs\        (the applications write their own logs here)
```

Each pool should read its own site, modify its own `App_Data`, append to the logs — and nothing else. Here are three ways administrators commonly set this up, applied to real folders:

- **A. "Make it work"**: `Everyone` gets Modify on `Sites\`.
- **B. Shared group**: `IIS_IUSRS` gets Read on `Sites\` and Modify on each `App_Data\` and on `Logs\`. This is the pattern of the default `C:\inetpub\wwwroot`, and of most installation guides.
- **C. Per pool**: each pool's own SID gets Read on its site and Modify on its `App_Data\`; both get Modify on `Logs\`; no groups at all.

`Grant-LabAccess` (Lab 07) writes each pool's SID into the ACLs, since `icacls` cannot name pools that do not exist on this machine:

```powershell
$me = (Get-LabToken).User
$Pools = [ordered]@{ IntranetApp = (Get-LabAppPoolSid 'IntranetApp'); ReportsApp = (Get-LabAppPoolSid 'ReportsApp') }
$Admins = "(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;$me)"
$Files = 'Intranet\default.htm', 'Intranet\web.config', 'Intranet\App_Data\intranet.db',
         'Reports\default.htm', 'Reports\web.config', 'Reports\App_Data\reports.db', 'Logs\'

function New-Design([string]$Design) {
    $root = New-LabFolder "winlab-11-$Design" "D:$Admins"
    foreach ($f in $Files) {
        $full = Join-Path $root $f
        $null = New-Item -ItemType Directory -Force -Path $(if ($f.EndsWith('\')) { $full } else { Split-Path $full })
    }
    switch ($Design) {
        'A' { Grant-LabAccess $root 'S-1-1-0' 'Modify' }
        'B' {
            Grant-LabAccess $root 'S-1-5-32-568' 'ReadAndExecute'
            foreach ($folder in 'Intranet\App_Data', 'Reports\App_Data', 'Logs') { Grant-LabAccess (Join-Path $root $folder) 'S-1-5-32-568' 'Modify' }
        }
        'C' {
            foreach ($pair in @(@('Intranet', 'IntranetApp'), @('Reports', 'ReportsApp'))) {
                $site, $pool = $pair
                Grant-LabAccess (Join-Path $root $site) $Pools[$pool] 'ReadAndExecute'
                Grant-LabAccess (Join-Path $root "$site\App_Data") $Pools[$pool] 'Modify'
                Grant-LabAccess (Join-Path $root 'Logs') $Pools[$pool] 'Modify'
            }
        }
    }
    foreach ($f in $Files) { if (-not $f.EndsWith('\')) { Set-Content -LiteralPath (Join-Path $root $f) -Value 'data' } }
    $root
}

$Designs = [ordered]@{}
foreach ($d in 'A', 'B', 'C') { $Designs[$d] = New-Design $d; "design ${d}: $($Designs[$d])" }
```

```text
design A: C:\Users\me\AppData\Local\Temp\winlab-11-A
design B: C:\Users\me\AppData\Local\Temp\winlab-11-B
design C: C:\Users\me\AppData\Local\Temp\winlab-11-C
```

Now ask, for each design, what each pool can do to each object — the same `MAXIMUM_ALLOWED` access check as Lab 07, against the DACLs Windows actually wrote — and compare it with what each pool *should* have:

```powershell
$Levels = @(@('-', 0L), @('R', 0x120089L), @('RX', 0x1200A9L), @('M', 0x1301BFL), @('F', 0x1F01FFL))
function Get-Level([int64]$Granted) {
    $best = 0
    for ($i = 0; $i -lt $Levels.Count; $i++) { if (($Granted -band $Levels[$i][1]) -eq $Levels[$i][1]) { $best = $i } }
    $best
}

# what each pool *should* have: RX on its own site, M on its own App_Data and on Logs
$Wanted = @{ IntranetApp = @(2, 2, 3, 0, 0, 0, 3); ReportsApp = @(0, 0, 0, 2, 2, 3, 3) }

$rows = @(); $cells = @(); $text = @()
foreach ($d in $Designs.Keys) {
    $excess = 0
    foreach ($pool in $Pools.Keys) {
        $token = Get-LabPoolToken $pool
        $rowCells = @(); $rowText = @()
        for ($j = 0; $j -lt $Files.Count; $j++) {
            $sd = ConvertFrom-LabSddl (Get-LabSddl (Join-Path $Designs[$d] $Files[$j]))
            $level = Get-Level (Test-LabAccess $sd $token $MAXIMUM_ALLOWED).Granted
            $tooMuch = $level -gt $Wanted[$pool][$j]
            if ($tooMuch) { $excess++ }
            $rowCells += $(if ($tooMuch) { 'excess' } else { "$level" })
            $rowText += $Levels[$level][0] + $(if ($tooMuch) { ' !' } else { '' })
        }
        $rows += "$d. $pool"; $cells += , $rowCells; $text += , $rowText
    }
    "design ${d}: $excess cells with more access than needed"
}
Save-LabGrid -Path Misc/lab11_designs.png -Row $rows -Column $Files -Cells $cells -Text $text -CellWidth 74 -Angle 30 `
             -Title 'What each pool can do under designs A, B and C' `
             -Colors @{ '0' = '#eeeeee'; '1' = '#d9f0a3'; '2' = '#addd8e'; '3' = '#41ab5d'; '4' = '#006837'; excess = '#C44E52' } `
             -Legend ([ordered]@{ '- none' = '#eeeeee'; 'RX read & execute' = '#addd8e'; 'M modify' = '#41ab5d'; '! more than needed' = '#C44E52' })
```

```text
design A: 10 cells with more access than needed
design B: 6 cells with more access than needed
design C: 0 cells with more access than needed
saved Misc/lab11_designs.png
```

![What each pool can do under designs A, B and C](Misc/lab11_designs.png)

Read the three designs as an attacker would. Suppose the Intranet application has a file-upload bug that lets someone run code inside its worker process:

- **Design A**: the attacker can read the Reports site's `web.config` (with its connection strings), rewrite its pages, and delete its database. One vulnerable site compromises every site.
- **Design B** looks careful, and is how most servers are set up. But `IIS_IUSRS` is in *every* worker token, so the Intranet pool can still read the Reports `web.config` and **modify `reports.db`**. The isolation between sites is exactly zero.
- **Design C** is the only one where a compromised pool stays inside its own site. Each pool's access is exactly what it needs.

Microsoft's least-privilege guidance says the same: grant access to `IIS_IUSRS` only for things *every* pool on the server should have, and to the pool's own identity otherwise ([Ensure security isolation for web sites](https://learn.microsoft.com/en-us/iis/manage/configuring-security/ensure-security-isolation-for-web-sites)). The price of design C is that a pool's SID must be written into ACLs — and, as Lab 07 found, `icacls` can only do that by name on a server where the pool exists: `icacls D:\Sites\Reports /grant "IIS AppPool\ReportsApp:(OI)(CI)(RX)"`.

## 4. The Anonymous User

There is one more identity in play. When a request is anonymous, IIS does not read static files as the pool: by default, `<anonymousAuthentication userName="IUSR" />` makes it read them as **`IUSR`**, a built-in account (`S-1-5-17`) that exists on every Windows machine with the same SID.

Under design C, nobody granted `IUSR` anything. The model below gives `IUSR` only the `Everyone` group (a deliberately minimal assumption; `whoami /groups` in an anonymous request on your server shows the full list), which is enough to show the effect:

```powershell
$Iusr = New-LabToken -User 'S-1-5-17' -Groups 'S-1-1-0' -Name 'NT AUTHORITY\IUSR (minimal model)'
$Read = 0x120089L
$sd = ConvertFrom-LabSddl (Get-LabSddl (Join-Path $Designs['C'] 'Intranet\default.htm'))
"anonymous request, read as IUSR                : $(if ((Test-LabAccess $sd $Iusr $Read).Allowed) { '200' } else { '401.3 (ACL denies the anonymous user)' })"
"anonymous request, read as the pool identity   : $(if ((Test-LabAccess $sd (Get-LabPoolToken 'IntranetApp') $Read).Allowed) { '200' } else { '401.3' })"
```

```text
anonymous request, read as IUSR                : 401.3 (ACL denies the anonymous user)
anonymous request, read as the pool identity   : 200
```

IIS answers a denied anonymous read with **401.3**, *Unauthorized due to ACL on resource*. There are two fixes: also grant `IUSR` read on the site, or set the anonymous identity to the pool identity (`userName=""`, *Application pool identity* in IIS Manager), so that one identity needs permissions instead of two. The second is the usual recommendation, and it fits design C perfectly.

When the request is *authenticated* with Windows authentication, the picture changes again: static files are read as the **user** (impersonation, Lab 12), so the site's ACLs must also grant the users or their groups. The pool identity still reads `web.config` (Lab 10).

```powershell
foreach ($root in $Designs.Values) { Remove-LabFolder $root }
'lab folders removed'
```

```text
lab folders removed
```

## 5. Recycling, Idle Timeout, Rapid-Fail Protection

An application pool also decides *when* its worker processes live and die. The defaults, from the IIS configuration reference ([periodicRestart](https://learn.microsoft.com/en-us/iis/configuration/system.applicationhost/applicationpools/add/recycling/periodicrestart), [processModel](https://learn.microsoft.com/en-us/iis/configuration/system.applicationhost/applicationpools/add/processmodel), [failure](https://learn.microsoft.com/en-us/iis/configuration/system.applicationHost/applicationPools/add/failure)):

| Setting | Default | Effect |
|---|---|---|
| `recycling.periodicRestart.time` | 29 hours (1740 minutes) | the worker is replaced after this long; a new one starts first (overlapped recycling) |
| `processModel.idleTimeout` | 20 minutes | an idle worker is shut down; the next request starts a new one (slowly) |
| `failure.rapidFailProtection` | on: 5 crashes within 5 minutes | the pool is **stopped**; HTTP.sys answers every request with `503 Service Unavailable` until an administrator starts it |

A recycle discards everything held in memory: in-process session state, caches, and the **token** (Lab 05) — which is why a recycle, not just a new logon, is needed for a pool identity's new group memberships or rights to take effect.

The timeline below is a simulation with these defaults (not a measurement): two days of traffic to one pool, with a load balancer probing a health page every 5 minutes, and a faulty deployment at 16:00 on day two. User requests arrive at random, about 1.5 a minute during office hours and almost none at night; the counts are drawn from a Poisson distribution, the usual model for independent arrivals:

```powershell
$rng = New-Object Random 11
function Get-Poisson([double]$Lambda) {
    # Knuth's method: multiply uniform numbers until the product drops below e^-lambda
    $limit = [Math]::Exp(-$Lambda); $k = 0; $p = 1.0
    do { $k++; $p *= $rng.NextDouble() } while ($p -gt $limit)
    $k - 1
}

$Minutes = 48 * 60
$Idle = 20; $Periodic = 1740; $MaxCrashes = 5; $CrashWindow = 5
$BadDeploy = 40 * 60; $Rollback = 41 * 60 + 30

$users = @(for ($t = 0; $t -lt $Minutes; $t++) {               # user requests in each minute
    $hour = [Math]::Floor($t / 60) % 24
    Get-Poisson $(if ($hour -ge 8 -and $hour -lt 18) { 1.5 } else { 0.01 })
})

$workers = New-Object System.Collections.Generic.List[object]    # (start, duration) of each w3wp.exe
$crashes = New-Object System.Collections.Generic.List[int]
$recycles = New-Object System.Collections.Generic.List[int]
$outage = New-Object System.Collections.Generic.List[object]
$runningSince = $null; $lastRequest = $null; $crashLog = @(); $stoppedAt = $null

for ($t = 0; $t -lt $Minutes; $t++) {
    $probe = ($t % 5) -eq 0
    if (-not $users[$t] -and -not $probe) { continue }
    if ($null -ne $stoppedAt) {                                  # pool stopped: HTTP.sys answers 503
        if ($t -ge $Rollback) { $outage.Add(@($stoppedAt, ($t - $stoppedAt))); $stoppedAt = $null } else { continue }
    }
    if ($null -ne $runningSince -and $t - $lastRequest -ge $Idle) {
        $workers.Add(@($runningSince, ($lastRequest + $Idle - $runningSince))); $runningSince = $null
    }
    if ($null -ne $runningSince -and $t - $runningSince -ge $Periodic) {
        $workers.Add(@($runningSince, $Periodic)); $recycles.Add($runningSince + $Periodic)
        $runningSince += $Periodic
    }
    if ($null -eq $runningSince) { $runningSince = $t }           # on-demand start
    $lastRequest = $t
    if ($t -ge $BadDeploy -and $t -lt $Rollback -and $users[$t]) { # every application request crashes the worker
        $crashes.Add($t)
        $crashLog = @($crashLog | Where-Object { $t - $_ -lt $CrashWindow }) + $t
        $workers.Add(@($runningSince, [Math]::Max($t - $runningSince, 1))); $runningSince = $null
        if ($crashLog.Count -ge $MaxCrashes) { $stoppedAt = $t }
    }
}
if ($null -ne $runningSince) { $workers.Add(@($runningSince, ($Minutes - $runningSince))) }
"$($workers.Count) worker processes over two days; $($crashes.Count) crashes; pool stopped for $(($outage | ForEach-Object { $_[1] } | Measure-Object -Sum).Sum) minutes"
```

```text
18 worker processes over two days; 16 crashes; pool stopped for 67 minutes
```

Drawn as a strip with one character per half hour:

```powershell
$slot = 30; $slots = $Minutes / $slot
$running = New-Object bool[] $Minutes
foreach ($w in $workers) { for ($m = $w[0]; $m -lt [Math]::Min($Minutes, $w[0] + $w[1]); $m++) { $running[$m] = $true } }
$stopped = New-Object bool[] $Minutes
foreach ($o in $outage) { for ($m = $o[0]; $m -lt $o[0] + $o[1]; $m++) { $stopped[$m] = $true } }

$ruler = (' ' * $slots).ToCharArray()
for ($h = 0; $h -lt 48; $h += 4) { $label = "$h"; for ($k = 0; $k -lt $label.Length; $k++) { $ruler[$h * 2 + $k] = $label[$k] } }
$load = for ($s = 0; $s -lt $slots; $s++) {
    $n = ($users[($s * $slot)..($s * $slot + $slot - 1)] | Measure-Object -Sum).Sum
    if ($n -eq 0) { ' ' } elseif ($n -le 5) { '.' } elseif ($n -le 30) { ':' } else { '#' }
}
$life = for ($s = 0; $s -lt $slots; $s++) {
    $from = $s * $slot; $to = $from + $slot
    if (@($crashes | Where-Object { $_ -ge $from -and $_ -lt $to }).Count) { 'X' }
    elseif (@($from..($to - 1) | Where-Object { $stopped[$_] }).Count) { '5' }
    elseif (@($recycles | Where-Object { $_ -ge $from -and $_ -lt $to }).Count) { 'R' }
    elseif (@($from..($to - 1) | Where-Object { $running[$_] }).Count) { '=' }
    else { '.' }
}
'hours      ' + (-join $ruler)
'requests   ' + (-join $load)
'w3wp.exe   ' + (-join $life)
''
'requests: blank none, . a few, : some, # busy (per half hour)'
'w3wp.exe: = running, . no worker, R periodic recycle, X crashes, 5 pool stopped: every request gets 503'
```

```text
hours      0       4       8       12      16      20      24      28      32      36      40      44
requests     . . ..     .  ####################.. .    .  .. .. .   .   .  ####################  ..     . .
w3wp.exe   ==========================================================R=====================X55=============

requests: blank none, . a few, : some, # busy (per half hour)
w3wp.exe: = running, . no worker, R periodic recycle, X crashes, 5 pool stopped: every request gets 503
```

The simulation shows three behaviours that surprise people in production:

- **The health probe keeps the worker alive** through the night, so it never idles out — and therefore lives until the **29-hour recycle**, which lands at a different time of day each day. Many teams replace the interval with a fixed nightly `<schedule>`.
- After a crash, the next request simply starts a new worker. Only **five crashes within five minutes** stop the pool, and from then on users get `503`s from HTTP.sys — *even after the code is fixed*, until someone starts the pool again (`Start-WebAppPool`).
- The load balancer's probes get `503`s too, which is usually how the outage is noticed.

## 6. On a Real Server

This block runs only where IIS is installed (and needs an elevated session):

```powershell
if (-not (Get-Service W3SVC -ErrorAction SilentlyContinue)) {
    'IIS is not installed: skipping. On a server, for example:'
    @'
    Get-ChildItem IIS:\AppPools | Select-Object Name, State, @{n='Identity';e={$_.processModel.identityType}}
    appcmd list wp                         # running worker processes, their PIDs and pools
    Restart-WebAppPool -Name IntranetApp   # recycle now
'@
} else {
    Import-Module WebAdministration
    Get-ChildItem IIS:\AppPools | Format-Table Name, State, @{ n = 'Identity'; e = { $_.processModel.identityType } } -AutoSize
}
```

```text
IIS is not installed: skipping. On a server, for example:
    Get-ChildItem IIS:\AppPools | Select-Object Name, State, @{n='Identity';e={$_.processModel.identityType}}
    appcmd list wp                         # running worker processes, their PIDs and pools
    Restart-WebAppPool -Name IntranetApp   # recycle now
```

## 7. Experiment: Try It Yourself

You can experiment with:
- Adding `BUILTIN\Users` Read to `Sites\` in design C (as the default `inetpub` has). What does the grid show, and why?
- A design D: per-pool SIDs, plus `IIS_IUSRS` Read on a shared `Sites\Common\` folder both sites use
- Giving `IUSR` a fuller group list in the model and re-running section 4 under design B
- Changing the simulation to remove the health probe. When does the worker idle out, and does the 29-hour recycle ever happen?
- Setting `$MaxCrashes` to 10, or crashing only one request in three after the bad deploy

Try modifying the code above and observe how the results change.

## 8. Conclusion

In this lab, you compared the application pool identity types, modelled worker tokens, built three permission designs on real folders and measured each pool's reach under each, saw why anonymous requests need their own decision, and simulated a pool's life under the default recycling and rapid-fail settings.

Key takeaways:
- `ApplicationPoolIdentity` gives each pool a unique virtual account locally, and the computer account on the network.
- IIS adds `IIS_IUSRS` to every worker token, so granting `IIS_IUSRS` grants every pool.
- Only per-pool SIDs in ACLs isolate sites from each other; `Everyone` and `IIS_IUSRS` designs let one compromised site reach the others.
- Anonymous requests read content as `IUSR` unless the anonymous identity is set to the pool identity; a denied read is `401.3`.
- Workers start on demand, idle out after 20 minutes, recycle every 29 hours, and five crashes in five minutes stop the pool (`503`).
- A recycle discards the token: identity changes take effect only after one.

In the next lab, we follow a request through authentication and authorization: who is this user, and may they have this URL?
