# Lab 18: Logs, Troubleshooting and Hardening

Every lab so far ended with a status code: 401.2, 403.14, 404.8, 500.19, 503. On a production server, those codes are not printed in a lab — they are buried in log files, among thousands of successful requests, and the skill is to get from "users say the reports page is broken" to the line that says why. IIS gives you more to work with than most web servers: a substatus and a Windows error code on every request, a separate log for requests HTTP.sys rejected before IIS saw them, and event logs for the worker processes.

In this lab we read a day of logs from the contoso Intranet site, generated in the lab with a fixed seed so that it contains realistic traffic and four incidents to find. We read the real HTTP.sys error log of this machine, including entries the labs themselves caused, and decode real Windows error codes with the system's own messages. Finally we audit a site configuration against a hardening checklist.

We will cover the following topics:

- Where IIS and HTTP.sys record failures
- The W3C log format, and parsing it
- Status, substatus and win32 status
- Telling authentication handshakes from failures
- A timeline, a triage report, and a diagnosis helper
- The HTTP.sys error log, live
- A hardening audit of the configuration

## 1. Where Failures Are Recorded

![](Misc/lab18_logs.svg)

- **W3C site logs** (`%SystemDrive%\inetpub\logs\LogFiles\W3SVC<site id>\u_exYYMMDD.log`): one line per request IIS handled, with status, substatus, Windows error code, user and time taken. Times are in **UTC**.
- **HTTPERR** (`%windir%\System32\LogFiles\HTTPERR`): requests HTTP.sys rejected or dropped — bad host names and URLs, oversize headers, timeouts, and the 503s it sends when an application pool is stopped. IIS never saw these, so they are not in the site log.
- **Event logs**: WAS (*Windows Process Activation Service*) writes event **5002** when rapid-fail protection disables a pool and **5011** when a worker process dies; the Security log has **4625** for failed logons; applications write their own errors.
- **Failed Request Tracing**: per-request traces of every module, switched on for chosen status codes — the tool for "which module returned this 401?".

## 2. A Day on the Intranet

The site log below is synthetic: about forty staff using the Intranet site of Lab 09 through the day, with Windows authentication, a Reports application in its own pool, and four incidents planted in it. Everything else in it — field names, formats, the order in which IIS runs authentication and request filtering, the status codes each situation produces — is as IIS writes it.

```powershell
Import-Module .\WinLab.psm1 -Force
$rng = [Random]::new(18)
function Get-RandomInt([int]$Low, [int]$High) { $rng.Next($Low, $High + 1) }          # both ends included
function Get-RandomItem($List) { $List[$rng.Next($List.Count)] }

$Day = [datetime]::new(2026, 12, 1)
$Fields = 'date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken' -split ' '
$Browser = 'Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64)+AppleWebKit/537.36+(KHTML,+like+Gecko)+Chrome/131.0.0.0+Edg/131.0.0.0'
$Staff = [ordered]@{}
for ($i = 1; $i -le 35; $i++) { $Staff['user{0:00}' -f $i] = "10.0.20.$(40 + $i)" }
$Staff['alice'] = '10.0.20.11'; $Staff['bob'] = '10.0.20.12'; $Staff['carol'] = '10.0.20.13'; $Staff['dave'] = '10.0.20.14'; $Staff['erin'] = '10.0.20.15'
$ReportReaders = @('alice', 'carol', 'dave', 'erin') + @(1..8 | ForEach-Object { 'user{0:00}' -f $_ })
$SitePages = '/news/', '/news/', '/hr/holidays.aspx', '/reports/', '/reports/q3.pdf', '/files/', '/search.aspx'
$BadConfig = $Day.AddHours(13).AddMinutes(5), $Day.AddHours(13).AddMinutes(13)     # incident: broken web.config
$PoolDown = $Day.AddHours(15).AddMinutes(30), $Day.AddHours(15).AddMinutes(35)     # incident: Reports pool offline

$SiteLog = New-Object System.Collections.Generic.List[object]
$HttpErrLog = New-Object System.Collections.Generic.List[string]

function Add-Hit([datetime]$T, [string]$Method, [string]$Stem, [string]$User = '-', [string]$Ip = '-', [int]$Status = 200,
                 [int]$Sub = 0, [int64]$Win32 = 0, $Taken = $null, [string]$Query = '-', [string]$Agent = $Browser) {
    if ($Stem.StartsWith('/reports/') -and $T -ge $PoolDown[0] -and $T -lt $PoolDown[1]) {
        $HttpErrLog.Add(('{0:yyyy-MM-dd HH:mm:ss} {1} 51234 10.0.1.21 443 HTTP/1.1 {2} {3} 503 2 AppOffline Reports' -f $T, $Ip, $Method, $Stem))
        return                                     # HTTP.sys answered 503 itself: nothing in the site log
    }
    if ($Stem.StartsWith('/reports/') -and $T -ge $BadConfig[0] -and $T -lt $BadConfig[1]) {
        $User = '-'; $Status = 500; $Sub = 19; $Win32 = 0x8007000DL; $Taken = 0       # configuration is read before authentication
    }
    if ($null -eq $Taken) { $Taken = Get-RandomInt 1 60 }
    $SiteLog.Add([pscustomobject]@{ When = $T; Line = ('{0:yyyy-MM-dd HH:mm:ss} 10.0.1.21 {1} {2} {3} 443 {4} {5} {6} - {7} {8} {9} {10}' -f
                                                     $T, $Method, $Stem, $Query, $User, $Ip, $Agent, $Status, $Sub, $Win32, $Taken) })
}

function Add-Visit([string]$User, [datetime]$T) {
    $ip = $Staff[$User]; $account = "CONTOSO\$User"
    Add-Hit $T 'GET' '/' -Ip $ip -Status 401 -Sub 2 -Win32 0x8009030EL -Taken 0      # the Negotiate challenge
    Add-Hit $T 'GET' '/' $account $ip
    foreach ($asset in '/css/site.css', '/js/app.js', '/img/logo.png') {
        Add-Hit $T.AddSeconds(1) 'GET' $asset $account $ip $(if ($rng.NextDouble() -lt 0.6) { 304 } else { 200 })
    }
    if ($rng.NextDouble() -lt 0.1) { Add-Hit $T.AddSeconds(1) 'GET' '/favicon.ico' $account $ip 404 0 2 }
    $views = Get-RandomInt 1 4
    for ($k = 0; $k -lt $views; $k++) {
        $T = $T.AddSeconds((Get-RandomInt 5 300))
        $page = Get-RandomItem $SitePages
        if ($page -eq '/reports/q3.pdf' -and $ReportReaders -notcontains $User) { Add-Hit $T 'GET' $page $account $ip 401 3 5 }
        elseif ($page -eq '/files/') { Add-Hit $T 'GET' $page $account $ip 403 14 0 }
        else { Add-Hit $T 'GET' $page $account $ip -Taken $(if ($page.EndsWith('.pdf')) { Get-RandomInt 20 900 } else { $null }) }
    }
}

foreach ($user in $Staff.Keys) {
    $visits = Get-RandomInt 2 7
    for ($v = 0; $v -lt $visits; $v++) {
        $hour = Get-RandomItem @(7, 8, 8, 9, 9, 10, 10, 11, 12, 13, 13, 14, 14, 15, 15, 16)
        Add-Visit $user $Day.AddHours($hour).AddSeconds((Get-RandomInt 0 3599))
    }
}

# incident: a scheduled export job whose service account password was changed at 05:55
for ($k = 0; $k -lt 56; $k++) {
    Add-Hit $Day.AddHours(6).AddMinutes(15 * $k) 'GET' '/api/export' 'CONTOSO\svc-legacy' '10.0.5.40' 401 1 $(if ($k -lt 5) { 1326 } else { 1909 }) -Agent 'PowerShell/7.4.6'
}

# incident: an automated scanner from outside, at 10:41
$probe = '/.env', '/wp-login.php', '/admin/', '/web.config', '/bin/app.dll', '/App_Data/users.mdf', '/backup.config',
         '/.git/HEAD', '/phpinfo.php', '/server-status', '/login.aspx', '/api/v1/users', '/config.json', '/old/', '/test.aspx'
$filtered = @{ '/web.config' = 8; '/bin/app.dll' = 8; '/App_Data/users.mdf' = 8; '/backup.config' = 7 }
$k = 0
foreach ($stem in $probe + $probe + $probe) {
    $t = $Day.AddHours(10).AddMinutes(41).AddSeconds($k++)
    if ($filtered.ContainsKey($stem)) {             # request filtering runs before authentication
        Add-Hit $t 'GET' $stem -Ip '198.51.100.23' -Status 404 -Sub $filtered[$stem] -Agent 'Go-http-client/1.1'
    } else {
        Add-Hit $t 'GET' $stem -Ip '198.51.100.23' -Status 401 -Sub 2 -Win32 0x8009030EL -Agent 'Go-http-client/1.1'
    }
}

# Finance keeps the Reports dashboard open all day; it refreshes every two minutes
foreach ($user in 'alice', 'dave', 'carol', 'user02', 'user05') {
    for ($t = $Day.AddHours(8).AddSeconds((Get-RandomInt 0 600)); $t -lt $Day.AddHours(17); $t = $t.AddSeconds(120)) {
        Add-Hit $t 'GET' '/reports/dashboard.aspx' "CONTOSO\$user" $Staff[$user] -Taken (Get-RandomInt 80 400)
    }
}

# a user on a slow connection who gave up on a large download
Add-Hit $Day.AddHours(11).AddMinutes(20) 'GET' '/reports/annual-report.pdf' 'CONTOSO\alice' $Staff['alice'] 200 0 64 -Taken 95000

# the worker process crashes that preceded the pool going offline
for ($k = 0; $k -lt 5; $k++) {
    $HttpErrLog.Add(('{0:yyyy-MM-dd HH:mm:ss} 10.0.20.{1} 50000 10.0.1.21 443 HTTP/1.1 GET /reports/dashboard.aspx - 2 Connection_Abandoned_By_AppPool Reports' -f
                     $PoolDown[0].AddSeconds(-(50 - 10 * $k)), (11 + $k)))
}
$HttpErrLog.Sort([StringComparer]::Ordinal)

$workdir = Join-Path $env:TEMP 'winlab-18'
$null = New-Item -ItemType Directory -Force -Path $workdir
$logPath = Join-Path $workdir 'u_ex261201.log'
$header = '#Software: Microsoft Internet Information Services 10.0', '#Version: 1.0', '#Date: 2026-12-01 06:00:00', "#Fields: $($Fields -join ' ')"
$lines = @($SiteLog | Sort-Object When, Line | ForEach-Object { $_.Line })
[IO.File]::WriteAllLines($logPath, [string[]]($header + $lines))
"$($lines.Count) requests written to $(Split-Path $logPath -Leaf); its header, and the start of one visit:`n"
$header
$lines | Where-Object { $_.Contains(' 10.0.20.41 ') } | Select-Object -First 6
```

```text
2753 requests written to u_ex261201.log; its header, and the start of one visit:

#Software: Microsoft Internet Information Services 10.0
#Version: 1.0
#Date: 2026-12-01 06:00:00
#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken
2026-12-01 08:20:59 10.0.1.21 GET / - 443 - 10.0.20.41 Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64)+AppleWebKit/537.36+(KHTML,+like+Gecko)+Chrome/131.0.0.0+Edg/131.0.0.0 - 401 2 2148074254 0
2026-12-01 08:20:59 10.0.1.21 GET / - 443 CONTOSO\user01 10.0.20.41 Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64)+AppleWebKit/537.36+(KHTML,+like+Gecko)+Chrome/131.0.0.0+Edg/131.0.0.0 - 200 0 0 25
2026-12-01 08:21:00 10.0.1.21 GET /css/site.css - 443 CONTOSO\user01 10.0.20.41 Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64)+AppleWebKit/537.36+(KHTML,+like+Gecko)+Chrome/131.0.0.0+Edg/131.0.0.0 - 304 0 0 18
2026-12-01 08:21:00 10.0.1.21 GET /img/logo.png - 443 CONTOSO\user01 10.0.20.41 Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64)+AppleWebKit/537.36+(KHTML,+like+Gecko)+Chrome/131.0.0.0+Edg/131.0.0.0 - 304 0 0 55
2026-12-01 08:21:00 10.0.1.21 GET /js/app.js - 443 CONTOSO\user01 10.0.20.41 Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64)+AppleWebKit/537.36+(KHTML,+like+Gecko)+Chrome/131.0.0.0+Edg/131.0.0.0 - 200 0 0 29
2026-12-01 08:21:06 10.0.1.21 GET /files/ - 443 CONTOSO\user01 10.0.20.41 Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64)+AppleWebKit/537.36+(KHTML,+like+Gecko)+Chrome/131.0.0.0+Edg/131.0.0.0 - 403 14 0 35
```

## 3. Parsing the W3C Format

The `#Fields:` directive names the columns, and IIS writes a new one whenever the configuration changes, so a parser must read it rather than assume a column order. Spaces inside values are encoded as `+`, and `-` means empty.

```powershell
function Read-W3CLog([string]$Path) {
    $fields = $null
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($line in [IO.File]::ReadLines($Path)) {
        if ($line.StartsWith('#Fields:')) { $fields = $line.Substring(8).Trim() -split ' ' }
        elseif ($line.Trim() -and -not $line.StartsWith('#')) {
            $values = $line -split ' '
            $row = @{}
            for ($i = 0; $i -lt $fields.Count; $i++) { $row[$fields[$i]] = $values[$i] }
            $row.when = [datetime]::ParseExact("$($row.date) $($row.time)", 'yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
            foreach ($k in 'sc-status', 'sc-substatus', 'sc-win32-status', 'time-taken') { $row[$k] = [int64]$row[$k] }
            $row.code = "$($row['sc-status']).$($row['sc-substatus'])"
            $rows.Add($row)
        }
    }
    , $rows.ToArray()
}

$log = Read-W3CLog $logPath
$addresses = @($log | ForEach-Object { $_['c-ip'] } | Sort-Object -Unique).Count
$users = @($log | ForEach-Object { $_['cs-username'] } | Where-Object { $_ -ne '-' } | Sort-Object -Unique).Count
"$($log.Count) requests from $addresses addresses, $users authenticated users, $($log[0].time) to $($log[-1].time) UTC"
```

```text
2753 requests from 42 addresses, 41 authenticated users, 06:00:00 to 19:45:00 UTC
```

## 4. Status, Substatus, Win32 Status

IIS logs three numbers for each request. The **status** is what the client received. The **substatus** says which IIS feature produced it — it is never sent to the client, which is why the site log is the only place to find it. The **win32 status** is the Windows error code behind it, decoded here by the system's own `FormatMessage` (through .NET's `Win32Exception`, in the module's `Get-LabWin32Message`):

```powershell
'{0,-7} {1,11} {2,6}  {3}' -f 'code', 'win32', 'count', 'Windows says'
foreach ($g in $log | Group-Object { "$($_.code) $($_['sc-win32-status'])" } | Sort-Object Count -Descending) {
    $code, $win32 = $g.Name -split ' '
    '{0,-7} {1,11} {2,6}  {3}' -f $code, $win32, $g.Count, $(if ($win32 -ne '0') { Get-LabWin32Message ([int64]$win32) } else { '-' })
}
```

```text
code          win32  count  Windows says
200.0             0   2025  -
304.0             0    298  -
401.2    2148074254    203  No credentials are available in the security package
403.14            0     73  -
401.1          1909     51  The referenced account is currently locked out and may not be logged on to
401.3             5     44  Access is denied
500.19   2147942413     22  The data is invalid
404.0             2     19  The system cannot find the file specified
404.8             0      9  -
401.1          1326      5  The user name or password is incorrect
404.7             0      3  -
200.0            64      1  The specified network name is no longer available
```

A few of those deserve translation:

- **2148074254** is `0x8009030E`, *no credentials available*: the first request of a Windows-authentication handshake (Lab 12).
- **1326** and **1909** on `401.1`: a wrong password, then a locked-out account.
- **64** on a `200`: the response started fine, but the client went away before it finished.
- **2147942413** with `500.19` is `0x8007000D`, *the data is invalid*: a malformed configuration file (Lab 10's table of 500.19 HRESULTs).

## 5. Handshakes Are Not Failures

With Windows authentication, the first request on every connection is answered `401.2` — that is how the server asks for credentials. A log full of 401s is normal, and an alert on "401 rate" is useless. The useful question is: *which* 401.2s were never followed by a successful request from the same client?

```powershell
$byClient = [ordered]@{}
foreach ($r in $log) {
    $ip = $r['c-ip']
    if (-not $byClient.Contains($ip)) { $byClient[$ip] = New-Object System.Collections.Generic.List[object] }
    $byClient[$ip].Add($r)
}

$answered = 0; $unanswered = [ordered]@{}
foreach ($ip in $byClient.Keys) {
    $requests = $byClient[$ip]
    for ($i = 0; $i -lt $requests.Count; $i++) {
        $first = $requests[$i]
        if ($first.code -ne '401.2') { continue }
        $next = if ($i + 1 -lt $requests.Count) { $requests[$i + 1] } else { $null }
        if ($next -and $next['cs-uri-stem'] -eq $first['cs-uri-stem'] -and $next['cs-username'] -ne '-' -and ($next.when - $first.when).TotalSeconds -le 2) {
            $answered++
            $first.handshake = $true
        } else {
            $unanswered[$ip] = 1 + [int]$unanswered[$ip]
        }
    }
}
"401.2 answered by an authenticated request within 2 s (handshakes): $answered"
"401.2 never answered: $(($unanswered.Values | Measure-Object -Sum).Sum), from $(($unanswered.Keys | ForEach-Object { "$_ ($($unanswered[$_]))" }) -join ', ')"
```

```text
401.2 answered by an authenticated request within 2 s (handshakes): 170
401.2 never answered: 33, from 198.51.100.23 (33)
```

Every staff handshake completed. The unanswered ones all come from one address outside the company — section 7 comes back to it.

## 6. A Timeline

Requests per ten minutes, by outcome, with the handshakes left out; and below it, the successful requests to `/reports/` alone:

```powershell
function Get-Outcome($r) {
    if ($r.handshake) { return $null }
    $s = $r['sc-status']
    if ($s -lt 400) { 'success' } elseif ($s -ge 500) { 'server error' } elseif ($s -eq 401) { 'auth failure' } else { 'other client error' }
}

$start = $Day.AddHours(6)
$slots = 14 * 6
$buckets = @{}
foreach ($kind in 'success', 'auth failure', 'other client error', 'server error', 'reports OK') { $buckets[$kind] = New-Object int[] $slots }
foreach ($r in $log) {
    $slot = [int][Math]::Floor(($r.when - $start).TotalMinutes / 10)
    if ($slot -lt 0 -or $slot -ge $slots) { continue }
    $kind = Get-Outcome $r
    if ($kind) { $buckets[$kind][$slot]++ }
    if ($r['cs-uri-stem'].StartsWith('/reports/') -and $r['sc-status'] -lt 400) { $buckets['reports OK'][$slot]++ }
}
$labels = @(for ($s = 0; $s -lt $slots; $s++) { if ($s % 6 -eq 0) { '{0:00}:00' -f (6 + $s / 6) } else { '' } })
$colors = [ordered]@{ 'success' = '#4C72B0'; 'auth failure' = '#DD8452'; 'other client error' = '#8172B3'; 'server error' = '#C44E52' }
Save-LabChart -Path Misc/lab18_timeline.png -Type StackedColumn -Category $labels -Width 980 -Height 330 `
    -Title 'Intranet site, 1 December (UTC), authentication handshakes excluded' -YTitle 'requests / 10 min' `
    -Series @($colors.Keys | ForEach-Object { @{ Name = $_; Color = $colors[$_]; Values = $buckets[$_] } })
Save-LabChart -Path Misc/lab18_reports.png -Type Column -Category $labels -Width 980 -Height 200 `
    -Title 'Successful /reports/ requests' -XTitle 'hour (UTC)' -YTitle 'per 10 min' -Series @(@{ Color = '#55A868'; Values = $buckets['reports OK'] })

$at = { param($h, $m) [int](($h - 6) * 6 + $m / 10) }
'server errors per 10 min, 12:50-13:20: ' + ((0..3 | ForEach-Object { $buckets['server error'][(& $at 12 50) + $_] }) -join ', ')
'/reports/ successes per 10 min, 15:10-15:50: ' + ((0..4 | ForEach-Object { $buckets['reports OK'][(& $at 15 10) + $_] }) -join ', ')
```

```text
saved Misc/lab18_timeline.png
saved Misc/lab18_reports.png
server errors per 10 min, 12:50-13:20: 0, 17, 5, 0
/reports/ successes per 10 min, 15:10-15:50: 25, 27, 16, 25, 29
```

![](Misc/lab18_timeline.png)
![](Misc/lab18_reports.png)

Two incidents are visible at a glance: a burst of server errors after 13:00, and a dip in successful `/reports/` requests around 15:30 that shows up as *nothing at all* in this log. The third is the thin orange line of authentication failures every fifteen minutes from 06:00 to 20:00, long before and after office hours. The fourth is the spike at 10:40.

## 7. Triage

Group what is left by status code and Windows error, and attach a diagnosis to each group. The diagnosis table distils Labs 09-12:

```powershell
$Diagnosis = @{
    '401.1'  = 'logon failed', 'bad or changed password, locked or disabled account: read the win32 code; Security event 4625 on the server names the account'
    '401.2'  = 'no credentials offered', 'normal as the first step of a handshake; unanswered ones are clients that cannot or will not authenticate'
    '401.3'  = 'denied by the file ACL', 'the user authenticated but lacks NTFS read: check groups and ACL (Labs 06, 15)'
    '403.14' = 'directory listing refused', 'no default document and browsing off: usually intended (Lab 09)'
    '404.0'  = 'not found', 'missing file or mistyped link'
    '404.7'  = 'extension blocked', 'request filtering, fileExtensions (Lab 12)'
    '404.8'  = 'hidden segment blocked', 'request filtering, hiddenSegments: web.config, bin, App_Data (Lab 12)'
    '500.19' = 'configuration unreadable', 'invalid or inaccessible configuration for the URL: the HRESULT says which (Lab 10)'
}

function Get-Top($Rows, [string]$Field, [int]$Count) {
    ($Rows | Group-Object { $_[$Field] } | Sort-Object Count -Descending | Select-Object -First $Count | ForEach-Object { "$($_.Name) ($($_.Count))" }) -join ', '
}

$problems = $log | Where-Object { (Get-Outcome $_) -notin $null, 'success' } | Group-Object { "$($_.code) $($_['sc-win32-status'])" } | Sort-Object Count -Descending
foreach ($g in $problems) {
    $code, $win32 = $g.Name -split ' '
    $meaning, $advice = if ($Diagnosis.ContainsKey($code)) { $Diagnosis[$code] } else { 'unrecognised', 'enable Failed Request Tracing for this status code' }
    $rows = @($g.Group)
    "$code x$($rows.Count)  $meaning" + $(if ($win32 -ne '0') { "  [$(Get-LabWin32Message ([int64]$win32))]" } else { '' })
    "    $($rows[0].time) to $($rows[-1].time); users $(Get-Top $rows 'cs-username' 3); clients $(Get-Top $rows 'c-ip' 2)"
    "    URLs $(Get-Top $rows 'cs-uri-stem' 3)"
    "    -> $advice"
    ''
}
```

```text
403.14 x73  directory listing refused
    07:08:49 to 16:45:08; users CONTOSO\user10 (5), CONTOSO\user23 (5), CONTOSO\user12 (4); clients 10.0.20.50 (5), 10.0.20.63 (5)
    URLs /files/ (73)
    -> no default document and browsing off: usually intended (Lab 09)

401.1 x51  logon failed  [The referenced account is currently locked out and may not be logged on to]
    07:15:00 to 19:45:00; users CONTOSO\svc-legacy (51); clients 10.0.5.40 (51)
    URLs /api/export (51)
    -> bad or changed password, locked or disabled account: read the win32 code; Security event 4625 on the server names the account

401.3 x44  denied by the file ACL  [Access is denied]
    07:30:40 to 16:42:50; users CONTOSO\user10 (6), CONTOSO\user28 (5), CONTOSO\user15 (3); clients 10.0.20.50 (6), 10.0.20.68 (5)
    URLs /reports/q3.pdf (44)
    -> the user authenticated but lacks NTFS read: check groups and ACL (Labs 06, 15)

401.2 x33  no credentials offered  [No credentials are available in the security package]
    10:41:00 to 10:41:44; users - (33); clients 198.51.100.23 (33)
    URLs /api/v1/users (3), /login.aspx (3), /config.json (3)
    -> normal as the first step of a handshake; unanswered ones are clients that cannot or will not authenticate

500.19 x22  configuration unreadable  [The data is invalid]
    13:05:06 to 13:11:58; users - (22); clients 10.0.20.13 (4), 10.0.20.42 (4)
    URLs /reports/dashboard.aspx (20), /reports/q3.pdf (1), /reports/ (1)
    -> invalid or inaccessible configuration for the URL: the HRESULT says which (Lab 10)

404.0 x19  not found  [The system cannot find the file specified]
    07:03:31 to 16:13:37; users CONTOSO\user23 (1), CONTOSO\user03 (1), CONTOSO\user05 (1); clients 10.0.20.63 (1), 10.0.20.43 (1)
    URLs /favicon.ico (19)
    -> missing file or mistyped link

404.8 x9  hidden segment blocked
    10:41:03 to 10:41:35; users - (9); clients 198.51.100.23 (9)
    URLs /App_Data/users.mdf (3), /bin/app.dll (3), /web.config (3)
    -> request filtering, hiddenSegments: web.config, bin, App_Data (Lab 12)

401.1 x5  logon failed  [The user name or password is incorrect]
    06:00:00 to 07:00:00; users CONTOSO\svc-legacy (5); clients 10.0.5.40 (5)
    URLs /api/export (5)
    -> bad or changed password, locked or disabled account: read the win32 code; Security event 4625 on the server names the account

404.7 x3  extension blocked
    10:41:06 to 10:41:36; users - (3); clients 198.51.100.23 (3)
    URLs /backup.config (3)
    -> request filtering, fileExtensions (Lab 12)
```

The biggest groups are not the important ones. `403.14` on `/files/` and `404.0` on `/favicon.ico` are noise, and the `401.3`s on `q3.pdf` are the file ACL working as designed for users outside the Reports groups. The groups that matter:

1. **`401.1` for `svc-legacy` every 15 minutes, 1326 then 1909** — a scheduled job still using the old password after a change, which then locked the account out. Every other application using that account now fails too. The fix is the job's credential, then unlocking the account — or better, a gMSA (Lab 17).
2. **`401.2`, `404.8` and `404.7` from 198.51.100.23 within one minute** — an automated scanner probing for well-known files. It learned almost nothing: paths that request filtering blocks were refused *before* authentication, everything else hit the authentication wall. No `404.0` for `/.env` and the like appears, because "not found" can only be decided after authentication. A site allowing anonymous access would have answered each probe individually.
3. **`500.19` with `0x8007000D` on `/reports/` between 13:05 and 13:13** — a malformed `web.config` deployed and rolled back eight minutes later. `cs-username` is `-`: configuration is read before authentication, so every visitor got the error, signed in or not.

And the dip at 15:30, which the site log cannot explain because those requests never reached IIS.

## 8. The HTTP.sys Error Log

The answer to the dip is in HTTPERR. Here is the synthetic one for the same day:

```powershell
'#Fields: date time c-ip c-port s-ip s-port cs-version cs-method cs-uri sc-status s-siteid s-reason s-queuename'
$HttpErrLog | Select-Object -First 8
"... $($HttpErrLog.Count) lines; reasons: $(($HttpErrLog | Group-Object { ($_ -split ' ')[-2] } | ForEach-Object { "$($_.Name) $($_.Count)" }) -join ', ')"
```

```text
#Fields: date time c-ip c-port s-ip s-port cs-version cs-method cs-uri sc-status s-siteid s-reason s-queuename
2026-12-01 15:29:10 10.0.20.11 50000 10.0.1.21 443 HTTP/1.1 GET /reports/dashboard.aspx - 2 Connection_Abandoned_By_AppPool Reports
2026-12-01 15:29:20 10.0.20.12 50000 10.0.1.21 443 HTTP/1.1 GET /reports/dashboard.aspx - 2 Connection_Abandoned_By_AppPool Reports
2026-12-01 15:29:30 10.0.20.13 50000 10.0.1.21 443 HTTP/1.1 GET /reports/dashboard.aspx - 2 Connection_Abandoned_By_AppPool Reports
2026-12-01 15:29:40 10.0.20.14 50000 10.0.1.21 443 HTTP/1.1 GET /reports/dashboard.aspx - 2 Connection_Abandoned_By_AppPool Reports
2026-12-01 15:29:50 10.0.20.15 50000 10.0.1.21 443 HTTP/1.1 GET /reports/dashboard.aspx - 2 Connection_Abandoned_By_AppPool Reports
2026-12-01 15:31:04 10.0.20.15 51234 10.0.1.21 443 HTTP/1.1 GET /reports/q3.pdf 503 2 AppOffline Reports
2026-12-01 15:31:06 10.0.20.45 51234 10.0.1.21 443 HTTP/1.1 GET /reports/dashboard.aspx 503 2 AppOffline Reports
2026-12-01 15:31:11 10.0.20.11 51234 10.0.1.21 443 HTTP/1.1 GET /reports/dashboard.aspx 503 2 AppOffline Reports
... 16 lines; reasons: Connection_Abandoned_By_AppPool 5, AppOffline 11
```

Five `Connection_Abandoned_By_AppPool` lines — the worker process serving the Reports pool crashed five times, dropping the requests it was handling — then `503 AppOffline` for every request until someone restarted the pool. That is rapid-fail protection (Lab 11) doing its job: five crashes within five minutes and WAS disables the pool, logging event 5002. The site log shows only silence; HTTPERR shows the cause; the event log shows the decision.

This machine has a real HTTPERR log, readable without administrator rights. The labs have been adding to it: every `400 Bad Request` from HTTP.sys in Labs 08 and 15 was recorded there. Let us add a few more, from a listener of our own, and wait for HTTP.sys to write them out (it buffers its log for up to about a minute):

```powershell
$HttpErr = Join-Path $env:windir 'System32\LogFiles\HTTPERR'

function Read-HttpErr {
    foreach ($file in Get-ChildItem $HttpErr -Filter '*.log' | Sort-Object Name) {
        $fields = $null
        $stream = [IO.File]::Open($file.FullName, 'Open', 'Read', 'ReadWrite')     # HTTP.sys may be writing to it
        $reader = New-Object IO.StreamReader $stream
        try {
            while ($null -ne ($line = $reader.ReadLine())) {
                if ($line.StartsWith('#Fields:')) { $fields = $line.Substring(8).Trim() -split ' ' }
                elseif ($line.Trim() -and -not $line.StartsWith('#') -and $fields) {
                    $values = $line -split ' '; $row = @{}
                    for ($i = 0; $i -lt $fields.Count; $i++) { $row[$fields[$i]] = $values[$i] }
                    $row
                }
            }
        } finally { $reader.Dispose() }
    }
}

$started = [DateTime]::UtcNow.AddSeconds(-5)
$probes = [ordered]@{
    'invalid Host header'     = "GET /lab18/ HTTP/1.1`nHost: not a host`n`n"
    'header block over 16 KB' = "GET /lab18/ HTTP/1.1`nHost: localhost:8123`nX-Big: $('a' * 17000)`n`n"
    'valid request'           = "GET /lab18/ok HTTP/1.1`nHost: localhost:8123`n`n"
}
$replies = Use-LabListener lab18 'http://localhost:8123/lab18/' {
    $out = [ordered]@{}
    foreach ($label in $probes.Keys) { $out[$label] = Send-LabHttp $probes[$label] -Port 8123 }
    $out
}
foreach ($label in $replies.Keys) {
    $replyLines = $replies[$label] -split "`r`n"
    $server = $replyLines | Where-Object { $_ -match '^server:' } | Select-Object -First 1
    '{0,-26} -> {1,-28} {2}' -f $label, $replyLines[0], $(if ($server) { $server } else { 'Server: (none)' })
}

try {
    $waited = [Diagnostics.Stopwatch]::StartNew(); $ours = @()
    while ($waited.Elapsed.TotalSeconds -lt 150) {
        $ours = @(Read-HttpErr | Where-Object { "$($_['cs-uri'])".StartsWith('/lab18') -and
                  [datetime]::ParseExact("$($_.date) $($_.time)", 'yyyy-MM-dd HH:mm:ss', $null) -ge $started })
        if ($ours.Count -ge 2) { break }
        Start-Sleep -Seconds 5
    }
    "`nour entries in HTTPERR, after $([int]$waited.Elapsed.TotalSeconds) s:"
    foreach ($r in $ours) { "    $($r.date) $($r.time) $($r['cs-method']) $($r['cs-uri']) $($r['sc-status']) $($r['s-reason'])" }
} catch {
    "HTTPERR is not readable here: $($_.Exception.Message)"
}
```

```text
invalid Host header        -> HTTP/1.1 400 Bad Request     Server: Microsoft-HTTPAPI/2.0
header block over 16 KB    -> HTTP/1.1 400 Bad Request     Server: Microsoft-HTTPAPI/2.0
valid request              -> HTTP/1.1 200 OK              Server: Microsoft-HTTPAPI/2.0

our entries in HTTPERR, after 55 s:
    2026-12-08 07:42:31 GET /lab18/ 400 Hostname
    2026-12-08 07:42:31 GET /lab18/ 400 RequestLength
```

The valid request is not there — it went to the application — and the two rejected ones are, with the reasons HTTP.sys gave. Note the `Server: Microsoft-HTTPAPI/2.0` header on every response: HTTP.sys's own error pages announce what they are, which section 9 deals with.

Across the whole log of this machine, without printing anything but the reasons (the file also records other development servers on this machine, whose URLs are not ours to print):

```powershell
$explain = @{
    'RequestLength' = 'request line + headers over MaxRequestBytes (Labs 08, 15)'; 'Hostname' = 'invalid Host header (Lab 08)'
    'URL' = 'malformed or over-long URL (Lab 08)'; 'Verb' = 'invalid method token (Lab 08)'
    'Request_Cancelled' = 'request cancelled, usually the client left'; 'Timer_ConnectionIdle' = 'idle keep-alive connection closed: normal'
    'Timer_ReqQueue' = 'request waited too long in a queue no process was reading'; 'NotFound' = 'no listener registered for that URL'
    'Connection_Abandoned_By_ReqQueue' = 'the process owning the queue exited with requests pending'
    'Client_Reset' = 'the client reset the connection'; 'Timer_MinBytesPerSecond' = 'client sending too slowly'
}
foreach ($g in Read-HttpErr | Group-Object { "$($_['sc-status']) $($_['s-reason'])" } | Sort-Object Count -Descending) {
    $status, $reason = $g.Name -split ' ', 2
    '{0,5}  {1,-4} {2,-34} {3}' -f $g.Count, $status, $reason, $explain[$reason]
}
```

```text
  239  400  RequestLength                      request line + headers over MaxRequestBytes (Labs 08, 15)
   49  400  Hostname                           invalid Host header (Lab 08)
   43  -    Request_Cancelled                  request cancelled, usually the client left
   35  -    Timer_ConnectionIdle               idle keep-alive connection closed: normal
   23  400  URL                                malformed or over-long URL (Lab 08)
    8  404  NotFound                           no listener registered for that URL
    8  400  Verb                               invalid method token (Lab 08)
    6  503  Timer_ReqQueue                     request waited too long in a queue no process was reading
    1  -    Timer_MinBytesPerSecond            client sending too slowly
    1  -    Connection_Abandoned_By_ReqQueue   the process owning the queue exited with requests pending
    1  -    Client_Reset                       the client reset the connection
    1  503  N/A
```

Most of those were caused by the labs: `RequestLength` by Lab 15's search for the header limit, `Hostname`, `URL` and `Verb` by Lab 08's canonicalisation experiments. `Timer_ConnectionIdle` and `Request_Cancelled` are the everyday background noise of any server.

## 9. A Hardening Audit

Logs show what went wrong; configuration decides how much can. Here is an excerpt of an `applicationHost.config` for the contoso Intranet site, in the format of Lab 10, with settings an audit commonly flags:

```powershell
$Weak = @'
<configuration>
  <system.applicationHost>
    <applicationPools>
      <add name="Intranet" />
      <add name="Reports"><processModel identityType="SpecificUser" userName="CONTOSO\svc-reports" /></add>
      <add name="Legacy"><processModel identityType="LocalSystem" /></add>
    </applicationPools>
  </system.applicationHost>
  <system.webServer>
    <httpErrors errorMode="Detailed" />
    <httpProtocol><customHeaders><add name="X-Powered-By" value="ASP.NET" /></customHeaders></httpProtocol>
    <security><requestFiltering /></security>
  </system.webServer>
  <location path="Intranet/files"><system.webServer><directoryBrowse enabled="true" /></system.webServer></location>
  <location path="Intranet/api"><system.webServer>
    <security><authentication><basicAuthentication enabled="true" /></authentication></security>
  </system.webServer></location>
  <location path="Intranet/reports"><system.webServer><httpLogging dontLog="true" /></system.webServer></location>
</configuration>
'@

function Get-ScopedSections([xml]$Config, [string]$Path) {
    # The system.webServer elements that apply to -Path: the global one, then matching locations, least specific first
    $root = $Config.DocumentElement
    $locations = @($root.SelectNodes('location') | Where-Object { $p = $_.GetAttribute('path'); $Path -eq $p -or $Path.StartsWith("$p/") } |
                   Sort-Object { $_.GetAttribute('path').Length })
    @($root.SelectSingleNode('system.webServer')) + @($locations | ForEach-Object { $_.SelectSingleNode('system.webServer') }) | Where-Object { $_ }
}

function Get-EffectiveSetting([xml]$Config, [string]$Path, [string]$Element, [string]$Attribute, [string]$Default) {
    $value = $Default
    foreach ($section in Get-ScopedSections $Config $Path) {
        $found = $section.SelectSingleNode($Element)
        if ($found -and $found.HasAttribute($Attribute)) { $value = $found.GetAttribute($Attribute) }
    }
    $value
}

function Get-CustomHeaders([xml]$Config, [string]$Path) {
    $names = New-Object System.Collections.Generic.List[string]
    foreach ($section in Get-ScopedSections $Config $Path) {
        $found = $section.SelectSingleNode('httpProtocol/customHeaders')
        if (-not $found) { continue }
        foreach ($item in $found.ChildNodes) {
            switch ($item.LocalName) {
                'add'    { $names.Add($item.GetAttribute('name')) }
                'remove' { [void]$names.Remove($item.GetAttribute('name')) }
                'clear'  { $names.Clear() }
            }
        }
    }
    , $names.ToArray()
}

$Checks = @(
    @{ Name = 'detailed errors only for local requests'; Fix = 'appcmd set config -section:system.webServer/httpErrors /errorMode:DetailedLocalOnly /commit:apphost'
       Test = { param($c, $paths) $paths | Where-Object { (Get-EffectiveSetting $c $_ 'httpErrors' 'errorMode' 'DetailedLocalOnly') -eq 'Detailed' } } }
    @{ Name = 'directory browsing off'; Fix = 'appcmd set config "Intranet/files" -section:system.webServer/directoryBrowse /enabled:false /commit:apphost'
       Test = { param($c, $paths) $paths | Where-Object { (Get-EffectiveSetting $c $_ 'directoryBrowse' 'enabled' 'false') -eq 'true' } } }
    @{ Name = 'Basic authentication only with SSL required'; Fix = 'appcmd set config "Intranet/api" -section:system.webServer/security/access /sslFlags:Ssl /commit:apphost'
       Test = { param($c, $paths) $paths | Where-Object { (Get-EffectiveSetting $c $_ 'security/authentication/basicAuthentication' 'enabled' 'false') -eq 'true' -and
                                                           (Get-EffectiveSetting $c $_ 'security/access' 'sslFlags' 'None') -notmatch 'Ssl' } } }
    @{ Name = 'HSTS header sent'; Fix = "appcmd set config -section:system.webServer/httpProtocol /+`"customHeaders.[name='Strict-Transport-Security',value='max-age=31536000']`" /commit:apphost"
       Test = { param($c, $paths) $paths | Where-Object { (Get-CustomHeaders $c $_) -notcontains 'Strict-Transport-Security' } } }
    @{ Name = 'X-Content-Type-Options: nosniff sent'; Fix = "appcmd set config -section:system.webServer/httpProtocol /+`"customHeaders.[name='X-Content-Type-Options',value='nosniff']`" /commit:apphost"
       Test = { param($c, $paths) $paths | Where-Object { (Get-CustomHeaders $c $_) -notcontains 'X-Content-Type-Options' } } }
    @{ Name = 'no X-Powered-By header'; Fix = "appcmd set config -section:system.webServer/httpProtocol /-`"customHeaders.[name='X-Powered-By']`" /commit:apphost"
       Test = { param($c, $paths) $paths | Where-Object { (Get-CustomHeaders $c $_) -contains 'X-Powered-By' } } }
    @{ Name = 'Server header removed'; Fix = 'appcmd set config -section:system.webServer/security/requestFiltering /removeServerHeader:true /commit:apphost'
       Test = { param($c, $paths) $paths | Where-Object { (Get-EffectiveSetting $c $_ 'security/requestFiltering' 'removeServerHeader' 'false') -ne 'true' } } }
    @{ Name = 'no application pool runs as LocalSystem'; Fix = 'appcmd set apppool Legacy /processModel.identityType:ApplicationPoolIdentity'
       Test = { param($c, $paths) $c.SelectNodes('/configuration/system.applicationHost/applicationPools/add') |
                Where-Object { $_.SelectSingleNode('processModel') -and $_.SelectSingleNode('processModel').GetAttribute('identityType') -eq 'LocalSystem' } |
                ForEach-Object { $_.GetAttribute('name') } } }
    @{ Name = 'request logging on'; Fix = 'appcmd set config "Intranet/reports" -section:system.webServer/httpLogging /dontLog:false /commit:apphost'
       Test = { param($c, $paths) $paths | Where-Object { (Get-EffectiveSetting $c $_ 'httpLogging' 'dontLog' 'false') -eq 'true' } } }
)

function Invoke-HardeningAudit([string]$XmlText, [string[]]$Paths, [switch]$NoFixes) {
    $config = [xml]$XmlText
    $failures = 0
    foreach ($check in $Checks) {
        $offenders = @(& $check.Test $config $Paths)
        if ($offenders.Count) { $failures++ }
        '{0}  {1,-44} {2}' -f $(if ($offenders.Count) { 'FAIL' } else { 'pass' }), $check.Name, ($offenders -join ', ')
        if ($offenders.Count -and -not $NoFixes) { "          fix: $($check.Fix)" }
    }
    "`n$failures of $($Checks.Count) checks failed"
}

$SitePaths = 'Intranet', 'Intranet/files', 'Intranet/api', 'Intranet/reports'
Invoke-HardeningAudit $Weak $SitePaths
```

```text
FAIL  detailed errors only for local requests      Intranet, Intranet/files, Intranet/api, Intranet/reports
          fix: appcmd set config -section:system.webServer/httpErrors /errorMode:DetailedLocalOnly /commit:apphost
FAIL  directory browsing off                       Intranet/files
          fix: appcmd set config "Intranet/files" -section:system.webServer/directoryBrowse /enabled:false /commit:apphost
FAIL  Basic authentication only with SSL required  Intranet/api
          fix: appcmd set config "Intranet/api" -section:system.webServer/security/access /sslFlags:Ssl /commit:apphost
FAIL  HSTS header sent                             Intranet, Intranet/files, Intranet/api, Intranet/reports
          fix: appcmd set config -section:system.webServer/httpProtocol /+"customHeaders.[name='Strict-Transport-Security',value='max-age=31536000']" /commit:apphost
FAIL  X-Content-Type-Options: nosniff sent         Intranet, Intranet/files, Intranet/api, Intranet/reports
          fix: appcmd set config -section:system.webServer/httpProtocol /+"customHeaders.[name='X-Content-Type-Options',value='nosniff']" /commit:apphost
FAIL  no X-Powered-By header                       Intranet, Intranet/files, Intranet/api, Intranet/reports
          fix: appcmd set config -section:system.webServer/httpProtocol /-"customHeaders.[name='X-Powered-By']" /commit:apphost
FAIL  Server header removed                        Intranet, Intranet/files, Intranet/api, Intranet/reports
          fix: appcmd set config -section:system.webServer/security/requestFiltering /removeServerHeader:true /commit:apphost
FAIL  no application pool runs as LocalSystem      Legacy
          fix: appcmd set apppool Legacy /processModel.identityType:ApplicationPoolIdentity
FAIL  request logging on                           Intranet/reports
          fix: appcmd set config "Intranet/reports" -section:system.webServer/httpLogging /dontLog:false /commit:apphost

9 of 9 checks failed
```

Each check reads the *effective* value for each path — the global setting, overridden by more specific `<location>` tags — the way IIS's configuration system does (Lab 10). Why each one matters:

- **Detailed errors** show configuration file paths, module names and stack traces to anyone who triggers an error; `DetailedLocalOnly` keeps them for administrators on the server.
- **Directory browsing** lists every file in a folder, including the ones nobody linked to.
- **Basic authentication** sends the password base64-encoded with every request (Lab 12): only behind TLS.
- **HSTS** tells browsers to use HTTPS for the site from now on (Lab 13); **nosniff** stops browsers from guessing a file's type.
- **`Server` and `X-Powered-By`** tell a scanner exactly which software and version to try; they cost nothing to remove.
- **LocalSystem** makes any code-execution bug in that application a compromise of the whole server (Lab 11).
- **Logging off** for an application means the next incident on it leaves no trace.

Applying the fixes:

```powershell
$Fixed = $Weak.Replace('errorMode="Detailed"', 'errorMode="DetailedLocalOnly"').
    Replace('<directoryBrowse enabled="true" />', '<directoryBrowse enabled="false" />').
    Replace('</authentication></security>', '</authentication><access sslFlags="Ssl" /></security>').
    Replace('<add name="X-Powered-By" value="ASP.NET" />', '<add name="Strict-Transport-Security" value="max-age=31536000" /><add name="X-Content-Type-Options" value="nosniff" />').
    Replace('<requestFiltering />', '<requestFiltering removeServerHeader="true" />').
    Replace('identityType="LocalSystem"', 'identityType="ApplicationPoolIdentity"').
    Replace('<httpLogging dontLog="true" />', '<httpLogging dontLog="false" />')
Invoke-HardeningAudit $Fixed $SitePaths -NoFixes
```

```text
pass  detailed errors only for local requests
pass  directory browsing off
pass  Basic authentication only with SSL required
pass  HSTS header sent
pass  X-Content-Type-Options: nosniff sent
pass  no X-Powered-By header
pass  Server header removed
pass  no application pool runs as LocalSystem
pass  request logging on

0 of 9 checks failed
```

On a server with IIS, the same audit can read the real file (reading it needs administrator rights):

```powershell
$real = Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'
if (-not (Test-Path $real)) {
    'skipped: applicationHost.config does not exist (IIS is not installed here)'
} else {
    try {
        $text = [IO.File]::ReadAllText($real)
        $sites = @(([xml]$text).SelectNodes('/configuration/system.applicationHost/sites/site') | ForEach-Object { $_.GetAttribute('name') })
        Invoke-HardeningAudit $text $sites
    } catch {
        "skipped: $($_.Exception.GetBaseException().Message)"
    }
}
```

```text
skipped: applicationHost.config does not exist (IIS is not installed here)
```

```powershell
Remove-Item -Recurse -Force $workdir
'lab files removed'
```

```text
lab files removed
```

## 10. Experiment: Try It Yourself

You can experiment with:
- Moving the bad deployment in section 2 to 09:00, the busiest hour, and comparing the triage report
- Finding the slowest requests in the log (`time-taken`) and checking their win32 status. What does 64 mean for the user?
- Adding a check to the audit that WebDAV is not enabled, or that `maxAllowedContentLength` is not raised above the 30 MB default
- Sending a request with an invalid verb to the HTTP.sys listener in section 8 and finding its HTTPERR reason
- Writing an alert rule for "an account with more than three `401.1` in an hour", and testing it on the log

Try modifying the code above and observe how the results change.

## 11. Conclusion

In this lab, you parsed a day of W3C logs, decoded status, substatus and win32 codes with the system's own messages, separated authentication handshakes from failures, found four incidents with a timeline and a triage report, read the real HTTP.sys error log of this machine including entries the labs created, and audited a site configuration against a hardening checklist.

Key takeaways:
- The site log has what IIS handled; HTTPERR has what HTTP.sys rejected or dropped; WAS events explain pools that stop.
- The substatus is never sent to the client: the log is where 401.1, 401.2, 401.3, 404.7, 404.8 and 500.19 are told apart.
- 401.2 is the start of a handshake; only unanswered ones matter.
- Request filtering runs before authentication, configuration is read before both, and a stopped pool leaves no site-log entry at all.
- Hardening is mostly configuration: errors, browsing, Basic without TLS, headers, pool identities, logging.

In the final lab, we put everything together: design, build and audit a complete IIS site secured with Active Directory.
