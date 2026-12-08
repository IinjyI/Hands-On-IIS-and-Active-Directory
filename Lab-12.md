# Lab 12: Authentication and Authorization

A request that reaches a worker process (Labs 08-11) still has to answer two questions before it gets a file: **who is asking**, and **are they allowed**. IIS answers them in a fixed order of pipeline stages — request filtering, authentication, URL authorization, and finally the Windows access check on the file itself — and each stage that says no has its own status code. Knowing which stage produced a `401` or `404` is most of the work of fixing it.

In this lab we run real authentication handshakes against HTTP.sys — Basic and Windows (Negotiate) — and look at what the server receives. Then we implement the two URL authorization engines IIS can use, which evaluate the same rules in different orders and can disagree, and the request filtering rules. Finally we put every stage together and send a set of users and requests through the whole pipeline, with the file access checks made against real ACLs.

We will cover the following topics:

- The pipeline stages and their status codes
- The `401` challenge, and Basic authentication byte by byte
- Windows authentication: Negotiate, NTLM, and the token the server receives
- URL authorization: IIS's engine and ASP.NET's, and where they disagree
- Request filtering
- The whole pipeline, with real ACLs

## 1. The Pipeline

![](Misc/lab12_pipeline.svg)

IIS runs every request through a sequence of events, and modules subscribe to them. For security, four stages matter:

1. **Request filtering** (`BeginRequest`) refuses dangerous or oversized requests: answered with `404` and a substatus.
2. **Authentication** (`AuthenticateRequest`): each enabled authentication module tries to establish who the user is. If none succeeds and anonymous access is off, the response is `401` with a challenge.
3. **URL authorization** (`AuthorizeRequest`) checks the rules in `<authorization>` against that user.
4. The **handler** serves the request. For a static file, that means opening it — and Windows runs the access check of Lab 06, *as the authenticated user* (or the anonymous identity, Lab 11). A failure there is `401.3`.

## 2. The Challenge, and Basic Authentication

HTTP authentication is a conversation. The server answers an unauthenticated request with `401 Unauthorized` and a `WWW-Authenticate` header naming the schemes it accepts; the client repeats the request with an `Authorization` header. Here is a listener on HTTP.sys that requires **Basic** authentication:

```powershell
Import-Module .\WinLab.psm1 -Force

$header = 'Basic ' + [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes('alice:Secret!123'))
$challenge, $answer = Use-LabListener basic 'http://localhost:8127/' -Auth Basic {
    Send-LabHttp "GET /report HTTP/1.1`nHost: localhost:8127`nConnection: close`n`n" -Port 8127
    Send-LabHttp "GET /report HTTP/1.1`nHost: localhost:8127`nAuthorization: $header`nConnection: close`n`n" -Port 8127
}
($challenge -split "`r`n`r`n")[0]
"`nclient sends  Authorization: $header`n"
($answer -split "`r`n`r`n", 2)[1] -split "`n" | Where-Object { $_ -match ':' }
```

```text
HTTP/1.1 401 Unauthorized
Content-Length: 0
Server: Microsoft-HTTPAPI/2.0
WWW-Authenticate: Basic realm=""
Date: Tue, 08 Dec 2026 07:41:27 GMT
Connection: close

client sends  Authorization: Basic YWxpY2U6U2VjcmV0ITEyMw==

listener: basic
method: GET
raw url: /report
url: http://localhost:8127/report
host: localhost:8127
user: alice (Basic)
password received: True
```

The `Authorization` header is not encrypted, only encoded. Anyone who sees the request can reverse it:

```powershell
[Text.Encoding]::ASCII.GetString([Convert]::FromBase64String($header.Split(' ')[1]))
```

```text
alice:Secret!123
```

That is why **Basic authentication must only ever be used over HTTPS** (Lab 13). Two more points:

- `HttpListener` hands the application the name and password and leaves checking them to the application. IIS's Basic authentication module does check them: it logs the user on to Windows (local accounts or Active Directory) and the request then runs with that user's token.
- A wrong password with IIS's module gives `401.1`, *logon failed*. The browser shows its login prompt again, so users experience this as "it keeps asking for my password".

## 3. Windows Authentication: Negotiate

**Windows authentication** never sends the password. The server offers `WWW-Authenticate: Negotiate`; the client picks **Kerberos** if it can get a ticket for the server (Lab 17), and **NTLM** otherwise, and exchanges cryptographic tokens with the server, which verifies them with the domain controller or the local account database. Browsers do this silently for sites in the Intranet zone, using the credentials of the logged-on user.

Our listener can require it too. `Invoke-WebRequest -UseDefaultCredentials` plays the browser:

```powershell
$first, $body, $without = Use-LabListener windows 'http://localhost:8128/' -Auth Negotiate {
    Send-LabHttp "GET /report HTTP/1.1`nHost: localhost:8128`nConnection: close`n`n" -Port 8128
    (Invoke-WebRequest -Uri http://localhost:8128/report -UseDefaultCredentials -UseBasicParsing).Content
    try { (Invoke-WebRequest -Uri http://localhost:8128/report -UseBasicParsing).StatusCode }
    catch { [regex]::Match($_.Exception.Message, '\(\d+\) [A-Za-z ]+').Value }
}
"without credentials, raw: $(([regex]::Matches($first, '(HTTP/1.1 .*|WWW-Authenticate: .*)') | ForEach-Object { $_.Value.Trim() }) -join ' | ')"
"without credentials, PowerShell: $without"
"`nwith the logged-on user's credentials:"
$body -split "`n" | Where-Object { $_ -match '^(user|impersonation)' } | ForEach-Object { "    $(Hide-LabEmail $_)" }
```

```text
without credentials, raw: HTTP/1.1 401 Unauthorized | WWW-Authenticate: Negotiate
without credentials, PowerShell: (401) Unauthorized

with the logged-on user's credentials:
    user: MYPC\me (NTLM)
    impersonation: Impersonation
```

Three things to notice:

- **NTLM, not Kerberos.** This machine is not in a domain, so there is no domain controller to issue a Kerberos ticket, and Negotiate fell back to NTLM. On a domain-joined server with a correctly registered service principal name, the same code would say `Kerberos`. Lab 17 explains what it takes, and why the difference matters.
- **Impersonation level `Impersonation`.** The server received a token it can *act as* on this machine — open files as the user, for instance. That is what lets IIS run the file access check as the user.
- **No password crossed the wire**, in either direction.

The token the server received can be compared with our own (Lab 05):

```powershell
$received = @(([regex]::Match($body, 'groups: (.*)').Groups[1].Value).Trim() -split ' ')
$mine = Get-LabTokenGroups
"groups in the token the server received: $($received.Count)"
foreach ($g in $mine.Groups) {
    $name = Resolve-LabSid $g.Sid
    if (-not $name) { $name = $g.Sid }
    if ($name.Length -gt 52) { $name = $name.Substring(0, 52) }
    '    {0,-52} 0x{1:x8}  {2}' -f $name, $g.Attributes, $(if ($received -contains $g.Sid) { 'received' } else { 'not listed' })
}
```

```text
groups in the token the server received: 11
    S-1-16-8192                                          0x00000060  not listed
    Everyone                                             0x00000007  received
    NT AUTHORITY\Local account and member of Administrat 0x00000010  not listed
    MYPC\docker-users                                    0x00000007  received
    BUILTIN\Administrators                               0x00000010  not listed
    BUILTIN\Users                                        0x00000007  received
    NT AUTHORITY\INTERACTIVE                             0x00000007  received
    CONSOLE LOGON                                        0x00000007  received
    NT AUTHORITY\Authenticated Users                     0x00000007  received
    NT AUTHORITY\This Organization                       0x00000007  received
    MicrosoftAccount\<email redacted>                    0x00000007  received
    NT AUTHORITY\Local account                           0x00000007  received
    S-1-5-5-0-240522                                     0xc0000007  not listed
    LOCAL                                                0x00000007  received
    NT AUTHORITY\Cloud Account Authentication            0x00000007  received
```

The server received the same groups we hold. The ones not listed are exactly the deny-only groups, the integrity label and the logon session SID, which .NET's `WindowsIdentity.Groups` leaves out of its list. Note `INTERACTIVE` and `CONSOLE LOGON` among the received groups: when client and server are the same machine, NTLM's local authentication gives the server a copy of the client's own logon token.

From another machine, the server would get a *network logon* token instead, carrying `NETWORK` (`S-1-5-2`) rather than `INTERACTIVE`. An ACL that grants `INTERACTIVE` therefore works when a developer tests on the server itself, and fails for every real user. Grant groups that describe *who* people are, never *how* they logged on.

## 4. URL Authorization: Two Engines

The authorization rules in `<authorization>` look like this:

```xml
<authorization>
    <add accessType="Allow" roles="CONTOSO\Finance" />
    <add accessType="Deny" users="?" />
</authorization>
```

`users="*"` means everyone, `users="?"` means anonymous users, and `roles` names groups. IIS has two different modules that read such rules — **IIS URL Authorization** (`system.webServer/security/authorization`) and the older **ASP.NET URL Authorization** (`system.web/authorization`) — and they evaluate them in different orders ([Understanding IIS URL Authorization](https://learn.microsoft.com/en-us/iis/manage/configuring-security/understanding-iis-url-authorization)):

| | IIS URL Authorization | ASP.NET URL Authorization |
|---|---|---|
| order | all **deny** rules first, starting at the parent level; then all **allow** rules, starting at the parent | the current folder's rules first, then its parent's, upward |
| decision | first matching rule | first matching rule |
| nothing matches | denied | allowed (the root `web.config` ends with `<allow users="*" />`, Lab 10) |
| consequence | a deny at a higher level cannot be overridden lower down | a lower level can override anything above it |

Both, written out. A rule is a hashtable of its attributes; a level is the list of rules in one `web.config`, and the levels run from the top (`applicationHost.config`) down to the requested folder. A user is `$null` for an anonymous request:

```powershell
function Test-RuleMatch($Rule, $User) {
    if ($Rule.users -eq '*') { return $true }
    if ($Rule.users -eq '?') { return $null -eq $User }
    if ($null -eq $User) { return $false }
    $names = @("$($Rule.users)".Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    $roles = @("$($Rule.roles)".Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    ($names -contains $User.Name) -or @($User.Groups | Where-Object { $roles -contains $_ }).Count -gt 0   # -contains ignores case
}

function Merge-Levels($Levels) {
    # Apply <clear />: a level starting with @{ clear = $true } drops every rule inherited from above
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($level in $Levels) {
        $rules = @($level)
        if ($rules.Count -and $rules[0].ContainsKey('clear')) { $out.Clear(); $rules = @($rules | Select-Object -Skip 1) }
        $out.Add($rules)
    }
    , $out.ToArray()
}

function Test-IisUrlAuthorization($Levels, $User) {
    $merged = Merge-Levels $Levels
    $denies = @(foreach ($level in $merged) { $level | Where-Object { $_.accessType -eq 'Deny' } })
    $allows = @(foreach ($level in $merged) { $level | Where-Object { $_.accessType -eq 'Allow' } })
    foreach ($rule in $denies + $allows) { if (Test-RuleMatch $rule $User) { return $rule.accessType -eq 'Allow' } }
    $false
}

function Test-AspNetUrlAuthorization($Levels, $User) {
    for ($i = $Levels.Count - 1; $i -ge 0; $i--) {
        foreach ($rule in @($Levels[$i])) { if (Test-RuleMatch $rule $User) { return $rule.accessType -eq 'Allow' } }
    }
    $true
}
```

One PowerShell trap is hiding in `Merge-Levels`. Asking a hashtable for a key it does not have, as in `$rule.clear`, falls back to the hashtable's own members, and every hashtable has a `Clear()` method: the answer is that method, which counts as true. `ContainsKey('clear')` asks the right question.

Now one set of rules, evaluated by both. The site lets only authenticated staff in; the `/finance` folder uses the familiar "allow Finance, deny everyone else" pair; and its subfolder `/finance/public` tries to open itself to everyone:

```powershell
$alice = @{ Name = 'CONTOSO\alice'; Groups = @('CONTOSO\Staff', 'CONTOSO\Finance') }
$bob = @{ Name = 'CONTOSO\bob'; Groups = @('CONTOSO\Staff') }
$people = [ordered]@{ 'anonymous' = $null; 'bob (Staff)' = $bob; 'alice (Finance)' = $alice }

$serverDefault = @(@{ accessType = 'Allow'; users = '*' })                       # applicationHost.config
$siteRules = @(@{ accessType = 'Deny'; users = '?' })
$financeRules = @(@{ accessType = 'Allow'; roles = 'CONTOSO\Finance' }, @{ accessType = 'Deny'; users = '*' })
$publicRules = @(@{ accessType = 'Allow'; users = '*' })

function Compare-Engines($Paths) {
    '{0,-18} {1,-17} {2,-12} {3,-15}' -f 'path', 'user', 'IIS engine', 'ASP.NET engine'
    foreach ($path in $Paths.Keys) {
        foreach ($who in $people.Keys) {
            $a = if (Test-IisUrlAuthorization $Paths[$path] $people[$who]) { 'allow' } else { 'deny' }
            $b = if (Test-AspNetUrlAuthorization $Paths[$path] $people[$who]) { 'allow' } else { 'deny' }
            '{0,-18} {1,-17} {2,-12} {3,-15}{4}' -f $path, $who, $a, $b, $(if ($a -ne $b) { '   <-- they disagree' } else { '' })
        }
    }
}

Compare-Engines ([ordered]@{
    '/'                = @($serverDefault, $siteRules)
    '/finance/'        = @($serverDefault, $siteRules, $financeRules)
    '/finance/public/' = @($serverDefault, $siteRules, $financeRules, $publicRules)
})
```

```text
path               user              IIS engine   ASP.NET engine
/                  anonymous         deny         deny
/                  bob (Staff)       allow        allow
/                  alice (Finance)   allow        allow
/finance/          anonymous         deny         deny
/finance/          bob (Staff)       deny         deny
/finance/          alice (Finance)   deny         allow             <-- they disagree
/finance/public/   anonymous         deny         allow             <-- they disagree
/finance/public/   bob (Staff)       deny         allow             <-- they disagree
/finance/public/   alice (Finance)   deny         allow             <-- they disagree
```

Two kinds of disagreement:

- **`/finance/` for alice.** "Allow Finance, then deny everyone" is the standard ASP.NET idiom, and ASP.NET reads it in order: alice matches the allow first. IIS's engine moves every deny to the front, so `Deny *` matches alice before her allow is ever considered. Under IIS's engine, this rule pair locks out *everyone*, Finance included.
- **`/finance/public/`.** ASP.NET reads the most specific rule first, finds `Allow *`, and lets everyone in — even anonymous users, despite the site-wide `Deny ?`. IIS evaluates every deny first, from the top, so the subfolder's allow cannot undo them.

The IIS idiom for "Finance only" is different: remove the inherited allow-everyone rule with `<clear />` and allow only Finance; with nothing else matching, everyone else is denied.

```powershell
$financeIis = @(@{ clear = $true }, @{ accessType = 'Allow'; roles = 'CONTOSO\Finance' })
foreach ($who in $people.Keys) {
    $verdict = if (Test-IisUrlAuthorization @($serverDefault, $siteRules, $financeIis) $people[$who]) { 'allow' } else { 'deny' }
    '/finance/ (IIS idiom)  {0,-17} {1}' -f $who, $verdict
}
```

```text
/finance/ (IIS idiom)  anonymous         deny
/finance/ (IIS idiom)  bob (Staff)       deny
/finance/ (IIS idiom)  alice (Finance)   allow
```

Neither engine is wrong; they are different designs. IIS's makes a deny set by a server administrator impossible to undo in a folder's `web.config`. ASP.NET's lets developers make exceptions. The danger is writing rules for one while running the other.

And there is a second trap with ASP.NET's engine: its module is registered for **managed requests only** (`preCondition="managedHandler"`). A `.pdf` or `.htm` served by IIS's static file handler is not a managed request, so in the default configuration **`<system.web><authorization>` rules do not protect static files at all**. IIS URL Authorization runs for every request.

## 5. Request Filtering

Request filtering runs before authentication and turns away whole classes of requests. Its common rejections, each with its own substatus in the IIS log:

| Substatus | Reason | Default |
|---|---|---|
| `404.5` | URL contains a denied sequence | none listed by default |
| `404.6` | verb denied | none denied by default |
| `404.7` | file extension denied | `.config`, `.cs`, `.mdf`, `.ldf`, and more (with ASP.NET installed) |
| `404.8` | hidden namespace (a URL segment) | `bin`, `App_Code`, `App_Data`, `App_GlobalResources`, `App_LocalResources`, `App_WebReferences`, `App_Browsers`, `web.config` |
| `404.11` | URL double-escaped | double escaping not allowed |
| `404.13` | content length too large | 30,000,000 bytes |
| `404.14` | URL too long | 4,096 |
| `404.15` | query string too long | 2,048 |

A filter with these defaults:

```powershell
$HiddenSegments = 'bin', 'App_Code', 'App_Data', 'App_GlobalResources', 'App_LocalResources', 'App_WebReferences', 'App_Browsers', 'web.config'
$DeniedExtensions = '.config', '.cs', '.vb', '.csproj', '.mdf', '.ldf', '.mdb', '.resx'

function Test-RequestFilter([string]$Method, [string]$RawUrl, [int64]$ContentLength = 0, [string[]]$DeniedVerbs = @(), [string[]]$DeniedSequences = @()) {
    $path, $query = $RawUrl.Split([char[]]'?', 2)
    if ($DeniedVerbs -contains $Method) { return '404.6' }
    if (@($DeniedSequences | Where-Object { $RawUrl.Contains($_) }).Count) { return '404.5' }
    if ($ContentLength -gt 30000000) { return '404.13' }
    if ($path.Length -gt 4096) { return '404.14' }
    if ("$query".Length -gt 2048) { return '404.15' }
    $once = [Uri]::UnescapeDataString($path)
    if ($path.Contains('+') -or [Uri]::UnescapeDataString($once) -ne $once) { return '404.11' }   # escaping that decodes twice
    $segments = @($once.Split('/') | Where-Object { $_ })
    if (@($segments | Where-Object { $HiddenSegments -contains $_ }).Count) { return '404.8' }    # -contains ignores case
    if ($segments -and $DeniedExtensions -contains [IO.Path]::GetExtension($segments[-1])) { return '404.7' }
    $null
}

$probes = @(@('GET', '/index.htm', 0), @('GET', '/web.config', 0), @('GET', '/bin/app.dll', 0),
            @('GET', '/APP_DATA/orders.mdf', 0), @('GET', '/backup/site.config', 0),
            @('GET', '/src/Program.cs', 0), @('GET', '/a%252e%252e/secret', 0), @('GET', '/c++/guide.htm', 0),
            @('GET', ('/search?q=' + 'x' * 3000), 0), @('POST', '/upload', 50000000), @('PROPFIND', '/', 0))
foreach ($p in $probes) {
    $verdict = Test-RequestFilter $p[0] $p[1] $p[2] -DeniedVerbs 'PROPFIND'
    $url = if ($p[1].Length -gt 44) { $p[1].Substring(0, 44) } else { $p[1] }
    '{0,-9} {1,-44} {2}' -f $p[0], $url, $(if ($verdict) { $verdict } else { 'passes' })
}
```

```text
GET       /index.htm                                   passes
GET       /web.config                                  404.8
GET       /bin/app.dll                                 404.8
GET       /APP_DATA/orders.mdf                         404.8
GET       /backup/site.config                          404.7
GET       /src/Program.cs                              404.7
GET       /a%252e%252e/secret                          404.11
GET       /c++/guide.htm                               404.11
GET       /search?q=xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx 404.15
POST      /upload                                      404.13
PROPFIND  /                                            404.6
```

Two lines deserve a comment. `/a%252e%252e/secret` is a *double-encoded* `..`: decoded once it is `%2e%2e`, decoded twice it is `..`. Some application code decodes again, so IIS refuses the ambiguity outright. The same rule also rejects a literal `+` in a path — a classic surprise for sites with URLs like `/c++/` — because `+` can mean a space in some decoders. Lab 08 showed that HTTP.sys already resolves single-encoded dot segments before IIS sees the URL.

## 6. The Whole Pipeline

Now every stage together, for a small intranet. The configuration:

- `/`: anonymous and Windows authentication enabled; URL authorization allows everyone.
- `/finance/`: anonymous authentication disabled; IIS URL Authorization clears the inherited rules and allows `CONTOSO\Finance` only.
- `/hr/`: anonymous disabled; URL authorization allows all authenticated users — the folder's **NTFS** permissions restrict it to HR.

The files are real, in a lab folder, with real DACLs naming SIDs for the domain groups. The domain SID is the module's `$ContosoSid`, made up for the series (Labs 14-19 use the same one). Anonymous requests read files as the pool identity (Lab 11).

```powershell
$Sid = @{ 'CONTOSO\Staff' = "$ContosoSid-1104"; 'CONTOSO\Finance' = "$ContosoSid-1105"; 'CONTOSO\HR' = "$ContosoSid-1106"
          'CONTOSO\alice' = "$ContosoSid-1201"; 'CONTOSO\bob' = "$ContosoSid-1202"; 'CONTOSO\carol' = "$ContosoSid-1203" }
$Pool = Get-LabAppPoolSid 'IntranetApp'
$me = (Get-LabToken).User

$site = New-LabFolder 'winlab-12' "D:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;$me)(A;OICI;0x1200a9;;;$Pool)(A;OICI;0x1200a9;;;$($Sid['CONTOSO\Staff']))"
foreach ($f in 'index.htm', 'finance\q3.pdf', 'hr\salaries.xlsx', 'web.config') {
    $null = New-Item -ItemType Directory -Force -Path (Split-Path (Join-Path $site $f))
    Set-Content -LiteralPath (Join-Path $site $f) -Value 'data'
}
Set-LabFileDacl (Join-Path $site 'hr') "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;$me)(A;OICI;0x1200a9;;;$($Sid['CONTOSO\HR']))"
Set-LabFileDacl (Join-Path $site 'hr\salaries.xlsx') "D:AI(A;ID;FA;;;SY)(A;ID;FA;;;$me)(A;ID;0x1200a9;;;$($Sid['CONTOSO\HR']))" -Protect $false

$sidNames = @{}; foreach ($k in $Sid.Keys) { $sidNames[$Sid[$k]] = $k }; $sidNames[$Pool] = 'pool'
foreach ($f in 'index.htm', 'finance\q3.pdf', 'hr\salaries.xlsx') {
    $who = (ConvertFrom-LabSddl (Get-LabSddl (Join-Path $site $f))).Dacl | Where-Object { $_.Sid -ne $me } | ForEach-Object {
        $n = Resolve-LabSid $_.Sid; if ($n) { $n } elseif ($sidNames[$_.Sid]) { $sidNames[$_.Sid] } else { $_.Sid } }
    '{0,-18} {1}' -f $f, ($who -join ', ')
}
```

```text
index.htm          NT AUTHORITY\SYSTEM, BUILTIN\Administrators, pool, CONTOSO\Staff
finance\q3.pdf     NT AUTHORITY\SYSTEM, BUILTIN\Administrators, pool, CONTOSO\Staff
hr\salaries.xlsx   NT AUTHORITY\SYSTEM, CONTOSO\HR
```

Setting a DACL on a folder does not touch the files already inside it (only tools such as `icacls` propagate), so `salaries.xlsx` gets the same entries explicitly, marked as inherited.

```powershell
$Users = @{
    alice = @{ Name = 'CONTOSO\alice'; Groups = @('CONTOSO\Staff', 'CONTOSO\Finance'); Password = 'right' }
    bob   = @{ Name = 'CONTOSO\bob';   Groups = @('CONTOSO\Staff');                     Password = 'right' }
    carol = @{ Name = 'CONTOSO\carol'; Groups = @('CONTOSO\Staff', 'CONTOSO\HR');       Password = 'right' }
}
$Folders = [ordered]@{
    '/'         = @{ Anonymous = $true;  Rules = @(, @(@{ accessType = 'Allow'; users = '*' })) }
    '/finance/' = @{ Anonymous = $false; Rules = @(@(@{ accessType = 'Allow'; users = '*' }),
                                                   @(@{ clear = $true }, @{ accessType = 'Allow'; roles = 'CONTOSO\Finance' })) }
    '/hr/'      = @{ Anonymous = $false; Rules = @(@(@{ accessType = 'Allow'; users = '*' }),
                                                   @(@{ accessType = 'Deny'; users = '?' })) }
}

function Get-RequestToken($User) {
    if ($null -eq $User) { return New-LabToken -User $Pool -Groups 'S-1-1-0', 'S-1-5-6', 'S-1-5-32-568' }   # anonymous = pool identity
    New-LabToken -User $Sid[$User.Name] -Groups (@('S-1-1-0', 'S-1-5-11', 'S-1-5-2') + @($User.Groups | ForEach-Object { $Sid[$_] }))
}

function Invoke-Pipeline([string]$Method, [string]$Url, [string]$Login, [string]$Password) {
    $verdict = Test-RequestFilter $Method $Url                                    # 1. request filtering
    if ($verdict) { return @($verdict, 'request filtering') }
    $path = [Uri]::UnescapeDataString(([Uri]"http://localhost$Url").AbsolutePath) # canonicalized by HTTP.sys
    $folder = $Folders.Keys | Where-Object { $path.StartsWith($_, [StringComparison]::OrdinalIgnoreCase) -or "$path/" -eq $_ } |
              Sort-Object Length | Select-Object -Last 1
    $config = $Folders[$folder]
    $user = $null                                                                 # 2. authentication
    if ($Login) {
        $account = $Users[$Login]
        if ($null -eq $account -or $account.Password -ne $Password) { return @('401.1', 'authentication: logon failed') }
        $user = $account
    } elseif (-not $config.Anonymous) {
        return @('401.2', 'authentication: challenge sent (WWW-Authenticate: Negotiate)')
    }
    if (-not (Test-IisUrlAuthorization $config.Rules $user)) { return @('401', 'URL authorization: denied') }   # 3.
    $file = Join-Path $site $path.TrimStart('/').Replace('/', '\')                # 4. handler: open the file as the user
    if (-not (Test-Path -LiteralPath $file)) { return @('404.0', 'static file: not found') }
    $allowed = (Test-LabAccess (ConvertFrom-LabSddl (Get-LabSddl $file)) (Get-RequestToken $user) 0x120089L).Allowed
    if ($allowed) { @('200', 'served') } else { @('401.3', "file ACL denies $(if ($user) { $user.Name } else { 'the anonymous identity' })") }
}

$requests = @(@('GET', '/index.htm', ''), @('GET', '/finance/q3.pdf', ''), @('GET', '/finance/q3.pdf', 'bob'),
              @('GET', '/finance/q3.pdf', 'alice'), @('GET', '/finance/q3.pdf', 'mallory'), @('GET', '/hr/salaries.xlsx', 'alice'),
              @('GET', '/hr/salaries.xlsx', 'carol'), @('GET', '/finance/../hr/salaries.xlsx', 'bob'),
              @('GET', '/web.config', 'alice'), @('GET', '/finance/Q4.pdf', 'alice'))
'{0,-36} {1,-10} {2,-7} {3}' -f 'request', 'user', 'status', 'decided by'
foreach ($r in $requests) {
    $status, $why = Invoke-Pipeline $r[0] $r[1] $r[2] $(if ($r[2] -eq 'mallory') { 'guess' } else { 'right' })
    '{0,-36} {1,-10} {2,-7} {3}' -f "$($r[0]) $($r[1])", $(if ($r[2]) { $r[2] } else { 'anonymous' }), $status, $why
}
```

```text
request                              user       status  decided by
GET /index.htm                       anonymous  200     served
GET /finance/q3.pdf                  anonymous  401.2   authentication: challenge sent (WWW-Authenticate: Negotiate)
GET /finance/q3.pdf                  bob        401     URL authorization: denied
GET /finance/q3.pdf                  alice      200     served
GET /finance/q3.pdf                  mallory    401.1   authentication: logon failed
GET /hr/salaries.xlsx                alice      401.3   file ACL denies CONTOSO\alice
GET /hr/salaries.xlsx                carol      200     served
GET /finance/../hr/salaries.xlsx     bob        401.3   file ACL denies CONTOSO\bob
GET /web.config                      alice      404.8   request filtering
GET /finance/Q4.pdf                  alice      404.0   static file: not found
```

Each row stops at a different stage. Read the `/hr/` rows in particular: URL authorization lets alice through (she is authenticated), and the **file's ACL** stops her with `401.3`. Carol, in HR, is served. URL authorization and NTFS are two independent gates; a request must pass both. Using both is defence in depth — but when they disagree, users see a `401` whose cause is not where the administrator looks first.

The `/finance/../hr/` request shows Lab 08's canonicalization once more: it is evaluated as `/hr/salaries.xlsx`, with `/hr/`'s rules.

```powershell
Remove-LabFolder $site
'lab folder removed'
```

```text
lab folder removed
```

## 7. Experiment: Try It Yourself

You can experiment with:
- Sending a Basic `Authorization` header with a wrong password to the Basic listener. What does `HttpListener` do, and what would IIS do?
- Adding `@{ accessType = 'Deny'; users = 'CONTOSO\bob' }` at the site level and checking `/finance/public/` with both engines
- Moving the Finance restriction from URL authorization into the folder's NTFS ACL, and comparing the pipeline results
- Adding `.pdf` to `$DeniedExtensions` and sending the pipeline requests again
- Making anonymous requests read files as `IUSR` instead of the pool (Lab 11) and re-running section 6

Try modifying the code above and observe how the results change.

## 8. Conclusion

In this lab, you ran Basic and Windows authentication handshakes against HTTP.sys, decoded a Basic header, compared the token the server received with your own, implemented both URL authorization engines and found where they disagree, implemented request filtering, and sent users through the whole pipeline against real ACLs.

Key takeaways:
- Request filtering (`404.x`), authentication (`401.1`, `401.2`), URL authorization (`401`) and the file access check (`401.3`) are separate stages with separate status codes.
- Basic authentication sends the password base64-encoded, i.e. readable: HTTPS only.
- Windows authentication negotiates Kerberos or NTLM; without a domain it is NTLM. The server receives an impersonation token for the user.
- Remote users arrive with `NETWORK`, not `INTERACTIVE`: grant groups for who people are, not how they log on.
- IIS URL Authorization evaluates denies first, parent first, so "allow X, deny *" denies X too: use `<clear />` and allow X. ASP.NET's evaluates bottom-up, in order, and does not cover static files by default.
- `web.config`, `bin`, `App_Data` and friends are hidden by request filtering (`404.8`), as are double-escaped URLs (`404.11`).

In the next lab, we will protect all of this in transit: certificates, TLS, and HTTPS bindings.
