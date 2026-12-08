# Lab 09: IIS Architecture

Lab 08 ended with a request queued by HTTP.sys. This lab follows it into IIS: which services set up those queues, which process picks the request up, and how IIS turns a URL into a site, an application, a virtual directory and finally a file on disk.

The series does not need IIS, and does not install it (that needs administrator rights). Everything IIS decides is decided from its configuration file, though, so we can work from that: we load a realistic `applicationHost.config`, implement IIS's URL resolution from it, serve real files from a lab folder with it, and generate — and syntax-check — the PowerShell that would build the same server. Blocks that need a live IIS check for it and skip politely.

We will cover the following topics:

- The moving parts: HTTP.sys, WAS, W3SVC, worker processes
- Sites, applications, virtual directories and application pools
- Reading `applicationHost.config`
- Resolving a URL: binding, application, virtual directory, physical path
- Serving static files: default documents, courtesy redirects, 403.14 and 404
- Provisioning the same server with PowerShell and `appcmd`

## 1. The Moving Parts

IIS is not one program. A request on a running IIS server involves:

| Component | Runs as | Job |
|---|---|---|
| **HTTP.sys** | kernel driver | listens, parses, routes to request queues (Lab 08) |
| **WAS** (Windows Process Activation Service) | `SYSTEM`, inside `svchost.exe` | reads the configuration, creates a request queue per application pool, starts and stops worker processes |
| **W3SVC** (World Wide Web Publishing Service) | `SYSTEM`, inside `svchost.exe` | the HTTP *listener adapter*: tells HTTP.sys which URLs belong to which queue, and tells WAS when a queue needs a worker |
| **w3wp.exe** | the application pool identity (Lab 11) | the worker process: runs the request pipeline and the application |
| **applicationHost.config** | a file in `%windir%\System32\inetsrv\config` | the server's configuration: pools, sites, bindings, and much more (Lab 10) |

Worker processes start **on demand**. When the first request for an application pool arrives, HTTP.sys queues it, W3SVC notices, WAS starts a `w3wp.exe` for that pool, and the worker takes the request from the queue. After 20 minutes without requests (the default idle timeout), WAS shuts the worker down again. That is why the first request after a quiet period is slow — and why an application pool can be "Started" in IIS Manager with no `w3wp.exe` in Task Manager.

On this machine, the services and the configuration file simply are not there:

```powershell
Import-Module .\WinLab.psm1 -Force

$services = @(Get-Service W3SVC, WAS -ErrorAction SilentlyContinue)
$configPath = [Environment]::ExpandEnvironmentVariables('%windir%\System32\inetsrv\config\applicationHost.config')
"IIS services installed : $(if ($services) { ($services | ForEach-Object { $_.Name }) -join ', ' } else { 'none' })"
"applicationHost.config : $(if (Test-Path -LiteralPath $configPath) { 'present' } else { 'absent' }) ($configPath)"
$IisInstalled = [bool]$services
```

```text
IIS services installed : none
applicationHost.config : absent (C:\WINDOWS\System32\inetsrv\config\applicationHost.config)
```

## 2. Sites, Applications, Virtual Directories, Pools

![](Misc/lab09_iis.svg)

IIS organises content in a strict hierarchy:

- A **site** has a name, an ID, and one or more **bindings** (`protocol` plus `ip:port:host`, Lab 08). Bindings decide which requests belong to the site.
- A site contains one or more **applications**, each identified by a URL path (`/`, `/reports`). Each application runs in exactly one **application pool**, and has its own `web.config` boundary, its own ASP.NET app domain, its own session state.
- An application contains one or more **virtual directories**, each mapping a URL path to a **physical path**: a local folder or a UNC share.
- An **application pool** is a group of applications served by the same worker process(es), running as the same identity. Pools are the security boundary between applications on one server.

Every site has a root application `/`, and every application has a root virtual directory `/`. A virtual directory that is not an application (`/docs` above) shares its parent application's pool, configuration and identity; it only maps a URL to another folder.

## 3. Reading applicationHost.config

The whole hierarchy is written down in `applicationHost.config`, under `<system.applicationHost>`. Here is a realistic one for a small intranet server. It uses `%LABROOT%` where a real server would use `D:\Sites` or `%SystemDrive%\inetpub` — IIS expands environment variables in physical paths, and this lets the lab point them at a temporary folder.

```powershell
$ApplicationHost = @'
<?xml version="1.0" encoding="UTF-8"?>
<configuration>
  <system.applicationHost>
    <applicationPools>
      <add name="DefaultAppPool" />
      <add name="IntranetApp" managedRuntimeVersion="">
        <processModel identityType="ApplicationPoolIdentity" />
      </add>
      <add name="ReportsApp" managedRuntimeVersion="v4.0">
        <processModel identityType="SpecificUser" userName="CONTOSO\svc-reports"
                      password="[enc:IISCngProvider:(encrypted):enc]" />
      </add>
      <add name="ApiApp" managedRuntimeVersion="" startMode="AlwaysRunning">
        <processModel identityType="ApplicationPoolIdentity" idleTimeout="00:00:00" />
      </add>
      <applicationPoolDefaults managedRuntimeVersion="v4.0">
        <processModel identityType="ApplicationPoolIdentity" />
      </applicationPoolDefaults>
    </applicationPools>
    <sites>
      <site name="Default Web Site" id="1">
        <application path="/">
          <virtualDirectory path="/" physicalPath="%LABROOT%\inetpub\wwwroot" />
        </application>
        <bindings>
          <binding protocol="http" bindingInformation="*:80:" />
        </bindings>
      </site>
      <site name="Intranet" id="2">
        <application path="/" applicationPool="IntranetApp">
          <virtualDirectory path="/" physicalPath="%LABROOT%\Sites\Intranet" />
          <virtualDirectory path="/docs" physicalPath="\\fs01\docs" />
        </application>
        <application path="/reports" applicationPool="ReportsApp">
          <virtualDirectory path="/" physicalPath="%LABROOT%\Sites\Reports" />
          <virtualDirectory path="/archive" physicalPath="%LABROOT%\ReportArchive" />
        </application>
        <bindings>
          <binding protocol="http" bindingInformation="*:80:intranet.contoso.test" />
          <binding protocol="https" bindingInformation="*:443:intranet.contoso.test" sslFlags="1" />
        </bindings>
      </site>
      <site name="API" id="3">
        <application path="/" applicationPool="ApiApp">
          <virtualDirectory path="/" physicalPath="%LABROOT%\Sites\Api" />
        </application>
        <bindings>
          <binding protocol="https" bindingInformation="*:443:api.contoso.test" sslFlags="1" />
        </bindings>
      </site>
      <applicationDefaults applicationPool="DefaultAppPool" />
    </sites>
  </system.applicationHost>
</configuration>
'@
```

A few details in it are typical of real servers. `managedRuntimeVersion=""` means *No Managed Code*: the pool does not load the .NET Framework (right for static content and for ASP.NET Core, which runs its own runtime). `ReportsApp` runs as a domain account, and its password is stored encrypted by IIS's configuration provider. `ApiApp` never idles out. And the Default Web Site's root application names no pool, so it gets the one in `<applicationDefaults>`.

PowerShell reads XML natively: cast the text to `[xml]` and walk the elements. One subtlety is worth handling with care: an attribute that is *absent* takes the default, while one set to the empty string (`managedRuntimeVersion=""`) is a real value. `GetAttribute` returns `''` for both, so `HasAttribute` tells them apart.

```powershell
function Get-XmlAttribute($Element, [string]$Name, $Default) {
    if ($Element -and $Element.HasAttribute($Name)) { $Element.GetAttribute($Name) } else { $Default }
}

function Read-ApplicationHost([string]$Text) {
    $root = ([xml]$Text).configuration.'system.applicationHost'
    $defaults = $root.applicationPools.applicationPoolDefaults
    $defaultRuntime = Get-XmlAttribute $defaults 'managedRuntimeVersion' 'v4.0'
    $defaultIdentity = Get-XmlAttribute $defaults.processModel 'identityType' 'ApplicationPoolIdentity'
    $pools = [ordered]@{}
    foreach ($p in $root.applicationPools.add) {
        $pools[$p.name] = [pscustomobject]@{
            Name     = $p.name
            Runtime  = Get-XmlAttribute $p 'managedRuntimeVersion' $defaultRuntime
            Identity = Get-XmlAttribute $p.processModel 'identityType' $defaultIdentity
            User     = Get-XmlAttribute $p.processModel 'userName' ''
        }
    }
    $defaultPool = $root.sites.applicationDefaults.applicationPool
    $sites = foreach ($s in $root.sites.site) {
        [pscustomobject]@{
            Name     = $s.name
            Id       = [int]$s.id
            Bindings = @(foreach ($b in $s.bindings.binding) {
                $ip, $port, $hostName = $b.bindingInformation.Split(':', 3)
                [pscustomobject]@{ Protocol = $b.protocol; Ip = $ip; Port = [int]$port; Host = $hostName }
            })
            Apps     = @(foreach ($a in $s.application) {
                [pscustomobject]@{
                    Path  = $a.path
                    Pool  = Get-XmlAttribute $a 'applicationPool' $defaultPool
                    Vdirs = @(foreach ($v in $a.virtualDirectory) { [pscustomobject]@{ Path = $v.path; PhysicalPath = $v.physicalPath } })
                }
            })
        }
    }
    [pscustomobject]@{ Sites = @($sites); Pools = $pools }
}

$server = Read-ApplicationHost $ApplicationHost
$Sites = $server.Sites; $Pools = $server.Pools
foreach ($site in $Sites) {
    "site $($site.Id) `"$($site.Name)`""
    foreach ($b in $site.Bindings) { '    binding  {0,-5} {1}:{2}:{3}' -f $b.Protocol, $b.Ip, $b.Port, $b.Host }
    foreach ($app in $site.Apps) {
        $pool = $Pools[$app.Pool]
        $identity = if ($pool.Identity -eq 'SpecificUser') { $pool.User }
                    elseif ($pool.Identity -eq 'ApplicationPoolIdentity') { "IIS AppPool\$($pool.Name)" }
                    else { $pool.Identity }
        '    app      {0,-10} pool {1,-14} runtime {2,-5} runs as {3}' -f $app.Path, $pool.Name, $(if ($pool.Runtime) { $pool.Runtime } else { 'none' }), $identity
        foreach ($v in $app.Vdirs) { '        vdir {0,-10} -> {1}' -f $v.Path, $v.PhysicalPath }
    }
}
```

```text
site 1 "Default Web Site"
    binding  http  *:80:
    app      /          pool DefaultAppPool runtime v4.0  runs as IIS AppPool\DefaultAppPool
        vdir /          -> %LABROOT%\inetpub\wwwroot
site 2 "Intranet"
    binding  http  *:80:intranet.contoso.test
    binding  https *:443:intranet.contoso.test
    app      /          pool IntranetApp    runtime none  runs as IIS AppPool\IntranetApp
        vdir /          -> %LABROOT%\Sites\Intranet
        vdir /docs      -> \\fs01\docs
    app      /reports   pool ReportsApp     runtime v4.0  runs as CONTOSO\svc-reports
        vdir /          -> %LABROOT%\Sites\Reports
        vdir /archive   -> %LABROOT%\ReportArchive
site 3 "API"
    binding  https *:443:api.contoso.test
    app      /          pool ApiApp         runtime none  runs as IIS AppPool\ApiApp
        vdir /          -> %LABROOT%\Sites\Api
```

## 4. Resolving a URL

IIS turns a URL into a physical path in four steps:

1. **Binding → site.** Among the bindings for the request's protocol and port, a binding naming the request's host wins; failing that, a binding with no host name (Lab 08's weak wildcard). Host names compare case-insensitively.
2. **Path → application.** The site's application with the *longest path* that matches the URL at a segment boundary: `/reports/x` belongs to `/reports`, but `/reportsold/x` belongs to `/`.
3. **Remaining path → virtual directory.** Within that application, again the longest match.
4. **Physical path** = the virtual directory's physical path (environment variables expanded) + the rest of the URL, slashes turned into backslashes.

Before any of this, the URL has been decoded and canonicalized by HTTP.sys (Lab 08), so `%20` is a space and `..` is already gone. .NET's `[Uri]` class does the same canonicalization, so it stands in for HTTP.sys here:

```powershell
function Test-Under([string]$Prefix, [string]$Path) {
    # Does a URL path fall under $Prefix, at a segment boundary? -eq and -like ignore case, as IIS does.
    $Prefix = $Prefix.TrimEnd('/')
    $Prefix -eq '' -or $Path -eq $Prefix -or $Path -like "$([WildcardPattern]::Escape($Prefix))/*"
}

function Select-Site([string]$Scheme, [string]$HostName, [int]$Port) {
    $candidates = foreach ($s in $Sites) { foreach ($b in $s.Bindings) { if ($b.Protocol -eq $Scheme -and $b.Port -eq $Port) { , @($s, $b) } } }
    foreach ($c in $candidates) { if ($c[1].Host -and $c[1].Host -eq $HostName) { return , $c } }   # a named host first
    foreach ($c in $candidates) { if (-not $c[1].Host) { return , $c } }                             # then a catch-all
    $null
}

function Resolve-IisUrl([string]$Url) {
    $uri = [Uri]$Url
    $path = [Uri]::UnescapeDataString($uri.AbsolutePath)         # what HTTP.sys hands over
    $found = Select-Site $uri.Scheme $uri.Host $uri.Port
    if (-not $found) { return [pscustomobject]@{ Url = $Url; Error = '400 Bad Request - Invalid Hostname (HTTP.sys: no binding)' } }
    $site, $binding = $found
    $app = $site.Apps | Where-Object { Test-Under $_.Path $path } | Sort-Object { $_.Path.Length } | Select-Object -Last 1
    $rest = $path.Substring($app.Path.TrimEnd('/').Length); if (-not $rest) { $rest = '/' }
    $vdir = $app.Vdirs | Where-Object { Test-Under $_.Path $rest } | Sort-Object { $_.Path.Length } | Select-Object -Last 1
    $remainder = $rest.Substring($vdir.Path.TrimEnd('/').Length)
    [pscustomobject]@{
        Url = $Url; Error = $null; Path = $path; Site = $site.Name; App = $app.Path; Pool = $app.Pool; Vdir = $vdir.Path
        Binding  = '{0} {1}:{2}:{3}' -f $binding.Protocol, $binding.Ip, $binding.Port, $binding.Host
        Physical = [Environment]::ExpandEnvironmentVariables($vdir.PhysicalPath).TrimEnd('\') + $remainder.Replace('/', '\')
    }
}
```

`Select-Site` returns each pair with a leading comma, so that PowerShell keeps the site and its binding together as one item instead of unrolling them.

To make the physical paths real, create the folders the configuration points at, with a few files:

```powershell
$lab = New-LabFolder 'winlab-09'
$env:LABROOT = $lab
$content = 'inetpub\wwwroot\iisstart.htm', 'Sites\Intranet\default.htm', 'Sites\Intranet\news\index.html',
           'Sites\Intranet\images\logo.png', 'Sites\Intranet\web.config', 'Sites\Reports\Default.htm',
           'ReportArchive\2024\Q3.pdf', 'Sites\Api\placeholder.txt'
foreach ($f in $content) {
    $path = Join-Path $lab $f
    $null = New-Item -ItemType Directory -Force -Path (Split-Path $path)
    Set-Content -LiteralPath $path -Value "content of $f"
}
"LABROOT = $lab"
$content | ForEach-Object { "    $_" }
```

```text
LABROOT = C:\Users\me\AppData\Local\Temp\winlab-09
    inetpub\wwwroot\iisstart.htm
    Sites\Intranet\default.htm
    Sites\Intranet\news\index.html
    Sites\Intranet\images\logo.png
    Sites\Intranet\web.config
    Sites\Reports\Default.htm
    ReportArchive\2024\Q3.pdf
    Sites\Api\placeholder.txt
```

```powershell
$urls = 'http://intranet.contoso.test/',
        'http://INTRANET.contoso.test/Reports/Archive/2024/Q3.pdf',
        'http://intranet.contoso.test/reportsold/list.htm',
        'http://intranet.contoso.test/docs/policy.pdf',
        'http://intranet.contoso.test/reports/../news/',
        'https://api.contoso.test/v1/orders',
        'http://api.contoso.test/v1/orders',
        'http://10.10.0.20/',
        'https://10.10.0.20/'
foreach ($url in $urls) {
    $r = Resolve-IisUrl $url
    $url
    if ($r.Error) { "    $($r.Error)`n"; continue }
    "    site '$($r.Site)' via $($r.Binding)  |  app $($r.App) (pool $($r.Pool))  |  vdir $($r.Vdir)"
    "    -> $($r.Physical)`n"
}
```

```text
http://intranet.contoso.test/
    site 'Intranet' via http *:80:intranet.contoso.test  |  app / (pool IntranetApp)  |  vdir /
    -> C:\Users\me\AppData\Local\Temp\winlab-09\Sites\Intranet\

http://INTRANET.contoso.test/Reports/Archive/2024/Q3.pdf
    site 'Intranet' via http *:80:intranet.contoso.test  |  app /reports (pool ReportsApp)  |  vdir /archive
    -> C:\Users\me\AppData\Local\Temp\winlab-09\ReportArchive\2024\Q3.pdf

http://intranet.contoso.test/reportsold/list.htm
    site 'Intranet' via http *:80:intranet.contoso.test  |  app / (pool IntranetApp)  |  vdir /
    -> C:\Users\me\AppData\Local\Temp\winlab-09\Sites\Intranet\reportsold\list.htm

http://intranet.contoso.test/docs/policy.pdf
    site 'Intranet' via http *:80:intranet.contoso.test  |  app / (pool IntranetApp)  |  vdir /docs
    -> \\fs01\docs\policy.pdf

http://intranet.contoso.test/reports/../news/
    site 'Intranet' via http *:80:intranet.contoso.test  |  app / (pool IntranetApp)  |  vdir /
    -> C:\Users\me\AppData\Local\Temp\winlab-09\Sites\Intranet\news\

https://api.contoso.test/v1/orders
    site 'API' via https *:443:api.contoso.test  |  app / (pool ApiApp)  |  vdir /
    -> C:\Users\me\AppData\Local\Temp\winlab-09\Sites\Api\v1\orders

http://api.contoso.test/v1/orders
    site 'Default Web Site' via http *:80:  |  app / (pool DefaultAppPool)  |  vdir /
    -> C:\Users\me\AppData\Local\Temp\winlab-09\inetpub\wwwroot\v1\orders

http://10.10.0.20/
    site 'Default Web Site' via http *:80:  |  app / (pool DefaultAppPool)  |  vdir /
    -> C:\Users\me\AppData\Local\Temp\winlab-09\inetpub\wwwroot\

https://10.10.0.20/
    400 Bad Request - Invalid Hostname (HTTP.sys: no binding)
```

The results show the rules at work, and some of the classic surprises:

- **Case does not matter** anywhere: host, application, virtual directory, file name.
- **`/reportsold/` is not under `/reports`.** Matching is by whole segments.
- **`/reports/../news/`** never reaches the Reports application: by the time IIS sees it, it is `/news/`.
- **`http://api.contoso.test/`** has no binding of its own on port 80, so the *Default Web Site*'s catch-all binding takes it. A site is reachable through *every* catch-all binding on the server, not only through its own.
- **`https://10.10.0.20/`** finds no binding at all on port 443 without a host name. (On a real server, HTTPS adds certificate selection to the story: Lab 13.)

Now the same walk, step by step, showing at each stage what IIS chose from (`>>` marks the choice):

```powershell
function Show-Resolution([string]$Url) {
    $r = Resolve-IisUrl $Url
    $site = $Sites | Where-Object { $_.Name -eq $r.Site }
    $app = $site.Apps | Where-Object { $_.Path -eq $r.App }
    $mark = { param($chosen) if ($chosen) { '>>' } else { '  ' } }
    $Url
    '1. binding -> site'
    foreach ($s in $Sites) {
        foreach ($b in $s.Bindings) {
            $text = '{0} {1}:{2}:{3}' -f $b.Protocol, $b.Ip, $b.Port, $b.Host
            '   {0} {1}: {2}' -f (& $mark ($s.Name -eq $r.Site -and $text -eq $r.Binding)), $s.Name, $text
        }
    }
    '2. path -> application'
    foreach ($a in $site.Apps) { '   {0} {1}  (pool {2})' -f (& $mark ($a.Path -eq $r.App)), $a.Path, $a.Pool }
    '3. rest -> virtual directory'
    foreach ($v in $app.Vdirs) { '   {0} {1}  ->  {2}' -f (& $mark ($v.Path -eq $r.Vdir)), $v.Path, $v.PhysicalPath }
    '4. physical path'
    "   >> $($r.Physical.Replace($lab, '%LABROOT%'))"
    "   >> served by w3wp.exe of pool $($r.Pool)"
}
Show-Resolution 'https://intranet.contoso.test/reports/archive/2024/q3.pdf'
```

```text
https://intranet.contoso.test/reports/archive/2024/q3.pdf
1. binding -> site
      Default Web Site: http *:80:
      Intranet: http *:80:intranet.contoso.test
   >> Intranet: https *:443:intranet.contoso.test
      API: https *:443:api.contoso.test
2. path -> application
      /  (pool IntranetApp)
   >> /reports  (pool ReportsApp)
3. rest -> virtual directory
      /  ->  %LABROOT%\Sites\Reports
   >> /archive  ->  %LABROOT%\ReportArchive
4. physical path
   >> %LABROOT%\ReportArchive\2024\q3.pdf
   >> served by w3wp.exe of pool ReportsApp
```

![](Misc/lab09_resolve.gif)
</br>
*Each stage narrows the choice: six bindings to one site, two applications to `/reports`, two virtual directories to `/archive`, and finally a file path and the worker process that will read it — as the identity of pool `ReportsApp`.*

## 5. Serving Static Files

When the URL maps to something on disk and no other handler claims it, IIS's static file handling decides the response:

- **A file** → `200`, with the file.
- **A folder, URL without a trailing slash** → `301` to the same URL *with* the slash (a "courtesy redirect"), so that relative links inside the page work.
- **A folder, URL with the slash** → the first existing **default document** from the configured list; if none exists → `403.14` *Forbidden: directory listing denied* (directory browsing is off by default).
- **Nothing there** → `404.0`.

The numbers after the dot are IIS **substatus** codes. They are not sent to the browser, only written to the IIS log (Lab 18), and they are usually the fastest route to a diagnosis.

```powershell
$DefaultDocuments = 'Default.htm', 'Default.asp', 'index.htm', 'index.html', 'iisstart.htm'   # IIS's default list

function Get-StaticResponse([string]$Url) {
    $r = Resolve-IisUrl $Url
    if ($r.Error) { return @($r.Error, '') }
    $physical = $r.Physical
    if ($physical.StartsWith('\\')) { return @('n/a', 'UNC share: read as the pool identity or a configured user (Lab 11)') }
    if (Test-Path -LiteralPath $physical -PathType Leaf) { return @('200', (Split-Path $physical -Leaf)) }
    if (Test-Path -LiteralPath $physical -PathType Container) {
        if (-not $r.Path.EndsWith('/')) { return @('301', "Location: $($r.Path)/") }
        foreach ($doc in $DefaultDocuments) {
            if (Test-Path -LiteralPath (Join-Path $physical $doc) -PathType Leaf) { return @('200', "default document $doc") }
        }
        return @('403.14', 'directory listing denied')
    }
    @('404.0', 'not found')
}

$tests = 'http://intranet.contoso.test/', 'http://intranet.contoso.test/news', 'http://intranet.contoso.test/news/',
         'http://intranet.contoso.test/images/', 'http://intranet.contoso.test/images/LOGO.PNG',
         'http://intranet.contoso.test/missing.htm', 'http://intranet.contoso.test/reports/',
         'http://intranet.contoso.test/docs/policy.pdf', 'http://unknown.contoso.test/', 'https://api.contoso.test/'
foreach ($url in $tests) {
    $status, $detail = Get-StaticResponse $url
    '{0,-50} {1,-7} {2}' -f $url, $status, $detail
}
```

```text
http://intranet.contoso.test/                      200     default document Default.htm
http://intranet.contoso.test/news                  301     Location: /news/
http://intranet.contoso.test/news/                 200     default document index.html
http://intranet.contoso.test/images/               403.14  directory listing denied
http://intranet.contoso.test/images/LOGO.PNG       200     LOGO.PNG
http://intranet.contoso.test/missing.htm           404.0   not found
http://intranet.contoso.test/reports/              200     default document Default.htm
http://intranet.contoso.test/docs/policy.pdf       n/a     UNC share: read as the pool identity or a configured user (Lab 11)
http://unknown.contoso.test/                       200     default document iisstart.htm
https://api.contoso.test/                          403.14  directory listing denied
```

Notice also what the model would happily serve: `http://intranet.contoso.test/web.config` is a file on disk. On a real server it is never served, because IIS's request filtering refuses `web.config` and a list of other names and extensions with `404.8` *hidden namespace* or `404.7` *file extension denied* — before the static file handler is asked. Lab 12 adds that layer.

## 6. Provisioning: The Same Server as a Script

Clicking through IIS Manager does not scale and cannot be reviewed. The configuration above can be generated as a PowerShell script using the `WebAdministration` module that ships with IIS. Because this machine has no IIS, the script cannot run here — but PowerShell's own parser can check it for syntax errors, which catches most typing mistakes before the script ever reaches a server.

```powershell
function New-ProvisioningScript($Sites, $Pools) {
    '# Generated from applicationHost.config by Lab 09. Run elevated on the web server.'
    'Import-Module WebAdministration'
    ''
    foreach ($p in $Pools.Values) {
        if ($p.Name -eq 'DefaultAppPool') { continue }
        "New-WebAppPool -Name '$($p.Name)'"
        "Set-ItemProperty 'IIS:\AppPools\$($p.Name)' -Name managedRuntimeVersion -Value '$($p.Runtime)'"
        "Set-ItemProperty 'IIS:\AppPools\$($p.Name)' -Name processModel.identityType -Value $($p.Identity)"
        if ($p.Identity -eq 'SpecificUser') {
            "Set-ItemProperty 'IIS:\AppPools\$($p.Name)' -Name processModel.userName -Value '$($p.User)'"
            "Set-ItemProperty 'IIS:\AppPools\$($p.Name)' -Name processModel.password -Value `$env:$($p.Name.ToUpper())_PASSWORD"
        }
    }
    ''
    foreach ($s in $Sites) {
        if ($s.Name -eq 'Default Web Site') { continue }
        $rootApp = $s.Apps | Where-Object { $_.Path -eq '/' }
        $rootDir = $rootApp.Vdirs | Where-Object { $_.Path -eq '/' }
        $first = $s.Bindings[0]
        $ssl = if ($first.Protocol -eq 'https') { ' -Ssl' } else { '' }
        "New-Website -Name '$($s.Name)' -Id $($s.Id) -Port $($first.Port) -HostHeader '$($first.Host)'$ssl " +
            "-PhysicalPath '$($rootDir.PhysicalPath)' -ApplicationPool '$($rootApp.Pool)'"
        foreach ($b in @($s.Bindings | Select-Object -Skip 1)) {
            "New-WebBinding -Name '$($s.Name)' -Protocol $($b.Protocol) -Port $($b.Port) -HostHeader '$($b.Host)'" +
                $(if ($b.Protocol -eq 'https') { ' -SslFlags 1' } else { '' })
        }
        foreach ($a in $s.Apps) {
            if ($a.Path -ne '/') {
                $main = $a.Vdirs | Where-Object { $_.Path -eq '/' }
                "New-WebApplication -Site '$($s.Name)' -Name '$($a.Path.Trim('/'))' -PhysicalPath '$($main.PhysicalPath)' -ApplicationPool '$($a.Pool)'"
            }
            foreach ($v in $a.Vdirs) {
                if ($v.Path -eq '/') { continue }
                $appArg = if ($a.Path -ne '/') { " -Application '$($a.Path.Trim('/'))'" } else { '' }
                "New-WebVirtualDirectory -Site '$($s.Name)'$appArg -Name '$($v.Path.Trim('/'))' -PhysicalPath '$($v.PhysicalPath)'"
            }
        }
        ''
    }
}

$script = (New-ProvisioningScript $Sites $Pools) -join "`n"
$script
```

```text
# Generated from applicationHost.config by Lab 09. Run elevated on the web server.
Import-Module WebAdministration

New-WebAppPool -Name 'IntranetApp'
Set-ItemProperty 'IIS:\AppPools\IntranetApp' -Name managedRuntimeVersion -Value ''
Set-ItemProperty 'IIS:\AppPools\IntranetApp' -Name processModel.identityType -Value ApplicationPoolIdentity
New-WebAppPool -Name 'ReportsApp'
Set-ItemProperty 'IIS:\AppPools\ReportsApp' -Name managedRuntimeVersion -Value 'v4.0'
Set-ItemProperty 'IIS:\AppPools\ReportsApp' -Name processModel.identityType -Value SpecificUser
Set-ItemProperty 'IIS:\AppPools\ReportsApp' -Name processModel.userName -Value 'CONTOSO\svc-reports'
Set-ItemProperty 'IIS:\AppPools\ReportsApp' -Name processModel.password -Value $env:REPORTSAPP_PASSWORD
New-WebAppPool -Name 'ApiApp'
Set-ItemProperty 'IIS:\AppPools\ApiApp' -Name managedRuntimeVersion -Value ''
Set-ItemProperty 'IIS:\AppPools\ApiApp' -Name processModel.identityType -Value ApplicationPoolIdentity

New-Website -Name 'Intranet' -Id 2 -Port 80 -HostHeader 'intranet.contoso.test' -PhysicalPath '%LABROOT%\Sites\Intranet' -ApplicationPool 'IntranetApp'
New-WebBinding -Name 'Intranet' -Protocol https -Port 443 -HostHeader 'intranet.contoso.test' -SslFlags 1
New-WebVirtualDirectory -Site 'Intranet' -Name 'docs' -PhysicalPath '\\fs01\docs'
New-WebApplication -Site 'Intranet' -Name 'reports' -PhysicalPath '%LABROOT%\Sites\Reports' -ApplicationPool 'ReportsApp'
New-WebVirtualDirectory -Site 'Intranet' -Application 'reports' -Name 'archive' -PhysicalPath '%LABROOT%\ReportArchive'

New-Website -Name 'API' -Id 3 -Port 443 -HostHeader 'api.contoso.test' -Ssl -PhysicalPath '%LABROOT%\Sites\Api' -ApplicationPool 'ApiApp'
```

```powershell
function Get-SyntaxErrors([string]$Script) {
    # Parse a script with PowerShell's own parser, without running it
    $tokens = $null; $problems = $null
    $null = [System.Management.Automation.Language.Parser]::ParseInput($Script, [ref]$tokens, [ref]$problems)
    $problems | ForEach-Object { "line $($_.Extent.StartLineNumber): $($_.Message)" }
}

$found = @(Get-SyntaxErrors $script)
"syntax errors in the generated script: $(if ($found) { $found -join '; ' } else { 'none' })"
$broken = $script.Replace("-Name 'Intranet' -Id 2", "-Name 'Intranet -Id 2")
"...and after deleting one quote       : $((@(Get-SyntaxErrors $broken) | Select-Object -First 2) -join '; ')"
```

```text
syntax errors in the generated script: none
...and after deleting one quote       : line 22: The string is missing the terminator: '.
```

The parser reports the problem several lines later than the missing quote, at the point where the string it opened finally turns out to be unterminated — a reminder to read a syntax error's *line number* as "somewhere before here".

The same server with `appcmd.exe`, IIS's command-line tool, which some teams prefer for its one-to-one mapping onto the configuration file:

```powershell
function New-AppcmdScript($Sites, $Pools) {
    foreach ($p in $Pools.Values) {
        if ($p.Name -ne 'DefaultAppPool') {
            "appcmd add apppool /name:`"$($p.Name)`" /managedRuntimeVersion:`"$($p.Runtime)`" /processModel.identityType:$($p.Identity)"
        }
    }
    foreach ($s in $Sites) {
        if ($s.Name -eq 'Default Web Site') { continue }
        $bindings = ($s.Bindings | ForEach-Object { '{0}/{1}:{2}:{3}' -f $_.Protocol, $_.Ip, $_.Port, $_.Host }) -join ','
        $root = $s.Apps | Where-Object { $_.Path -eq '/' }
        "appcmd add site /name:`"$($s.Name)`" /id:$($s.Id) /bindings:$bindings /physicalPath:`"$(($root.Vdirs | Where-Object { $_.Path -eq '/' }).PhysicalPath)`""
        "appcmd set app `"$($s.Name)/`" /applicationPool:`"$($root.Pool)`""
        foreach ($a in $s.Apps) {
            if ($a.Path -ne '/') {
                "appcmd add app /site.name:`"$($s.Name)`" /path:$($a.Path) /physicalPath:`"$(($a.Vdirs | Where-Object { $_.Path -eq '/' }).PhysicalPath)`" /applicationPool:`"$($a.Pool)`""
            }
            foreach ($v in $a.Vdirs) {
                if ($v.Path -ne '/') { "appcmd add vdir /app.name:`"$($s.Name)$($a.Path)`" /path:$($v.Path) /physicalPath:`"$($v.PhysicalPath)`"" }
            }
        }
    }
}

New-AppcmdScript $Sites $Pools
```

```text
appcmd add apppool /name:"IntranetApp" /managedRuntimeVersion:"" /processModel.identityType:ApplicationPoolIdentity
appcmd add apppool /name:"ReportsApp" /managedRuntimeVersion:"v4.0" /processModel.identityType:SpecificUser
appcmd add apppool /name:"ApiApp" /managedRuntimeVersion:"" /processModel.identityType:ApplicationPoolIdentity
appcmd add site /name:"Intranet" /id:2 /bindings:http/*:80:intranet.contoso.test,https/*:443:intranet.contoso.test /physicalPath:"%LABROOT%\Sites\Intranet"
appcmd set app "Intranet/" /applicationPool:"IntranetApp"
appcmd add vdir /app.name:"Intranet/" /path:/docs /physicalPath:"\\fs01\docs"
appcmd add app /site.name:"Intranet" /path:/reports /physicalPath:"%LABROOT%\Sites\Reports" /applicationPool:"ReportsApp"
appcmd add vdir /app.name:"Intranet/reports" /path:/archive /physicalPath:"%LABROOT%\ReportArchive"
appcmd add site /name:"API" /id:3 /bindings:https/*:443:api.contoso.test /physicalPath:"%LABROOT%\Sites\Api"
appcmd set app "API/" /applicationPool:"ApiApp"
```

`appcmd` lives in `%windir%\System32\inetsrv\`. Both tools write to `applicationHost.config`; IIS notices the change and applies it without a restart.

## 7. On a Real Server

With IIS installed, the live view of the same objects is a cmdlet away. This block runs only where IIS exists, and needs an elevated session to read the configuration:

```powershell
if (-not $IisInstalled) {
    'IIS is not installed: skipping. On a server this lists sites, bindings, applications and pools.'
} else {
    try {
        Import-Module WebAdministration -ErrorAction Stop
        Get-Website | Format-Table Name, ID, State, PhysicalPath, Bindings -AutoSize | Out-String -Width 200
        Get-ChildItem IIS:\AppPools | Format-Table Name, State, ManagedRuntimeVersion,
            @{ n = 'Identity'; e = { $_.processModel.identityType } } -AutoSize | Out-String -Width 200
    } catch {
        "IIS is installed, but reading its configuration failed (run PowerShell elevated): $($_.Exception.Message)"
    }
}
```

```text
IIS is not installed: skipping. On a server this lists sites, bindings, applications and pools.
```

```powershell
Remove-LabFolder $lab
Remove-Item Env:\LABROOT
'lab folder removed'
```

```text
lab folder removed
```

## 8. Experiment: Try It Yourself

You can experiment with:
- Adding a binding `http *:80:intranet` (a short name) to the Intranet site, and resolving `http://intranet/reports/`
- Adding an application `/reports/admin` with its own pool. Which pool serves `/reports/admin/x` and `/reports/administration/x`?
- Adding `index.html` to `Sites\Intranet\images` and requesting `/images/` again
- Changing the order of `$DefaultDocuments` and putting both `Default.htm` and `index.html` in one folder
- Extending `New-ProvisioningScript` to set `startMode` and `idleTimeout` for `ApiApp`, and checking the result with the parser
- On a machine with IIS: running the generated script elevated, and comparing `applicationHost.config` with the original

Try modifying the code above and observe how the results change.

## 9. Conclusion

In this lab, you met IIS's services and worker processes, loaded a server's sites, applications, virtual directories and pools from `applicationHost.config`, implemented IIS's URL resolution and static file handling against real files, and generated provisioning scripts checked by PowerShell's parser.

Key takeaways:
- HTTP.sys listens, W3SVC registers URLs, WAS manages pools and starts `w3wp.exe` on demand, each worker running as its pool's identity.
- Site → application → virtual directory → physical path; each application runs in one pool, and pools are the isolation boundary.
- Binding first (host name, then catch-all), then longest application path, then longest virtual directory path, all case-insensitive and by whole segments.
- A catch-all binding makes a site answer for every unclaimed host name on that port.
- Folders get a courtesy `301`, then a default document, then `403.14`; missing files are `404.0`. Substatus codes live in the IIS log.
- Server configuration belongs in scripts; PowerShell's parser can check them anywhere.

In the next lab, we will open the rest of the configuration system: inheritance from `machine.config` down to `web.config`, locking, and the 500.19 errors that happen when it goes wrong.
