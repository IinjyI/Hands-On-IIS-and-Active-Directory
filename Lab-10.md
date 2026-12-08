# Lab 10: The IIS Configuration System

Lab 09 read one configuration file. A running IIS server reads half a dozen for every request: two from the .NET Framework, `applicationHost.config`, and a `web.config` at every level of the URL that has one. Each can add to, change, or remove what the levels above said — unless a level above has **locked** it. When this goes wrong, users see the most common IIS error page of all, **HTTP 500.19: The requested page cannot be accessed because the related configuration data for the page is invalid**.

In this lab we read the real .NET configuration files on this machine, build a small model of how IIS merges configuration, and use it to produce — and decode — every common kind of 500.19.

We will cover the following topics:

- The configuration hierarchy and configuration paths
- Section declarations, and the real `machine.config` and root `web.config`
- Merging: attributes, and collections with `add`, `remove` and `clear`
- `<location>` tags
- Locking: `overrideModeDefault`, `overrideMode`, `allowDefinition`
- The 500.19 family, and how to decode its HRESULTs
- Configuration files are read as the application pool identity

## 1. The Hierarchy

![](Misc/lab10_config.svg)

Every level of configuration has a **configuration path**. The server-wide levels are `MACHINE` (`machine.config`), `MACHINE/WEBROOT` (the root `web.config` of the .NET Framework) and `MACHINE/WEBROOT/APPHOST` (`applicationHost.config`). Below that, the path follows the URL: `MACHINE/WEBROOT/APPHOST/Intranet/reports` is the `/reports` application of site `Intranet`, and its `web.config` lives in that application's physical folder.

To compute the configuration for a URL, IIS starts at the top and applies each level in turn. The first two levels come from the .NET Framework folder matching the application pool's runtime version and bitness — a 32-bit pool reads `Framework`, a 64-bit pool `Framework64`. They exist on every Windows machine, IIS or not, and PowerShell reads XML natively through .NET's `XmlDocument`:

```powershell
Import-Module .\WinLab.psm1 -Force

$NetFx = [Environment]::ExpandEnvironmentVariables('%windir%\Microsoft.NET\Framework64\v4.0.30319\Config')
function Read-XmlFile([string]$Path) { $doc = New-Object Xml.XmlDocument; $doc.Load($Path); $doc }
function Get-ChildElements($Element) { @($Element.ChildNodes | Where-Object { $_ -is [Xml.XmlElement] }) }

foreach ($name in 'machine.config', 'web.config') {
    $path = Join-Path $NetFx $name
    $top = Get-ChildElements (Read-XmlFile $path).DocumentElement | ForEach-Object { $_.LocalName }
    '{0,-15} {1,7:n0} bytes   top-level elements: {2}' -f $name, (Get-Item $path).Length, ($top -join ', ')
}
```

```text
machine.config   35,982 bytes   top-level elements: configSections, configProtectedData, runtime, connectionStrings, system.data, system.serviceModel, system.web
web.config       41,102 bytes   top-level elements: location, system.codedom, system.net, system.web, system.serviceModel, system.xaml.hosting
```

## 2. Section Declarations

A configuration file can only contain **sections** that some level above has *declared*, in a `<configSections>` element. The declaration says which code reads the section, and where it may be used. `machine.config` declares the .NET sections:

```powershell
function Get-DeclaredSections($Element, [string]$Prefix = '') {
    # Walk <configSections>: one object per declared section, with its full path
    foreach ($child in Get-ChildElements $Element) {
        if ($child.LocalName -eq 'sectionGroup') { Get-DeclaredSections $child ($Prefix + $child.GetAttribute('name') + '/') }
        elseif ($child.LocalName -eq 'section') { [pscustomobject]@{ Name = $Prefix + $child.GetAttribute('name'); Element = $child } }
    }
}

$machine = Read-XmlFile (Join-Path $NetFx 'machine.config')
$sections = @(Get-DeclaredSections $machine.configuration.configSections)
$allowDefinition = { param($s) $v = $s.Element.GetAttribute('allowDefinition'); if ($v) { $v } else { 'Everywhere' } }
"machine.config declares $($sections.Count) sections. Where they may be set (allowDefinition):"
$sections | Group-Object { & $allowDefinition $_ } | Sort-Object Count -Descending | ForEach-Object { '    {0,-22} {1}' -f $_.Name, $_.Count }
"`nsome system.web sections that may only be set at application level or above:"
$sections | Where-Object { $_.Name -like 'system.web/*' -and (& $allowDefinition $_) -eq 'MachineToApplication' } | ForEach-Object { "    $($_.Name)" }
```

```text
machine.config declares 99 sections. Where they may be set (allowDefinition):
    Everywhere             68
    MachineToApplication   25
    MachineOnly            5
    MachineToWebRoot       1

some system.web sections that may only be set at application level or above:
    system.web/anonymousIdentification
    system.web/authentication
    system.web/fullTrustAssemblies
    system.web/healthMonitoring
    system.web/hostingEnvironment
    system.web/machineKey
    system.web/membership
    system.web/partialTrustVisibleAssemblies
    system.web/profile
    system.web/roleManager
    system.web/securityPolicy
    system.web/sessionState
    system.web/siteMap
    system.web/trust
    system.web/urlMappings
    system.web/caching/cache
    system.web/caching/outputCache
    system.web/caching/outputCacheSettings
    system.web/caching/sqlCacheDependency
```

`allowDefinition` is the first kind of restriction. `MachineToApplication` means the section may appear in `machine.config`, the root `web.config`, or an **application's** root `web.config` — but not in a `web.config` in an ordinary subfolder. Setting `<authentication mode="Forms">` in a subfolder's `web.config` is the classic way to trigger ASP.NET's *"It is an error to use a section registered as allowDefinition='MachineToApplication' beyond application level"*: the fix is usually to make that folder an application in IIS (Lab 09).

The IIS sections (`system.webServer/...`) are declared in the same way, but in `applicationHost.config`, with one more attribute, `overrideModeDefault`, which section 5 is about.

The root `web.config` holds ASP.NET's defaults for every site on the server. One of them is a list of file types ASP.NET refuses to serve:

```powershell
$rootWeb = Read-XmlFile (Join-Path $NetFx 'web.config')
$forbidden = @($rootWeb.configuration.'system.web'.httpHandlers.add | Where-Object { $_.type -like '*Forbidden*' } | ForEach-Object { $_.path })
"$($forbidden.Count) file patterns mapped to HttpForbiddenHandler in the root web.config:"
"    $($forbidden -join ' ')"
"`nroot authorization rule: $(($rootWeb.configuration.'system.web'.authorization.OuterXml -split '\s+' | Where-Object { $_ }) -join ' ')"
```

```text
39 file patterns mapped to HttpForbiddenHandler in the root web.config:
    *.asax *.ascx *.master *.skin *.browser *.sitemap *.config *.cs *.csproj *.vb *.vbproj *.webinfo *.licx *.resx *.resources *.mdb *.vjsproj *.java *.jsl *.ldb *.ad *.dd *.ldd *.sd *.cd *.adprototype *.lddprototype *.sdm *.sdmDocument *.mdf *.ldf *.exclude *.refresh *.rules *.aspq *.cshtm *.cshtml *.vbhtm *.vbhtml

root authorization rule: <authorization><allow users="*" /></authorization>
```

`*.config`, `*.cs`, `*.mdf`, `*.ldf` — source code and database files — are refused by ASP.NET everywhere unless a lower level removes the mapping. And the root authorization rule is `<allow users="*" />`: by default, ASP.NET lets everyone in, and any restriction must be added below (Lab 12).

## 3. Merging

How do the levels combine? Two rules cover nearly everything:

- **Attributes**: a lower level's value replaces the one above. If `applicationHost.config` says `<directoryBrowse enabled="false" />` and a site's `web.config` says `enabled="true"`, the site has directory browsing on.
- **Collections** (lists of `<add>` elements, such as default documents, handlers, modules, authorization rules) are edited, not replaced: a lower level can `<add>` an entry, `<remove>` one by its key, or `<clear />` the whole inherited list. Adding an entry whose key is already in the inherited list is an **error**.

Here is a small model of the IIS configuration system that applies these rules. It is a model, not IIS itself: it knows only the sections declared below, with the lock settings of a default IIS 10 `applicationHost.config`, and the collection keys IIS uses for them.

A configuration error is a 500.19: the configuration for the request cannot be computed. The model reports one by throwing an object that carries the HRESULT IIS would show; `catch` finds it again in `$_.TargetObject`.

```powershell
function New-ConfigError([int64]$HResult, [string]$Message, [string]$File) {
    [pscustomobject]@{ PSTypeName = 'ConfigError'; HResult = $HResult; Message = $Message; File = $File }
}

# section -> overrideModeDefault, collection element, key attribute, as declared for IIS 10
$Declared = [ordered]@{
    'system.webServer/defaultDocument'                                 = @('Allow', 'files', 'value')
    'system.webServer/directoryBrowse'                                 = @('Allow', $null, $null)
    'system.webServer/staticContent'                                   = @('Allow', $null, 'fileExtension')
    'system.webServer/handlers'                                        = @('Deny', $null, 'name')
    'system.webServer/modules'                                         = @('Deny', $null, 'name')
    'system.webServer/security/authorization'                          = @('Allow', $null, 'users')
    'system.webServer/security/requestFiltering'                       = @('Allow', $null, $null)
    'system.webServer/security/ipSecurity'                             = @('Deny', $null, 'ipAddress')
    'system.webServer/security/authentication/anonymousAuthentication' = @('Deny', $null, $null)
    'system.webServer/security/authentication/basicAuthentication'     = @('Deny', $null, $null)
    'system.webServer/security/authentication/windowsAuthentication'   = @('Deny', $null, $null)
}

function Find-Sections($Element, [string]$Prefix = '') {
    # Every declared section inside a configuration element, with its path
    foreach ($child in Get-ChildElements $Element) {
        $path = if ($Prefix) { "$Prefix/$($child.LocalName)" } else { $child.LocalName }
        if ($Declared.Contains($path)) { [pscustomobject]@{ Section = $path; Element = $child } }
        elseif (@($Declared.Keys | Where-Object { $_.StartsWith("$path/") }).Count) { Find-Sections $child $path }
        elseif ($child.LocalName -notin 'location', 'configSections' -and $path.StartsWith('system.webServer')) {
            throw (New-ConfigError 0x8007000DL "The configuration section '$($child.LocalName)' cannot be read because it is missing a section declaration" $null)
        }
    }
}
```

`Find-Sections` already contains the first error. A `web.config` that uses a section nobody declared — the classic case is `<rewrite>` rules copied from a server that has the URL Rewrite module installed, to one that does not — cannot be read at all, and the whole application fails with `0x8007000D`.

Next, reading a file. A file that is not well-formed XML is the same HRESULT:

```powershell
function Read-Config([string]$Label, [string]$Xml) {
    $doc = New-Object Xml.XmlDocument
    try { $doc.LoadXml($Xml) } catch {
        $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }
        throw (New-ConfigError 0x8007000DL "Configuration file is not well-formed XML ($($e.Message))" $Label)
    }
    $doc.DocumentElement
}
```

## 4. Location Tags

A file can also hold configuration for paths *below* it, wrapped in `<location path="...">`. This is how `applicationHost.config` stores per-site settings that were changed in IIS Manager (IIS Manager writes there by default for settings that are locked), and how one `web.config` can set different rules for different subfolders. A location's path is relative to the file it is in.

The model collects, for a requested configuration path, every place a section is set, in order from the top:

```powershell
function Test-Under([string]$Prefix, [string]$Path) {
    $Prefix = $Prefix.TrimEnd('/'); $Path = $Path.TrimEnd('/')
    $Path -eq $Prefix -or $Path.StartsWith("$Prefix/", [StringComparison]::OrdinalIgnoreCase)
}

function Get-Contributions($Levels, [string]$Target) {
    # One object per section set in a level whose scope covers $Target, top-down:
    # the file, the configuration path it applies to, the section, its element, and its location's overrideMode
    foreach ($level in $Levels) {
        $label, $configPath, $xml = $level
        if (-not (Test-Under $configPath $Target)) { continue }
        $root = Read-Config $label $xml
        try {
            foreach ($s in Find-Sections $root) {
                [pscustomobject]@{ Label = $label; Where = $configPath; Section = $s.Section; Element = $s.Element; Mode = $null }
            }
            foreach ($loc in Get-ChildElements $root | Where-Object { $_.LocalName -eq 'location' }) {
                $relative = $loc.GetAttribute('path').Trim('/')
                $where = if ($relative) { "$configPath/$relative" } else { $configPath }
                if (-not (Test-Under $where $Target)) { continue }            # the location does not cover the target
                foreach ($s in Find-Sections $loc) {
                    $mode = if ($loc.HasAttribute('overrideMode')) { $loc.GetAttribute('overrideMode') } else { $null }
                    [pscustomobject]@{ Label = $label; Where = $where; Section = $s.Section; Element = $s.Element; Mode = $mode }
                }
            }
        } catch {
            $err = $_.TargetObject
            if ($err.PSTypeNames -contains 'ConfigError') { $err.File = $label; throw $err } else { throw }
        }
    }
}
```

## 5. Locking

A section can only be set at a level if the levels above allow it. The decision, for a section at a given path, is:

1. Is there a `<location>` tag above, covering this path, that sets `overrideMode` for this section? The closest one wins.
2. Otherwise, the section's `overrideModeDefault` from its declaration.

If the answer is `Deny` and a `web.config` sets the section anyway, the request fails with `0x80070021`. Out of the box, IIS locks every authentication section, `handlers`, `modules` and `ipSecurity`: these are server administrator decisions, and a developer's `web.config` cannot change them. (A default `applicationHost.config` immediately unlocks `handlers` and `modules` with a `<location path="" overrideMode="Allow">` around them, which is why `web.config` files *can* register handlers.)

Now the whole evaluation: merge every contribution top-down, enforcing locks and collection rules.

```powershell
function Get-EffectiveConfig($Levels, [string]$Target, [string]$Section) {
    # The effective configuration of one section at one configuration path; throws a ConfigError
    $defaultMode, $collection, $key = $Declared[$Section]
    $attributes = [ordered]@{}
    $entries = New-Object System.Collections.Generic.List[hashtable]
    $all = @(Get-Contributions $Levels $Target)
    foreach ($c in $all | Where-Object { $_.Section -eq $Section }) {
        if (-not $c.Label.StartsWith('applicationHost')) {
            # who decides? the closest location tag above that unlocks or locks it, else the default
            $modes = @($all | Where-Object { $_.Section -eq $Section -and $_.Mode -and $_.Label.StartsWith('applicationHost') -and (Test-Under $_.Where $c.Where) })
            $mode = if ($modes) { ($modes | Sort-Object { $_.Where.Length } | Select-Object -Last 1).Mode } else { $defaultMode }
            if ($mode -eq 'Deny') {
                throw (New-ConfigError 0x80070021L 'This configuration section cannot be used at this path. This happens when the section is locked at a parent level.' $c.Label)
            }
        }
        foreach ($a in $c.Element.Attributes) { $attributes[$a.Name] = $a.Value }
        $items = if ($collection) { $c.Element.SelectSingleNode($collection) } else { $c.Element }
        foreach ($op in Get-ChildElements $items) {
            $value = $op.GetAttribute($key)
            switch ($op.LocalName) {
                'clear'  { $entries.Clear() }
                'remove' { [void]$entries.RemoveAll({ param($e) $e[$key] -eq $value }) }
                'add'    {
                    if ($key -and @($entries | Where-Object { $_[$key] -eq $value }).Count) {
                        throw (New-ConfigError 0x800700B7L "Cannot add duplicate collection entry of type 'add' with unique key attribute '$key' set to '$value'" $c.Label)
                    }
                    $entry = @{}; foreach ($a in $op.Attributes) { $entry[$a.Name] = $a.Value }
                    $entries.Add($entry)
                }
            }
        }
    }
    $attributes.Remove('overrideMode')
    [pscustomobject]@{ Attributes = $attributes; Entries = $entries.ToArray() }
}
```

`-eq` on strings ignores case, as IIS does when it compares collection keys: `<remove value="default.asp" />` removes `Default.asp`.

A server to try it on: `applicationHost.config` with the default document list and the authentication defaults of a fresh install, plus one unlock for the Reports application; a site `web.config`; a Reports application `web.config`; and a folder `web.config` below it.

```powershell
$AppHost = @'
<configuration>
  <system.webServer>
    <defaultDocument enabled="true">
      <files>
        <add value="Default.htm" /> <add value="Default.asp" /> <add value="index.htm" />
        <add value="index.html" /> <add value="iisstart.htm" />
      </files>
    </defaultDocument>
    <directoryBrowse enabled="false" />
    <security>
      <authentication>
        <anonymousAuthentication enabled="true" userName="IUSR" />
        <windowsAuthentication enabled="false" />
      </authentication>
    </security>
  </system.webServer>
  <location path="Intranet/reports" overrideMode="Allow">
    <system.webServer><security><authentication><windowsAuthentication /></authentication></security></system.webServer>
  </location>
</configuration>
'@

$SiteWeb = @'
<configuration>
  <system.webServer>
    <defaultDocument>
      <files>
        <remove value="Default.asp" />
        <add value="home.html" />
      </files>
    </defaultDocument>
  </system.webServer>
  <location path="downloads">
    <system.webServer><directoryBrowse enabled="true" /></system.webServer>
  </location>
</configuration>
'@

$ReportsWeb = @'
<configuration>
  <system.webServer>
    <defaultDocument>
      <files><clear /><add value="report.aspx" /></files>
    </defaultDocument>
    <security>
      <authentication>
        <windowsAuthentication enabled="true" />
      </authentication>
    </security>
  </system.webServer>
</configuration>
'@

$AdminWeb = @'
<configuration>
  <system.webServer>
    <security><authentication><anonymousAuthentication enabled="false" /></authentication></security>
  </system.webServer>
</configuration>
'@

$AppHostPath = 'MACHINE/WEBROOT/APPHOST'
$Server = @(@('applicationHost.config', $AppHostPath, $AppHost),
            @('Intranet/web.config', "$AppHostPath/Intranet", $SiteWeb),
            @('Intranet/reports/web.config', "$AppHostPath/Intranet/reports", $ReportsWeb))

function Show-Config($Levels, [string]$UrlPath, [string]$Section) {
    $short = $Section.Split('/')[-1]
    try {
        $c = Get-EffectiveConfig $Levels ($AppHostPath + $UrlPath.TrimEnd('/')) $Section
        $attrs = ($c.Attributes.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join ' '
        $listed = if ($c.Entries) { '[' + (($c.Entries | ForEach-Object { $_['value'] }) -join ', ') + ']' } else { '' }
        '{0,-28} {1,-24} {2} {3}' -f $UrlPath, $short, $attrs, $listed
    } catch {
        $err = $_.TargetObject
        if ($err.PSTypeNames -notcontains 'ConfigError') { throw }
        '{0,-28} {1,-24} 500.19  HRESULT 0x{2:X8} in {3}' -f $UrlPath, $short, $err.HResult, $err.File
    }
}

foreach ($path in '/Intranet', '/Intranet/downloads', '/Intranet/reports', '/Intranet/reports/2024') {
    Show-Config $Server $path 'system.webServer/defaultDocument'
    Show-Config $Server $path 'system.webServer/directoryBrowse'
    Show-Config $Server $path 'system.webServer/security/authentication/windowsAuthentication'
    ''
}
```

```text
/Intranet                    defaultDocument          enabled=true [Default.htm, index.htm, index.html, iisstart.htm, home.html]
/Intranet                    directoryBrowse          enabled=false
/Intranet                    windowsAuthentication    enabled=false

/Intranet/downloads          defaultDocument          enabled=true [Default.htm, index.htm, index.html, iisstart.htm, home.html]
/Intranet/downloads          directoryBrowse          enabled=true
/Intranet/downloads          windowsAuthentication    enabled=false

/Intranet/reports            defaultDocument          enabled=true [report.aspx]
/Intranet/reports            directoryBrowse          enabled=false
/Intranet/reports            windowsAuthentication    enabled=true

/Intranet/reports/2024       defaultDocument          enabled=true [report.aspx]
/Intranet/reports/2024       directoryBrowse          enabled=false
/Intranet/reports/2024       windowsAuthentication    enabled=true
```

Each line follows from the rules:

- The site removes `Default.asp` and adds `home.html` to the inherited list; the Reports application **clears** it and starts over with `report.aspx`, and its subfolders inherit that.
- `<location path="downloads">` in the site's `web.config` turns directory browsing on for one folder only.
- The Reports `web.config` may enable Windows authentication, because `applicationHost.config` unlocked that section for `Intranet/reports` — and only there.

## 6. The 500.19 Family

Now break things, one at a time. Each variant changes one file:

```powershell
function New-Variant($Levels, [string]$Label, [string]$Xml, [string]$ConfigPath) {
    # A copy of the server with one file replaced (or added, at $ConfigPath)
    if (-not $ConfigPath) { $ConfigPath = ($Levels | Where-Object { $_[0] -eq $Label })[1] }
    $changed = @($Levels | Where-Object { $_[0] -ne $Label }) + @(, @($Label, $ConfigPath, $Xml))
    , @($changed | Sort-Object { $_[1].Split('/').Count })
}

function Test-ConfigPath($Levels, [string]$Target) {
    # Compute every declared section at $Target, as the modules of a request would: the first error, or nothing
    try { foreach ($section in $Declared.Keys) { $null = Get-EffectiveConfig $Levels $Target $section }; $null }   # an explicit $null keeps its place in a list
    catch { if ($_.TargetObject.PSTypeNames -contains 'ConfigError') { $_.TargetObject } else { throw } }
}

$windowsAuthOn = '</defaultDocument><security><authentication><windowsAuthentication enabled="true" /></authentication></security>'
$breakages = [ordered]@{
    'a folder web.config disables anonymous auth' =
        New-Variant $Server 'Intranet/reports/admin/web.config' $AdminWeb "$AppHostPath/Intranet/reports/admin"
    'the site web.config enables Windows auth' =
        New-Variant $Server 'Intranet/web.config' $SiteWeb.Replace('</defaultDocument>', $windowsAuthOn)
    'the site web.config adds index.html again' =
        New-Variant $Server 'Intranet/web.config' $SiteWeb.Replace('<add value="home.html" />', '<add value="index.html" />')
    'the site web.config has a typo in a tag' =
        New-Variant $Server 'Intranet/web.config' ([regex]'</files>').Replace($SiteWeb, '</file>', 1)
    'the site web.config uses URL Rewrite (not installed)' =
        New-Variant $Server 'Intranet/web.config' $SiteWeb.Replace('<defaultDocument>', '<rewrite><rules /></rewrite><defaultDocument>')
}
$paths = '/Intranet', '/Intranet/downloads', '/Intranet/reports', '/Intranet/reports/admin'
('{0,-52}' -f '') + -join ($paths | ForEach-Object { $p = $_.Replace('/Intranet', ''); '{0,16}' -f $(if ($p) { $p } else { '/' }) })
foreach ($title in $breakages.Keys) {
    $errors = @(foreach ($p in $paths) { Test-ConfigPath $breakages[$title] "$AppHostPath$p" })
    ('{0,-52}' -f $title) + -join ($errors | ForEach-Object { '{0,16}' -f $(if ($_) { '500.19' } else { 'ok' }) })
    $first = $errors | Where-Object { $_ } | Select-Object -First 1
    if ($first) {
        $message = if ($first.Message.Length -gt 100) { $first.Message.Substring(0, 100) + '...' } else { $first.Message }
        '    HRESULT 0x{0:X8} in {1}: {2}' -f $first.HResult, $first.File, $message
    }
}
```

```text
                                                                   /      /downloads        /reports  /reports/admin
a folder web.config disables anonymous auth                       ok              ok              ok          500.19
    HRESULT 0x80070021 in Intranet/reports/admin/web.config: This configuration section cannot be used at this path. This happens when the section is locked at a...
the site web.config enables Windows auth                      500.19          500.19          500.19          500.19
    HRESULT 0x80070021 in Intranet/web.config: This configuration section cannot be used at this path. This happens when the section is locked at a...
the site web.config adds index.html again                     500.19          500.19          500.19          500.19
    HRESULT 0x800700B7 in Intranet/web.config: Cannot add duplicate collection entry of type 'add' with unique key attribute 'value' set to 'index....
the site web.config has a typo in a tag                       500.19          500.19          500.19          500.19
    HRESULT 0x8007000D in Intranet/web.config: Configuration file is not well-formed XML (The 'files' start tag on line 4 position 8 does not match...
the site web.config uses URL Rewrite (not installed)          500.19          500.19          500.19          500.19
    HRESULT 0x8007000D in Intranet/web.config: The configuration section 'rewrite' cannot be read because it is missing a section declaration
```

Notice which requests fail. A configuration error in a `web.config` breaks **every URL at and below it**, and nothing above it. Malformed XML and undeclared sections make the file unreadable as a whole. A locked or duplicated section fails when a module reads it — and since every request passes through the authentication modules and the default document check, which read their sections on every request, the effect is the same. One mistyped tag in a site's root `web.config` takes the whole site down; the same mistake in a folder's `web.config` takes down only that folder.

The 500.19 page shows an **HRESULT**. For the common ones, the low 16 bits are a Win32 error code (facility 7), and Windows can say what that code means — the module's `Get-LabWin32Message` asks it:

```powershell
$HResults = [ordered]@{
    0x8007000DL = 'malformed XML, or an undeclared section (a module that is not installed)'
    0x80070021L = 'the section is locked at a parent level'
    0x800700B7L = 'duplicate collection entry'
    0x80070005L = 'the worker process cannot read the web.config (permissions)'
    0x80070002L = 'a file the configuration refers to does not exist'
    0x80070003L = 'a folder the configuration refers to does not exist, or a UNC path is unreachable'
}

foreach ($hresult in $HResults.Keys) {
    $facility = ($hresult -shr 16) -band 0x1FFF
    $code = $hresult -band 0xFFFF
    $text = if ($facility -eq 7) { Get-LabWin32Message $code } else { '(not a Win32 code)' }
    '0x{0:X8}  Win32 {1,-4} Windows: {2}' -f $hresult, $code, $text
    '{0,-22}IIS:     {1}' -f '', $HResults[$hresult]
}
```

```text
0x8007000D  Win32 13   Windows: The data is invalid
                      IIS:     malformed XML, or an undeclared section (a module that is not installed)
0x80070021  Win32 33   Windows: The process cannot access the file because another process has locked a portion of the file
                      IIS:     the section is locked at a parent level
0x800700B7  Win32 183  Windows: Cannot create a file when that file already exists
                      IIS:     duplicate collection entry
0x80070005  Win32 5    Windows: Access is denied
                      IIS:     the worker process cannot read the web.config (permissions)
0x80070002  Win32 2    Windows: The system cannot find the file specified
                      IIS:     a file the configuration refers to does not exist
0x80070003  Win32 3    Windows: The system cannot find the path specified
                      IIS:     a folder the configuration refers to does not exist, or a UNC path is unreachable
```

The Win32 descriptions are only loosely related to the IIS meaning — "*another process has locked a portion of the file*" for a locked section, "*cannot create a file when that file already exists*" for a duplicate entry, "*the data is invalid*" for bad XML — but once you know the mapping, the HRESULT alone usually identifies the problem.

## 7. Configuration Is Read as the Pool Identity

IIS reads each `web.config` with the identity of the application pool that serves the request (Lab 11). If that identity cannot read the file, the result is `500.19` with `0x80070005`, *Cannot read configuration file due to insufficient permissions* — a common result of tightening a site folder's permissions and forgetting that the pool needs **read** on `web.config` too.

Here is the check on a real file. The site folder below grants read to the application pool's SID; then its `web.config` gets a protected DACL that leaves the pool out. `Get-LabPoolToken` builds the pool's token model from Lab 05:

```powershell
$me = (Get-LabToken).User
$pool = Get-LabPoolToken 'IntranetApp'
$FileRead = 0x120089L

$site = New-LabFolder 'winlab-10' "D:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;$me)(A;OICI;0x1200a9;;;$($pool.User))"
$configFile = Join-Path $site 'web.config'
Set-Content -LiteralPath $configFile -Value $SiteWeb

function Test-PoolCanRead([string]$Path) { (Test-LabAccess (ConvertFrom-LabSddl (Get-LabSddl $Path)) $pool $FileRead).Allowed }

"as created, inheriting from the site folder : $(if (Test-PoolCanRead $configFile) { 'pool can read' } else { '500.19 0x80070005' })"
Set-LabFileDacl $configFile "D:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;$me)"
"after `"locking down`" web.config            : $(if (Test-PoolCanRead $configFile) { 'pool can read' } else { '500.19 0x80070005' })"
Remove-LabFolder $site
```

```text
as created, inheriting from the site folder : pool can read
after "locking down" web.config            : 500.19 0x80070005
```

Administrators who "lock down" `web.config` to protect connection strings often do exactly this. Better protections exist: request filtering already refuses to *serve* the file (Lab 12), and sections can be encrypted with `aspnet_regiis -pef`, which keeps the file readable by the pool while hiding the secrets in it.

## 8. On a Real Server

With IIS installed, the configuration system answers the same questions directly. `Get-WebConfigurationProperty` returns an effective value at a path, and `appcmd` can show where a section is locked. This block runs only where IIS exists:

```powershell
if (-not (Get-Service W3SVC -ErrorAction SilentlyContinue)) {
    'IIS is not installed: skipping. On a server, for example:'
    @'
    Get-WebConfigurationProperty -PSPath 'IIS:\Sites\Intranet\reports' `
        -Filter system.webServer/security/authentication/windowsAuthentication -Name enabled
    appcmd list config "Intranet/reports" -section:system.webServer/defaultDocument
    appcmd unlock config "Intranet/reports" -section:system.webServer/security/authentication/windowsAuthentication
'@
} else {
    Import-Module WebAdministration
    Get-WebConfigurationProperty -PSPath 'IIS:\Sites\Default Web Site' -Filter system.webServer/defaultDocument/files -Name Collection |
        Select-Object -ExpandProperty value
}
```

```text
IIS is not installed: skipping. On a server, for example:
    Get-WebConfigurationProperty -PSPath 'IIS:\Sites\Intranet\reports' `
        -Filter system.webServer/security/authentication/windowsAuthentication -Name enabled
    appcmd list config "Intranet/reports" -section:system.webServer/defaultDocument
    appcmd unlock config "Intranet/reports" -section:system.webServer/security/authentication/windowsAuthentication
```

`appcmd unlock config "Intranet/reports" -section:...` writes exactly the `<location path="Intranet/reports" overrideMode="Allow">` tag used in section 5. Unlocking for one application, rather than globally, keeps every other site's authentication under the server administrator's control.

## 9. Experiment: Try It Yourself

You can experiment with:
- Adding `<location path="Intranet" overrideMode="Deny">` for `defaultDocument` to `$AppHost`. Which levels fail now?
- Making the Reports `web.config` `<remove>` a default document it never inherited (after the `<clear />`). What does the model do? What would you expect IIS to do, and how could you find out on a real server?
- Moving the `windowsAuthentication` setting from the Reports `web.config` into a `<location path="Intranet/reports">` in `applicationHost.config` — the way IIS Manager writes locked sections
- Extending `$Declared` with `system.webServer/httpProtocol` and its `customHeaders` collection (key `name`)
- Reading `NetFx40_IIS_schema_update.xml` in the .NET config folder: what does it add to IIS's schema?

Try modifying the code above and observe how the results change.

## 10. Conclusion

In this lab, you read the real .NET configuration files and their section declarations, built a model of IIS configuration merging with collections, location tags and locks, produced the common 500.19 errors on purpose, decoded their HRESULTs, and checked on a real file that the pool identity must be able to read `web.config`.

Key takeaways:
- Configuration flows `MACHINE` → `WEBROOT` → `APPHOST` → site → application → folder, each level identified by a configuration path.
- Sections must be declared; using an undeclared one (a module that is not installed) is `0x8007000D`, like malformed XML.
- Attributes are overridden; collections are edited with `add`, `remove` and `clear`, and a duplicate key is `0x800700B7`.
- `<location path>` targets configuration at paths below a file; `overrideMode` in it locks or unlocks sections.
- Authentication sections, `handlers`, `modules` and `ipSecurity` are locked by default; using a locked section is `0x80070021`.
- A broken `web.config` breaks every URL at and below its folder.
- The pool identity must be able to read every `web.config` on the path (`0x80070005`).

In the next lab, we will look closely at that identity: application pools, the accounts they run as, and how to give them exactly the access they need.
