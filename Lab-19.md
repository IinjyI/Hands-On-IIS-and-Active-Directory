# Lab 19: Capstone: Contoso Reports

Every lab in this series looked at one layer: a token, an ACL, a pool identity, a URL rule, a Kerberos ticket, a log file. In production they are never separate. A request for one PDF passes through all of them, each is configured in a different place by a different tool, and often by a different team. A mistake in any one layer can expose data or lock everybody out — or, worse, do nothing visible until a second mistake meets it.

In this final lab we build one complete deployment from requirements. Contoso's Finance department wants an internal reports site. We design the Active Directory groups and service account, build the content folders with real ACLs on this machine, write the IIS configuration, and push every persona's requests through every gate to check the result against the requirements. Then we turn the checks into audits and break the deployment in seven realistic ways, to see which audit catches each mistake — and which mistakes change nothing a user would notice. Finally, we generate the provisioning script from the design.

We will cover the following topics:

- Turning requirements into AGDLP groups and a gMSA
- Content folders with protected ACLs
- The site's IIS configuration
- Every persona through every gate: the access matrix
- Audits for ACLs, the directory, Kerberos and IIS
- Drift: seven realistic mistakes, and who catches them
- A provisioning script generated from the design

## 1. The Brief

![](Misc/lab19_reports.svg)

The Reports site, `https://reports.contoso.test`, runs on `WEB01`. Its content and who may use it:

| | landing page `/` | `/finance/` reports | upload to `/finance/uploads/` | `/hr/` | `/admin/` |
|---|---|---|---|---|---|
| Finance staff (alice) | yes | yes | – | – | – |
| Finance managers (dave) | yes | yes | yes | – | – |
| HR (carol) | yes | – | – | yes | – |
| Reports administrators (erin) | yes | yes | yes | – | yes |
| Everyone else | – | – | – | – | – |

"Everyone else" includes bob in Sales, grace the contractor whose contract has ended, frank who left, and `admin.erin`, erin's Domain Admin account. HR data stays with HR — not even the Reports administrators read it.

And the requirements nobody writes down until something goes wrong:

- HTTPS only, with a certificate for the site's name (Lab 13).
- Single sign-on with Kerberos (Labs 12, 17); the pages that query `SQL01` reach it *as the user*, through constrained delegation.
- No service account password that a person knows, or that expires and stops the site: a gMSA (Lab 17).
- Access managed through groups, AGDLP-style (Lab 15), so that a person changing jobs is a change in the directory, not on the server.
- Errors not detailed to remote users, version headers off, logging on (Lab 18).

The same brief, as data the rest of the lab works from:

```powershell
Import-Module .\WinLab.psm1 -Force

$Personas = [ordered]@{ 'alice' = 'Finance'; 'dave' = 'Finance manager'; 'carol' = 'HR'; 'erin' = 'IT, Reports admin'
                        'bob' = 'Sales'; 'grace' = 'contractor, ended'; 'frank' = 'left, disabled'; 'admin.erin' = 'Domain Admin' }
$Actions = @(@('read', '/index.htm'), @('read', '/finance/q3.pdf'), @('upload', '/finance/uploads/'),
             @('read', '/hr/salaries.xlsx'), @('read', '/admin/settings.htm'))
$Requirements = @(                                         # who may, for each action in turn
    @('alice', 'dave', 'carol', 'erin'), @('alice', 'dave', 'erin'), @('dave', 'erin'), @('carol'), @('erin'))

$Design = [ordered]@{
    Site = 'Reports'; HostName = 'reports.contoso.test'; Pool = 'Reports'; Gmsa = 'gmsa-reports'
    Spns = @('HTTP/reports.contoso.test', 'HTTP/reports')
    DelegateTo = @('MSSQLSvc/sql01.contoso.test:1433')
    PasswordReaders = 'GG_Web_Servers'                                 # who may retrieve the gMSA's password
    Groups = [ordered]@{                                               # new domain local groups: RID, members
        'DL_Reports_Finance_Read'   = @{ Rid = 1601; Members = @('GG_Finance') }
        'DL_Reports_Finance_Upload' = @{ Rid = 1602; Members = @('GG_Finance_Managers') }
        'DL_Reports_HR_Read'        = @{ Rid = 1603; Members = @('GG_HR') } }
    Folders = [ordered]@{                                              # folder: protected?, and the ACEs it adds
        ''                = @{ Protected = $true;  Aces = [ordered]@{ DL_Reports_Read = 'ReadAndExecute'; DL_Reports_Modify = 'Modify' } }
        'finance'         = @{ Protected = $true;  Aces = [ordered]@{ DL_Reports_Finance_Read = 'ReadAndExecute'; DL_Reports_Modify = 'Modify' } }
        'finance/uploads' = @{ Protected = $false; Aces = [ordered]@{ DL_Reports_Finance_Upload = 'Modify' } }
        'hr'              = @{ Protected = $true;  Aces = [ordered]@{ DL_Reports_HR_Read = 'ReadAndExecute' } }
        'admin'           = @{ Protected = $true;  Aces = [ordered]@{ DL_Reports_Modify = 'Modify' } } }
    UrlRules = [ordered]@{                                             # location: the roles it allows, replacing inherited rules
        ''        = @('DL_Reports_Read')
        'finance' = @('DL_Reports_Finance_Read', 'DL_Reports_Modify')
        'hr'      = @('DL_Reports_HR_Read')
        'admin'   = @('DL_Reports_Modify') }
}
$Physical = 'D:\sites\reports'
$yes = ($Requirements | ForEach-Object { $_.Count } | Measure-Object -Sum).Sum
"$($Personas.Count) personas x $($Actions.Count) actions = $($Personas.Count * $Actions.Count) requirements, $yes of them ""yes"""
```

```text
8 personas x 5 actions = 40 requirements, 11 of them "yes"
```

## 2. The Directory

The contoso.test directory of Labs 14-17 already has role groups — `GG_Finance` (with `GG_Finance_Managers` nested in it), `GG_HR`, `GG_Reports_Admins` — and two resource groups from Lab 15, `DL_Reports_Read` and `DL_Reports_Modify`. The design adds one domain local group for each new kind of access, nests the existing role groups into them, and creates the group managed service account the application pool will run as. Following Lab 17's advice, it also marks the Domain Admin account as *sensitive and cannot be delegated*:

```powershell
$Contoso = New-ContosoDirectory
function Get-Dn([string]$Account) { (Search-LabDirectory $Contoso -Filter "(sAMAccountName=$Account)").DistinguishedName }

foreach ($name in $Design.Groups.Keys) {
    $g = $Design.Groups[$name]
    New-LabDirectoryEntry $Contoso "CN=$name,OU=Groups,$ContosoDN" group @{
        sAMAccountName = $name; groupType = [int64]((0x4L -bor 0x80000000L) - 0x100000000L)    # domain local, security
        objectSid = (ConvertTo-LabSidBytes "$ContosoSid-$($g.Rid)"); member = @($g.Members | ForEach-Object { Get-Dn $_ })
    }
}
$GmsaAccount = $Design.Gmsa + '$'
New-LabDirectoryEntry $Contoso "CN=Managed Service Accounts,$ContosoDN" container
New-LabDirectoryEntry $Contoso "CN=$($Design.Gmsa),CN=Managed Service Accounts,$ContosoDN" 'msDS-GroupManagedServiceAccount' @{
    sAMAccountName = $GmsaAccount; objectSid = (ConvertTo-LabSidBytes "$ContosoSid-1701")
    userAccountControl = 0x1000; primaryGroupID = 515; dNSHostName = "$($Design.Gmsa).contoso.test"
    servicePrincipalName = $Design.Spns; 'msDS-AllowedToDelegateTo' = $Design.DelegateTo; 'msDS-ManagedPasswordInterval' = 30
}
Set-LabDirectoryEntry $Contoso (Get-Dn 'admin.erin') -Replace @{ userAccountControl = (0x200 -bor 0x100000) }   # NOT_DELEGATED

$Names = Get-ContosoNames $Contoso
$SidOf = @{}; foreach ($sid in $Names.Keys) { $SidOf[$Names[$sid].Split('\')[1]] = $sid }         # 'DL_Reports_Read' -> its SID
$Gmsa = $SidOf[$GmsaAccount]
$Names['S-1-5-18'] = 'SYSTEM'; $Names['S-1-5-32-544'] = 'BUILTIN\Administrators'; $Names['S-1-1-0'] = 'Everyone'
$ReportGroups = @('DL_Reports_Read', 'DL_Reports_Modify') + @($Design.Groups.Keys)
(Search-LabDirectory $Contoso -SearchBase (Get-Dn $GmsaAccount) -Scope Base -Property objectClass).objectClass -join ', '
```

```text
top, person, organizationalPerson, user, computer, msDS-GroupManagedServiceAccount
```

The gMSA's object classes say what it is: a `computer` (it has a machine-style password the domain controllers manage) of class `msDS-GroupManagedServiceAccount`. Its SPNs are the site's names, so Kerberos tickets for the site are encrypted with its key (Lab 17), and its `msDS-AllowedToDelegateTo` lists the one SQL Server service it may reach on a user's behalf.

Who ends up in which Reports group, and through which chain of nesting? The same breadth-first search as Lab 15:

```powershell
function Get-AccountState([string]$Person) {
    $e = Search-LabDirectory $Contoso -Filter "(sAMAccountName=$Person)" -Property userAccountControl, accountExpires
    if ([int64]$e.userAccountControl -band 0x2) { return 'disabled' }
    $expires = [int64]$e.accountExpires
    if ($expires -gt 0 -and $expires -lt (ConvertTo-LabFileTime $ContosoToday)) { 'expired' } else { 'enabled' }
}

function Get-MembershipChain([string]$Person, [string]$Group) {
    # How an account reaches a group: the membership path, breadth first (Lab 15)
    $start = Get-Dn $Person; $target = Get-Dn $Group
    $parents = @{ $start = $null }
    $frontier = @($start)
    while ($frontier.Count -and -not $parents.ContainsKey($target)) {
        $frontier = @(foreach ($current in $frontier) {
            foreach ($g in Get-LabEntryValues $Contoso $current 'memberOf') {
                if (-not $parents.ContainsKey($g)) { $parents[$g] = $current; $g }
            }
        })
    }
    if (-not $parents.ContainsKey($target)) { return $null }
    $chain = New-Object System.Collections.Generic.List[string]
    for ($node = $target; $node; $node = $parents[$node]) { $chain.Insert(0, (Get-LabDnName $node)) }
    $chain -join ' -> '
}

foreach ($person in $Personas.Keys) {
    "$person ($($Personas[$person])), account $(Get-AccountState $person)"
    $paths = @($ReportGroups | ForEach-Object { Get-MembershipChain $person $_ } | Where-Object { $_ })
    if (-not $paths.Count) { $paths = @('in no Reports group') }
    $paths | ForEach-Object { "    $_" }
}
```

```text
alice (Finance), account enabled
    alice -> GG_Finance -> DL_Reports_Read
    alice -> GG_Finance -> DL_Reports_Finance_Read
dave (Finance manager), account enabled
    dave -> GG_Finance_Managers -> GG_Finance -> DL_Reports_Read
    dave -> GG_Finance_Managers -> GG_Finance -> DL_Reports_Finance_Read
    dave -> GG_Finance_Managers -> DL_Reports_Finance_Upload
carol (HR), account enabled
    carol -> GG_HR -> DL_Reports_Read
    carol -> GG_HR -> DL_Reports_HR_Read
erin (IT, Reports admin), account enabled
    erin -> GG_Reports_Admins -> DL_Reports_Modify -> DL_Reports_Read
    erin -> GG_Reports_Admins -> DL_Reports_Modify
bob (Sales), account enabled
    in no Reports group
grace (contractor, ended), account expired
    in no Reports group
frank (left, disabled), account disabled
    in no Reports group
admin.erin (Domain Admin), account enabled
    in no Reports group
```

Each person's access is now readable from the directory alone, and each path starts with a role group, never an account in a resource group. Two of the accounts are not usable (frank is disabled; grace's `accountExpires` is in the past), so their groups will not matter — for now.

## 3. The Content, With Real ACLs

The site's folders are created on this machine, with the ACLs of the design. The domain SIDs do not exist here, but NTFS stores any SID it is given (Lab 07), and the access check of Lab 06 evaluates them exactly as Windows would on WEB01.

Four of the five folders are **protected**: they do not inherit from their parent, so `/hr/` does not pick up the Reports administrators' Modify right from the root. Each protected folder lists, besides its own groups, SYSTEM, the local Administrators, the pool's gMSA — and, here only, this lab's logon session, so that the lab can tidy up after itself. `/finance/uploads/` inherits from `/finance/` and adds one ACE. The ACLs are written through .NET, which, like `icacls`, propagates inherited entries to everything already inside a folder:

```powershell
$Logon = ((Get-LabTokenGroups).Groups | Where-Object { ($_.Attributes -band 0xC0000000L) -eq 0xC0000000L } | Select-Object -First 1).Sid
$Names[$Logon] = 'this lab session'
$Root = New-LabFolder 'winlab-19-reports'
$Files = [ordered]@{ 'web.config' = '<configuration />'; 'index.htm' = '<h1>Contoso Reports</h1>'; 'finance/q3.pdf' = 'Q3'
                     'finance/uploads/draft.xlsx' = 'draft'; 'hr/salaries.xlsx' = 'salaries'; 'admin/settings.htm' = 'settings' }
function Get-DiskPath([string]$Rel) { if ($Rel) { Join-Path $Root $Rel.Replace('/', '\') } else { $Root } }
foreach ($rel in $Files.Keys) {
    $null = New-Item -ItemType Directory -Force -Path (Split-Path (Get-DiskPath $rel))
    [IO.File]::WriteAllText((Get-DiskPath $rel), $Files[$rel])
}

function Set-ProtectedAcl([string]$Rel, [System.Collections.IDictionary]$Rules) {
    # Replace a folder's DACL with a protected one; .NET propagates it to everything inside
    $item = Get-Item -LiteralPath (Get-DiskPath $Rel)
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in $Rules.Keys) {
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
            [Security.Principal.SecurityIdentifier]::new($sid), $Rules[$sid], 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
    }
    $item.SetAccessControl($acl)
}

$Always = [ordered]@{ 'S-1-5-18' = 'FullControl'; 'S-1-5-32-544' = 'FullControl'; $Gmsa = 'ReadAndExecute'; $Logon = 'FullControl' }
foreach ($rel in $Design.Folders.Keys) {
    $folder = $Design.Folders[$rel]
    if ($folder.Protected) {
        $rules = [ordered]@{}
        foreach ($sid in $Always.Keys) { $rules[$sid] = $Always[$sid] }
        foreach ($group in $folder.Aces.Keys) { $rules[$SidOf[$group]] = $folder.Aces[$group] }
        Set-ProtectedAcl $rel $rules
    } else {
        foreach ($group in $folder.Aces.Keys) { Grant-LabAccess (Get-DiskPath $rel) $SidOf[$group] $folder.Aces[$group] }
    }
}

function Get-Sd([string]$Rel) { ConvertFrom-LabSddl (Get-LabSddl (Get-DiskPath $Rel)) }
$ID = 0x10                                                   # the ACE flag "inherited"

foreach ($rel in $Design.Folders.Keys) {
    $sd = Get-Sd $rel
    $own = @($sd.Dacl | Where-Object { -not ($_.Flags -band $ID) })
    '/{0,-17} {1}' -f $(if ($rel) { "$rel/" } else { '' }), $(if ($sd.DaclFlags.Contains('P')) { 'protected:' } else { "$($sd.Dacl.Count - $own.Count) inherited, plus:" })
    foreach ($ace in $own) { '    {0,-3} {1}' -f (Format-LabRights $ace.Mask), $Names[$ace.Sid] }
}
```

```text
/                  protected:
    F   SYSTEM
    F   BUILTIN\Administrators
    F   this lab session
    RX  CONTOSO\DL_Reports_Read
    M   CONTOSO\DL_Reports_Modify
    RX  CONTOSO\gmsa-reports$
/finance/          protected:
    F   SYSTEM
    F   BUILTIN\Administrators
    F   this lab session
    M   CONTOSO\DL_Reports_Modify
    RX  CONTOSO\DL_Reports_Finance_Read
    RX  CONTOSO\gmsa-reports$
/finance/uploads/  6 inherited, plus:
    M   CONTOSO\DL_Reports_Finance_Upload
/hr/               protected:
    F   SYSTEM
    F   BUILTIN\Administrators
    F   this lab session
    RX  CONTOSO\DL_Reports_HR_Read
    RX  CONTOSO\gmsa-reports$
/admin/            protected:
    F   SYSTEM
    F   BUILTIN\Administrators
    F   this lab session
    M   CONTOSO\DL_Reports_Modify
    RX  CONTOSO\gmsa-reports$
```

## 4. The IIS Configuration

The site, its pool and its security settings, as `applicationHost.config` would hold them (Lab 10). The server-wide part keeps IIS's installed defaults — anonymous authentication on, an `Allow *` authorization rule, an `X-Powered-By` header — with Lab 18's hardening on top; the site's `<location>` tags override what this site needs:

```powershell
function New-SiteConfig($D) {
    # The parts of applicationHost.config this design touches, in the form IIS writes them
    $doc = New-Object Xml.XmlDocument
    $add = {
        param($Parent, [string]$Name, [System.Collections.IDictionary]$Attributes = @{})
        $node = $Parent.AppendChild($doc.CreateElement($Name))
        foreach ($k in $Attributes.Keys) { $node.SetAttribute($k, $Attributes[$k]) }
        $node
    }
    $c = & $add $doc 'configuration'
    $hostSection = & $add $c 'system.applicationHost'
    $pool = & $add (& $add $hostSection 'applicationPools') 'add' ([ordered]@{ name = $D.Pool; managedRuntimeVersion = '' })
    $null = & $add $pool 'processModel' ([ordered]@{ identityType = 'SpecificUser'; userName = "CONTOSO\$($D.Gmsa)`$"; password = '' })
    $site = & $add (& $add $hostSection 'sites') 'site' ([ordered]@{ name = $D.Site; id = '3' })
    $app = & $add $site 'application' ([ordered]@{ path = '/'; applicationPool = $D.Pool })
    $null = & $add $app 'virtualDirectory' ([ordered]@{ path = '/'; physicalPath = $Physical })
    $null = & $add (& $add $site 'bindings') 'binding' ([ordered]@{ protocol = 'https'; bindingInformation = "*:443:$($D.HostName)"; sslFlags = '1' })   # 1 = SNI (Lab 13)

    $web = & $add $c 'system.webServer'                                                 # server-wide
    $null = & $add $web 'httpErrors' @{ errorMode = 'DetailedLocalOnly' }
    $null = & $add (& $add (& $add $web 'httpProtocol') 'customHeaders') 'add' ([ordered]@{ name = 'X-Powered-By'; value = 'ASP.NET' })
    $security = & $add $web 'security'
    $authentication = & $add $security 'authentication'
    $null = & $add $authentication 'anonymousAuthentication' @{ enabled = 'true' }
    $null = & $add $authentication 'windowsAuthentication' @{ enabled = 'false' }
    $null = & $add (& $add $security 'authorization') 'add' ([ordered]@{ accessType = 'Allow'; users = '*' })
    $null = & $add $security 'requestFiltering' @{ removeServerHeader = 'true' }

    foreach ($rel in $D.UrlRules.Keys) {
        $location = & $add $c 'location' @{ path = $(if ($rel) { "$($D.Site)/$rel" } else { $D.Site }) }
        $web = & $add $location 'system.webServer'
        $security = & $add $web 'security'
        if (-not $rel) {
            $null = & $add $security 'access' @{ sslFlags = 'Ssl' }
            $authentication = & $add $security 'authentication'
            $null = & $add $authentication 'anonymousAuthentication' @{ enabled = 'false' }
            $null = & $add $authentication 'windowsAuthentication' ([ordered]@{ enabled = 'true'; useAppPoolCredentials = 'true' })
        }
        $rules = & $add $security 'authorization'
        if (-not $rel) { $null = & $add $rules 'remove' ([ordered]@{ users = '*'; roles = ''; verbs = '' }) }
        else { foreach ($role in $D.UrlRules['']) { $null = & $add $rules 'remove' ([ordered]@{ users = ''; roles = "CONTOSO\$role"; verbs = '' }) } }
        foreach ($role in $D.UrlRules[$rel]) { $null = & $add $rules 'add' ([ordered]@{ accessType = 'Allow'; roles = "CONTOSO\$role" }) }
        if (-not $rel) {
            $headers = & $add (& $add $web 'httpProtocol') 'customHeaders'
            $null = & $add $headers 'remove' @{ name = 'X-Powered-By' }
            $null = & $add $headers 'add' ([ordered]@{ name = 'Strict-Transport-Security'; value = 'max-age=31536000' })
            $null = & $add $headers 'add' ([ordered]@{ name = 'X-Content-Type-Options'; value = 'nosniff' })
        }
    }
    $settings = New-Object Xml.XmlWriterSettings
    $settings.Indent = $true; $settings.IndentChars = '  '; $settings.OmitXmlDeclaration = $true
    $text = New-Object IO.StringWriter
    $writer = [Xml.XmlWriter]::Create($text, $settings)
    $doc.Save($writer); $writer.Dispose()
    $text.ToString()
}

$BaseConfig = New-SiteConfig $Design
$BaseConfig
```

```text
<configuration>
  <system.applicationHost>
    <applicationPools>
      <add name="Reports" managedRuntimeVersion="">
        <processModel identityType="SpecificUser" userName="CONTOSO\gmsa-reports$" password="" />
      </add>
    </applicationPools>
    <sites>
      <site name="Reports" id="3">
        <application path="/" applicationPool="Reports">
          <virtualDirectory path="/" physicalPath="D:\sites\reports" />
        </application>
        <bindings>
          <binding protocol="https" bindingInformation="*:443:reports.contoso.test" sslFlags="1" />
        </bindings>
      </site>
    </sites>
  </system.applicationHost>
  <system.webServer>
    <httpErrors errorMode="DetailedLocalOnly" />
    <httpProtocol>
      <customHeaders>
        <add name="X-Powered-By" value="ASP.NET" />
      </customHeaders>
    </httpProtocol>
    <security>
      <authentication>
        <anonymousAuthentication enabled="true" />
        <windowsAuthentication enabled="false" />
      </authentication>
      <authorization>
        <add accessType="Allow" users="*" />
      </authorization>
      <requestFiltering removeServerHeader="true" />
    </security>
  </system.webServer>
  <location path="Reports">
    <system.webServer>
      <security>
        <access sslFlags="Ssl" />
        <authentication>
          <anonymousAuthentication enabled="false" />
          <windowsAuthentication enabled="true" useAppPoolCredentials="true" />
        </authentication>
        <authorization>
          <remove users="*" roles="" verbs="" />
          <add accessType="Allow" roles="CONTOSO\DL_Reports_Read" />
        </authorization>
      </security>
      <httpProtocol>
        <customHeaders>
          <remove name="X-Powered-By" />
          <add name="Strict-Transport-Security" value="max-age=31536000" />
          <add name="X-Content-Type-Options" value="nosniff" />
        </customHeaders>
      </httpProtocol>
    </system.webServer>
  </location>
  <location path="Reports/finance">
    <system.webServer>
      <security>
        <authorization>
          <remove users="" roles="CONTOSO\DL_Reports_Read" verbs="" />
          <add accessType="Allow" roles="CONTOSO\DL_Reports_Finance_Read" />
          <add accessType="Allow" roles="CONTOSO\DL_Reports_Modify" />
        </authorization>
      </security>
    </system.webServer>
  </location>
  <location path="Reports/hr">
    <system.webServer>
      <security>
        <authorization>
          <remove users="" roles="CONTOSO\DL_Reports_Read" verbs="" />
          <add accessType="Allow" roles="CONTOSO\DL_Reports_HR_Read" />
        </authorization>
      </security>
    </system.webServer>
  </location>
  <location path="Reports/admin">
    <system.webServer>
      <security>
        <authorization>
          <remove users="" roles="CONTOSO\DL_Reports_Read" verbs="" />
          <add accessType="Allow" roles="CONTOSO\DL_Reports_Modify" />
        </authorization>
      </security>
    </system.webServer>
  </location>
</configuration>
```

The points that tie it to the rest of the design:

- The pool runs as `CONTOSO\gmsa-reports$` with an empty password: Windows fetches the managed password from a domain controller, which allows it because `WEB01$` is in `GG_Web_Servers`.
- `useAppPoolCredentials="true"`: HTTP.sys decrypts Kerberos tickets with the pool account's key rather than `WEB01$`'s, which must match where the SPN is registered (Lab 17).
- Authentication sections are locked at server level by default, so these settings live in `<location>` tags in `applicationHost.config`, not in the site's `web.config` (Lab 10).
- The authorization rules use `<remove />` to drop the inherited rules and then allow only the resource's domain local groups: the `<clear />` idiom of Lab 12, in the form `appcmd` writes (section 8).

## 5. Every Request Through Every Gate

A request now meets these gates, in this order:

1. **Configuration.** The worker process, running as the gMSA, reads `web.config` and looks for one in every folder on the path. If it cannot, every request below that folder gets `500.19` — before authentication, so for everybody (Lab 18).
2. **Authentication.** A disabled or expired account gets no Kerberos ticket and fails NTLM: `401.1`.
3. **URL authorization**, with the IIS semantics of Lab 12: every Deny rule first, parent first, then the Allow rules; no match means `401`.
4. **The file system.** IIS opens static files *as the user* (Lab 12), so the file's ACL decides: `401.3`. The upload handler also impersonates the caller while it writes — without that, it would write as the gMSA, and the folder ACL would say nothing about *who* may upload.

HTTPS and the double hop to SQL are not in the model; section 6 audits their configuration instead.

```powershell
$FILE_GENERIC_READ = 0x120089L; $FILE_ADD_FILE = 0x2L

function Get-ScopedSections([xml]$Config, [string]$Path) {
    # The system.webServer sections that apply to -Path ('Reports/finance/q3.pdf'): server-wide first, then <location> tags by depth (Lab 18)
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

function Get-MergedCollection([xml]$Config, [string]$Path, [string]$Element, [string[]]$Key) {
    # A configuration collection as IIS merges it: each level's <clear />, <remove /> and <add />, parent first
    $items = New-Object System.Collections.Generic.List[object]
    foreach ($section in Get-ScopedSections $Config $Path) {
        $found = $section.SelectSingleNode($Element)
        if (-not $found) { continue }
        foreach ($item in $found.ChildNodes) {
            $id = ($Key | ForEach-Object { $item.GetAttribute($_) }) -join '|'
            switch ($item.LocalName) {
                'clear'  { $items.Clear() }
                'remove' { foreach ($old in @($items | Where-Object { $_.Id -eq $id })) { [void]$items.Remove($old) } }
                'add'    { $items.Add([pscustomobject]@{ Id = $id; Node = $item }) }
            }
        }
    }
    @($items | ForEach-Object { $_.Node })
}

function Test-UrlAllowed([xml]$Config, [string]$Path, $Token) {
    # IIS URL Authorization (Lab 12): all Deny rules first, parent first, then the Allow rules; no match denies
    $rules = Get-MergedCollection $Config $Path 'security/authorization' 'users', 'roles', 'verbs'
    $enabled = @($Token.User) + @($Token.Groups)
    foreach ($rule in @($rules | Where-Object { $_.GetAttribute('accessType') -eq 'Deny' }) + @($rules | Where-Object { $_.GetAttribute('accessType') -eq 'Allow' })) {
        $users = @($rule.GetAttribute('users').Split(',') | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ })
        $roles = @($rule.GetAttribute('roles').Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ } | ForEach-Object { $_.Split('\')[-1] })
        if ($users -contains '*' -or $users -contains $Token.Name.ToLowerInvariant() -or @($roles | Where-Object { $enabled -contains $SidOf[$_] }).Count) {
            return $rule.GetAttribute('accessType') -eq 'Allow'
        }
    }
    $false
}

function Get-WebToken([string]$Person) {
    # The token IIS gets for a person after Windows authentication on WEB01 (Lab 15). On a member server,
    # Domain Admins is a member of the local Administrators group, so its members' tokens carry that SID too.
    $token = Get-ContosoToken $Contoso $Person
    if ($token.Groups -contains $SidOf['Domain Admins']) { $token.Groups = @($token.Groups) + 'S-1-5-32-544' }
    $token
}

$poolAccount = Get-ContosoToken $Contoso $GmsaAccount
$PoolToken = New-LabToken -User $poolAccount.User -Name $poolAccount.Name `
    -Groups (@($poolAccount.Groups | Where-Object { $WellKnownNetwork -notcontains $_ }) + $WorkerGroups)

function Invoke-Request([string]$Person, $Action, [xml]$Config, $Token, [string]$State) {
    $verb, $url = $Action
    $rel = $url.Trim('/')
    $parts = @($rel.Split('/'))
    if ($verb -ne 'upload') { $parts = @($parts | Select-Object -SkipLast 1) }
    $folders = @(for ($k = 0; $k -le $parts.Count; $k++) { ($parts | Select-Object -First $k) -join '/' })
    foreach ($f in $folders + 'web.config') {                                    # 1. configuration, as the pool
        if (-not (Test-LabAccess (Get-Sd $f) $PoolToken $FILE_GENERIC_READ).Allowed) { return 'config', '500.19' }
    }
    if ($State -ne 'enabled') { return 'logon', '401.1' }                         # 2. authentication
    if (-not (Test-UrlAllowed $Config "$($Design.Site)/$rel" $Token)) { return 'URL', '401' }   # 3. URL authorization
    if ($verb -eq 'read') {                                                       # 4. NTFS, as the user
        if ((Test-LabAccess (Get-Sd $rel) $Token $FILE_GENERIC_READ).Allowed) { return 'ok', '200' } else { return 'ACL', '401.3' }
    }
    if ((Test-LabAccess (Get-Sd $rel) $Token $FILE_ADD_FILE).Allowed) { 'ok', '201' } else { 'ACL', '403' }
}

function Get-Matrix([string]$ConfigText) {
    # person -> one "outcome code" string per action
    $config = [xml]$ConfigText
    $results = [ordered]@{}
    foreach ($person in $Personas.Keys) {
        $token = Get-WebToken $person; $state = Get-AccountState $person
        $results[$person] = @(foreach ($action in $Actions) { (Invoke-Request $person $action $config $token $state) -join ' ' })
    }
    $results
}

function Test-Required([string]$Person, [int]$ActionIndex) { $Requirements[$ActionIndex] -contains $Person }

function Get-Mismatches($Results) {
    foreach ($person in $Results.Keys) {
        for ($i = 0; $i -lt $Actions.Count; $i++) {
            if ($Results[$person][$i].StartsWith('ok ') -ne (Test-Required $person $i)) { "$person gets ""$($Results[$person][$i])"" for $($Actions[$i] -join ' ')" }
        }
    }
}

function Save-Matrix($Results, [string]$Path, [string]$Title) {
    $cells = @(foreach ($person in $Personas.Keys) {
        , @(for ($i = 0; $i -lt $Actions.Count; $i++) {
            $ok = $Results[$person][$i].StartsWith('ok ')
            if ($ok -ne (Test-Required $person $i)) { 'wrong' } elseif ($ok) { 'ok' } else { 'refused' }
        })
    })
    $text = @(foreach ($person in $Personas.Keys) { , @($Results[$person]) })
    Save-LabGrid -Path $Path -Title $Title -Cells $cells -Text $text -CellWidth 104 -CellHeight 28 -Angle 25 `
        -Row @($Personas.Keys | ForEach-Object { "$_ ($($Personas[$_]))" }) -Column @($Actions | ForEach-Object { $_ -join ' ' }) `
        -Colors @{ ok = '#55A868'; refused = '#E8E8E8'; wrong = '#C44E52' } `
        -Legend ([ordered]@{ 'allowed, as required' = '#55A868'; 'refused, as required' = '#E8E8E8'; 'differs from the requirements' = '#C44E52' })
}

$Baseline = Get-Matrix $BaseConfig
Save-Matrix $Baseline 'Misc/lab19_matrix.png' 'Contoso Reports as designed: every persona through every gate'
$wrong = @(Get-Mismatches $Baseline)
"differences from the requirements: $(if ($wrong.Count) { $wrong -join '; ' } else { 'none' })"
```

```text
saved Misc/lab19_matrix.png
differences from the requirements: none
```

![](Misc/lab19_matrix.png)

All forty cells match the requirements, and the grey ones say *which gate* refused. bob, and admin.erin, are stopped by URL authorization everywhere; erin by URL authorization at `/hr/`; alice by the ACL of `/finance/uploads/`; grace and frank before anything else.

Look at admin.erin. URL authorization refuses the account — but if it did not, the ACLs would not, because Domain Admins are local Administrators on WEB01 and every protected folder grants Administrators Full Control:

```powershell
"admin.erin, NTFS only, /hr/salaries.xlsx: $((Test-LabAccess (Get-Sd 'hr/salaries.xlsx') (Get-WebToken 'admin.erin') $FILE_GENERIC_READ).Allowed)"
```

```text
admin.erin, NTFS only, /hr/salaries.xlsx: True
```

That is not a flaw to fix with a deny ACE: an administrator of a server can take ownership of any file on it and grant themselves access. What keeps administrator accounts in check is using them only for administration — not for browsing — together with auditing. The URL rule enforces the first; Lab 18's logs give the second.

## 6. Audits

The matrix checks the outcome. Audits check the *design* — the things that can be wrong while every outcome is still right. Each audit is a function returning findings; no output means it passes:

```powershell
$Broad = @{ 'S-1-1-0' = 'Everyone'; 'S-1-5-11' = 'Authenticated Users'; 'S-1-5-32-545' = 'Users'; "$ContosoSid-513" = 'Domain Users' }
$Expected = @('S-1-5-18', 'S-1-5-32-544', $Gmsa, $Logon) + @($ReportGroups | ForEach-Object { $SidOf[$_] })
$Nobody = New-LabToken -User "$ContosoSid-9999" -Groups 'S-1-1-0', 'S-1-5-11', "$ContosoSid-513" -Name 'CONTOSO\nobody'
function Get-ShortName([string]$Sid) { if ($Names.ContainsKey($Sid)) { $Names[$Sid].Split('\')[-1] } else { $Sid } }

function Test-Acls {
    foreach ($rel in @($Design.Folders.Keys) + @($Files.Keys)) {
        foreach ($ace in (Get-Sd $rel).Dacl) {
            if ($ace.Flags -band $ID) { continue }                    # inherited: reported where it is set
            if ($Broad.ContainsKey($ace.Sid)) { "/$($rel): $($Broad[$ace.Sid]) granted $(Format-LabRights $ace.Mask)" }
            elseif ($Expected -notcontains $ace.Sid) { "/$($rel): an ACE for $(if ($Names[$ace.Sid]) { $Names[$ace.Sid] } else { $ace.Sid }); AGDLP grants only to DL_ groups" }
        }
    }
    foreach ($rel in @($Design.Folders.Keys) + 'web.config') {
        if (-not (Test-LabAccess (Get-Sd $rel) $PoolToken $FILE_GENERIC_READ).Allowed) { "/$($rel): the pool identity cannot read it, so everything below gets 500.19" }
    }
}

function Get-Members([string]$Group) { @((Search-LabDirectory $Contoso -SearchBase (Get-Dn $Group) -Scope Base -Property member).member) }
function Get-Entry([string]$Dn) { Search-LabDirectory $Contoso -SearchBase $Dn -Scope Base -Property objectClass, sAMAccountName, userAccountControl }

function Test-Directory {
    foreach ($group in $ReportGroups) {
        foreach ($dn in Get-Members $group) {
            $e = Get-Entry $dn
            if ($e.objectClass -notcontains 'group') { "$group contains the account $($e.sAMAccountName); AGDLP puts accounts in global groups" }
        }
    }
    $reportSids = @($ReportGroups | ForEach-Object { $SidOf[$_] })
    foreach ($user in $ContosoUsers) {
        $held = @((Get-ContosoToken $Contoso $user.Name).Groups | Where-Object { $reportSids -contains $_ })
        $state = Get-AccountState $user.Name
        if ($held.Count -and $state -ne 'enabled') { "$($user.Name) is $state but in $((@($held | ForEach-Object { Get-ShortName $_ }) | Sort-Object) -join ', ')" }
    }
    foreach ($dn in Get-Members $Design.PasswordReaders) {
        $e = Get-Entry $dn
        if ($e.objectClass -notcontains 'computer') { "$($e.sAMAccountName) may retrieve the gMSA password but is not a computer" }
    }
    foreach ($dn in Get-Members 'Domain Admins') {
        $e = Get-Entry $dn
        if (-not ([int64]$e.userAccountControl -band 0x100000)) { "$($e.sAMAccountName) is a Domain Admin without ""sensitive and cannot be delegated""" }
    }
}

function Get-SpnOwners([string]$Spn) { @(Search-LabDirectory $Contoso -Filter "(servicePrincipalName=$Spn)" | ForEach-Object { $_.sAMAccountName } | Sort-Object) }

function Test-Kerberos([string]$ConfigText) {
    $config = [xml]$ConfigText
    $poolKey = (Get-EffectiveSetting $config $Design.Site 'security/authentication/windowsAuthentication' 'useAppPoolCredentials' 'false') -eq 'true'
    $decryptsAs = if ($poolKey) { $GmsaAccount } else { 'WEB01$' }
    foreach ($spn in $Design.Spns) {
        $owners = @(Get-SpnOwners $spn)
        if ($owners.Count -ne 1) { "$spn is on $(if ($owners.Count) { $owners -join ', ' } else { 'no account' }): no ticket; NTLM fallback; no delegation to SQL01" }
        elseif ($owners[0] -ne $decryptsAs) { "tickets for $spn are encrypted for $($owners[0]), IIS decrypts as $($decryptsAs): KRB_AP_ERR_MODIFIED" }
    }
    $e = Search-LabDirectory $Contoso -Filter "(sAMAccountName=$GmsaAccount)" -Property userAccountControl, 'msDS-AllowedToDelegateTo'
    $uac = [int64]$e.userAccountControl
    if ($uac -band 0x80000) { 'the pool identity is trusted for unconstrained delegation' }
    if ($uac -band 0x1000000) { 'the pool identity may use protocol transition' }
    $extra = @($e.'msDS-AllowedToDelegateTo' | Where-Object { $Design.DelegateTo -notcontains $_ } | Sort-Object)
    if ($extra.Count) { "the pool identity may also delegate to $($extra -join ', ')" }
}

function Test-SiteConfig([string]$ConfigText) {
    $config = [xml]$ConfigText; $site = $Design.Site
    $headers = @(Get-MergedCollection $config $site 'httpProtocol/customHeaders' 'name' | ForEach-Object { $_.GetAttribute('name') })
    $identity = $config.SelectSingleNode('/configuration/system.applicationHost/applicationPools/add/processModel').GetAttribute('userName')
    $checks = @(
        @(((Get-EffectiveSetting $config $site 'security/authentication/anonymousAuthentication' 'enabled' 'true') -eq 'false'), 'anonymous authentication is on'),
        @(((Get-EffectiveSetting $config $site 'security/authentication/windowsAuthentication' 'enabled' 'false') -eq 'true'), 'Windows authentication is off'),
        @(((Get-EffectiveSetting $config $site 'security/access' 'sslFlags' 'None') -match 'Ssl'), 'HTTPS is not required'),
        @((@($config.SelectNodes('//binding') | Where-Object { $_.GetAttribute('protocol') -ne 'https' }).Count -eq 0), 'the site has a plain HTTP binding'),
        @(((Get-EffectiveSetting $config $site 'httpErrors' 'errorMode' 'DetailedLocalOnly') -ne 'Detailed'), 'detailed errors go to remote users'),
        @(((Get-EffectiveSetting $config $site 'security/requestFiltering' 'removeServerHeader' 'false') -eq 'true'), 'the Server header is sent'),
        @(($headers -contains 'Strict-Transport-Security'), 'no HSTS header'),
        @(($headers -notcontains 'X-Powered-By'), 'X-Powered-By is sent'),
        @(($identity -eq "CONTOSO\$GmsaAccount"), "the pool runs as $identity, not the gMSA")
    )
    foreach ($check in $checks) { if (-not $check[0]) { $check[1] } }
    foreach ($rel in $Design.Folders.Keys) {
        if (Test-UrlAllowed $config $(if ($rel) { "$site/$rel" } else { $site }) $Nobody) { "/$($rel): URL authorization admits any authenticated user" }
    }
}

function Invoke-Audits([string]$ConfigText) {
    $results = Get-Matrix $ConfigText
    $findings = [ordered]@{
        'ACLs' = @(Test-Acls); 'directory' = @(Test-Directory); 'Kerberos' = @(Test-Kerberos $ConfigText)
        'IIS config' = @(Test-SiteConfig $ConfigText); 'requirements' = @(Get-Mismatches $results)
    }
    $findings, $results
}

function Show-Findings([System.Collections.IDictionary]$Findings) {
    foreach ($area in $Findings.Keys) {
        $items = @($Findings[$area])
        '    {0,-13} {1}' -f $area, $(if ($items.Count) { "$($items.Count) finding(s)" } else { 'pass' })
        $items | Select-Object -First 4 | ForEach-Object { "        - $_" }
        if ($items.Count -gt 4) { "        - ... and $($items.Count - 4) more" }
    }
}

$findings, $null = Invoke-Audits $BaseConfig
Show-Findings $findings
```

```text
    ACLs          pass
    directory     pass
    Kerberos      pass
    IIS config    pass
    requirements  pass
```

Every audit passes on the design. A few of the checks deserve a word:

- **ACLs**: only the expected principals may appear in an explicit ACE, and the broad groups (`Everyone`, `Authenticated Users`, `Users`, `Domain Users`) never. Inherited ACEs are skipped: they are reported once, where they are set.
- **Directory**: no account sits directly in a resource group; no disabled or expired account still holds Reports access; only computers may retrieve the gMSA's password; Domain Admins cannot be delegated (Lab 17).
- **Kerberos**: each SPN is registered once, on the account whose key IIS will decrypt with; the gMSA has no unconstrained delegation, no protocol transition and no delegation targets beyond the design's.
- **IIS config**: Lab 18's hardening checks, plus one that tests URL authorization with a token holding no Reports group: no folder may admit it.

## 7. Drift

Deployments rarely break on the day they are built. They drift: a helpdesk shortcut, a debugging session that is never undone, a group change for an unrelated project. Here are seven, each applied to the real folders, the directory or the configuration, audited, compared with the matrix, and undone:

```powershell
$State = @{ Config = $BaseConfig }

function Edit-Config([string]$Old, [string]$New) {
    if ([regex]::Matches($State.Config, [regex]::Escape($Old)).Count -ne 1) { throw "not found exactly once: $Old" }
    $State.Config = $State.Config.Replace($Old, $New)
}

function Revoke-Access([string]$Rel, [string]$Sid) {
    # Remove every explicit ACE for -Sid; .NET propagates the change to the inherited copies
    $item = Get-Item -LiteralPath (Get-DiskPath $Rel)
    $acl = $item.GetAccessControl('Access')
    $acl.PurgeAccessRules([Security.Principal.SecurityIdentifier]::new($Sid))
    $item.SetAccessControl($acl)
}

$HrRule = '<add accessType="Allow" roles="CONTOSO\DL_Reports_HR_Read" />'
$Drifts = [ordered]@{
    '1. bob is given Read on /finance/ directly, "just for one meeting"' = @{
        Apply = { Grant-LabAccess (Get-DiskPath 'finance') $SidOf['bob'] 'ReadAndExecute' }; Undo = { Revoke-Access 'finance' $SidOf['bob'] } }
    '2. Everyone is given Read on /hr/ while someone chases a 401.3' = @{
        Apply = { Grant-LabAccess (Get-DiskPath 'hr') 'S-1-1-0' 'ReadAndExecute' }; Undo = { Revoke-Access 'hr' 'S-1-1-0' } }
    '3. the URL rule for /hr/ is widened to all users' = @{
        Apply = { Edit-Config $HrRule '<add accessType="Allow" users="*" />' }; Undo = { $State.Config = $BaseConfig } }
    '4. grace, the contractor, is added to GG_Finance' = @{
        Apply = { Set-LabDirectoryEntry $Contoso (Get-Dn 'GG_Finance') -Add @{ member = (Get-Dn 'grace') } }
        Undo = { Set-LabDirectoryEntry $Contoso (Get-Dn 'GG_Finance') -Remove @{ member = (Get-Dn 'grace') } } }
    '5. HTTP/reports.contoso.test is also registered on WEB01$' = @{
        Apply = { Set-LabDirectoryEntry $Contoso (Get-Dn 'WEB01$') -Add @{ servicePrincipalName = 'HTTP/reports.contoso.test' } }
        Undo = { Set-LabDirectoryEntry $Contoso (Get-Dn 'WEB01$') -Remove @{ servicePrincipalName = 'HTTP/reports.contoso.test' } } }
    '6. useAppPoolCredentials is lost when Windows authentication is re-applied' = @{
        Apply = { Edit-Config ' useAppPoolCredentials="true"' '' }; Undo = { $State.Config = $BaseConfig } }
    "7. the gMSA's ACE is removed from the site root" = @{
        Apply = { Revoke-Access '' $Gmsa }; Undo = { Grant-LabAccess $Root $Gmsa 'ReadAndExecute' } }
}

function Measure-Changes($Results) {
    $changed = 0
    foreach ($person in $Baseline.Keys) { for ($i = 0; $i -lt $Actions.Count; $i++) { if ($Results[$person][$i] -ne $Baseline[$person][$i]) { $changed++ } } }
    $changed
}

function Test-SameMatrix($A, $B) { (@($A.Values | ForEach-Object { $_ }) -join ';') -eq (@($B.Values | ForEach-Object { $_ }) -join ';') }

foreach ($title in $Drifts.Keys) {
    & $Drifts[$title].Apply
    $findings, $results = Invoke-Audits $State.Config
    & $Drifts[$title].Undo
    $caught = [ordered]@{}
    foreach ($area in $findings.Keys) { if (@($findings[$area]).Count) { $caught[$area] = $findings[$area] } }
    if (-not $caught.Count) { $caught['(none)'] = @() }
    $title
    Show-Findings $caught
    '    {0,-13} {1} of {2} cells changed, {3} now differ from the requirements' -f 'matrix', (Measure-Changes $results),
        ($Personas.Count * $Actions.Count), @(Get-Mismatches $results).Count
    $restored, $after = Invoke-Audits $State.Config
    if (@($restored.Values | ForEach-Object { $_ }).Count -or -not (Test-SameMatrix $after $Baseline)) { throw "not restored after: $title" }
    ''
}
```

```text
1. bob is given Read on /finance/ directly, "just for one meeting"
    ACLs          1 finding(s)
        - /finance: an ACE for CONTOSO\bob; AGDLP grants only to DL_ groups
    matrix        0 of 40 cells changed, 0 now differ from the requirements

2. Everyone is given Read on /hr/ while someone chases a 401.3
    ACLs          1 finding(s)
        - /hr: Everyone granted RX
    matrix        0 of 40 cells changed, 0 now differ from the requirements

3. the URL rule for /hr/ is widened to all users
    IIS config    1 finding(s)
        - /hr: URL authorization admits any authenticated user
    requirements  1 finding(s)
        - admin.erin gets "ok 200" for read /hr/salaries.xlsx
    matrix        5 of 40 cells changed, 1 now differ from the requirements

4. grace, the contractor, is added to GG_Finance
    directory     1 finding(s)
        - grace is expired but in DL_Reports_Finance_Read, DL_Reports_Read
    matrix        0 of 40 cells changed, 0 now differ from the requirements

5. HTTP/reports.contoso.test is also registered on WEB01$
    Kerberos      1 finding(s)
        - HTTP/reports.contoso.test is on gmsa-reports$, WEB01$: no ticket; NTLM fallback; no delegation to SQL01
    matrix        0 of 40 cells changed, 0 now differ from the requirements

6. useAppPoolCredentials is lost when Windows authentication is re-applied
    Kerberos      2 finding(s)
        - tickets for HTTP/reports.contoso.test are encrypted for gmsa-reports$, IIS decrypts as WEB01$: KRB_AP_ERR_MODIFIED
        - tickets for HTTP/reports are encrypted for gmsa-reports$, IIS decrypts as WEB01$: KRB_AP_ERR_MODIFIED
    matrix        0 of 40 cells changed, 0 now differ from the requirements

7. the gMSA's ACE is removed from the site root
    ACLs          2 finding(s)
        - /: the pool identity cannot read it, so everything below gets 500.19
        - /web.config: the pool identity cannot read it, so everything below gets 500.19
    requirements  11 finding(s)
        - alice gets "config 500.19" for read /index.htm
        - alice gets "config 500.19" for read /finance/q3.pdf
        - dave gets "config 500.19" for read /index.htm
        - dave gets "config 500.19" for read /finance/q3.pdf
        - ... and 7 more
    matrix        40 of 40 cells changed, 11 now differ from the requirements
```

Read the `matrix` line of each result first. Every drift was caught by an audit, but only drift 7 changes what users see: the gMSA lost access to the site root, and the whole site answered `500.19`. That one would be fixed within the hour, because everyone would call.

Drift 3 changed five cells. Four are refusals that moved from URL authorization to the ACL, so they are still refusals. The fifth lets admin.erin read the salaries file: it is the case of section 5, where the URL rule was the only gate in front of an administrator account. Nobody would notice, because admin.erin has no reason to open that file. The other five drifts are invisible on the day:

- **1.** bob's direct ACE gives him nothing, because URL authorization still refuses him. The helpdesk ticket comes back "still doesn't work", and the ACE stays behind, forgotten. It sits on a server, outside the directory, where no group review will ever find it.
- **2.** `Everyone: Read` on `/hr/` changes nothing either, for the same reason. The NTFS layer of the most sensitive folder is gone, and only the ACL audit knows.
- **4.** grace in `GG_Finance` changes nothing while her account is expired. The day her contract is extended, she has Finance access nobody approved.
- **5.** With a duplicate SPN, the KDC issues no ticket. Browsers fall back to NTLM, so the static pages still work. The pages that query SQL01 do not, because constrained delegation needs a Kerberos ticket from the user.
- **6.** Without `useAppPoolCredentials`, HTTP.sys decrypts tickets with `WEB01$`'s key and fails with `KRB_AP_ERR_MODIFIED`. Our matrix models authorization, not the Kerberos exchange, so it shows no change. Real users would see prompts or 401s (Lab 17).

The layers protect each other, which is the point of defence in depth — and also why their drift goes unnoticed. Now apply drifts 2 and 3 together, two harmless-looking changes made months apart by different teams:

```powershell
$two = '2. Everyone is given Read on /hr/ while someone chases a 401.3'; $three = '3. the URL rule for /hr/ is widened to all users'
& $Drifts[$two].Apply
& $Drifts[$three].Apply
$findings, $results = Invoke-Audits $State.Config
Save-Matrix $results 'Misc/lab19_drift23.png' 'Drifts 2 and 3 together: Everyone on the /hr/ ACL, and the /hr/ URL rule widened'
$caught = [ordered]@{}
foreach ($area in $findings.Keys) { if (@($findings[$area]).Count) { $caught[$area] = $findings[$area] } }
Show-Findings $caught
& $Drifts[$two].Undo
& $Drifts[$three].Undo
"`nrestored: $(Test-SameMatrix (Get-Matrix $State.Config) $Baseline)"
```

```text
saved Misc/lab19_drift23.png
    ACLs          1 finding(s)
        - /hr: Everyone granted RX
    IIS config    1 finding(s)
        - /hr: URL authorization admits any authenticated user
    requirements  5 finding(s)
        - alice gets "ok 200" for read /hr/salaries.xlsx
        - dave gets "ok 200" for read /hr/salaries.xlsx
        - erin gets "ok 200" for read /hr/salaries.xlsx
        - bob gets "ok 200" for read /hr/salaries.xlsx
        - ... and 1 more

restored: True
```

![](Misc/lab19_drift23.png)

Every enabled account can now read the salaries file. Each drift on its own was caught by one audit and noticed by no user; together they are a data breach. This is the case for running the audits on a schedule, not only after a deployment: drift accumulates silently, and the layers hide it until two of them have drifted at once.

## 8. Provisioning From the Design

Everything above was driven by one data structure, `$Design`. The same structure can generate the script that builds the real thing — so the deployment, the audits and the documentation cannot disagree. Here it is, for a domain with RSAT and a WEB01 with IIS. It is printed, not run: this machine has neither, and a script that creates groups and service accounts deserves a reading before it runs anywhere:

```powershell
$IcaclsShort = @{ ReadAndExecute = 'RX'; Modify = 'M'; FullControl = 'F' }

function New-ProvisioningScript($D) {
    $quote = { param($items) (@($items) | ForEach-Object { "'$_'" }) -join ', ' }
    $gmsa = $D.Gmsa + '$'
    $s = New-Object System.Collections.Generic.List[string]
    $s.Add('# Contoso Reports, generated from the design in Lab 19. Review it before running it.')
    $s.Add('')
    $s.Add('# --- 1. Directory: from a machine with the ActiveDirectory module, as an account that may manage these objects')
    $s.Add('Import-Module ActiveDirectory')
    foreach ($name in $D.Groups.Keys) {
        $s.Add(("New-ADGroup -Name '{0}' -GroupScope DomainLocal -GroupCategory Security -Path 'OU=Groups,{1}'" -f $name, $ContosoDN))
        $s.Add(("Add-ADGroupMember -Identity '{0}' -Members {1}" -f $name, (& $quote $D.Groups[$name].Members)))
    }
    $s.Add(("New-ADServiceAccount -Name '{0}' -DNSHostName '{0}.contoso.test' -KerberosEncryptionType AES128, AES256 ``" -f $D.Gmsa))
    $s.Add(("    -PrincipalsAllowedToRetrieveManagedPassword '{0}' -ServicePrincipalNames {1}" -f $D.PasswordReaders, (& $quote $D.Spns)))
    $s.Add(("Set-ADServiceAccount -Identity '{0}' -Add @{{ 'msDS-AllowedToDelegateTo' = {1} }}" -f $D.Gmsa, (& $quote $D.DelegateTo)))
    $s.Add('Set-ADAccountControl -Identity ''admin.erin'' -AccountNotDelegated $true')
    $s.Add('setspn -X                                   # expect: no duplicate SPNs')
    $s.Add('')
    $s.Add('# --- 2. WEB01, in an elevated PowerShell')
    $s.Add('Install-WindowsFeature Web-Server, Web-Windows-Auth, Web-Url-Auth, RSAT-AD-PowerShell -IncludeManagementTools')
    $s.Add(("Install-ADServiceAccount -Identity '{0}'" -f $D.Gmsa))
    $s.Add(("Test-ADServiceAccount -Identity '{0}'                # True: WEB01 may use it" -f $D.Gmsa))
    $s.Add(('$site = ''{0}''' -f $Physical))
    foreach ($rel in $D.Folders.Keys) {
        $f = $D.Folders[$rel]
        $path = '$site' + $(if ($rel) { '\' + $rel.Replace('/', '\') } else { '' })
        $grants = @($f.Aces.Keys | ForEach-Object { "'CONTOSO\{0}:(OI)(CI){1}'" -f $_, $IcaclsShort[$f.Aces[$_]] })
        if ($f.Protected) {
            $always = @("'SYSTEM:(OI)(CI)F'", "'BUILTIN\Administrators:(OI)(CI)F'", ("'CONTOSO\{0}:(OI)(CI)RX'" -f $gmsa))
            $s.Add(('icacls "{0}" /inheritance:r /grant:r {1}' -f $path, (($always + $grants) -join ' ')))
        } else {
            $s.Add(('icacls "{0}" /grant {1}' -f $path, ($grants -join ' ')))
        }
    }
    $s.Add('')
    $s.Add('Import-Module WebAdministration')
    $s.Add(("New-WebAppPool -Name '{0}'" -f $D.Pool))
    $s.Add(("Set-ItemProperty 'IIS:\AppPools\{0}' -Name managedRuntimeVersion -Value ''" -f $D.Pool))
    $s.Add(("Set-ItemProperty 'IIS:\AppPools\{0}' -Name processModel -Value @{{ identityType = 3; userName = 'CONTOSO\{1}'; password = '' }}     # 3 = SpecificUser" -f $D.Pool, $gmsa))
    $s.Add(("New-Website -Name '{0}' -Id 3 -PhysicalPath `$site -ApplicationPool '{1}' -Port 443 -HostHeader '{2}' -Ssl -SslFlags 1" -f $D.Site, $D.Pool, $D.HostName))
    $s.Add("netsh http add sslcert hostnameport=$($D.HostName):443 certhash=`$thumbprint appid='{4dc3e181-e14b-4a21-b022-59fc669b0914}' certstorename=MY     # `$thumbprint: the site's certificate")
    $s.Add('$appcmd = "$env:windir\System32\inetsrv\appcmd.exe"')
    $section = { param($name) "-section:system.webServer/$name" }
    $site = $D.Site
    $s.Add(("& `$appcmd set config '{0}' {1} /enabled:false /commit:apphost" -f $site, (& $section 'security/authentication/anonymousAuthentication')))
    $s.Add(("& `$appcmd set config '{0}' {1} /enabled:true /useAppPoolCredentials:true /commit:apphost" -f $site, (& $section 'security/authentication/windowsAuthentication')))
    $s.Add(("& `$appcmd set config '{0}' {1} /sslFlags:Ssl /commit:apphost" -f $site, (& $section 'security/access')))
    foreach ($rel in $D.UrlRules.Keys) {
        $removes = @(if (-not $rel) { "/-""[users='*',roles='',verbs='']""" }
                     else { $D.UrlRules[''] | ForEach-Object { "/-""[users='',roles='CONTOSO\$_',verbs='']""" } })
        $adds = @($D.UrlRules[$rel] | ForEach-Object { "/+""[accessType='Allow',roles='CONTOSO\$_']""" })
        $s.Add(("& `$appcmd set config '{0}' {1} {2} /commit:apphost" -f $(if ($rel) { "$site/$rel" } else { $site }), (& $section 'security/authorization'), (($removes + $adds) -join ' ')))
    }
    $s.Add(("& `$appcmd set config '{0}' {1} /-""customHeaders.[name='X-Powered-By']"" /+""customHeaders.[name='Strict-Transport-Security',value='max-age=31536000']"" /+""customHeaders.[name='X-Content-Type-Options',value='nosniff']"" /commit:apphost" -f $site, (& $section 'httpProtocol')))
    $s.Add(("& `$appcmd set config {0} /removeServerHeader:true /commit:apphost" -f (& $section 'security/requestFiltering')))
    $s.Add(("& `$appcmd set config {0} /errorMode:DetailedLocalOnly /commit:apphost" -f (& $section 'httpErrors')))
    $s.Add('')
    $s.Add('# --- 3. Verify, from a domain client signed in as alice')
    $s.Add(("Invoke-WebRequest https://{0}/ -UseDefaultCredentials | Select-Object StatusCode    # 200" -f $D.HostName))
    $s.Add(("klist get {0}                  # a ticket for the site's SPN" -f $D.Spns[0]))
    $s.Add(("setspn -Q {0}                  # exactly one account: CONTOSO\{1}" -f $D.Spns[0], $gmsa))
    $s.ToArray()
}

$script = New-ProvisioningScript $Design
$script
"`n$($script.Count) lines, generated from `$Design"
```

```text
# Contoso Reports, generated from the design in Lab 19. Review it before running it.

# --- 1. Directory: from a machine with the ActiveDirectory module, as an account that may manage these objects
Import-Module ActiveDirectory
New-ADGroup -Name 'DL_Reports_Finance_Read' -GroupScope DomainLocal -GroupCategory Security -Path 'OU=Groups,DC=contoso,DC=test'
Add-ADGroupMember -Identity 'DL_Reports_Finance_Read' -Members 'GG_Finance'
New-ADGroup -Name 'DL_Reports_Finance_Upload' -GroupScope DomainLocal -GroupCategory Security -Path 'OU=Groups,DC=contoso,DC=test'
Add-ADGroupMember -Identity 'DL_Reports_Finance_Upload' -Members 'GG_Finance_Managers'
New-ADGroup -Name 'DL_Reports_HR_Read' -GroupScope DomainLocal -GroupCategory Security -Path 'OU=Groups,DC=contoso,DC=test'
Add-ADGroupMember -Identity 'DL_Reports_HR_Read' -Members 'GG_HR'
New-ADServiceAccount -Name 'gmsa-reports' -DNSHostName 'gmsa-reports.contoso.test' -KerberosEncryptionType AES128, AES256 `
    -PrincipalsAllowedToRetrieveManagedPassword 'GG_Web_Servers' -ServicePrincipalNames 'HTTP/reports.contoso.test', 'HTTP/reports'
Set-ADServiceAccount -Identity 'gmsa-reports' -Add @{ 'msDS-AllowedToDelegateTo' = 'MSSQLSvc/sql01.contoso.test:1433' }
Set-ADAccountControl -Identity 'admin.erin' -AccountNotDelegated $true
setspn -X                                   # expect: no duplicate SPNs

# --- 2. WEB01, in an elevated PowerShell
Install-WindowsFeature Web-Server, Web-Windows-Auth, Web-Url-Auth, RSAT-AD-PowerShell -IncludeManagementTools
Install-ADServiceAccount -Identity 'gmsa-reports'
Test-ADServiceAccount -Identity 'gmsa-reports'                # True: WEB01 may use it
$site = 'D:\sites\reports'
icacls "$site" /inheritance:r /grant:r 'SYSTEM:(OI)(CI)F' 'BUILTIN\Administrators:(OI)(CI)F' 'CONTOSO\gmsa-reports$:(OI)(CI)RX' 'CONTOSO\DL_Reports_Read:(OI)(CI)RX' 'CONTOSO\DL_Reports_Modify:(OI)(CI)M'
icacls "$site\finance" /inheritance:r /grant:r 'SYSTEM:(OI)(CI)F' 'BUILTIN\Administrators:(OI)(CI)F' 'CONTOSO\gmsa-reports$:(OI)(CI)RX' 'CONTOSO\DL_Reports_Finance_Read:(OI)(CI)RX' 'CONTOSO\DL_Reports_Modify:(OI)(CI)M'
icacls "$site\finance\uploads" /grant 'CONTOSO\DL_Reports_Finance_Upload:(OI)(CI)M'
icacls "$site\hr" /inheritance:r /grant:r 'SYSTEM:(OI)(CI)F' 'BUILTIN\Administrators:(OI)(CI)F' 'CONTOSO\gmsa-reports$:(OI)(CI)RX' 'CONTOSO\DL_Reports_HR_Read:(OI)(CI)RX'
icacls "$site\admin" /inheritance:r /grant:r 'SYSTEM:(OI)(CI)F' 'BUILTIN\Administrators:(OI)(CI)F' 'CONTOSO\gmsa-reports$:(OI)(CI)RX' 'CONTOSO\DL_Reports_Modify:(OI)(CI)M'

Import-Module WebAdministration
New-WebAppPool -Name 'Reports'
Set-ItemProperty 'IIS:\AppPools\Reports' -Name managedRuntimeVersion -Value ''
Set-ItemProperty 'IIS:\AppPools\Reports' -Name processModel -Value @{ identityType = 3; userName = 'CONTOSO\gmsa-reports$'; password = '' }     # 3 = SpecificUser
New-Website -Name 'Reports' -Id 3 -PhysicalPath $site -ApplicationPool 'Reports' -Port 443 -HostHeader 'reports.contoso.test' -Ssl -SslFlags 1
netsh http add sslcert hostnameport=reports.contoso.test:443 certhash=$thumbprint appid='{4dc3e181-e14b-4a21-b022-59fc669b0914}' certstorename=MY     # $thumbprint: the site's certificate
$appcmd = "$env:windir\System32\inetsrv\appcmd.exe"
& $appcmd set config 'Reports' -section:system.webServer/security/authentication/anonymousAuthentication /enabled:false /commit:apphost
& $appcmd set config 'Reports' -section:system.webServer/security/authentication/windowsAuthentication /enabled:true /useAppPoolCredentials:true /commit:apphost
& $appcmd set config 'Reports' -section:system.webServer/security/access /sslFlags:Ssl /commit:apphost
& $appcmd set config 'Reports' -section:system.webServer/security/authorization /-"[users='*',roles='',verbs='']" /+"[accessType='Allow',roles='CONTOSO\DL_Reports_Read']" /commit:apphost
& $appcmd set config 'Reports/finance' -section:system.webServer/security/authorization /-"[users='',roles='CONTOSO\DL_Reports_Read',verbs='']" /+"[accessType='Allow',roles='CONTOSO\DL_Reports_Finance_Read']" /+"[accessType='Allow',roles='CONTOSO\DL_Reports_Modify']" /commit:apphost
& $appcmd set config 'Reports/hr' -section:system.webServer/security/authorization /-"[users='',roles='CONTOSO\DL_Reports_Read',verbs='']" /+"[accessType='Allow',roles='CONTOSO\DL_Reports_HR_Read']" /commit:apphost
& $appcmd set config 'Reports/admin' -section:system.webServer/security/authorization /-"[users='',roles='CONTOSO\DL_Reports_Read',verbs='']" /+"[accessType='Allow',roles='CONTOSO\DL_Reports_Modify']" /commit:apphost
& $appcmd set config 'Reports' -section:system.webServer/httpProtocol /-"customHeaders.[name='X-Powered-By']" /+"customHeaders.[name='Strict-Transport-Security',value='max-age=31536000']" /+"customHeaders.[name='X-Content-Type-Options',value='nosniff']" /commit:apphost
& $appcmd set config -section:system.webServer/security/requestFiltering /removeServerHeader:true /commit:apphost
& $appcmd set config -section:system.webServer/httpErrors /errorMode:DetailedLocalOnly /commit:apphost

# --- 3. Verify, from a domain client signed in as alice
Invoke-WebRequest https://reports.contoso.test/ -UseDefaultCredentials | Select-Object StatusCode    # 200
klist get HTTP/reports.contoso.test                  # a ticket for the site's SPN
setspn -Q HTTP/reports.contoso.test                  # exactly one account: CONTOSO\gmsa-reports$

49 lines, generated from $Design
```

Change `$Design` — a new folder, a new group, a different SPN — and the folders of section 3, the configuration of section 4, the matrix, the audits and this script all follow. That is the habit worth keeping from this lab, whatever tools you use for it: describe the deployment once, as data, and generate both the deployment and its checks from that description.

```powershell
Remove-LabFolder $Root
"lab folder removed: $(-not (Test-Path -LiteralPath $Root))"
```

```text
lab folder removed: True
```

## 9. Experiment: Try It Yourself

You can experiment with:
- Adding a `/finance/payroll/` folder that only Finance managers may read: a new DL group in `$Design`, a protected folder, a URL rule. Re-run everything and check the matrix
- Changing the requirements so that the Reports administrators may read `/hr/`, and finding the smallest change to `$Design` that satisfies them
- Removing the gMSA from the protected `/hr/` folder only, and predicting the matrix before running it
- Writing an eighth drift, `errorMode="Detailed"` set while debugging, and checking which audit catches it
- Extending `Invoke-Request` with Lab 12's request filtering, and checking that `/web.config` is refused to everyone

Try modifying the code above and observe how the results change.

## 10. Conclusion

In this lab, you turned a brief into an Active Directory design with AGDLP groups and a gMSA, built the site's folders with protected ACLs on this machine, wrote its IIS configuration, and checked every persona against every gate. You then wrote audits for the ACLs, the directory, Kerberos and IIS, broke the deployment seven ways, and generated the provisioning script from the same design.

Key takeaways:
- A request passes several independent gates — configuration, authentication, URL authorization, NTFS, and delegation behind them — each configured in a different place.
- Check outcomes against requirements, and check the design separately: most mistakes change no outcome on the day they are made.
- Defence in depth hides drift; two drifts together can expose what neither does alone. Audit on a schedule.
- Administrators can always reach the data; separate admin accounts and auditing are the control, not ACLs.
- Describe the deployment once, as data, and generate the build and the checks from it.

The series in one table — where each gate of this deployment came from:

| Gate or practice | Configured in | Labs |
|---|---|---|
| SIDs, tokens, the access check | — | 04, 05, 06 |
| NTFS ACLs and inheritance | the file system | 06, 07 |
| HTTP.sys, sites, pools, configuration | IIS | 08, 09, 10, 11 |
| Authentication, URL authorization, request filtering | IIS `<location>` tags | 12 |
| HTTPS | certificate, binding, `sslcert` | 13 |
| Groups and nesting, AGDLP | the directory | 14, 15 |
| Permissions on directory objects | the directory | 16 |
| SPNs, Kerberos, delegation, gMSAs | the directory, IIS | 17 |
| Logs, troubleshooting, hardening | IIS, HTTP.sys, event logs | 18 |

Thank you for following the series. The best next step is a real lab domain: two virtual machines — a domain controller and a member server with IIS — are enough to run every design in these labs for real.
