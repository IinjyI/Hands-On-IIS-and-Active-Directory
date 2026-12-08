# Lab 14: Active Directory and LDAP

Every Windows-authenticated request in Lab 12 ended with a user name and a list of groups. In a company, those come from **Active Directory**: a replicated database of users, groups and computers, served by domain controllers, and queried with **LDAP**. IIS administrators meet it constantly — to find out which groups a user is in, which account a service runs as, why a login fails, or who can reach a site.

This machine is not in a domain, so this lab builds one in memory: the module's `New-ContosoDirectory` creates the directory of a small company, `contoso.test`, and `Search-LabDirectory` searches it. The attributes are stored the way Active Directory stores them — binary SIDs and GUIDs, FILETIMEs, signed flag words — and the searches take real LDAP filters, AD's matching rules included. Only the server is simulated. Blocks that would talk to a real domain check for one first.

We will cover the following topics:

- Domains, the directory tree, and distinguished names
- Searching: base, scope, filter, attributes
- LDAP filter syntax
- Attributes in their raw form: SIDs, GUIDs, FILETIMEs, flags
- The bitwise matching rules, implemented by hand
- Practical queries an administrator runs every week

## 1. The Directory Tree

![](Misc/lab14_ad.svg)

An Active Directory domain (`contoso.test`) is a tree of **objects**. Containers — the domain itself, **organizational units** (OUs) and a few built-in containers like `CN=Users` — hold users, groups, computers and other OUs. Each object is a bag of **attributes**, constrained by the schema.

Every object is addressed by its **distinguished name** (DN): its own name followed by the names of every container above it, up to the domain, which is written as one `DC=` component per DNS label. `CN=alice,OU=Staff,DC=contoso,DC=test` is alice, in the Staff OU, in `contoso.test`.

First, is this machine in a domain?

```powershell
Import-Module .\WinLab.psm1 -Force
$computer = Get-CimInstance Win32_ComputerSystem
"part of a domain: $($computer.PartOfDomain)  | domain or workgroup: $($computer.Domain)"
```

```text
part of a domain: False  | domain or workgroup: WORKGROUP
```

A workgroup. Hence the simulated directory.

DNs have one trap: a comma inside a name must be escaped with a backslash, or it would start a new component. And a backslash inside a name is escaped too, as `\\`, so "the comma after a backslash" is not always an escaped comma. A parser has to read the DN character by character:

```powershell
function Split-Dn([string]$Dn) {
    # Split a DN into (attribute, value) pairs, honouring backslash escapes
    $parts = New-Object System.Collections.Generic.List[string]
    $current = New-Object Text.StringBuilder
    for ($i = 0; $i -lt $Dn.Length; $i++) {
        $ch = $Dn[$i]
        if ($ch -eq '\' -and $i + 1 -lt $Dn.Length) { [void]$current.Append($Dn, $i, 2); $i++; continue }   # keep the escape pair
        if ($ch -eq ',') { $parts.Add($current.ToString()); [void]$current.Clear() }
        else { [void]$current.Append($ch) }
    }
    $parts.Add($current.ToString())
    foreach ($p in $parts) {
        $attribute, $value = $p.Split([char[]]'=', 2)
        , @($attribute.Trim(), $value.Trim())
    }
}

foreach ($dn in 'CN=alice,OU=Staff,DC=contoso,DC=test', 'CN=Smith\, John,OU=Sales\, EMEA,DC=contoso,DC=test', 'CN=C:\\,OU=Paths,DC=contoso,DC=test') {
    $ours = @(Split-Dn $dn | ForEach-Object { "$($_[0])=$($_[1])" })
    $shortcut = @(Split-LabDn $dn)
    ($ours | ForEach-Object { "[$_]" }) -join ' '
    "    same as the module's one-line Split-LabDn: $(($ours -join '|') -eq ($shortcut -join '|'))"
}

function Get-ParentDn([string]$Dn) { (@(Split-Dn $Dn) | Select-Object -Skip 1 | ForEach-Object { "$($_[0])=$($_[1])" }) -join ',' }
function Get-DomainOf([string]$Dn) { (@(Split-Dn $Dn) | Where-Object { $_[0] -eq 'DC' } | ForEach-Object { $_[1] }) -join '.' }

"`nparent of alice : $(Get-ParentDn 'CN=alice,OU=Staff,DC=contoso,DC=test')"
"domain of alice : $(Get-DomainOf 'CN=alice,OU=Staff,DC=contoso,DC=test')"
```

```text
[CN=alice] [OU=Staff] [DC=contoso] [DC=test]
    same as the module's one-line Split-LabDn: True
[CN=Smith\, John] [OU=Sales\, EMEA] [DC=contoso] [DC=test]
    same as the module's one-line Split-LabDn: True
[CN=C:\\] [OU=Paths] [DC=contoso] [DC=test]
    same as the module's one-line Split-LabDn: False

parent of alice : OU=Staff,DC=contoso,DC=test
domain of alice : contoso.test
```

The third DN names an object `C:\`. The module's `Split-LabDn` takes a shortcut — split at every comma not preceded by a backslash — and that shortcut reads `\\,` as an escaped comma, so it never splits there. It is good enough for `contoso.test`, whose names contain no backslashes; a general tool needs the character-by-character version.

## 2. Searching

An LDAP search has four parts: a **base** DN to start from, a **scope** (`Base`: just that object; `OneLevel`: its direct children; `Subtree`: everything below it), a **filter**, and the list of **attributes** to return. Asking only for the attributes you need matters on a real domain: a user object can have dozens.

```powershell
$Contoso = New-ContosoDirectory

function Get-Kind($Entry) { @($Entry.objectClass)[-1] }    # objectClass lists the chain: top, person, ..., the most specific last

$everything = @(Search-LabDirectory $Contoso -Property objectClass)
"$($everything.Count) objects in ${ContosoDN}: " + (($everything | Group-Object { Get-Kind $_ } | ForEach-Object { "$($_.Name) $($_.Count)" }) -join ', ')

foreach ($scope in 'Base', 'OneLevel', 'Subtree') {
    $names = @(Search-LabDirectory $Contoso -Scope $scope | ForEach-Object { @(Split-Dn $_.DistinguishedName)[0] -join '=' } | Sort-Object)
    '{0,-9} {1,2} object(s): {2}{3}' -f $scope, $names.Count, (($names | Select-Object -First 6) -join ', '), $(if ($names.Count -gt 6) { ', ...' } else { '' })
}
```

```text
42 objects in DC=contoso,DC=test: domainDNS 1, organizationalUnit 8, container 1, user 12, computer 4, group 16
Base       1 object(s): DC=contoso
OneLevel   9 object(s): CN=Users, OU=Admins, OU=Contractors, OU=Domain Controllers, OU=Groups, OU=IT, ...
Subtree   42 object(s): CN=admin.erin, CN=alice, CN=bob, CN=carol, CN=dave, CN=DC01, ...
```

`user` covers people *and* service accounts; computers are `computer` objects, which in AD's schema are a subclass of `user` — they have passwords and log on too. That is why `objectClass` holds a list (`top`, `person`, `organizationalPerson`, `user`, `computer`) and a filter on `(objectClass=user)` also finds computers.

`OneLevel` from the domain root gives the top-level OUs and containers; `Subtree` gives everything, the base included.

Here is one user, with every attribute the directory holds for her. Binary values are printed as hex:

```powershell
$alice = Search-LabDirectory $Contoso -Filter '(sAMAccountName=alice)' -Property '*'
foreach ($p in $alice.PSObject.Properties) {
    $v = $p.Value
    $text = if ($v -is [byte[]]) { ConvertTo-LabHex $v } elseif ($v -is [array]) { ($v | ForEach-Object { "$_" }) -join '; ' } else { "$v" }
    '{0,-20} {1}' -f $p.Name, $text
}
```

```text
DistinguishedName    CN=alice,OU=Staff,DC=contoso,DC=test
objectClass          top; person; organizationalPerson; user
cn                   alice
name                 alice
objectCategory       CN=Person,CN=Schema,CN=Configuration,DC=contoso,DC=test
objectGUID           7f 9f ec e1 b4 cb 3b 58 a2 d9 41 f6 d9 b1 d9 f5
accountExpires       9223372036854775807
userAccountControl   512
sAMAccountName       alice
displayName          Alice Smith
pwdLastSet           134379648000000000
lastLogonTimestamp   134404704000000000
userPrincipalName    alice@contoso.test
primaryGroupID       513
department           Finance
objectSid            01 05 00 00 00 00 00 05 15 00 00 00 dc f4 dc 3b 83 3d 2b 46 82 8b a6 28 b1 04 00 00
memberOf             CN=GG_Staff,OU=Groups,DC=contoso,DC=test; CN=GG_Finance,OU=Groups,DC=contoso,DC=test
```

## 3. LDAP Filters

Filters are written in prefix notation, every term in parentheses:

| Filter | Meaning |
|---|---|
| `(sAMAccountName=alice)` | equality |
| `(sAMAccountName=svc-*)` | substring (wildcard) |
| `(servicePrincipalName=*)` | presence: the attribute has any value |
| `(pwdLastSet<=133000000000000000)` | ordering (here: a FILETIME) |
| `(&(a)(b))`, `(\|(a)(b))`, `(!(a))` | and, or, not |

Some real queries against the directory:

```powershell
$queries = [ordered]@{
    'people (users that are not computers)'            = '(&(objectClass=user)(!(objectClass=computer)))'
    'service accounts by naming convention'            = '(sAMAccountName=svc-*)'
    'anything with a service principal name'           = '(servicePrincipalName=*)'
    'Finance department, or anyone titled manager'     = '(|(department=Finance)(title=*Manager*))'
    'direct members of GG_Finance'                     = "(memberOf=CN=GG_Finance,OU=Groups,$ContosoDN)"
    'global security groups (groupType = -2147483646)' = '(groupType=-2147483646)'
}
foreach ($label in $queries.Keys) {
    $f = $queries[$label]
    $names = @(Search-LabDirectory $Contoso -Filter $f | ForEach-Object { $_.sAMAccountName } | Sort-Object)
    '{0,-48} {1}' -f $label, $(if ($f.Length -gt 60) { $f.Substring(0, 60) } else { $f })
    '{0,-48} -> {1}' -f '', ($names -join ', ')
    ''
}
```

```text
people (users that are not computers)            (&(objectClass=user)(!(objectClass=computer)))
                                                 -> admin.erin, alice, bob, carol, dave, erin, frank, grace, svc-intranet, svc-legacy, svc-reports, svc-sql

service accounts by naming convention            (sAMAccountName=svc-*)
                                                 -> svc-intranet, svc-legacy, svc-reports, svc-sql

anything with a service principal name           (servicePrincipalName=*)
                                                 -> DC01$, FS01$, SQL01$, svc-intranet, svc-legacy, svc-reports, svc-sql, WEB01$

Finance department, or anyone titled manager     (|(department=Finance)(title=*Manager*))
                                                 -> alice, dave, grace

direct members of GG_Finance                     (memberOf=CN=GG_Finance,OU=Groups,DC=contoso,DC=test)
                                                 -> alice, GG_Finance_Managers

global security groups (groupType = -2147483646) (groupType=-2147483646)
                                                 -> Domain Admins, Domain Computers, Domain Users, GG_Contractors, GG_Finance, GG_Finance_Managers, GG_HR, GG_IT, GG_Reports_Admins, GG_Staff, GG_Web_Servers
```

Two results deserve a second look.

- `memberOf=...GG_Finance` returns alice and the group `GG_Finance_Managers` — but not dave, who is a member *through* that nested group. `memberOf` lists direct memberships only. Lab 15 computes the transitive ones.
- Group types are flag words stored as *signed* 32-bit integers: the "security enabled" flag is the top bit, so a global security group is `0x80000002`, which LDAP stores as `-2147483646`.

## 4. Raw Attributes: SIDs, GUIDs, Times, Flags

Tools like the Active Directory module for PowerShell decode many attributes for you. Underneath, they are bytes and big integers, and it is worth decoding them by hand once — scripts, log files and other tools hand them over raw. Each decoding below is checked against the one Windows or .NET provides.

**`objectSid`** is the binary SID format from Lab 04:

```powershell
$rawSid = $alice.objectSid
"raw bytes                  : $(ConvertTo-LabHex $rawSid)"
"ConvertFrom-LabSidBytes    : $(ConvertFrom-LabSidBytes $rawSid)    (Lab 04)"
"Windows (SecurityIdentifier): $(([Security.Principal.SecurityIdentifier]::new([byte[]]$rawSid, 0)).Value)"
```

```text
raw bytes                  : 01 05 00 00 00 00 00 05 15 00 00 00 dc f4 dc 3b 83 3d 2b 46 82 8b a6 28 b1 04 00 00
ConvertFrom-LabSidBytes    : S-1-5-21-1004336348-1177238915-682003330-1201    (Lab 04)
Windows (SecurityIdentifier): S-1-5-21-1004336348-1177238915-682003330-1201
```

**`objectGUID`** is 16 bytes, and the identity of the object for its whole life — a DN changes when an object is renamed or moved, the GUID never does. Its byte order is the mixed-endian layout of Microsoft's `GUID` structure: the first three fields are little-endian, the last two are bytes in order. Reading the bytes straight through, as a tool following the RFC 4122 layout would, gives a different GUID:

```powershell
$rawGuid = $alice.objectGUID
$hex = ($rawGuid | ForEach-Object { '{0:x2}' -f $_ }) -join ''
"raw bytes               : $(ConvertTo-LabHex $rawGuid)"
"read straight through   : $($hex.Substring(0, 8))-$($hex.Substring(8, 4))-$($hex.Substring(12, 4))-$($hex.Substring(16, 4))-$($hex.Substring(20))    (wrong)"
$f1 = [BitConverter]::ToUInt32($rawGuid, 0); $f2 = [BitConverter]::ToUInt16($rawGuid, 4); $f3 = [BitConverter]::ToUInt16($rawGuid, 6)
"by hand, mixed-endian   : {0:x8}-{1:x4}-{2:x4}-{3}-{4}    (right)" -f $f1, $f2, $f3, $hex.Substring(16, 4), $hex.Substring(20)
".NET [Guid]             : $([Guid]::new([byte[]]$rawGuid))"
$guidFilter = '(objectGUID=' + (($rawGuid | ForEach-Object { '\{0:x2}' -f $_ }) -join '') + ')'
"as an LDAP filter       : $guidFilter"
"searching by it finds   : $((Search-LabDirectory $Contoso -Filter $guidFilter).sAMAccountName)"
```

```text
raw bytes               : 7f 9f ec e1 b4 cb 3b 58 a2 d9 41 f6 d9 b1 d9 f5
read straight through   : 7f9fece1-b4cb-3b58-a2d9-41f6d9b1d9f5    (wrong)
by hand, mixed-endian   : e1ec9f7f-cbb4-583b-a2d9-41f6d9b1d9f5    (right)
.NET [Guid]             : e1ec9f7f-cbb4-583b-a2d9-41f6d9b1d9f5
as an LDAP filter       : (objectGUID=\7f\9f\ec\e1\b4\cb\3b\58\a2\d9\41\f6\d9\b1\d9\f5)
searching by it finds   : alice
```

The filter is how you search by GUID: binary values in filters are written byte by byte as `\xx`. .NET's `Guid` uses Microsoft's layout, so `[Guid]::new($bytes)` and `$guid.ToByteArray()` convert correctly in both directions.

**Times** like `pwdLastSet`, `lastLogonTimestamp` and `accountExpires` are Windows FILETIMEs: 100-nanosecond intervals since 1 January 1601, UTC. A .NET tick is also 100 nanoseconds, so the conversion is one addition. `accountExpires` adds two special values, `0` and `0x7FFFFFFFFFFFFFFF`, both meaning *never*.

```powershell
$Epoch1601 = [datetime]::new(1601, 1, 1, 0, 0, 0, [DateTimeKind]::Utc)
function ConvertFrom-FileTime([int64]$Value) {
    if ($Value -eq 0 -or $Value -eq [int64]::MaxValue) { return $null }    # never
    $Epoch1601.AddTicks($Value)
}

foreach ($attribute in 'pwdLastSet', 'lastLogonTimestamp', 'accountExpires') {
    $raw = [int64]$alice.$attribute
    $ours = ConvertFrom-FileTime $raw
    $windows = if ($raw -eq [int64]::MaxValue) { 'never' } else { [DateTime]::FromFileTimeUtc($raw).ToString('yyyy-MM-dd HH:mm') }
    '{0,-20} raw {1,20}  ->  {2,-17} (FromFileTimeUtc: {3})' -f $attribute, $raw, $(if ($ours) { $ours.ToString('yyyy-MM-dd HH:mm') } else { 'never' }), $windows
}
```

```text
pwdLastSet           raw   134379648000000000  ->  2026-11-01 00:00  (FromFileTimeUtc: 2026-11-01 00:00)
lastLogonTimestamp   raw   134404704000000000  ->  2026-11-30 00:00  (FromFileTimeUtc: 2026-11-30 00:00)
accountExpires       raw  9223372036854775807  ->  never             (FromFileTimeUtc: never)
```

`FromFileTimeUtc` has no notion of "never": `0x7FFFFFFFFFFFFFFF` is beyond its range, so it throws, and the block above only calls it for real dates. The special values are AD's convention, which every script has to handle itself.

Note that `lastLogonTimestamp` is replicated between domain controllers only when it changes by more than about two weeks (the `msDS-LogonTimeSyncInterval`, 14 days by default, less a random few days). It answers "has this account been used this quarter?", not "when did this user last log on?". The exact time is in `lastLogon`, which is *not* replicated: each domain controller has its own.

**`userAccountControl`** is a flag word. The flags are in the module's `$UacFlags`:

```powershell
function ConvertTo-FlagNames([int64]$Value, $Table) {
    $Value = $Value -band 0xFFFFFFFFL
    @($Table.Keys | Where-Object { ($Value -band $Table[$_]) -ne 0 })
}

foreach ($e in Search-LabDirectory $Contoso -Filter '(objectClass=user)' -Property sAMAccountName, userAccountControl | Sort-Object sAMAccountName) {
    '{0,-14} {1,10}  {2}' -f $e.sAMAccountName, $e.userAccountControl, ((ConvertTo-FlagNames $e.userAccountControl $UacFlags) -join ', ')
}
```

```text
admin.erin            512  NORMAL_ACCOUNT
alice                 512  NORMAL_ACCOUNT
bob                   512  NORMAL_ACCOUNT
carol                 512  NORMAL_ACCOUNT
dave                66048  NORMAL_ACCOUNT, DONT_EXPIRE_PASSWORD
DC01$              532480  SERVER_TRUST_ACCOUNT, TRUSTED_FOR_DELEGATION
erin                  512  NORMAL_ACCOUNT
frank                 514  ACCOUNTDISABLE, NORMAL_ACCOUNT
FS01$                4096  WORKSTATION_TRUST_ACCOUNT
grace                 512  NORMAL_ACCOUNT
SQL01$               4096  WORKSTATION_TRUST_ACCOUNT
svc-intranet        66048  NORMAL_ACCOUNT, DONT_EXPIRE_PASSWORD
svc-legacy        4784640  NORMAL_ACCOUNT, DONT_EXPIRE_PASSWORD, TRUSTED_FOR_DELEGATION, DONT_REQ_PREAUTH
svc-reports      16843264  NORMAL_ACCOUNT, DONT_EXPIRE_PASSWORD, TRUSTED_TO_AUTH_FOR_DELEGATION
svc-sql             66048  NORMAL_ACCOUNT, DONT_EXPIRE_PASSWORD
WEB01$               4096  WORKSTATION_TRUST_ACCOUNT
```

## 5. The Bitwise Matching Rules

On a real domain controller, "all disabled accounts" is a single filter using an **extensible matching rule**: `(userAccountControl:1.2.840.113556.1.4.803:=2)` — *bitwise AND*: match when `userAccountControl & 2` is non-zero. Active Directory supports three such rules:

| OID | Name | Meaning |
|---|---|---|
| `1.2.840.113556.1.4.803` | `LDAP_MATCHING_RULE_BIT_AND` | all the given bits are set |
| `1.2.840.113556.1.4.804` | `LDAP_MATCHING_RULE_BIT_OR` | any of the given bits is set |
| `1.2.840.113556.1.4.1941` | `LDAP_MATCHING_RULE_IN_CHAIN` | transitive: follow `member`/`memberOf` links all the way (Lab 15) |

The simulated directory implements them, as a domain controller does. Here they are once more by hand, on top of a plain search — which is exactly what the rules mean — and checked against the directory's answer to the real filter:

```powershell
$BitAnd = '1.2.840.113556.1.4.803'
$BitOr = '1.2.840.113556.1.4.804'

function Find-ByBits([string]$Attribute, [string]$Rule, [int64]$Value, [string]$BaseFilter = '(objectClass=user)') {
    $found = foreach ($e in Search-LabDirectory $Contoso -Filter $BaseFilter -Property sAMAccountName, $Attribute) {
        if ($null -eq $e.$Attribute) { continue }
        $v = [int64]$e.$Attribute -band 0xFFFFFFFFL
        if (($Rule -eq $BitAnd -and ($v -band $Value) -eq $Value) -or ($Rule -eq $BitOr -and ($v -band $Value) -ne 0)) { $e.sAMAccountName }
    }
    @($found | Sort-Object)
}

$cases = @(@('disabled', 'userAccountControl', $BitAnd, 0x2, '(objectClass=user)'),
           @('password never expires', 'userAccountControl', $BitAnd, 0x10000, '(objectClass=user)'),
           @('any kind of delegation', 'userAccountControl', $BitOr, (0x80000 -bor 0x1000000), '(objectClass=user)'),
           @('domain local groups', 'groupType', $BitAnd, 0x4, '(objectClass=group)'))
foreach ($c in $cases) {
    $byHand = Find-ByBits $c[1] $c[2] $c[3] $c[4]
    $filter = "(&$($c[4])($($c[1]):$($c[2]):=$($c[3])))"
    $byServer = @(Search-LabDirectory $Contoso -Filter $filter | ForEach-Object { $_.sAMAccountName } | Sort-Object)
    '{0,-24} (:{1}:={2})' -f $c[0], $c[2].Split('.')[-1], $c[3]
    "    $($byHand -join ', ')"
    "    same as the directory's answer to $filter : $(($byHand -join ',') -eq ($byServer -join ','))"
}
```

```text
disabled                 (:803:=2)
    frank
    same as the directory's answer to (&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=2)) : True
password never expires   (:803:=65536)
    dave, svc-intranet, svc-legacy, svc-reports, svc-sql
    same as the directory's answer to (&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=65536)) : True
any kind of delegation   (:804:=17301504)
    DC01$, svc-legacy, svc-reports
    same as the directory's answer to (&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.804:=17301504)) : True
domain local groups      (:803:=4)
    DL_Finance_Share_Modify, DL_Intranet_Read, DL_Reports_Modify, DL_Reports_Read
    same as the directory's answer to (&(objectClass=group)(groupType:1.2.840.113556.1.4.803:=4)) : True
```

## 6. Practical Queries

Here are the queries an administrator responsible for web servers ends up running regularly, all against `contoso.test`, collected into one table: each row an account, each column a finding. "Today" in the directory is fixed (`$ContosoToday`), so the results do not change from one run to the next.

```powershell
$people = @(Search-LabDirectory $Contoso -Filter '(&(objectClass=user)(!(objectClass=computer)))' -Property sAMAccountName,
            userAccountControl, pwdLastSet, lastLogonTimestamp, accountExpires, servicePrincipalName, adminCount, description)

function Get-DaysAgo($Value) {
    if ($null -eq $Value) { return $null }
    $when = ConvertFrom-FileTime ([int64]$Value)
    if ($null -eq $when) { return $null }
    ($ContosoToday - $when).Days
}

$checks = [ordered]@{
    'disabled'                 = { param($e) ($e.userAccountControl -band 0x2) -ne 0 }
    'password never expires'   = { param($e) ($e.userAccountControl -band 0x10000) -ne 0 }
    'password > 1 year old'    = { param($e) (Get-DaysAgo $e.pwdLastSet) -gt 365 }
    'no logon in 90 days'      = { param($e) (Get-DaysAgo $e.lastLogonTimestamp) -gt 90 }
    'account expired'          = { param($e) $days = Get-DaysAgo $e.accountExpires; $null -ne $days -and $days -gt 0 }
    'has an SPN (Lab 17)'      = { param($e) @($e.servicePrincipalName).Count -gt 0 }
    'no Kerberos pre-auth'     = { param($e) ($e.userAccountControl -band 0x400000) -ne 0 }
    'unconstrained delegation' = { param($e) ($e.userAccountControl -band 0x80000) -ne 0 }
    'privileged (adminCount)'  = { param($e) $e.adminCount -eq 1 }
    'secret in description'    = { param($e) "$($e.description)" -match 'pwd|password' }
}
$sorted = @($people | Sort-Object sAMAccountName)
$cells = @(foreach ($e in $sorted) { , @(foreach ($check in $checks.Values) { if (& $check $e) { '1' } else { '0' } }) })
$counts = @(foreach ($row in $cells) { @($row | Where-Object { $_ -eq '1' }).Count })
"$(@($counts | Where-Object { $_ -gt 0 }).Count) of $($sorted.Count) accounts have at least one finding"
for ($i = 0; $i -lt $sorted.Count; $i++) { if ($counts[$i]) { '    {0,-14} {1} finding(s)' -f $sorted[$i].sAMAccountName, $counts[$i] } }

Save-LabGrid -Path Misc/lab14_findings.png -Row ($sorted | ForEach-Object { $_.sAMAccountName }) -Column @($checks.Keys) -Cells $cells `
             -Title ('Account findings in contoso.test (as of {0:yyyy-MM-dd})' -f $ContosoToday) -CellWidth 58 `
             -Colors @{ '0' = '#eeeeee'; '1' = '#C44E52' } -Legend ([ordered]@{ 'finding' = '#C44E52'; 'none' = '#eeeeee' })
```

```text
8 of 12 accounts have at least one finding
    admin.erin     1 finding(s)
    dave           2 finding(s)
    frank          3 finding(s)
    grace          2 finding(s)
    svc-intranet   3 finding(s)
    svc-legacy     6 finding(s)
    svc-reports    3 finding(s)
    svc-sql        3 finding(s)
saved Misc/lab14_findings.png
```

![](Misc/lab14_findings.png)

Eight of the twelve accounts have something. Service accounts collect findings: old passwords that never expire (because changing them means touching every server that uses them — the problem gMSAs solve, Lab 17), SPNs, and in `svc-legacy`'s case six findings, including a password in a description field every user can read. `frank` left in 2025 and is merely disabled; `grace`'s contract has expired. None of this is exotic — it is what a first audit of most domains finds.

## 7. On a Real Domain

On a domain-joined machine, the same queries run against a real domain controller. With the RSAT Active Directory module, `Get-ADUser -LDAPFilter` accepts the exact filters used above, bitwise rules included; without it, .NET's `[adsisearcher]` works on any domain-joined Windows machine:

```powershell
if (-not $computer.PartOfDomain) {
    'not domain-joined: skipping. On a domain member, for example:'
    "    Get-ADUser -LDAPFilter '(userAccountControl:1.2.840.113556.1.4.803:=2)' | Select-Object SamAccountName"
    "    Get-ADUser -LDAPFilter '(servicePrincipalName=*)' -Properties servicePrincipalName"
    "    ([adsisearcher]'(&(objectCategory=person)(objectClass=user)(sAMAccountName=alice))').FindOne().Properties"
} else {
    $disabled = ([adsisearcher]'(userAccountControl:1.2.840.113556.1.4.803:=2)').FindAll()
    "disabled accounts in $($computer.Domain): $($disabled.Count)"
}
```

```text
not domain-joined: skipping. On a domain member, for example:
    Get-ADUser -LDAPFilter '(userAccountControl:1.2.840.113556.1.4.803:=2)' | Select-Object SamAccountName
    Get-ADUser -LDAPFilter '(servicePrincipalName=*)' -Properties servicePrincipalName
    ([adsisearcher]'(&(objectCategory=person)(objectClass=user)(sAMAccountName=alice))').FindOne().Properties
```

On a real domain, prefer `(objectCategory=person)` to `(objectClass=user)` when you mean people: `objectCategory` is indexed, and it excludes computers, which are also of class `user`. The simulated directory understands that filter too.

## 8. Experiment: Try It Yourself

You can experiment with:
- Searching for everyone whose password is older than 180 days with an *LDAP* filter, by computing the FILETIME bound yourself (`$ContosoToday.AddDays(-180).ToFileTimeUtc()`) and using `(pwdLastSet<=...)`
- Writing the GUID-based search for another account, from its `objectGUID`
- Running `(groupType:1.2.840.113556.1.4.803:=2147483648)` (security groups) through `Find-ByBits` and the directory. What happens with the sign?
- Adding a user with `New-LabDirectoryEntry $Contoso 'CN=zoe,OU=Staff,DC=contoso,DC=test' user @{ sAMAccountName = 'zoe'; userAccountControl = 0x10202 }` and re-running the findings table
- Parsing `CN=a\=b,OU=x` with `Split-Dn`. Is the escaped `=` handled?

Try modifying the code above and observe how the results change.

## 9. Conclusion

In this lab, you met the directory tree and distinguished names, searched a simulated `contoso.test` with bases, scopes, filters and attribute lists, decoded SIDs, GUIDs, FILETIMEs and flag words by hand, implemented the bitwise matching rules, and ran the weekly-audit queries.

Key takeaways:
- Every object has a DN (its path, which can change) and an `objectGUID` (its identity, which cannot); security principals also have an `objectSid`.
- Searches are base + scope + filter + attributes; ask only for what you need.
- `memberOf` is direct membership only; nesting needs more (Lab 15).
- SIDs and GUIDs are mixed-endian binary; times are FILETIMEs; `accountExpires` uses 0 and `0x7FFF…` for never; `groupType` is signed.
- Bitwise matching rules (`:803:`, `:804:`) select flag bits; `:1941:` follows membership chains.
- Service accounts accumulate risk: old non-expiring passwords, SPNs, delegation.

In the next lab, we follow group membership all the way through: nesting, scopes, the AGDLP pattern, and what group membership costs in tokens and HTTP headers.
