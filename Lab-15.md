# Lab 15: Groups, Nesting and AGDLP

Nobody grants permissions to people one by one for long. A company with a few hundred employees and a few dozen applications quickly has thousands of (person, resource) pairs, and the only manageable way to keep them right is to grant access to **groups**, and to manage who is in which group. Active Directory groups come in several kinds, can be nested inside each other, and end up — all of them, transitively — as SIDs in every token a user gets.

This lab follows group membership from the directory to the token and on to an ACL. It uses the simulated `contoso.test` directory from Lab 14, real NTFS ACLs checked with Lab 06's access check, and a real HTTP.sys listener for the last part: what happens when a user is in too many groups.

We will cover the following topics:

- Group types and scopes, and what may contain what
- Direct and nested membership, cycles, and the primary group
- From group memberships to a token
- AGDLP: the standard way to connect people to permissions
- Token size: when group membership breaks HTTP authentication

## 1. Group Types and Scopes

An Active Directory group has a **type** and a **scope**, both stored as flags in its `groupType` attribute:

- **Type.** *Security* groups have a SID and can appear in ACLs and tokens. *Distribution* groups are only mailing lists and never appear in a token.
- **Scope.** Where the group's members can come from and where it can be used:

| Scope | Members can be | Can be granted access to | Typical use |
|---|---|---|---|
| **Global** | accounts and global groups of its own domain | resources anywhere in the forest and trusting domains | people grouped by role: `GG_Finance` |
| **Domain local** | accounts, global and universal groups from any trusted domain; domain local groups of its own domain | resources in its own domain only | access to one resource: `DL_Reports_Read` |
| **Universal** | accounts, global and universal groups from any domain in the forest | resources anywhere in the forest | role groups that span domains |

`contoso.test` follows the common naming convention: `GG_` for global, `DL_` for domain local, `UG_` for universal.

```powershell
Import-Module .\WinLab.psm1 -Force
$Contoso = New-ContosoDirectory
$Names = Get-ContosoNames $Contoso                                  # SID -> 'CONTOSO\name'
$dn = @{}                                                            # 'alice' -> her DN
foreach ($e in Search-LabDirectory $Contoso -Filter '(sAMAccountName=*)') { $dn[$e.sAMAccountName] = $e.DistinguishedName }

function Get-GroupScope([int64]$GroupType) {
    $t = $GroupType -band 0xFFFFFFFFL
    $scope = if ($t -band 0x2) { 'GLOBAL' } elseif ($t -band 0x4) { 'DOMAIN_LOCAL' } elseif ($t -band 0x8) { 'UNIVERSAL' } else { '?' }
    $scope                                                       # two outputs: scope, then type
    if ($t -band 0x80000000L) { 'security' } else { 'distribution' }
}

$groups = @(Search-LabDirectory $Contoso -Filter '(objectClass=group)' -Property sAMAccountName, groupType, member)
'{0,-24} {1,12}  {2,-13} {3,-9} {4}' -f 'group', 'groupType', 'scope', 'type', 'direct members'
foreach ($g in $groups | Sort-Object { (Get-GroupScope $_.groupType)[0] }, sAMAccountName) {
    $scope, $kind = Get-GroupScope $g.groupType
    $members = @($g.member | Get-LabDnName)
    '{0,-24} {1,12}  {2,-13} {3,-9} {4}' -f $g.sAMAccountName, $g.groupType, $scope, $kind, $(if ($members.Count) { $members -join ', ' } else { '-' })
}
```

```text
group                       groupType  scope         type      direct members
DL_Finance_Share_Modify   -2147483644  DOMAIN_LOCAL  security  UG_All_Finance
DL_Intranet_Read          -2147483644  DOMAIN_LOCAL  security  GG_Staff, GG_Contractors
DL_Reports_Modify         -2147483644  DOMAIN_LOCAL  security  GG_Reports_Admins
DL_Reports_Read           -2147483644  DOMAIN_LOCAL  security  GG_Finance, GG_HR, DL_Reports_Modify
Domain Admins             -2147483646  GLOBAL        security  admin.erin
Domain Computers          -2147483646  GLOBAL        security  -
Domain Users              -2147483646  GLOBAL        security  -
GG_Contractors            -2147483646  GLOBAL        security  grace
GG_Finance                -2147483646  GLOBAL        security  alice, GG_Finance_Managers
GG_Finance_Managers       -2147483646  GLOBAL        security  dave
GG_HR                     -2147483646  GLOBAL        security  carol
GG_IT                     -2147483646  GLOBAL        security  erin
GG_Reports_Admins         -2147483646  GLOBAL        security  erin
GG_Staff                  -2147483646  GLOBAL        security  alice, bob, carol, dave, erin, frank
GG_Web_Servers            -2147483646  GLOBAL        security  WEB01
UG_All_Finance            -2147483640  UNIVERSAL     security  GG_Finance
```

`Domain Users` and `Domain Computers` list no members, yet every user is in the first and every member server in the second. We come back to that in section 3.

## 2. What May Contain What

The scope rules decide which nestings Active Directory accepts. Within one domain they reduce to a small table, which we can turn into a validator and run over the directory:

```powershell
$CanContain = @{
    GLOBAL       = @('user', 'computer', 'GLOBAL')
    UNIVERSAL    = @('user', 'computer', 'GLOBAL', 'UNIVERSAL')
    DOMAIN_LOCAL = @('user', 'computer', 'GLOBAL', 'UNIVERSAL', 'DOMAIN_LOCAL')
}

function Get-ObjectKind([string]$Dn) {
    $e = Search-LabDirectory $Contoso -SearchBase $Dn -Scope Base -Property objectClass, groupType
    $classes = @($e.objectClass)
    if ($classes -contains 'group') { return (Get-GroupScope $e.groupType)[0] }
    if ($classes -contains 'computer') { 'computer' } else { 'user' }
}

function Test-CanAdd([string]$MemberDn, [string]$GroupDn) { $CanContain[(Get-ObjectKind $GroupDn)] -contains (Get-ObjectKind $MemberDn) }

$violations = @(foreach ($g in $groups) { foreach ($m in @($g.member)) {
    if (-not (Test-CanAdd $m $g.DistinguishedName)) { "$(Get-LabDnName $m) in $($g.sAMAccountName)" } } })
"nestings in contoso.test that break the scope rules: $(if ($violations.Count) { $violations -join ', ' } else { 'none' })"
''
$proposals = @(@('GG_Staff', 'DL_Intranet_Read'), @('UG_All_Finance', 'DL_Reports_Read'), @('GG_Finance', 'UG_All_Finance'),
               @('DL_Reports_Read', 'UG_All_Finance'), @('GG_Staff', 'GG_Contractors'), @('alice', 'DL_Reports_Read'))
foreach ($p in $proposals) {
    $member, $group = $p
    'add {0,-16} ({1,-12}) to {2,-16} ({3,-12}) -> {4}' -f $member, (Get-ObjectKind $dn[$member]), $group, (Get-ObjectKind $dn[$group]),
        $(if (Test-CanAdd $dn[$member] $dn[$group]) { 'allowed' } else { 'REFUSED' })
}
```

```text
nestings in contoso.test that break the scope rules: none

add GG_Staff         (GLOBAL      ) to DL_Intranet_Read (DOMAIN_LOCAL) -> allowed
add UG_All_Finance   (UNIVERSAL   ) to DL_Reports_Read  (DOMAIN_LOCAL) -> allowed
add GG_Finance       (GLOBAL      ) to UG_All_Finance   (UNIVERSAL   ) -> allowed
add DL_Reports_Read  (DOMAIN_LOCAL) to UG_All_Finance   (UNIVERSAL   ) -> REFUSED
add GG_Staff         (GLOBAL      ) to GG_Contractors   (GLOBAL      ) -> allowed
add alice            (user        ) to DL_Reports_Read  (DOMAIN_LOCAL) -> allowed
```

The pattern behind the table: global groups only gather things *from inside their domain*, so they can be used *everywhere*; domain local groups gather things *from everywhere*, so they can be used only *inside their domain*. A domain local group can never be put inside a global or universal group.

The last proposal is allowed, and AGDLP (section 5) still says not to: putting a person straight into a resource group works, but it skips the role group that says *why* they have access.

## 3. Direct and Nested Membership

The `memberOf` attribute lists only *direct* memberships. dave is in `GG_Finance_Managers`, which is in `GG_Finance`, which is in `DL_Reports_Read`... and his `memberOf` knows none of that:

```powershell
"dave memberOf: $(((Search-LabDirectory $Contoso -SearchBase $dn['dave'] -Scope Base -Property memberOf).memberOf | Get-LabDnName) -join ', ')"
```

```text
dave memberOf: GG_Staff, GG_Finance_Managers
```

A user's effective groups are the **transitive closure**: follow `memberOf` from the user, then from each group found, until nothing new appears. The module's `Get-LabNestedGroups` does that breadth first, recording how deep each group was found:

```powershell
"function Get-LabNestedGroups {$(${function:Get-LabNestedGroups})}"
```

```text
function Get-LabNestedGroups {
    <#
    .SYNOPSIS
    Every group an object belongs to, directly or through nesting, with its depth (1 = direct),
    found breadth-first. The visited set matters: AD allows circular nesting (Lab 15).
    #>
    param([Parameter(Mandatory)]$Directory, [Parameter(Mandatory)][string]$DistinguishedName)
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    [void]$seen.Add($DistinguishedName)
    $frontier = @($DistinguishedName); $depth = 0
    while ($frontier.Count) {
        $depth++
        $next = New-Object System.Collections.Generic.List[string]
        foreach ($current in $frontier) {
            foreach ($group in Get-LabEntryValues $Directory $current 'memberOf') {
                if ($seen.Add($group)) { [pscustomobject]@{ Group = $group; Depth = $depth }; $next.Add($group) }
            }
        }
        $frontier = $next.ToArray()
    }
}
```

```powershell
foreach ($g in Get-LabNestedGroups $Contoso $dn['dave']) { "$('    ' * $g.Depth)$(Get-LabDnName $g.Group)   (depth $($g.Depth))" }
```

```text
    GG_Staff   (depth 1)
    GG_Finance_Managers   (depth 1)
        DL_Intranet_Read   (depth 2)
        GG_Finance   (depth 2)
            UG_All_Finance   (depth 3)
            DL_Reports_Read   (depth 3)
                DL_Finance_Share_Modify   (depth 4)
```

Breadth first, with a `$seen` set, for a reason: Active Directory **allows circular nesting**. Let us create a loop — `GG_Finance` becomes a member of `GG_Finance_Managers`, which is already a member of `GG_Finance` — and compare a naive recursive expansion with `Get-LabNestedGroups`. Like a domain controller, the directory computes `memberOf` from the groups' `member` attributes, so one change makes the loop. The naive version gets a safety limit of 40 levels:

```powershell
function Get-NaiveGroups([string]$Dn, $Found, [int]$Depth = 1) {
    if ($Depth -gt 40) { throw "still going at depth $Depth" }
    foreach ($g in Get-LabEntryValues $Contoso $Dn 'memberOf') {
        $Found.Add((Get-LabDnName $g))
        Get-NaiveGroups $g $Found ($Depth + 1)
    }
}

Set-LabDirectoryEntry $Contoso $dn['GG_Finance_Managers'] -Add @{ member = $dn['GG_Finance'] }
$found = New-Object System.Collections.Generic.List[string]
try { Get-NaiveGroups $dn['dave'] $found }
catch { "naive recursion: $($_.Exception.Message), after listing $($found.Count) groups, GG_Finance $(@($found | Where-Object { $_ -eq 'GG_Finance' }).Count) times" }
"    its list begins: $(($found | Select-Object -First 7) -join ', '), ..."
"Get-LabNestedGroups: $((Get-LabNestedGroups $Contoso $dn['dave'] | ForEach-Object { Get-LabDnName $_.Group } | Sort-Object) -join ', ')"
Set-LabDirectoryEntry $Contoso $dn['GG_Finance_Managers'] -Remove @{ member = $dn['GG_Finance'] }
```

```text
naive recursion: still going at depth 41, after listing 42 groups, GG_Finance 20 times
    its list begins: GG_Staff, DL_Intranet_Read, GG_Finance_Managers, GG_Finance, GG_Finance_Managers, GG_Finance, GG_Finance_Managers, ...
Get-LabNestedGroups: DL_Finance_Share_Modify, DL_Intranet_Read, DL_Reports_Read, GG_Finance, GG_Finance_Managers, GG_Staff, UG_All_Finance
```

Without the safety limit, PowerShell eventually stops the naive function itself with *The script failed due to call depth overflow*, at 1,000 nested calls; on this machine that took a minute and a half. Windows copes with cycles (each SID appears once in a token), but home-grown scripts that recurse into groups regularly do not. Cycles also make "who has access?" much harder to answer for a human, so they are worth detecting and removing.

The reverse question — *who is in this group, directly or not?* — is what the `LDAP_MATCHING_RULE_IN_CHAIN` rule from Lab 14 answers on a domain controller: `(memberOf:1.2.840.113556.1.4.1941:=<group DN>)`. Implemented by hand, it is the same walk downwards through `member`, and it can be checked against the directory's answer to that filter:

```powershell
function Get-MembersInChain([string]$GroupDn) {
    # What (memberOf:1.2.840.113556.1.4.1941:=GroupDn) returns: everything inside the group, at any depth
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $frontier = @($GroupDn)
    while ($frontier.Count) {
        $frontier = @(foreach ($g in $frontier) { foreach ($m in Get-LabEntryValues $Contoso $g 'member') { if ($seen.Add($m)) { $m } } })
    }
    , @($seen)
}

foreach ($group in 'GG_Finance', 'DL_Reports_Read', 'DL_Intranet_Read') {
    $inside = Get-MembersInChain $dn[$group]
    $people = @($inside | Where-Object { (Get-ObjectKind $_) -eq 'user' } | Get-LabDnName | Sort-Object)
    $byRule = @(Search-LabDirectory $Contoso -Filter "(memberOf:1.2.840.113556.1.4.1941:=$($dn[$group]))" | ForEach-Object { $_.DistinguishedName })
    $same = (@($inside | Sort-Object) -join '|') -eq (@($byRule | Sort-Object) -join '|')
    '{0,-18} {1,2} objects inside, people: {2}' -f $group, $inside.Count, ($people -join ', ')
    "                   same as the directory's :1941: answer: $same"
}
```

```text
GG_Finance          3 objects inside, people: alice, dave
                   same as the directory's :1941: answer: True
DL_Reports_Read     9 objects inside, people: alice, carol, dave, erin
                   same as the directory's :1941: answer: True
DL_Intranet_Read    9 objects inside, people: alice, bob, carol, dave, erin, frank, grace
                   same as the directory's :1941: answer: True
```

And `Domain Users`? Every account has a **primary group**, stored not as a membership but as a number, `primaryGroupID` (513 is the RID of `Domain Users`). It appears in neither `member` nor `memberOf`, so every approach above misses it:

```powershell
$domainUsers = $dn['Domain Users']
"(memberOf=CN=Domain Users,...)      -> $(@(Search-LabDirectory $Contoso -Filter "(memberOf=$domainUsers)").Count) accounts"
"Get-MembersInChain 'Domain Users'   -> $((Get-MembersInChain $domainUsers).Count) objects"
"(primaryGroupID=513)                -> $(@(Search-LabDirectory $Contoso -Filter '(primaryGroupID=513)').Count) accounts"
```

```text
(memberOf=CN=Domain Users,...)      -> 0 accounts
Get-MembersInChain 'Domain Users'   -> 0 objects
(primaryGroupID=513)                -> 12 accounts
```

On a real domain, the reliable source is the constructed attribute **`tokenGroups`**: read it on one object with a base-scope search and the domain controller returns the SIDs of every security group that would be in the account's token — nesting and primary group included. `Get-ADPrincipalGroupMembership` and `whoami /groups` are other ways to see the same result.

Here is dave's expansion, step by step:

```powershell
$byDepth = Get-LabNestedGroups $Contoso $dn['dave'] | Group-Object Depth
'depth 0   dave'
foreach ($level in $byDepth) { 'depth {0}   {1}' -f $level.Name, (($level.Group | ForEach-Object { Get-LabDnName $_.Group }) -join ', ') }
'primary   Domain Users   (primaryGroupID 513: not a memberOf link)'
```

```text
depth 0   dave
depth 1   GG_Staff, GG_Finance_Managers
depth 2   DL_Intranet_Read, GG_Finance
depth 3   UG_All_Finance, DL_Reports_Read
depth 4   DL_Finance_Share_Modify
primary   Domain Users   (primaryGroupID 513: not a memberOf link)
```

The same expansion as an animation, the groups reached at each depth highlighted:

![](Misc/lab15_nesting.gif)

## 4. From Groups to a Token

When dave signs in to IIS on `WEB01` with Windows authentication, his token holds his own SID, his primary group, every group from the expansion above, and the well-known SIDs that apply to a network logon (Lab 05). The module's `Get-ContosoToken` assembles exactly that:

```powershell
"function Get-ContosoToken {$(${function:Get-ContosoToken})}"
```

```text
function Get-ContosoToken {
    <#
    .SYNOPSIS
    The token a contoso.test account would get on a member server after a network logon
    (to IIS, say): its own SID, its primary group, every nested group, and well-known SIDs (Lab 15).
    #>
    param([Parameter(Mandatory)]$Directory, [Parameter(Mandatory)][string]$Account)
    $entry = @(Search-LabDirectory $Directory -Filter "(sAMAccountName=$Account)" -Property objectSid, primaryGroupID)
    if (-not $entry.Count) { throw "no account '$Account' in the directory" }
    $groups = New-Object System.Collections.Generic.List[string]
    if ($entry[0].primaryGroupID) { $groups.Add("$ContosoSid-$($entry[0].primaryGroupID)") }
    foreach ($g in Get-LabNestedGroups $Directory $entry[0].DistinguishedName) {
        $sid = (Search-LabDirectory $Directory -SearchBase $g.Group -Scope Base -Filter '(objectClass=group)' -Property objectSid).objectSid
        $groups.Add((ConvertFrom-LabSidBytes $sid))
    }
    New-LabToken -User (ConvertFrom-LabSidBytes $entry[0].objectSid) -Groups (@($groups) + $WellKnownNetwork) -Name "CONTOSO\$Account"
}
```

```powershell
$people = 'alice', 'bob', 'carol', 'dave', 'erin', 'frank', 'grace', 'admin.erin'
'{0,-12} {1,4}  {2}' -f 'account', 'SIDs', 'groups (well-known SIDs omitted)'
foreach ($person in $people) {
    $token = Get-ContosoToken $Contoso $person
    $domainGroups = @($token.Groups | Where-Object { $Names.ContainsKey($_) } | ForEach-Object { $Names[$_].Split('\')[1] })
    '{0,-12} {1,4}  {2}' -f $person, ($token.Groups.Count + 1), ($domainGroups -join ', ')
}
```

```text
account      SIDs  groups (well-known SIDs omitted)
alice          13  Domain Users, GG_Staff, GG_Finance, DL_Intranet_Read, UG_All_Finance, DL_Reports_Read, DL_Finance_Share_Modify
bob             9  Domain Users, GG_Staff, DL_Intranet_Read
carol          11  Domain Users, GG_Staff, GG_HR, DL_Intranet_Read, DL_Reports_Read
dave           14  Domain Users, GG_Staff, GG_Finance_Managers, DL_Intranet_Read, GG_Finance, UG_All_Finance, DL_Reports_Read, DL_Finance_Share_Modify
erin           13  Domain Users, GG_Staff, GG_IT, GG_Reports_Admins, DL_Intranet_Read, DL_Reports_Modify, DL_Reports_Read
frank           9  Domain Users, GG_Staff, DL_Intranet_Read
grace           9  Domain Users, GG_Contractors, DL_Intranet_Read
admin.erin      8  Domain Users, Domain Admins
```

Two facts about this token matter in practice:

- **It is built at logon.** For Kerberos, the groups are written into the user's ticket (the PAC, Lab 17) when the ticket is issued. If you add alice to a group, she has the new access only after a new logon — or, for network access like IIS, a new ticket (`klist purge`, or waiting for the ticket to be renewed). "I added her to the group and it still says 401" is usually this.
- **Domain local groups are resource-domain groups.** In a forest with several domains, a token used on a server in domain X carries domain local groups of domain X only. That is why the scope rules forbid them in global and universal groups: they would be meaningless elsewhere.

## 5. AGDLP

![](Misc/lab15_agdlp.svg)

**AGDLP** is the long-standing Microsoft recommendation for connecting people to permissions: put **A**ccounts into **G**lobal groups that describe *who they are* (role, department), put global groups into **D**omain **L**ocal groups that describe *what access to which resource* they give, and grant **P**ermissions only to the domain local groups. (AGUDLP adds a universal group in the middle for multi-domain forests, as `UG_All_Finance` does.)

Let us apply it to a real folder: the reports share of the Contoso Reports application, with one ACE for `DL_Reports_Read` and one for `DL_Reports_Modify`:

```powershell
$Sid = @{}; foreach ($k in $Names.Keys) { $Sid[$Names[$k].Split('\')[1]] = $k }     # 'DL_Reports_Read' -> its SID

$reports = New-LabFolder 'winlab-15-reports' 'D:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
Grant-LabAccess $reports $Sid['DL_Reports_Read'] 'ReadAndExecute'
Grant-LabAccess $reports $Sid['DL_Reports_Modify'] 'Modify'
$sddlBefore = Get-LabSddl $reports
$sd = ConvertFrom-LabSddl $sddlBefore
$sd.Dacl | Format-LabAce -Names $Names | ForEach-Object { "    $_" }
```

```text
    ALLOW SYSTEM                       F        (OI)(CI)
    ALLOW Administrators               F        (OI)(CI)
    ALLOW CONTOSO\DL_Reports_Read      RX       (OI)(CI)
    ALLOW CONTOSO\DL_Reports_Modify    M        (OI)(CI)
```

The folder knows nothing about people. Who can read and write it is a question about tokens: let us run the access check from Lab 06 on each person's token, and show *why* each one gets access by finding the membership path to the group in the ACE:

```powershell
function Get-MembershipPath([string]$StartDn, [string]$TargetDn) {
    # The chain of memberships from an account to a group, breadth first
    $parents = @{ $StartDn = $null }
    $frontier = @($StartDn)
    while ($frontier.Count -and -not $parents.ContainsKey($TargetDn)) {
        $frontier = @(foreach ($current in $frontier) {
            foreach ($g in Get-LabEntryValues $Contoso $current 'memberOf') {
                if (-not $parents.ContainsKey($g)) { $parents[$g] = $current; $g }
            }
        })
    }
    if (-not $parents.ContainsKey($TargetDn)) { return $null }
    $chain = New-Object System.Collections.Generic.List[string]
    for ($node = $TargetDn; $node; $node = $parents[$node]) { $chain.Insert(0, (Get-LabDnName $node)) }
    $chain -join ' -> '
}

$GenericRead = 0x80000000L; $GenericWrite = 0x40000000L
function Show-AccessTable([string]$Title) {
    $Title
    '    {0,-12} {1,-5} {2,-6} {3}' -f 'account', 'read', 'write', 'why'
    foreach ($person in $people) {
        $token = Get-ContosoToken $Contoso $person
        $read = (Test-LabAccess $sd $token $GenericRead).Allowed
        $write = (Test-LabAccess $sd $token $GenericWrite).Allowed
        $why = @(foreach ($group in 'DL_Reports_Modify', 'DL_Reports_Read') { Get-MembershipPath $dn[$person] $dn[$group] }) | Select-Object -First 1
        '    {0,-12} {1,-5} {2,-6} {3}' -f $person, $(if ($read) { 'yes' } else { '-' }), $(if ($write) { 'yes' } else { '-' }), $why
    }
}

Show-AccessTable 'Reports folder, access by person:'
```

```text
Reports folder, access by person:
    account      read  write  why
    alice        yes   -      alice -> GG_Finance -> DL_Reports_Read
    bob          -     -
    carol        yes   -      carol -> GG_HR -> DL_Reports_Read
    dave         yes   -      dave -> GG_Finance_Managers -> GG_Finance -> DL_Reports_Read
    erin         yes   yes    erin -> GG_Reports_Admins -> DL_Reports_Modify
    frank        -     -
    grace        -     -
    admin.erin   -     -
```

Notice `admin.erin`: a Domain Admin, but in no Reports group, so the two group ACEs give nothing. Our model token leaves out server-local groups other than `Users`, though. On a real member server, `Domain Admins` belongs to the local Administrators group, and this ACL gives Administrators full control, so admin.erin would get in by that path. Administrator group membership is access to everything, which is why Lab 19's audit treats it separately.

Now the everyday event that AGDLP was designed for. bob moves from Sales to Finance. One change, in the directory; the folder is not touched:

```powershell
Set-LabDirectoryEntry $Contoso $dn['GG_Finance'] -Add @{ member = $dn['bob'] }
Show-AccessTable 'After adding bob to GG_Finance (the folder ACL is unchanged):'
"`nfolder ACL identical to before: $((Get-LabSddl $reports) -eq $sddlBefore)"
```

```text
After adding bob to GG_Finance (the folder ACL is unchanged):
    account      read  write  why
    alice        yes   -      alice -> GG_Finance -> DL_Reports_Read
    bob          yes   -      bob -> GG_Finance -> DL_Reports_Read
    carol        yes   -      carol -> GG_HR -> DL_Reports_Read
    dave         yes   -      dave -> GG_Finance_Managers -> GG_Finance -> DL_Reports_Read
    erin         yes   yes    erin -> GG_Reports_Admins -> DL_Reports_Modify
    frank        -     -
    grace        -     -
    admin.erin   -     -

folder ACL identical to before: True
```

With per-person ACEs, the same move means editing every folder, share, site and database that Finance uses, on every server — and, months later, nobody knows why bob has an ACE on a server they have forgotten about. With AGDLP, each resource's ACL is stable and short, and each person's access is visible in one place: their group memberships.

```powershell
Set-LabDirectoryEntry $Contoso $dn['GG_Finance'] -Remove @{ member = $dn['bob'] }
Remove-LabFolder $reports
'bob moved back; lab folder removed'
```

```text
bob moved back; lab folder removed
```

## 6. Token Size

Each group in a token costs space, and the token travels inside Kerberos tickets. Microsoft documents an estimate of a user's Kerberos token size:

$$\text{TokenSize} = 1200 + 40d + 8s$$

where, with Windows Server 2012 or later domain controllers, $s$ counts global, domain local and universal groups of the user's own domain, and $d$ counts universal groups from *other* domains plus entries in the account's `sIDHistory` (left behind by domain migrations). 1200 bytes is the estimated ticket overhead. The recommended ceiling, and the default `MaxTokenSize`, is 48,000 bytes.

For contoso.test, the numbers are tiny:

```powershell
function Get-TokenSize([int]$S, [int]$D = 0) { 1200 + 40 * $D + 8 * $S }

foreach ($person in 'dave', 'erin', 'bob') {
    $s = @((Get-ContosoToken $Contoso $person).Groups | Where-Object { $Names.ContainsKey($_) }).Count
    '{0,-6} {1} domain groups -> estimated token {2} bytes' -f $person, $s, (Get-TokenSize $s)
}
```

```text
dave   8 domain groups -> estimated token 1264 bytes
erin   7 domain groups -> estimated token 1256 bytes
bob    3 domain groups -> estimated token 1224 bytes
```

But Lab 08 found that HTTP.sys accepts at most about 16 KB of request line and headers, and a browser sends the Kerberos ticket in the `Authorization: Negotiate ...` header, **base64-encoded**, which makes it a third bigger. Where exactly is the edge? We can measure it: start a real HTTP.sys listener and send `Negotiate` tokens of growing size. HTTP.sys checks the size before any authentication happens, so random bytes do as well as a real ticket:

```powershell
$random = [System.Security.Cryptography.RandomNumberGenerator]::Create()
function Send-Negotiate([int]$TokenBytes) {
    $bytes = New-Object byte[] $TokenBytes
    $random.GetBytes($bytes)
    $request = "GET /lab15/ HTTP/1.1`nHost: localhost:8123`nAuthorization: Negotiate $([Convert]::ToBase64String($bytes))`n`n"
    , @((Send-LabHttp $request -Port 8123), ($request.Length + ($request.Split("`n").Count - 1)))    # bytes on the wire (CRLF)
}

$low, $high, $ok, $bad = Use-LabListener lab15 'http://localhost:8123/lab15/' {
    $low = 1000; $high = 20000                     # binary search for the largest token that still passes
    while ($high - $low -gt 1) {
        $middle = [int](($low + $high) / 2)
        if ((Send-Negotiate $middle)[0].StartsWith('HTTP/1.1 200')) { $low = $middle } else { $high = $middle }
    }
    $low; $high; , (Send-Negotiate $low); , (Send-Negotiate $high)
}
'token of {0:N0} bytes  -> request of {1:N0} bytes  -> {2}' -f $low, $ok[1], ($ok[0] -split "`r`n")[0]
'token of {0:N0} bytes  -> request of {1:N0} bytes  -> {2}' -f $high, $bad[1], ($bad[0] -split "`r`n")[0]
"    HTTP.sys says: $(((($bad[0] -split "`r?`n") | Where-Object { $_ -match 'too long' }) | Select-Object -First 1) -replace '<[^>]+>', '')"
$MaxToken = $low
```

```text
token of 12,231 bytes  -> request of 16,381 bytes  -> HTTP/1.1 200 OK
token of 12,232 bytes  -> request of 16,385 bytes  -> HTTP/1.1 400 Bad Request
    HTTP.sys says: Bad Request - Request Too Long
```

A Kerberos token of about 12 KB is the most a default HTTP.sys accepts, and that is with a minimal request; a browser also sends cookies, a user agent and more, so the real margin is smaller. What group counts does that correspond to?

```powershell
$budget = $MaxToken - 1000                         # leave ~1 KB for a browser's other headers
$sMax = [Math]::Floor(($budget - 1200) / 8); $dMax = [Math]::Floor(($budget - 1200) / 40)
"tokens up to {0:N0} bytes: about {1:N0} groups of the user's own domain, or about {2:N0} groups counted at 40 bytes (other domains, SID history)" -f $budget, $sMax, $dMax

$header = { param($size) 'Authorization: Negotiate '.Length + 4 * [Math]::Ceiling($size / 3) }
$counts = @(for ($n = 0; $n -le 1800; $n += 150) { $n })
Save-LabChart -Path Misc/lab15_tokensize.png -Type Line -Category ($counts | ForEach-Object { "$_" }) -Height 360 -YMaximum 40000 `
    -Title 'When a user''s groups no longer fit in an HTTP request' -XTitle 'number of groups in the token' -YTitle 'Authorization header (bytes)' -Series @(
        @{ Name = 'groups of the own domain (8 bytes each)'; Color = '#4C72B0'; Values = @($counts | ForEach-Object { & $header (Get-TokenSize $_) }) }
        @{ Name = 'other-domain groups or SID history (40 bytes each)'; Color = '#DD8452'; Values = @($counts | ForEach-Object { & $header (Get-TokenSize 0 $_) }) }
        @{ Name = 'measured HTTP.sys limit, less 1 KB for other headers'; Color = '#C44E52'; Values = @($counts | ForEach-Object { & $header $budget }) })
```

```text
tokens up to 11,231 bytes: about 1,253 groups of the user's own domain, or about 250 groups counted at 40 bytes (other domains, SID history)
saved Misc/lab15_tokensize.png
```

![](Misc/lab15_tokensize.png)

About 250 groups from other domains or SID history entries from past migrations, or about 1,250 ordinary groups: users in long-lived organisations do get there, and they get `HTTP Error 400. The size of the request headers is too long` from intranet sites that work for everyone else. The remedies, best first:

1. **Fewer groups.** Remove stale memberships and stale `sIDHistory`; it also makes access reviews possible.
2. **Raise the HTTP.sys limits** on the web servers: `MaxFieldLength` (one header) and `MaxRequestBytes` (all headers) under `HKLM\SYSTEM\CurrentControlSet\Services\HTTP\Parameters`, sized for the base64 form of the largest tokens (about 4/3 of the token size, plus the other headers), then restart HTTP.sys or the server.
3. **Raise `MaxTokenSize`** on clients only if tokens exceed the 48,000-byte default; it does nothing for the HTTP limit.

## 7. Experiment: Try It Yourself

You can experiment with:
- Adding a new global group `GG_Auditors` and a domain local `DL_Reports_Audit` to the directory with `New-LabDirectoryEntry`, nesting them AGDLP-style, and checking the access table
- Putting `alice` directly into `DL_Reports_Read` as well. Does her access change? Does `Get-MembershipPath` still explain it?
- Creating a three-group cycle and checking that `Get-LabNestedGroups` and `Get-MembersInChain` both terminate
- Repeating the HTTP.sys measurement with a 2 KB `Cookie` header in the request. How many groups are left?
- Estimating the token size of an account in 300 groups after a domain migration that left 300 `sIDHistory` entries

Try modifying the code above and observe how the results change.

## 8. Conclusion

In this lab, you decoded group types and scopes, validated nesting rules, expanded nested memberships safely in the presence of cycles, found the primary group that `memberOf` hides, assembled tokens from the directory, applied AGDLP to a real folder ACL, and measured the point at which group membership breaks HTTP authentication.

Key takeaways:
- Global groups collect members from their domain and are used anywhere; domain local groups collect from anywhere and are used only in their domain.
- `memberOf` is direct only; effective membership is a transitive closure, which must tolerate cycles; the primary group is separate (`primaryGroupID`); `tokenGroups` gives the real answer.
- Tokens are built at logon: membership changes need a new logon or ticket.
- AGDLP keeps ACLs short and stable and puts every access decision in group membership.
- Kerberos tickets grow with groups; base64 in an HTTP header adds a third; HTTP.sys's default 16 KB is reached at about 12 KB of token.

In the next lab, we look at permissions on the directory itself: who can reset a password, add a member to a group, or read an attribute.
