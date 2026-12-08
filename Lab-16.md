# Lab 16: Permissions on Directory Objects

Lab 15 used Active Directory groups to grant access to *files*. But the directory is itself a set of secured objects: every user, group, computer and OU has a security descriptor, and its ACEs decide who may read an attribute, reset a password, add a member to a group or change the permissions themselves. These ACLs are where help-desk delegation lives — and where most Active Directory takeovers happen, because one overlooked right on the wrong object can be worth as much as a Domain Admin password.

The access check is the one from Lab 06 with one extension: **object ACEs**, which carry GUIDs naming a property, a group of properties or a special right. In this lab we look at that check, verify it against Windows' own `AccessCheckByTypeResultList` on thousands of random cases, then use it to delegate help-desk rights, see how AdminSDHolder protects administrator accounts, and audit `contoso.test` for dangerous permissions.

We will cover the following topics:

- Directory rights and their generic mapping
- Object ACEs: object type and inherited object type
- The object-type access check, verified against Windows
- Delegating rights on an OU, and how they flow to children
- AdminSDHolder and protected accounts
- Auditing for rights that lead to domain takeover

## 1. Directory Rights

Directory objects use the same 32-bit access mask as files, with different meanings for the low bits. The SDDL abbreviations are what you will see in `dsacls` output and in security descriptors:

```powershell
Import-Module .\WinLab.psm1 -Force
$DsCodes = [ordered]@{ CC = 0x1L; DC = 0x2L; LC = 0x4L; SW = 0x8L; RP = 0x10L; WP = 0x20L; DT = 0x40L; LO = 0x80L
                       CR = 0x100L; SD = $DELETE; RC = $READ_CONTROL; WD = $WRITE_DAC; WO = $WRITE_OWNER }
$bitName = @{}; foreach ($k in $DsRights.Keys) { $bitName[$DsRights[$k]] = $k }
foreach ($code in $DsCodes.Keys) { '{0}  0x{1:x6}  {2}' -f $code, $DsCodes[$code], $bitName[$DsCodes[$code]] }

"`ngeneric rights, as Active Directory maps them:"
$generic = 'GenericRead', 'GenericWrite', 'GenericExecute', 'GenericAll'
for ($i = 0; $i -lt 4; $i++) {
    $mask = $GenericMappings['Ds'][$i]
    '    {0,-15} 0x{1:x6} = {2}' -f $generic[$i], $mask, (($DsCodes.Keys | Where-Object { $mask -band $DsCodes[$_] }) -join ' ')
}
```

```text
CC  0x000001  CreateChild
DC  0x000002  DeleteChild
LC  0x000004  ListChildren
SW  0x000008  Self (validated write)
RP  0x000010  ReadProperty
WP  0x000020  WriteProperty
DT  0x000040  DeleteTree
LO  0x000080  ListObject
CR  0x000100  ControlAccess (extended right)
SD  0x010000  Delete
RC  0x020000  ReadPermissions
WD  0x040000  ModifyPermissions
WO  0x080000  ModifyOwner

generic rights, as Active Directory maps them:
    GenericRead     0x020094 = LC RP LO RC
    GenericWrite    0x020028 = SW WP RC
    GenericExecute  0x020004 = LC RC
    GenericAll      0x0f01ff = CC DC LC SW RP WP DT LO CR SD RC WD WO
```

The ones that matter most:

- **RP / WP** (read / write property): on one attribute, a property set, or — with no GUID — *every* attribute.
- **CR** (control access): an *extended right*, a named operation that is not an attribute write, such as *Reset Password* or *Replicating Directory Changes*. With no GUID: every extended right.
- **SW** (self, or *validated write*): a write the domain controller checks for sense first, such as adding *yourself* to a group, or setting an SPN that matches the computer's own name.
- **WD / WO**: change the permissions or the owner — either is equivalent to full control, since the holder can grant themselves anything.

As in Lab 06, generic rights in an ACE grant nothing in the access check; Active Directory stores them already mapped, so `GA` in an ACE you write becomes all of the rights above.

## 2. Object ACEs

![](Misc/lab16_object_ace.svg)

An ordinary ACE (`A`, `D`) applies to the whole object. An **object ACE** (`OA`, `OD`) adds two optional GUIDs:

- **Object type**: *what* the right is about — an attribute (`telephoneNumber`), a property set (`Personal-Information`, several attributes at once), an extended right (*Reset Password*) or, for create/delete child, a class.
- **Inherited object type**: *where* it applies when inherited — only children of this class (user objects, say).

The GUIDs come from the schema: every attribute and class has a `schemaIDGUID`, and every extended right a `rightsGuid`. The module's `$SchemaGuids` has the ones this lab needs:

```powershell
$g = $SchemaGuids
$GuidName = @{}; foreach ($k in $g.Keys) { $GuidName[$g[$k]] = $k }
$Contoso = New-ContosoDirectory
$Names = Get-ContosoNames $Contoso
$Names['S-1-5-9'] = 'ENTERPRISE DOMAIN CONTROLLERS'
$Sid = @{}; foreach ($k in $Names.Keys) { $Sid[$Names[$k].Split('\')[-1]] = $k }    # 'GG_IT' -> its SID

function Format-DsRights([int64]$Mask) {
    if (($Mask -band 0xF01FFL) -eq 0xF01FFL) { return 'full control' }
    ($DsCodes.Keys | Where-Object { $Mask -band $DsCodes[$_] }) -join ' '
}

function Get-AceScope($Ace) {
    $parts = @(if (-not ($Ace.Flags -band 0x8)) { 'this object' })                    # IO = inherit-only
    if ($Ace.Flags -band 0x2) {                                                        # CI = container inherit
        $parts += $(if ($Ace.InheritedObjectType) { "$($GuidName[$Ace.InheritedObjectType]) children" } else { 'all children' })
    }
    ($parts -join ' + ') + $(if ($Ace.Flags -band 0x10) { ' (inherited)' } else { '' })   # ID = inherited
}

function Show-DsAce($Ace) {
    $what = if ($Ace.ObjectType) { $GuidName[$Ace.ObjectType] } else { '(everything)' }
    '{0} {1,-28} {2,-13} {3,-26} {4}' -f $(if ($Ace.IsAllow) { 'allow' } else { 'deny ' }), (Get-LabFriendlyName $Ace.Sid $Names),
        (Format-DsRights $Ace.Mask), $what, (Get-AceScope $Ace)
}

$ace = ConvertFrom-LabAce "(OA;CIIO;CR;$($g['User-Force-Change-Password']);$($g['user']);$($Sid['GG_IT']))"
"Type                : $($ace.Type)"
'Flags               : 0x{0:x2} = {1}' -f $ace.Flags, (($AceFlags.Keys | Where-Object { $ace.Flags -band $AceFlags[$_] }) -join ' ')
'Mask                : 0x{0:x} = {1}' -f $ace.Mask, (Format-DsRights $ace.Mask)
"ObjectType          : $($ace.ObjectType)  ($($GuidName[$ace.ObjectType]))"
"InheritedObjectType : $($ace.InheritedObjectType)  ($($GuidName[$ace.InheritedObjectType]))"
"Sid                 : $($ace.Sid)  ($($Names[$ace.Sid]))"
''
Show-DsAce $ace
```

```text
Type                : OA
Flags               : 0x0a = CI IO
Mask                : 0x100 = CR
ObjectType          : 00299570-246d-11d0-a768-00aa006e0529  (User-Force-Change-Password)
InheritedObjectType : bf967aba-0de6-11d0-a285-00aa003049e2  (user)
Sid                 : S-1-5-21-1004336348-1177238915-682003330-1405  (CONTOSO\GG_IT)

allow CONTOSO\GG_IT                CR            User-Force-Change-Password user children
```

## 3. The Object-Type Access Check

For a file, the access check asks one question: does this token get these rights on this object? For a directory object, the domain controller asks about a **tree** of object types at once: the object's class, then the property sets and extended rights involved, then the individual attributes. A request to write `telephoneNumber` on a user is checked against:

```
level 0  user                     (the object's class)
level 1    Personal-Information   (the property set telephoneNumber belongs to)
level 2      telephoneNumber      (the attribute)
```

An ACE with an object type applies to that node and everything below it, so a right on the property set covers each attribute in it; an ACE with no object type applies to the whole tree. Windows exposes this as `AccessCheckByTypeResultList`, which returns one answer per node. Here is the module's implementation, `Test-LabAccessByType`; its comment lists the rules, which section 4 checks against Windows:

```powershell
"function Test-LabAccessByType {$(${function:Test-LabAccessByType})}"
```

```text
function Test-LabAccessByType {
    <#
    .SYNOPSIS
    Per-node answers for an object-type tree, like AccessCheckByTypeResultList (Lab 16).
    -Tree is a list of @{Level; Guid} in order: level 0 the object's class, then property sets or
    extended rights, then properties. Rules, measured in Lab 16:
    - an ACE with no object type applies to every node; one with a GUID applies to that node
    and everything below it;
    - an allow grants rights to its nodes, and a parent counts as granted once all of its
    children are;
    - a deny hits each node that still lacks a denied right, and also fails every ancestor of
    such a node - but not its other descendants.
    #>
    param([Parameter(Mandatory)]$SecurityDescriptor, [Parameter(Mandatory)]$Token,
          [Parameter(Mandatory)][int64]$Desired, [Parameter(Mandatory)][object[]]$Tree)
    $sd = $SecurityDescriptor
    $n = $Tree.Count
    $parent = New-Object int[] $n
    $stack = New-Object System.Collections.Generic.List[int]
    for ($i = 0; $i -lt $n; $i++) {
        while ($stack.Count -and $Tree[$stack[$stack.Count - 1]].Level -ge $Tree[$i].Level) { $stack.RemoveAt($stack.Count - 1) }
        $parent[$i] = if ($stack.Count) { $stack[$stack.Count - 1] } else { -1 }
        $stack.Add($i)
    }
    $children = @{}
    for ($i = 0; $i -lt $n; $i++) { $children[$i] = @(for ($j = 0; $j -lt $n; $j++) { if ($parent[$j] -eq $i) { $j } }) }
    $subtree = { param($i) $i; foreach ($c in $children[$i]) { & $subtree $c } }
    $ancestors = { param($i) $p = $parent[$i]; while ($p -ge 0) { $p; $p = $parent[$p] } }

    $want = ConvertTo-LabSpecificMask $Desired 'Ds'
    if ($null -eq $sd.Dacl) { return @(1..$n | ForEach-Object { $true }) }
    $remaining = New-Object int64[] $n
    $denied = New-Object bool[] $n
    for ($i = 0; $i -lt $n; $i++) { $remaining[$i] = $want }
    $enabled = @($Token.User) + @($Token.Groups)
    $all = $enabled + @($Token.DenyOnly)
    $isOwner = $enabled -contains $sd.Owner
    if ($isOwner -and -not @($sd.Dacl | Where-Object { $_.Sid -eq $OWNER_RIGHTS -and -not ($_.Flags -band $IO) }).Count) {
        for ($i = 0; $i -lt $n; $i++) { $remaining[$i] = $remaining[$i] -band -bnot ($READ_CONTROL -bor $WRITE_DAC) }
    }
    foreach ($ace in $sd.Dacl) {
        if (($ace.Flags -band $IO) -or $ace.Type -notin 'A', 'D', 'OA', 'OD') { continue }
        $isDeny = $ace.Type -in 'D', 'OD'
        if ($ace.Sid -eq $OWNER_RIGHTS) { $applies = $isOwner }
        elseif ($isDeny) { $applies = $all -contains $ace.Sid }
        else { $applies = $enabled -contains $ace.Sid }
        if (-not $applies) { continue }
        if ($ace.ObjectType) {
            $root = -1
            for ($i = 0; $i -lt $n; $i++) { if ($Tree[$i].Guid -eq $ace.ObjectType) { $root = $i; break } }
            if ($root -lt 0) { continue }                  # about a property this request does not touch
        } else { $root = 0 }
        if (-not $isDeny) {
            foreach ($t in & $subtree $root) { $remaining[$t] = $remaining[$t] -band -bnot $ace.Mask }
            foreach ($a in & $ancestors $root) {           # a parent is granted what all its children are
                $union = 0L
                foreach ($c in $children[$a]) { $union = $union -bor $remaining[$c] }
                $remaining[$a] = $remaining[$a] -band $union
            }
        } else {
            $hit = @(& $subtree $root | Where-Object { $remaining[$_] -band $ace.Mask })
            foreach ($t in $hit) { foreach ($u in @($t) + @(& $ancestors $t)) { $denied[$u] = $true } }
        }
    }
    for ($i = 0; $i -lt $n; $i++) { (-not $denied[$i]) -and ($remaining[$i] -eq 0) }
}
```

Requests are easier to write with a helper that builds the tree for a class and an attribute or extended right. One more subtlety: ACEs for **`PRINCIPAL_SELF`** (`PS`, `S-1-5-10`) mean "the object itself" — on a user object, the user. The domain controller passes the object's own SID to the access check, which treats `PS` as that SID. We do the same by adding `PS` to the token when an account looks at its own object:

```powershell
function Get-Tree([string]$Class, [string]$Item) {
    $tree = @(@{ Level = 0; Guid = $SchemaGuids[$Class] })
    if ($Item -and $PropertySetOf.ContainsKey($Item)) {
        $tree += @{ Level = 1; Guid = $SchemaGuids[$PropertySetOf[$Item]] }
        $tree += @{ Level = 2; Guid = $SchemaGuids[$Item] }
    } elseif ($Item) {
        $tree += @{ Level = 1; Guid = $SchemaGuids[$Item] }
    }
    , $tree
}

function Test-DsAllowed($Sd, $Token, [int64]$Right, [string]$Class, [string]$Item, [string]$ObjectSid) {
    # Does -Token get -Right on attribute or extended right -Item of an object of class -Class?
    if ($ObjectSid -and $ObjectSid -eq $Token.User) {
        $Token = New-LabToken -User $Token.User -Groups (@($Token.Groups) + $PRINCIPAL_SELF) -DenyOnly $Token.DenyOnly -Name $Token.Name
    }
    @(Test-LabAccessByType $Sd $Token $Right (Get-Tree $Class $Item))[-1]
}

function ConvertFrom-DsSddl([string]$Sddl) {
    # A security descriptor with generic rights mapped, as Active Directory stores them
    $sd = ConvertFrom-LabSddl $Sddl -DomainSid $ContosoSid
    foreach ($a in $sd.Dacl) { $a.Mask = ConvertTo-LabSpecificMask $a.Mask 'Ds' }
    $sd
}

$FULL = 'CCDCLCSWRPWPDTLOCRSDRCWDWO'
$userSd = ConvertFrom-DsSddl ("O:DAG:DAD:(A;;$FULL;;;DA)(A;;RPLCLORC;;;AU)" +
    "(OA;;RPWP;$($g['Personal-Information']);;PS)" +
    "(OA;;CR;$($g['User-Change-Password']);;PS)" +
    "(OD;;WP;$($g['telephoneNumber']);;$($Sid['GG_Contractors']))" +
    "(OA;;WP;$($g['Personal-Information']);;$($Sid['GG_HR']))")
foreach ($a in $userSd.Dacl) { "    $(Show-DsAce $a)" }
```

```text
    allow CONTOSO\Domain Admins        full control  (everything)               this object
    allow Authenticated Users          LC RP LO RC   (everything)               this object
    allow SELF                         RP WP         Personal-Information       this object
    allow SELF                         CR            User-Change-Password       this object
    deny  CONTOSO\GG_Contractors       WP            telephoneNumber            this object
    allow CONTOSO\GG_HR                WP            Personal-Information       this object
```

That is a cut-down user object: Domain Admins have full control, authenticated users can read, the user can edit their own personal information and change their own password, HR can edit anyone's personal information, and contractors are explicitly denied writing phone numbers. Who may do what to alice's object?

```powershell
$WP = 0x20L; $RP = 0x10L; $CR = 0x100L
$aliceSid = $Sid['alice']
$checks = @(@('read telephoneNumber', $RP, 'telephoneNumber'), @('write telephoneNumber', $WP, 'telephoneNumber'),
            @('write pwdLastSet', $WP, 'pwdLastSet'), @('change password', $CR, 'User-Change-Password'),
            @('reset password', $CR, 'User-Force-Change-Password'), @('change permissions', $WRITE_DAC, $null))
$accounts = 'alice', 'bob', 'carol', 'grace', 'admin.erin'
$tokens = @{}; foreach ($a in $accounts) { $tokens[$a] = Get-ContosoToken $Contoso $a }

function Show-Grid($Sd, $Rows, $Accounts, [string]$Title, [int]$Width = 11) {
    ('{0,-24}' -f $Title) + (($Accounts | ForEach-Object { $_.PadLeft($Width) }) -join '')
    foreach ($r in $Rows) {
        $cells = foreach ($a in $Accounts) { $(if (Test-DsAllowed $Sd $tokens[$a] $r[1] 'user' $r[2] $aliceSid) { 'yes' } else { '-' }).PadLeft($Width) }
        ('{0,-24}' -f $r[0]) + ($cells -join '')
    }
}
Show-Grid $userSd $checks $accounts 'on alice'
```

```text
on alice                      alice        bob      carol      grace admin.erin
read telephoneNumber            yes        yes        yes        yes        yes
write telephoneNumber           yes          -        yes          -        yes
write pwdLastSet                  -          -          -          -        yes
change password                 yes          -          -          -        yes
reset password                    -          -          -          -        yes
change permissions                -          -          -          -        yes
```

Each cell traces back to one ACE: alice writes her phone number through `PS` on the property set; carol through HR's ACE on the same set; nobody but Domain Admins writes `pwdLastSet`, which belongs to a different property set. *Change password* (knowing the old one) and *reset password* (without it) are separate extended rights — only the first is granted to `PS`.

## 4. Verified Against Windows

`Test-LabAccessByType` encodes rules about how allows and denies at different levels of the tree interact. Rather than trust them, we compare with the real `AccessCheckByTypeResultList` (called through P/Invoke by the module's `Test-LabWindowsAccessByType`) on random security descriptors: random object and non-object ACEs, allows and denies, inherit-only flags, inherited object types, `PRINCIPAL_SELF` with and without a self SID, and random requests. The ACEs name SIDs from this session's own token so Windows can evaluate them (nothing is printed but the counts):

```powershell
$me = Get-LabToken
$tree = (Get-Tree 'user' 'telephoneNumber') + @(@{ Level = 1; Guid = $g['User-Account-Restrictions'] }, @{ Level = 2; Guid = $g['pwdLastSet'] },
          @{ Level = 1; Guid = $g['lockoutTime'] }, @{ Level = 1; Guid = $g['User-Force-Change-Password'] })
$guids = @($tree | ForEach-Object { $_.Guid })
$rng = New-Object Random 16
function Get-Random1($List) { $List[$rng.Next($List.Count)] }

$cases = 2000; $mismatches = 0; $answers = 0
for ($k = 0; $k -lt $cases; $k++) {
    $count = $rng.Next(0, 7)
    $aces = for ($j = 0; $j -lt $count; $j++) {
        $obj = Get-Random1 (@($null, $null) + $guids)
        $inherited = if ($obj -or $rng.NextDouble() -lt 0.3) { Get-Random1 @('', '', $g['user'], $g['group']) } else { '' }
        $kind = $(if ($obj -or $inherited) { 'O' } else { '' }) + (Get-Random1 @('A', 'A', 'D'))
        $rights = Get-Random1 @('WP', 'RP', 'CR', 'RPWP', 'WPCR', 'RC', 'WD', 'SW', $FULL)
        $trustee = Get-Random1 @($me.User, 'WD', 'BA', 'OW', 'PS', 'PS', 'AU')
        "($kind;$(Get-Random1 @('', '', 'IO', 'CI'));$rights;$obj;$inherited;$trustee)"
    }
    $sddl = "O:$(Get-Random1 @('SY', $me.User))G:SYD:" + ($aces -join '')
    $desired = Get-Random1 @(0x20L, 0x10L, 0x100L, 0x30L, 0x8L, $READ_CONTROL, $WRITE_DAC, ($WRITE_DAC -bor 0x20L))
    $selfSid = Get-Random1 @($null, $me.User, 'S-1-5-18')
    $windows = @(Test-LabWindowsAccessByType -Sddl $sddl -Desired $desired -Tree $tree -SelfSid $selfSid | ForEach-Object { $_.Allowed })
    $groups = @($me.Groups) + @(if ($selfSid -eq $me.User) { $PRINCIPAL_SELF })
    $token = New-LabToken -User $me.User -Groups $groups -DenyOnly $me.DenyOnly
    $ours = @(Test-LabAccessByType (ConvertFrom-LabSddl $sddl) $token $desired $tree)
    $answers += $windows.Count
    if (($ours -join ',') -ne ($windows -join ',')) { $mismatches++ }
}
"$cases random cases, $($tree.Count) answers each ($answers in all): $mismatches disagreements with Windows"
```

```text
2000 random cases, 7 answers each (14000 in all): 0 disagreements with Windows
```

No disagreements: on every node of every random case, our access check gives the same answer as Windows. From here on we can rely on it for contoso.test, where Windows has no domain to check against.

## 5. Delegation on an OU

Large organisations do not make help-desk staff Domain Admins. They **delegate**: on the OU that holds ordinary users, they grant the help-desk group exactly the rights its job needs, as inheritable object ACEs limited to user objects. The *Delegation of Control* wizard in *Active Directory Users and Computers* writes ACEs like these. In contoso.test the IT team (`GG_IT`) is the help desk:

```powershell
$ouStaff = ConvertFrom-DsSddl ("O:DAG:DAD:(A;CI;$FULL;;;DA)(A;CI;RPLCLORC;;;AU)" +
    "(OA;CIIO;CR;$($g['User-Force-Change-Password']);$($g['user']);$($Sid['GG_IT']))" +
    "(OA;CIIO;WP;$($g['lockoutTime']);$($g['user']);$($Sid['GG_IT']))" +
    "(OA;CIIO;WP;$($g['pwdLastSet']);$($g['user']);$($Sid['GG_IT']))" +
    "(OA;CIIO;RPWP;$($g['Personal-Information']);$($g['user']);PS)")
'OU=Staff:'
foreach ($a in $ouStaff.Dacl) { "    $(Show-DsAce $a)" }
```

```text
OU=Staff:
    allow CONTOSO\Domain Admins        full control  (everything)               this object + all children
    allow Authenticated Users          LC RP LO RC   (everything)               this object + all children
    allow CONTOSO\GG_IT                CR            User-Force-Change-Password user children
    allow CONTOSO\GG_IT                WP            lockoutTime                user children
    allow CONTOSO\GG_IT                WP            pwdLastSet                 user children
    allow SELF                         RP WP         Personal-Information       user children
```

*Reset password*, *unlock* (writing `lockoutTime` to 0) and *force a password change at next logon* (writing `pwdLastSet` to 0) — on user objects below the OU, and nothing else. When an object is created in the OU, it inherits these ACEs according to its class. The module's `Get-LabDsInheritedAces` implements the rule:

```powershell
"function Get-LabDsInheritedAces {$(${function:Get-LabDsInheritedAces})}"
```

```text
function Get-LabDsInheritedAces {
    <#
    .SYNOPSIS
    The ACEs a new directory object of class -ChildClass (a schema GUID) inherits (Lab 16).
    Only container-inherit (CI) ACEs flow. One with an inherited object type applies only to children
    of that class; for others it is copied inherit-only (IO), to keep flowing unless NP stops it.
    #>
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$ParentDacl, [Parameter(Mandatory)][string]$ChildClass)
    foreach ($ace in $ParentDacl) {
        if (-not ($ace.Flags -band $CI)) { continue }
        $applies = (-not $ace.InheritedObjectType) -or $ace.InheritedObjectType -eq $ChildClass
        $flows = -not ($ace.Flags -band $NP)
        if (-not $applies -and -not $flows) { continue }
        $flags = $ID -bor $(if ($flows) { $CI } else { 0 }) -bor $(if ($applies) { 0 } else { $IO })
        New-LabAce -Type $ace.Type -Flags $flags -Mask $ace.Mask -Sid $ace.Sid -ObjectType $ace.ObjectType `
                   -InheritedObjectType $ace.InheritedObjectType
    }
}
```

```powershell
foreach ($class in 'user', 'group', 'organizationalUnit') {
    "a new $class in OU=Staff inherits:"
    foreach ($a in Get-LabDsInheritedAces $ouStaff.Dacl $SchemaGuids[$class]) {
        '    {0,-15} {1}' -f $(if ($a.Flags -band 0x8) { 'passes through' } else { 'EFFECTIVE' }), (Show-DsAce $a)
    }
}
```

```text
a new user in OU=Staff inherits:
    EFFECTIVE       allow CONTOSO\Domain Admins        full control  (everything)               this object + all children (inherited)
    EFFECTIVE       allow Authenticated Users          LC RP LO RC   (everything)               this object + all children (inherited)
    EFFECTIVE       allow CONTOSO\GG_IT                CR            User-Force-Change-Password this object + user children (inherited)
    EFFECTIVE       allow CONTOSO\GG_IT                WP            lockoutTime                this object + user children (inherited)
    EFFECTIVE       allow CONTOSO\GG_IT                WP            pwdLastSet                 this object + user children (inherited)
    EFFECTIVE       allow SELF                         RP WP         Personal-Information       this object + user children (inherited)
a new group in OU=Staff inherits:
    EFFECTIVE       allow CONTOSO\Domain Admins        full control  (everything)               this object + all children (inherited)
    EFFECTIVE       allow Authenticated Users          LC RP LO RC   (everything)               this object + all children (inherited)
    passes through  allow CONTOSO\GG_IT                CR            User-Force-Change-Password user children (inherited)
    passes through  allow CONTOSO\GG_IT                WP            lockoutTime                user children (inherited)
    passes through  allow CONTOSO\GG_IT                WP            pwdLastSet                 user children (inherited)
    passes through  allow SELF                         RP WP         Personal-Information       user children (inherited)
a new organizationalUnit in OU=Staff inherits:
    EFFECTIVE       allow CONTOSO\Domain Admins        full control  (everything)               this object + all children (inherited)
    EFFECTIVE       allow Authenticated Users          LC RP LO RC   (everything)               this object + all children (inherited)
    passes through  allow CONTOSO\GG_IT                CR            User-Force-Change-Password user children (inherited)
    passes through  allow CONTOSO\GG_IT                WP            lockoutTime                user children (inherited)
    passes through  allow CONTOSO\GG_IT                WP            pwdLastSet                 user children (inherited)
    passes through  allow SELF                         RP WP         Personal-Information       user children (inherited)
```

On a user, the help-desk ACEs are effective. On a group they are copied inherit-only: they do nothing there. On a nested OU they are copied too, so they keep flowing to users created further down. Now the help desk at work, on alice's object as created in the OU:

```powershell
function New-DsObject($OuSd, [string]$Class, [string]$Explicit = '') {
    # The security descriptor of a new object of -Class in an OU: its explicit ACEs, then what it inherits
    $sd = ConvertFrom-DsSddl "O:DAG:DAD:$Explicit"
    $sd.Dacl = @($sd.Dacl) + @(Get-LabDsInheritedAces $OuSd.Dacl $SchemaGuids[$Class])
    $sd
}

$aliceSd = New-DsObject $ouStaff 'user' "(OA;;CR;$($g['User-Change-Password']);;PS)"
$staffChecks = @(@('reset password', $CR, 'User-Force-Change-Password'), @('unlock', $WP, 'lockoutTime'),
                 @('force change at logon', $WP, 'pwdLastSet'), @('edit phone number', $WP, 'telephoneNumber'),
                 @('change permissions', $WRITE_DAC, $null))
$accounts = 'alice', 'bob', 'erin', 'admin.erin'
foreach ($a in $accounts) { $tokens[$a] = Get-ContosoToken $Contoso $a }
Show-Grid $aliceSd $staffChecks $accounts 'on alice' 12
```

```text
on alice                       alice         bob        erin  admin.erin
reset password                     -           -         yes         yes
unlock                             -           -         yes         yes
force change at logon              -           -         yes         yes
edit phone number                yes           -           -         yes
change permissions                 -           -           -         yes
```

erin, through `GG_IT`, can do the three help-desk jobs and nothing else: she cannot change alice's phone number or her permissions. Exactly what was intended.

## 6. AdminSDHolder

There is a catch. Suppose admin.erin's account lives in OU=Staff too — it is common to keep an admin account next to its owner's normal account. Then it inherits the help-desk ACEs, and any help-desk member could reset a **Domain Admin's** password and log on as them. Delegation would be a path to owning the domain.

Active Directory prevents this with **AdminSDHolder**. A container, `CN=AdminSDHolder,CN=System,<domain>`, holds a template security descriptor. Every 60 minutes, a process called **SDProp** on the PDC emulator finds every *protected* account and group — members, direct or nested, of Domain Admins, Enterprise Admins, Administrators, Schema Admins, Account Operators, Backup Operators and a few more — overwrites its DACL with the template, **turns off inheritance**, and sets `adminCount=1` on it.

```powershell
$AdminSdHolder = ConvertFrom-DsSddl ("O:DAG:DAD:P(A;;$FULL;;;DA)(A;;$FULL;;;SY)(A;;$FULL;;;BA)(A;;RPLCLORC;;;AU)" +
                                     "(OA;;CR;$($g['User-Change-Password']);;WD)")

function Invoke-SdProp($Sd) {
    # What SDProp does to a protected object: the template DACL, inheritance off
    New-LabSecurityDescriptor -Owner $Sd.Owner -Group $Sd.Group -Dacl @($AdminSdHolder.Dacl) -DaclFlags 'P'
}

$adminSid = $Sid['admin.erin']
$before = New-DsObject $ouStaff 'user' "(OA;;CR;$($g['User-Change-Password']);;PS)"
$after = Invoke-SdProp $before
foreach ($pair in @(@('admin.erin in OU=Staff, before SDProp', $before), @('after SDProp (protected)', $after))) {
    $can = Test-DsAllowed $pair[1] $tokens['erin'] $CR 'user' 'User-Force-Change-Password' $adminSid
    '{0,-40} erin (help desk) can reset the password: {1}' -f $pair[0], $(if ($can) { 'YES' } else { 'no' })
}

"`nobjects with adminCount=1 in contoso.test: $((Search-LabDirectory $Contoso -Filter '(adminCount=1)' | ForEach-Object { $_.sAMAccountName } | Sort-Object) -join ', ')"
```

```text
admin.erin in OU=Staff, before SDProp    erin (help desk) can reset the password: YES
after SDProp (protected)                 erin (help desk) can reset the password: no

objects with adminCount=1 in contoso.test: admin.erin, Domain Admins
```

Up to an hour after an account becomes protected, the delegation still applies, and that window is real. Two more consequences catch administrators out:

- **Leaving the group does not undo it.** When admin.erin is removed from Domain Admins, SDProp stops touching the account, but `adminCount` stays at 1 and inheritance stays off. Ex-admin accounts keep a stale ACL that OU delegations never reach; the help desk cannot reset them, and nobody remembers why. Re-enabling inheritance and clearing `adminCount` is a manual step.
- **AdminSDHolder is the master key.** Whoever can change the AdminSDHolder object's own ACL gets their ACE copied onto every protected object within the hour. Its ACL deserves the same scrutiny as membership of Domain Admins.

## 7. Auditing for Dangerous Rights

Some rights on some objects are equivalent to taking over an account, a server or the domain:

| Right | On | Leads to |
|---|---|---|
| change permissions (WD), take ownership (WO), full control | anything | grant yourself everything else |
| reset password (CR *User-Force-Change-Password*) | a user | log on as them |
| write `member` (WP) | a group | add yourself to it |
| write `servicePrincipalName` | a user | decide which service tickets are issued for that account (Lab 17) |
| write `msDS-AllowedToActOnBehalfOfOtherIdentity` | a computer | resource-based delegation: impersonate anyone to it (Lab 17) |
| *Replicating Directory Changes* + *… All* (CR) | the domain | **DCSync**: read every password hash, like a domain controller |

Here are security descriptors for a sample of contoso.test objects. Most ACEs are intended; four are the kind of mistake real audits find — a sync tool given replication rights years ago, a "self-service" ACE that is too broad, a full-control grant on a whole OU, and a setup script that left a delegation right behind:

```powershell
$ouService = ConvertFrom-DsSddl "O:DAG:DAD:(A;CI;$FULL;;;DA)(A;CI;RPLCLORC;;;AU)(A;CI;$FULL;;;$($Sid['GG_IT']))"      # mistake 3
$objects = [ordered]@{
    'DC=contoso,DC=test' = @('domainDNS', (ConvertFrom-DsSddl ("O:DAG:DAD:(A;;$FULL;;;DA)(A;;RPLCLORC;;;AU)" +
        "(OA;;CR;$($g['DS-Replication-Get-Changes']);;S-1-5-9)(OA;;CR;$($g['DS-Replication-Get-Changes-All']);;S-1-5-9)" +
        "(OA;;CR;$($g['DS-Replication-Get-Changes']);;$($Sid['svc-reports']))" +                                      # mistake 1
        "(OA;;CR;$($g['DS-Replication-Get-Changes-All']);;$($Sid['svc-reports']))")))
    'Domain Admins'      = @('group', (Invoke-SdProp (ConvertFrom-DsSddl 'O:DAG:DAD:')))
    'GG_Finance'         = @('group', (ConvertFrom-DsSddl ("O:DAG:DAD:(A;;$FULL;;;DA)(A;;RPLCLORC;;;AU)" +
                                       "(OA;;WP;$($g['member']);;$($Sid['GG_Finance_Managers']))")))
    'DL_Reports_Modify'  = @('group', (ConvertFrom-DsSddl ("O:DAG:DAD:(A;;$FULL;;;DA)(A;;RPLCLORC;;;AU)" +
                                       "(OA;;WP;$($g['member']);;$($Sid['GG_Staff']))")))                              # mistake 2
    'alice'              = @('user', (New-DsObject $ouStaff 'user'))
    'bob'                = @('user', (New-DsObject $ouStaff 'user'))
    'admin.erin'         = @('user', (Invoke-SdProp (New-DsObject $ouStaff 'user')))
    'svc-sql'            = @('user', (New-DsObject $ouService 'user'))
    'svc-reports'        = @('user', (New-DsObject $ouService 'user'))
    'SQL01'              = @('computer', (ConvertFrom-DsSddl ("O:DAG:DAD:(A;;$FULL;;;DA)(A;;RPLCLORC;;;AU)" +
                                       "(OA;;WP;$($g['msDS-AllowedToActOnBehalfOfOtherIdentity']);;$($Sid['GG_Web_Servers']))")))   # mistake 4
}

$Capabilities = [ordered]@{
    'take over (WD/WO)' = @{ Classes = 'user', 'group', 'computer', 'domainDNS'; Need = 'any'; Requests = @(@($WRITE_DAC, $null), @($WRITE_OWNER, $null)) }
    'reset password'    = @{ Classes = @('user'); Need = 'any'; Requests = @(, @($CR, 'User-Force-Change-Password')) }
    'add members'       = @{ Classes = @('group'); Need = 'any'; Requests = @(, @($WP, 'member')) }
    'set SPN'           = @{ Classes = @('user'); Need = 'any'; Requests = @(, @($WP, 'servicePrincipalName')) }
    'configure RBCD'    = @{ Classes = @('computer'); Need = 'any'; Requests = @(, @($WP, 'msDS-AllowedToActOnBehalfOfOtherIdentity')) }
    'DCSync'            = @{ Classes = @('domainDNS'); Need = 'all'; Requests = @(@($CR, 'DS-Replication-Get-Changes'), @($CR, 'DS-Replication-Get-Changes-All')) }
}
"$($objects.Count) objects, $($Capabilities.Count) dangerous capabilities"
```

```text
10 objects, 6 dangerous capabilities
```

The audit asks, for every account in the directory that is not already a Domain Admin, every capability on every object, using tokens built from the real group expansion of Lab 15 and the verified access check:

```powershell
$principals = @(Search-LabDirectory $Contoso -Filter '(objectClass=user)' | ForEach-Object { $_.sAMAccountName } | Sort-Object)
$domainAdmins = "$ContosoSid-512"
$candidates = [ordered]@{}
foreach ($p in $principals) { $t = Get-ContosoToken $Contoso $p; if ($t.Groups -notcontains $domainAdmins) { $candidates[$p] = $t } }

$Expected = @{ 'reset password|alice' = 'help-desk delegation'; 'reset password|bob' = 'help-desk delegation'
               'add members|GG_Finance' = 'managers run their team group' }

"$($candidates.Count) accounts checked ($($principals.Count - $candidates.Count) Domain Admin excluded)`n"
foreach ($obj in $objects.Keys) {
    $class, $sd = $objects[$obj]
    foreach ($capability in $Capabilities.Keys) {
        $c = $Capabilities[$capability]
        if ($c.Classes -notcontains $class) { continue }
        $who = @(foreach ($p in $candidates.Keys) {
            $results = @(foreach ($r in $c.Requests) { Test-DsAllowed $sd $candidates[$p] $r[0] $class $r[1] $Sid[$obj] })
            $hit = if ($c.Need -eq 'all') { $results -notcontains $false } else { $results -contains $true }
            if ($hit) { $p }
        })
        if ($who.Count) {
            $verdict = if ($Expected.ContainsKey("$capability|$obj")) { $Expected["$capability|$obj"] } else { 'REVIEW' }
            '{0,-18} on {1,-20} {2,-30} {3}' -f $capability, $obj, $verdict, ($who -join ', ')
        }
    }
}
```

```text
15 accounts checked (1 Domain Admin excluded)

DCSync             on DC=contoso,DC=test   REVIEW                         svc-reports
add members        on GG_Finance           managers run their team group  dave
add members        on DL_Reports_Modify    REVIEW                         alice, bob, carol, dave, erin, frank
reset password     on alice                help-desk delegation           erin
reset password     on bob                  help-desk delegation           erin
take over (WD/WO)  on svc-sql              REVIEW                         erin
reset password     on svc-sql              REVIEW                         erin
set SPN            on svc-sql              REVIEW                         erin
take over (WD/WO)  on svc-reports          REVIEW                         erin
reset password     on svc-reports          REVIEW                         erin
set SPN            on svc-reports          REVIEW                         erin
configure RBCD     on SQL01                REVIEW                         WEB01$
```

The expected rights show up as expected, and so do all four mistakes, each with the full list of accounts it exposes. The output tells you who could do what, not why — reading the ACEs again explains each line:

- **DCSync for `svc-reports`.** Anyone who learns that service account's password — set four years ago and never expiring — can read every password hash in the domain.
- **`add members` on `DL_Reports_Modify` for all of `GG_Staff`.** Any employee can give themselves write access to the reports.
- **Full control on OU=Service Accounts for `GG_IT`.** Intended as "IT manages service accounts"; it also lets erin take over *every* service account — including `svc-reports`, and with it the DCSync right above. Attack paths chain.
- **`configure RBCD` on SQL01 for `GG_Web_Servers`.** Code running as WEB01's computer account — for example, an IIS application pool using the network identity (Lab 11) — could make itself trusted to impersonate any user to SQL01.

Real tools work the same way at scale: they read every object's `nTSecurityDescriptor`, expand group memberships, and draw the resulting graph of who can take over what.

## 8. On a Real Domain

On a domain-joined machine, the same descriptors can be read with `dsacls` or PowerShell's `AD:` drive (from the RSAT Active Directory module):

```powershell
$computer = Get-CimInstance Win32_ComputerSystem
if (-not $computer.PartOfDomain) {
    'not domain-joined: skipping. On a domain member, for example:'
    '    dsacls "OU=Staff,DC=contoso,DC=test"'
    '    (Get-Acl "AD:\OU=Staff,DC=contoso,DC=test").Access |'
    '        Select-Object IdentityReference, ActiveDirectoryRights, ObjectType, InheritedObjectType, IsInherited'
    "    Get-ADUser -LDAPFilter '(adminCount=1)' | Select-Object SamAccountName"
} elseif (Get-Module -ListAvailable ActiveDirectory) {
    Import-Module ActiveDirectory
    $domain = (Get-ADDomain).DistinguishedName
    "ACEs on the domain object: $(@((Get-Acl "AD:\$domain").Access).Count)"
    "accounts with adminCount=1: $(@(Get-ADUser -LDAPFilter '(adminCount=1)').Count)"
} else {
    'domain-joined, but the RSAT Active Directory module is not installed: dsacls works without it'
}
```

```text
not domain-joined: skipping. On a domain member, for example:
    dsacls "OU=Staff,DC=contoso,DC=test"
    (Get-Acl "AD:\OU=Staff,DC=contoso,DC=test").Access |
        Select-Object IdentityReference, ActiveDirectoryRights, ObjectType, InheritedObjectType, IsInherited
    Get-ADUser -LDAPFilter '(adminCount=1)' | Select-Object SamAccountName
```

## 9. Experiment: Try It Yourself

You can experiment with:
- Granting `GG_HR` write access to `telephoneNumber` only (not the whole property set) on OU=Staff users, and re-running the table in section 5
- Adding a deny ACE for `GG_Contractors` on the *Personal-Information* set *after* an allow on `telephoneNumber` in `$userSd`. Which wins, and why does order matter?
- Changing the help-desk ACEs from `CIIO` to `CI`. What changes on the OU object itself?
- Granting `GG_Staff` the *Self-Membership* validated write (`SW` on `member`) instead of `WP` on `DL_Reports_Modify`. Is it safer? (Hint: what can a member add with it?)
- Adding a fifth mistake of your own to `$objects` and checking that the audit finds it

Try modifying the code above and observe how the results change.

## 10. Conclusion

In this lab, you met directory rights and object ACEs, looked at the object-type access check and verified it against Windows on 2,000 random cases, delegated help-desk rights on an OU and followed them to child objects, watched AdminSDHolder lock them out of a protected account, and audited contoso.test for rights that lead to takeover.

Key takeaways:
- Directory ACEs can target one attribute, a property set, an extended right, and a child class; `CR` and `SW` are rights with names, not bits of data.
- The domain controller checks a tree of object types; a right on a property set covers its attributes.
- Delegation means inheritable object ACEs on an OU, limited to the child class they are for.
- Protected accounts get the AdminSDHolder ACL and no inheritance; the effect outlives group membership.
- WriteDACL, WriteOwner, reset password, write `member`, write SPN, RBCD and DCSync rights are takeover rights; audit them by expanding groups and checking every account.

In the next lab, we follow a Windows authentication across the network: Kerberos, service principal names, and delegation.
