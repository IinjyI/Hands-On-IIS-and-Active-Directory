# Lab 06: Security Descriptors and the Access Check

Lab 05 looked at one half of every access decision: the token, which says who is asking. This lab is about the other half — the **security descriptor** attached to every file, folder, registry key, service, process, share and Active Directory object, which says who may do what — and about the algorithm that compares the two.

That algorithm, `AccessCheck`, is short. It is also responsible for almost every "but I *gave* them permission" puzzle in Windows administration, because it reads the rules in order and stops early. By the end of this lab we will have written it in PowerShell and checked it against the real one, case by case.

We will cover the following topics:

- The parts of a security descriptor, and of an access control entry
- Access masks: thirty-two bits of rights, and the generic rights that stand for groups of them
- SDDL: reading a real security descriptor as text, and parsing it by hand
- The access check algorithm, implemented by hand
- Verifying it against Windows' own `AccessCheck` over thousands of random cases
- Why ACE order matters, watched step by step
- Real files: canonical order, the owner's implicit rights, and a `Deny Write` that also denies reading

## 1. The Security Descriptor

![](Misc/lab06_sd.svg)

A security descriptor has four parts:

- **Owner** — a SID. The owner can always read and change the object's permissions, whatever they say (we saw this at the end of Lab 01).
- **Primary group** — a SID kept for POSIX compatibility. Windows itself does not use it for access decisions.
- **DACL** (discretionary access control list) — an *ordered* list of access control entries (ACEs), each allowing or denying a set of rights to one SID. This is what people mean by "the permissions".
- **SACL** (system access control list) — auditing rules, plus the integrity label from Lab 05.

Each ACE has a type (allow, deny, or one of the object-specific variants Lab 16 covers), inheritance flags (Lab 07), an access mask, and a SID.

Two special cases are worth remembering from the start, because they are opposites that look alike:

| DACL | Meaning |
|---|---|
| **No DACL at all** (a "NULL DACL") | No restrictions: everyone gets every right. |
| **An empty DACL** (present, zero ACEs) | Nothing is allowed to anyone (except the owner's implicit rights). |

## 2. Access Masks

An access mask is a 32-bit number in which each bit is one right. The low 16 bits are *specific* to the type of object; the next few are *standard* rights shared by every object type; the top four are *generic* rights. `WinLab.psm1` keeps the file and folder rights in `$FileRights`, a table of name to bit; decoding a mask means listing the bits it contains:

```powershell
Import-Module .\WinLab.psm1 -Force

$FileRights.GetEnumerator() | ForEach-Object { '0x{0:x8}  {1}' -f $_.Value, $_.Key }

function ConvertTo-LabRightNames {
    param([Parameter(Mandatory)][int64]$Mask, [System.Collections.IDictionary]$Table = $FileRights)
    $known = 0L
    foreach ($e in $Table.GetEnumerator()) {
        $known = $known -bor $e.Value
        if ($Mask -band $e.Value) { $e.Key }
    }
    $unknown = $Mask -band -bnot $known
    if ($unknown) { '0x{0:x}' -f $unknown }
}

"`n0x1200a9 = $((ConvertTo-LabRightNames 0x1200a9) -join ', ')"
```

```text
0x00000001  ReadData/ListDirectory
0x00000002  WriteData/AddFile
0x00000004  AppendData/AddSubdirectory
0x00000008  ReadExtendedAttributes
0x00000010  WriteExtendedAttributes
0x00000020  Execute/Traverse
0x00000040  DeleteSubdirectoriesAndFiles
0x00000080  ReadAttributes
0x00000100  WriteAttributes
0x00010000  Delete
0x00020000  ReadPermissions
0x00040000  ChangePermissions
0x00080000  TakeOwnership
0x00100000  Synchronize
0x01000000  AccessSystemSecurity
0x02000000  MaximumAllowed
0x10000000  GenericAll
0x20000000  GenericExecute
0x40000000  GenericWrite
0x80000000  GenericRead

0x1200a9 = ReadData/ListDirectory, ReadExtendedAttributes, Execute/Traverse, ReadAttributes, ReadPermissions, Synchronize
```

All masks in this series are 64-bit integers (`[int64]`, or a number with an `L` suffix). Windows PowerShell 5.1 reads `0x80000000` as a *negative* 32-bit number, and a negative mask makes `-band` give surprising answers; the `L` keeps every bit where it belongs.

The permission names in the file security dialog — *Read*, *Modify*, *Full control* — are not rights themselves. Each is a fixed combination of bits. .NET publishes the combinations as the `FileSystemRights` enumeration, so we can read the real values and draw which bits each contains:

```powershell
$named = 'ListDirectory', 'Read', 'ReadAndExecute', 'Write', 'Modify', 'FullControl'
$values = [ordered]@{}
foreach ($n in $named) { $values[$n] = [int64][Security.AccessControl.FileSystemRights]::$n }
$values.GetEnumerator() | ForEach-Object { '{0,-15} 0x{1:x6}' -f $_.Key, $_.Value }

$bits = @(0..8 | ForEach-Object { [int64][Math]::Pow(2, $_) }) + @($DELETE, $READ_CONTROL, $WRITE_DAC, $WRITE_OWNER, $SYNCHRONIZE)
$bitName = @{}; foreach ($e in $FileRights.GetEnumerator()) { $bitName[$e.Value] = $e.Key.Split('/')[0] }
$cells = foreach ($v in $values.Values) { , @($bits | ForEach-Object { [int][bool]($v -band $_) }) }
Save-LabGrid -Path Misc/lab06_rights.png -Title 'Which bits each named file permission contains' `
             -Row $named -Column ($bits | ForEach-Object { $bitName[$_] }) -Cells $cells `
             -Colors @{ '1' = '#55A868'; '0' = '#eeeeee' } -CellWidth 44
```

```text
ListDirectory   0x000001
Read            0x020089
ReadAndExecute  0x0200a9
Write           0x000116
Modify          0x0301bf
FullControl     0x1f01ff
saved Misc/lab06_rights.png
```

![Which bits each named file permission contains](Misc/lab06_rights.png)

Two things stand out. *Modify* is everything in *Full control* except `ChangePermissions`, `TakeOwnership` and `DeleteSubdirectoriesAndFiles` — so a user with Modify can delete files but cannot give themselves more rights. (Only *Full control* contains `Synchronize` in this enumeration; when .NET writes an *allow* rule it adds `Synchronize` to the others, and section 8 shows why it leaves it out of *deny* rules.) And *Read* includes `ReadPermissions`: being able to read a file means being able to see who else can.

The **generic rights** (`GenericRead`, `GenericWrite`, `GenericExecute`, `GenericAll`) are shorthand. Each object type maps them to its own specific rights. `$GenericMappings` holds the mappings for files and for directory objects (Lab 16), and the mapping itself is four `if`s:

```powershell
function ConvertTo-LabSpecificMask {
    param([Parameter(Mandatory)][int64]$Mask, [ValidateSet('File', 'Ds')][string]$Mapping = 'File')
    $m = $GenericMappings[$Mapping]                  # GenericRead, GenericWrite, GenericExecute, GenericAll
    $out = $Mask -band -bnot ($GENERIC_READ -bor $GENERIC_WRITE -bor $GENERIC_EXECUTE -bor $GENERIC_ALL)
    if ($Mask -band $GENERIC_READ) { $out = $out -bor $m[0] }
    if ($Mask -band $GENERIC_WRITE) { $out = $out -bor $m[1] }
    if ($Mask -band $GENERIC_EXECUTE) { $out = $out -bor $m[2] }
    if ($Mask -band $GENERIC_ALL) { $out = $out -bor $m[3] }
    $out
}

foreach ($g in @(('GenericRead', $GENERIC_READ), ('GenericWrite', $GENERIC_WRITE),
                 ('GenericExecute', $GENERIC_EXECUTE), ('GenericAll', $GENERIC_ALL))) {
    $mapped = ConvertTo-LabSpecificMask $g[1]
    '{0,-15} -> 0x{1:x6}  {2}' -f $g[0], $mapped, ((ConvertTo-LabRightNames $mapped) -join ', ')
}
```

```text
GenericRead     -> 0x120089  ReadData/ListDirectory, ReadExtendedAttributes, ReadAttributes, ReadPermissions, Synchronize
GenericWrite    -> 0x120116  WriteData/AddFile, AppendData/AddSubdirectory, WriteExtendedAttributes, WriteAttributes, ReadPermissions, Synchronize
GenericExecute  -> 0x1200a0  Execute/Traverse, ReadAttributes, ReadPermissions, Synchronize
GenericAll      -> 0x1f01ff  ReadData/ListDirectory, WriteData/AddFile, AppendData/AddSubdirectory, ReadExtendedAttributes, WriteExtendedAttributes, Execute/Traverse, DeleteSubdirectoriesAndFiles, ReadAttributes, WriteAttributes, Delete, ReadPermissions, ChangePermissions, TakeOwnership, Synchronize
```

Note that every generic mapping includes `Synchronize` (`0x100000`), and that `GenericWrite` includes `ReadPermissions`. Section 8 shows why that detail matters in practice.

## 3. SDDL: Security Descriptors as Text

The **Security Descriptor Definition Language** writes a whole security descriptor as one string. It is what `icacls /save`, Group Policy, service configuration (`sc.exe sdshow`) and HTTP.sys's URL reservations (Lab 08) use, and it is the most precise way to read a permission set. Here is the security descriptor of the Windows folder itself, read through the Win32 API with the module's `Get-LabSddl`:

```powershell
$windowsSddl = Get-LabSddl $env:SystemRoot
$windowsSddl
```

```text
O:S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464G:S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464D:PAI(A;;FA;;;S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464)(A;CIIO;GA;;;S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464)(A;;0x1301bf;;;SY)(A;OICIIO;GA;;;SY)(A;;0x1301bf;;;BA)(A;OICIIO;GA;;;BA)(A;;0x1200a9;;;BU)(A;OICIIO;GXGR;;;BU)(A;OICIIO;GA;;;CO)(A;;0x1200a9;;;AC)(A;OICIIO;GXGR;;;AC)(A;;0x1200a9;;;S-1-15-2-2)(A;OICIIO;GXGR;;;S-1-15-2-2)
```

(`Get-Acl` has an `.Sddl` property too, but it is .NET's re-rendering of the ACL, which can list the ACEs in a different order from the one stored on disk. In this lab, order is the whole point.)

The structure is `O:<owner>G:<group>D:<flags>(ace)(ace)...`, and each ACE is `(type;flags;rights;object guid;inherited object guid;SID)`. Well-known SIDs and common rights have two-letter abbreviations (`SY` is SYSTEM, `BA` Administrators, `FA` file-all-access...). The module keeps the SID abbreviations in `$SddlSids`; the flag and rights abbreviations are short enough to show here, with a parser written by hand:

```powershell
$AceFlags = [ordered]@{ OI = 0x1; CI = 0x2; NP = 0x4; IO = 0x8; ID = 0x10; SA = 0x40; FA = 0x80 }
$SddlRights = [ordered]@{
    GA = $GENERIC_ALL; GR = $GENERIC_READ; GW = $GENERIC_WRITE; GX = $GENERIC_EXECUTE
    RC = $READ_CONTROL; SD = $DELETE; WD = $WRITE_DAC; WO = $WRITE_OWNER
    CC = 0x1L; DC = 0x2L; LC = 0x4L; SW = 0x8L; RP = 0x10L; WP = 0x20L; DT = 0x40L; LO = 0x80L; CR = 0x100L
    FA = 0x1F01FFL; FR = 0x120089L; FW = 0x120116L; FX = 0x1200A0L
    KA = 0xF003FL; KR = 0x20019L; KW = 0x20006L; KX = 0x20019L
}

function Resolve-LabSddlSid([string]$Text, [string]$DomainSid) {
    $Text = $Text.Trim()
    if ($Text -match '^S-') { return $Text.ToUpperInvariant() }
    if ($SddlSids.Contains($Text)) { return $SddlSids[$Text] }
    if ($SddlDomainRids.ContainsKey($Text) -and $DomainSid) { return "$DomainSid-$($SddlDomainRids[$Text])" }
    $Text                                    # unknown alias: keep it visible rather than guess
}

function ConvertFrom-LabAce([string]$Text, [string]$DomainSid) {
    $f = $Text.Trim('(', ')').Split(';')     # type; flags; rights; object guid; inherited object guid; SID
    $flags = 0
    for ($i = 0; $i -lt $f[1].Length; $i += 2) { $flags = $flags -bor $AceFlags[$f[1].Substring($i, 2)] }
    $rights = $f[2].Trim()
    $mask = 0L
    if ($rights -match '^\d') { $mask = [int64]$rights }             # a number: 0x1301bf
    else { for ($i = 0; $i -lt $rights.Length; $i += 2) { $mask = $mask -bor $SddlRights[$rights.Substring($i, 2)] } }
    New-LabAce -Type $f[0] -Flags $flags -Mask $mask -Sid (Resolve-LabSddlSid $f[5] $DomainSid) `
               -ObjectType $f[3] -InheritedObjectType $f[4]
}

function ConvertFrom-LabSddl([string]$Sddl, [string]$DomainSid) {
    $parts = @{}                             # O:, G:, D:, S: - each runs to the next one outside parentheses
    foreach ($m in [regex]::Matches($Sddl.Trim(), '([OGDS]):(.*?)(?=[OGDS]:(?![^(]*\))|$)')) {
        $parts[$m.Groups[1].Value] = $m.Groups[2].Value
    }
    $acl = {
        param($text)
        if ($text.StartsWith('NO_ACCESS_CONTROL')) { return @{ Aces = $null; Flags = '' } }
        $flags = if ($text.Contains('(')) { $text.Substring(0, $text.IndexOf('(')) } else { $text }
        $aces = @([regex]::Matches($text, '\([^)]*\)') | ForEach-Object { ConvertFrom-LabAce $_.Value $DomainSid })
        @{ Aces = $aces; Flags = $flags }
    }
    $sd = [pscustomobject]@{ PSTypeName = 'WinLab.SecurityDescriptor'; Owner = $null; Group = $null
                             Dacl = $null; DaclFlags = ''; Sacl = $null; SaclFlags = '' }
    if ($parts.ContainsKey('O')) { $sd.Owner = Resolve-LabSddlSid $parts['O'] $DomainSid }
    if ($parts.ContainsKey('G')) { $sd.Group = Resolve-LabSddlSid $parts['G'] $DomainSid }
    if ($parts.ContainsKey('D')) { $d = & $acl $parts['D']; $sd.Dacl = $d.Aces; $sd.DaclFlags = $d.Flags }
    if ($parts.ContainsKey('S')) { $s = & $acl $parts['S']; $sd.Sacl = $s.Aces; $sd.SaclFlags = $s.Flags }
    $sd                                      # no D: part at all behaves exactly like a NULL DACL
}
```

`New-LabAce` (from the module) just bundles the fields into an object. The module's `Format-LabAce` prints an ACE on one line, using `icacls`'s abbreviations for the rights (`F`, `M`, `RX`, `R`, `W`...):

```powershell
$sd = ConvertFrom-LabSddl $windowsSddl
$names = @{}
foreach ($sid in @($sd.Owner) + @($sd.Dacl | ForEach-Object { $_.Sid })) { $names[$sid] = Resolve-LabSid $sid }

"owner: $($names[$sd.Owner])"
"      (and the SID of NT SERVICE\TrustedInstaller, computed as in Lab 04, is the same: $((Get-LabServiceSid 'TrustedInstaller') -eq $sd.Owner))`n"
$sd.Dacl | Format-LabAce -Names $names
```

```text
owner: NT SERVICE\TrustedInstaller
      (and the SID of NT SERVICE\TrustedInstaller, computed as in Lab 04, is the same: True)

ALLOW NT SERVICE\TrustedInstaller  F
ALLOW NT SERVICE\TrustedInstaller  0x10000000 (CI)(IO)
ALLOW NT AUTHORITY\SYSTEM          M
ALLOW NT AUTHORITY\SYSTEM          0x10000000 (OI)(CI)(IO)
ALLOW BUILTIN\Administrators       M
ALLOW BUILTIN\Administrators       0x10000000 (OI)(CI)(IO)
ALLOW BUILTIN\Users                RX
ALLOW BUILTIN\Users                0xa0000000 (OI)(CI)(IO)
ALLOW CREATOR OWNER                0x10000000 (OI)(CI)(IO)
ALLOW APPLICATION PACKAGE AUTHORITY\ALL APPLICATION PACKAGES RX
ALLOW APPLICATION PACKAGE AUTHORITY\ALL APPLICATION PACKAGES 0xa0000000 (OI)(CI)(IO)
ALLOW APPLICATION PACKAGE AUTHORITY\ALL RESTRICTED APPLICATION PACKAGES RX
ALLOW APPLICATION PACKAGE AUTHORITY\ALL RESTRICTED APPLICATION PACKAGES 0xa0000000 (OI)(CI)(IO)
```

Notice that the inherit-only ACEs (`IO`) hold *generic* rights such as `0x10000000` (GenericAll): they are templates for child objects, mapped to specific rights when they are copied down (Lab 07).

The owner of `C:\Windows` is not Administrators and not SYSTEM, but `NT SERVICE\TrustedInstaller` — the virtual account of the Windows Modules Installer service. That is why even an elevated administrator cannot simply delete system files: they are not the owner, and they are granted less than Full control. The SID is exactly the one Lab 04's `Get-LabServiceSid` computes.

To check the parser, compare it with Windows' own SDDL parser (exposed in .NET as `RawSecurityDescriptor`) on several real descriptors:

```powershell
function ConvertFrom-SddlByWindows([string]$Sddl) {
    $raw = New-Object Security.AccessControl.RawSecurityDescriptor $Sddl
    $kinds = @{ AccessAllowed = 'A'; AccessDenied = 'D' }
    foreach ($ace in $raw.DiscretionaryAcl) {
        '{0};{1};{2};{3}' -f $kinds["$($ace.AceType)"], [int]$ace.AceFlags, ([int64]$ace.AccessMask -band 0xFFFFFFFFL), $ace.SecurityIdentifier.Value
    }
}
function ConvertFrom-SddlByHand([string]$Sddl) {
    foreach ($ace in (ConvertFrom-LabSddl $Sddl).Dacl) { '{0};{1};{2};{3}' -f $ace.Type, $ace.Flags, $ace.Mask, $ace.Sid }
}

$samples = [ordered]@{
    'C:\Windows'                  = $windowsSddl
    'the TEMP folder'             = Get-LabSddl $env:TEMP
    'this lab file'               = Get-LabSddl (Resolve-Path .\Lab-06.md).Path
    'an HTTP.sys URL reservation' = 'D:(A;;GX;;;WD)'
    'a hand-written one'          = 'O:BAG:SYD:PAI(D;OICI;0x116;;;BG)(A;OICIIO;GA;;;CO)(A;;0x1301bf;;;S-1-5-82-1-2-3-4-5)'
}
foreach ($label in $samples.Keys) {
    $ours = @(ConvertFrom-SddlByHand $samples[$label])
    $theirs = @(ConvertFrom-SddlByWindows $samples[$label])
    '{0,-28} {1,2} ACEs   identical to Windows: {2}' -f $label, $ours.Count, (($ours -join '|') -ceq ($theirs -join '|'))
}
```

```text
C:\Windows                   13 ACEs   identical to Windows: True
the TEMP folder               3 ACEs   identical to Windows: True
this lab file                 4 ACEs   identical to Windows: True
an HTTP.sys URL reservation   1 ACEs   identical to Windows: True
a hand-written one            3 ACEs   identical to Windows: True
```

## 4. The Access Check Algorithm

Here is the decision procedure, in the order Windows applies it:

1. **No DACL** → grant everything asked for.
2. **The owner's implicit rights.** If the token's user (or an enabled group) is the owner, `ReadPermissions` and `ChangePermissions` are granted up front — *unless* the DACL contains an ACE for the special `OWNER RIGHTS` SID, in which case those ACEs decide what the owner gets.
3. **Walk the DACL in order**, skipping inherit-only ACEs and ACEs whose SID is not in the token. A *deny-only* group (Lab 05) matches deny ACEs but never allow ACEs.
   - An **allow** ACE grants its bits. If every requested right has now been granted → **access granted**, stop.
   - A **deny** ACE that covers *any requested right not yet granted* → **access denied**, stop.
4. **End of the DACL** with some right still not granted → **access denied**.

Step 3 is the whole story of ACE ordering: a deny ACE only matters if it is reached before the rights it denies have already been granted.

There is also a second mode. Asking for `MAXIMUM_ALLOWED` instead of specific rights reads the *whole* DACL and returns everything the token would be granted — how the "Effective Access" tab, and Lab 07's effective-access calculator, work.

```powershell
function Test-LabAccess {
    param([Parameter(Mandatory)]$SecurityDescriptor, [Parameter(Mandatory)]$Token,
          [Parameter(Mandatory)][int64]$Desired, [ValidateSet('File', 'Ds')][string]$Mapping = 'File')
    $sd = $SecurityDescriptor
    $result = { param($allowed, $granted) [pscustomobject]@{ Allowed = $allowed; Granted = [int64]$granted } }
    $want = ConvertTo-LabSpecificMask $Desired $Mapping           # generic rights in the request are mapped
    $wantMax = [bool]($want -band $MAXIMUM_ALLOWED)
    $want = $want -band -bnot $MAXIMUM_ALLOWED

    if ($null -eq $sd.Dacl) {                                   # 1. NULL DACL: everything is allowed
        $granted = if ($wantMax) { $GenericMappings[$Mapping][3] } else { $want }
        return & $result $true ($granted -bor $want)
    }
    $enabled = @($Token.User) + @($Token.Groups)
    $all = $enabled + @($Token.DenyOnly)
    $isOwner = $enabled -contains $sd.Owner
    $ownerRightsAce = @($sd.Dacl | Where-Object { $_.Sid -eq $OWNER_RIGHTS -and -not ($_.Flags -band $AceFlags.IO) }).Count -gt 0

    $granted = 0L; $denied = 0L; $remaining = $want
    if ($isOwner -and -not $ownerRightsAce) {                   # 2. the owner's implicit rights
        $granted = $READ_CONTROL -bor $WRITE_DAC
        $remaining = $remaining -band -bnot $granted
    }
    foreach ($ace in $sd.Dacl) {                                # 3. the walk
        if (($ace.Flags -band $AceFlags.IO) -or $ace.Type -notin 'A', 'D') { continue }   # inherit-only: not for this object
        $isDeny = $ace.Type -eq 'D'
        if ($ace.Sid -eq $OWNER_RIGHTS) { $applies = $isOwner }
        elseif ($isDeny) { $applies = $all -contains $ace.Sid }           # deny-only groups still match deny ACEs
        else { $applies = $enabled -contains $ace.Sid }
        if (-not $applies) { continue }
        if ($wantMax) {                                         # MAXIMUM_ALLOWED: read everything, first ACE per bit wins
            if ($isDeny) { $denied = $denied -bor ($ace.Mask -band -bnot $granted) }
            else { $granted = $granted -bor ($ace.Mask -band -bnot $denied) }
            continue
        }
        if ($isDeny) {
            if ($ace.Mask -band $remaining) { return & $result $false 0 }
        } else {
            $granted = $granted -bor ($ace.Mask -band $want)
            $remaining = $remaining -band -bnot $ace.Mask
            if (-not $remaining) { return & $result $true $want }
        }
    }
    if ($wantMax) {                                             # 4. the end of the DACL
        if (($want -band -bnot $granted) -or -not $granted) { return & $result $false 0 }
        return & $result $true $granted
    }
    if (-not $remaining) { & $result $true $want } else { & $result $false 0 }
}
```

## 5. Checking It Against Windows

Windows exposes the real algorithm as the Win32 function `AccessCheck`. Given a security descriptor and a token, it returns exactly what the kernel would decide. The module's `Test-LabWindowsAccess` calls it with this process's own token — the one from Lab 05 — so we can put the same question to both implementations.

First, a set of hand-picked cases, each probing one rule:

```powershell
$token = Get-LabToken
$me = $token.User
$READ = 0x120089L; $WRITE = 0x120116L; $ALL = 0x1F01FFL

$cases = @(
    @('Users may read; ask to read',                         'O:SYG:SYD:(A;;FR;;;BU)',                  $READ),
    @('Users may read; ask to write',                        'O:SYG:SYD:(A;;FR;;;BU)',                  $WRITE),
    @('deny me write, then allow me all; ask to write',      "O:SYG:SYD:(D;;FW;;;$me)(A;;FA;;;$me)",    $WRITE),
    @('allow me all, then deny me write; ask to write',      "O:SYG:SYD:(A;;FA;;;$me)(D;;FW;;;$me)",    $WRITE),
    @('Administrators may do all (deny-only for us)',        'O:SYG:SYD:(A;;FA;;;BA)',                  $READ),
    @('deny Administrators read, then allow me all',         "O:SYG:SYD:(D;;FR;;;BA)(A;;FA;;;$me)",     $READ),
    @('empty DACL',                                          'O:SYG:SYD:',                              $READ),
    @('no DACL at all',                                      'O:SYG:SY',                                $ALL),
    @('I am owner, empty DACL; ask read+change permissions', "O:${me}G:SYD:",                           ($READ_CONTROL -bor $WRITE_DAC)),
    @('as above, but OWNER RIGHTS may only read',            "O:${me}G:SYD:(A;;FR;;;OW)",               ($READ_CONTROL -bor $WRITE_DAC)),
    @('an ACE granting me GenericAll; ask to read',          "O:SYG:SYD:(A;;GA;;;$me)",                 $READ),
    @('an inherit-only ACE granting me all; ask to read',    "O:SYG:SYD:(A;OICIIO;FA;;;$me)",           $READ)
)
$verdict = { param($r) if ($r.Allowed) { 'granted' } else { 'denied' } }
'{0,-54} {1,-8} {2}' -f 'case', 'ours', 'Windows'
foreach ($c in $cases) {
    $ours = Test-LabAccess (ConvertFrom-LabSddl $c[1]) $token $c[2]
    $theirs = Test-LabWindowsAccess $c[1] $c[2]
    $same = $ours.Allowed -eq $theirs.Allowed -and $ours.Granted -eq $theirs.Granted
    '{0,-54} {1,-8} {2,-8}{3}' -f $c[0], (& $verdict $ours), (& $verdict $theirs), $(if ($same) { '' } else { '   <-- DIFFERENT' })
}
```

```text
case                                                   ours     Windows
Users may read; ask to read                            granted  granted
Users may read; ask to write                           denied   denied
deny me write, then allow me all; ask to write         denied   denied
allow me all, then deny me write; ask to write         granted  granted
Administrators may do all (deny-only for us)           denied   denied
deny Administrators read, then allow me all            denied   denied
empty DACL                                             denied   denied
no DACL at all                                         granted  granted
I am owner, empty DACL; ask read+change permissions    granted  granted
as above, but OWNER RIGHTS may only read               denied   denied
an ACE granting me GenericAll; ask to read             denied   denied
an inherit-only ACE granting me all; ask to read       denied   denied
```

Each line is worth reading slowly. The third and fourth are the same two ACEs in opposite orders, with opposite outcomes. The fifth and sixth are the deny-only rule from Lab 05 in action. The tenth shows `OWNER RIGHTS` replacing the owner's implicit rights. And the eleventh is a subtle one: **generic rights inside an ACE grant nothing.** Windows maps generic rights in the *request*, but expects ACEs to contain specific rights already; an ACE that still says `GenericAll` matches no specific right. (Inheritance does the mapping when ACEs are copied to child objects — Lab 07.)

Twelve cases are a start. To be confident, compare the two on thousands of random security descriptors — random owners, random ACE types, orders, flags, rights and SIDs (including SIDs not in our token, deny-only groups and `OWNER RIGHTS`), and random requests including `MAXIMUM_ALLOWED`:

```powershell
$rng = New-Object Random 6
function Get-Random1($List) { $List[$rng.Next($List.Count)] }

$trustees = $me, 'WD', 'AU', 'BU', 'IU', 'BA', 'BG', 'NU', 'OW', 'S-1-5-21-1-2-3-1001'
$rights = 'FR', 'FW', 'FX', 'FA', 'GA', 'GR', '0x1', '0x2', '0x4', '0x116', '0x20000', '0x40000',
          '0x10000', '0x100000', '0x1301bf', '0x1200a9'
$requests = 0x1L, 0x2L, $READ, $WRITE, $ALL, $READ_CONTROL, $WRITE_DAC, ($READ_CONTROL -bor $WRITE_DAC), $DELETE,
            $GENERIC_READ, $GENERIC_WRITE, $GENERIC_ALL, $MAXIMUM_ALLOWED, ($MAXIMUM_ALLOWED -bor 0x1L)
$aceFlagChoices = '', '', '', 'IO', 'OICI', 'ID'

$total = 3000
$agree = 0; $granted = 0; $denied = 0
$disagreements = New-Object System.Collections.Generic.List[string]
$clock = [Diagnostics.Stopwatch]::StartNew()
for ($i = 0; $i -lt $total; $i++) {
    $aces = -join @(for ($k = $rng.Next(0, 7); $k -gt 0; $k--) {
        '({0};{1};{2};;;{3})' -f (Get-Random1 'A', 'A', 'D'), (Get-Random1 $aceFlagChoices), (Get-Random1 $rights), (Get-Random1 $trustees)
    })
    $sddl = "O:$(Get-Random1 'SY', 'BU', 'BA', $me)G:SY" + $(if ($rng.NextDouble() -lt 0.03) { '' } else { "D:$aces" })
    $desired = Get-Random1 $requests
    $ours = Test-LabAccess (ConvertFrom-LabSddl $sddl) $token $desired
    $theirs = Test-LabWindowsAccess $sddl $desired
    if ($ours.Allowed -eq $theirs.Allowed -and $ours.Granted -eq $theirs.Granted) {
        $agree++
        if ($theirs.Allowed) { $granted++ } else { $denied++ }
    } else {
        $disagreements.Add(('{0} desired=0x{1:x} ours={2}/0x{3:x} Windows={4}/0x{5:x}' -f $sddl, $desired, $ours.Allowed, $ours.Granted, $theirs.Allowed, $theirs.Granted))
    }
}
"$agree of $total random cases agree with Windows exactly (decision and granted mask)"
"   $granted granted, $denied denied"
$disagreements | Select-Object -First 5 | ForEach-Object { "  DISAGREE: $_" }
```

```text
3000 of 3000 random cases agree with Windows exactly (decision and granted mask)
   812 granted, 2188 denied
```

Every case agrees, including the granted mask in `MAXIMUM_ALLOWED` mode. From here on, the series uses `Test-LabAccess` wherever it needs to evaluate a token that is not ours — an application pool, a domain user, an anonymous visitor — with confidence that it decides exactly as Windows would.

## 6. Watching the Walk

The ordering rule is easier to see than to read. Below, the same token asks for read and write access to two files whose DACLs contain the same four ACEs, in two different orders. `Show-AccessWalk` follows the algorithm one ACE at a time, and after each step lists the requested rights still needed (in `icacls`'s abbreviations):

```powershell
function Show-AccessWalk([string]$Sddl, $Token, [int64]$Desired, [hashtable]$Labels) {
    $enabled = @($Token.User) + @($Token.Groups)
    $all = $enabled + @($Token.DenyOnly)
    $needed = { param($mask) $n = @($IcaclsSpecific.GetEnumerator() | Where-Object { $mask -band $_.Value } | ForEach-Object { $_.Key })
                if ($n) { $n -join ' ' } else { '(nothing)' } }
    $remaining = $Desired
    $i = 0
    "   still needed: $(& $needed $remaining)"
    foreach ($ace in (ConvertFrom-LabSddl $Sddl).Dacl) {
        $i++
        $line = '{0}. {1} {2,-7} {3,-3} ' -f $i, $(if ($ace.IsDeny) { 'DENY ' } else { 'ALLOW' }), $Labels[$ace.Sid], (Format-LabRights $ace.Mask)
        $sids = if ($ace.IsDeny) { $all } else { $enabled }
        if ($sids -notcontains $ace.Sid) { "$line not my SID: skip"; continue }
        if ($ace.IsDeny -and ($ace.Mask -band $remaining)) { "$line DENY hits a right still needed -> ACCESS DENIED"; return }
        if ($ace.IsDeny) { "$line deny, but nothing it covers is still needed"; continue }
        $remaining = $remaining -band -bnot $ace.Mask
        "$line allow -> still needed: $(& $needed $remaining)"
        if (-not $remaining) { '   everything granted -> ACCESS GRANTED (the rest of the DACL is never read)'; return }
    }
    '   end of the DACL -> ACCESS DENIED'
}

$desired = 0x1L -bor 0x2L -bor 0x4L -bor 0x8L -bor 0x10L -bor 0x80L -bor 0x100L -bor $READ_CONTROL -bor $SYNCHRONIZE
$labels = @{ $me = 'me'; 'S-1-5-32-546' = 'Guests'; 'S-1-5-32-545' = 'Users' }
$denyGuests = '(D;;FA;;;BG)'; $denyMe = "(D;;0x116;;;$me)"; $allowUsers = '(A;;FR;;;BU)'; $allowMe = "(A;;FA;;;$me)"

'Canonical order: deny first'
Show-AccessWalk ('O:SYG:SYD:' + $denyGuests + $denyMe + $allowUsers + $allowMe) $token $desired $labels
"`nSame ACEs, allows first"
Show-AccessWalk ('O:SYG:SYD:' + $allowUsers + $denyGuests + $allowMe + $denyMe) $token $desired $labels
```

```text
Canonical order: deny first
   still needed: RD WD AD REA WEA RA WA RC S
1. DENY  Guests  F    not my SID: skip
2. DENY  me      W    DENY hits a right still needed -> ACCESS DENIED

Same ACEs, allows first
   still needed: RD WD AD REA WEA RA WA RC S
1. ALLOW Users   R    allow -> still needed: WD AD WEA WA
2. DENY  Guests  F    not my SID: skip
3. ALLOW me      F    allow -> still needed: (nothing)
   everything granted -> ACCESS GRANTED (the rest of the DACL is never read)
```

The same walk, animated:

![](Misc/lab06_access_check.gif)
</br>
*The same token, the same four ACEs, two orders. In the top DACL the deny for "me" is reached while write rights are still needed: denied. In the bottom one, every right has been granted before the deny is ever read: granted.*

This is why Windows defines a **canonical order** for DACLs, and why every Windows tool writes ACEs in it:

1. explicit deny ACEs
2. explicit allow ACEs
3. inherited deny ACEs
4. inherited allow ACEs

In canonical order, an explicit deny always wins over an explicit allow — and an explicit allow always beats an *inherited* deny, which Lab 07 uses.

## 7. Real Files: Canonical Order

`icacls` always writes canonical order, whatever order you give it the rules in. Grant first, deny second:

```powershell
$folder = New-LabFolder 'winlab-06' "D:(A;OICI;FA;;;$me)(A;OICI;FA;;;SY)"
$path = Join-Path $folder 'canonical.txt'
Set-Content -LiteralPath $path -Value 'hello'

$null = icacls $path /inheritance:r /grant "*${me}:(F)"
$null = icacls $path /deny "*${me}:(WD,AD,WEA,WA)"
((Get-LabSddl $path) -split 'D:', 2)[1].Replace($me, 'ME')
```

```text
PAI(D;;DCLCRPCR;;;ME)(A;;0x1f00e9;;;ME)
```

The deny ACE comes first, even though it was added last. `icacls` also took the denied rights out of the existing allow ACE: `0x1f00e9` is Full control minus the four write rights. To see what happens when the order is *wrong*, the module's `Set-LabFileDacl` writes a DACL exactly as given, bypassing the tools that would fix it. A file whose DACL allows us everything first and denies writing second:

```powershell
$path2 = Join-Path $folder 'non-canonical.txt'
Set-Content -LiteralPath $path2 -Value 'hello'
Set-LabFileDacl $path2 "D:(A;;FA;;;$me)(D;;0x116;;;$me)"
"DACL : $(((Get-LabSddl $path2) -split 'D:', 2)[1].Replace($me, 'ME'))"
"Is this canonical, according to .NET? $((Get-Acl -LiteralPath $path2).AreAccessRulesCanonical)"

foreach ($p in $path, $path2) {
    try {
        [IO.File]::AppendAllText($p, ' world')
        '{0,-18} append: allowed' -f (Split-Path $p -Leaf)
    } catch [UnauthorizedAccessException] {
        '{0,-18} append: denied' -f (Split-Path $p -Leaf)
    }
}
```

```text
DACL : (A;;FA;;;ME)(D;;DCLCRPCR;;;ME)
Is this canonical, according to .NET? False
canonical.txt      append: denied
non-canonical.txt  append: allowed
```

The same two rules, opposite outcomes, on real files, exactly as `AccessCheck` predicted. Windows Explorer refuses to edit a DACL like the second one ("the permissions are incorrectly ordered") and offers to reorder it. You will meet such DACLs in practice when a script or application writes ACLs directly through the API.

## 8. Real Files: Two Surprises

**The owner can always fix the permissions.** Give ourselves an explicit deny of *everything*, as the only ACE:

```powershell
$path3 = Join-Path $folder 'denied.txt'
Set-Content -LiteralPath $path3 -Value 'secret'
Set-LabFileDacl $path3 "D:(D;;FA;;;$me)"
try { $null = [IO.File]::ReadAllText($path3) } catch [UnauthorizedAccessException] { 'reading the file: denied' }
"reading its permissions: $(((Get-LabSddl $path3) -split 'D:', 2)[1].Replace($me, 'ME'))"
Set-LabFileDacl $path3 "D:(A;;FA;;;$me)"
"after rewriting the DACL: $([IO.File]::ReadAllText($path3).Trim())"
```

```text
reading the file: denied
reading its permissions: (D;;FA;;;ME)
after rewriting the DACL: secret
```

Denied the file, but still able to read and rewrite its DACL: rule 2 of the algorithm, the owner's implicit `ReadPermissions` and `ChangePermissions`. A deny ACE cannot take them away, because they are granted *before* the DACL is read. Only an `OWNER RIGHTS` ACE (or changing the owner) can.

**`Deny Write` can deny reading too.** The obvious way to stop someone writing a file is `icacls file /deny user:(W)`. Compare it with denying the four specific write rights:

```powershell
foreach ($spec in '(W)', '(WD,AD,WEA,WA)') {
    $p = Join-Path $folder "test-$($spec.Length).txt"
    Set-Content -LiteralPath $p -Value 'data'
    $null = icacls $p /deny "*${me}:$spec"
    $ace = (ConvertFrom-LabSddl (Get-LabSddl $p)).Dacl[0]
    $read = try { $null = [IO.File]::ReadAllText($p); 'allowed' } catch [UnauthorizedAccessException] { 'DENIED' }
    '{0,-22} ACE mask 0x{1:x6} = {2}' -f "deny $spec", $ace.Mask, ((ConvertTo-LabRightNames $ace.Mask) -join ', ')
    '{0,-22} reading the file: {1}' -f '', $read
    ''
}
```

```text
deny (W)               ACE mask 0x100116 = WriteData/AddFile, AppendData/AddSubdirectory, WriteExtendedAttributes, WriteAttributes, Synchronize
                       reading the file: DENIED

deny (WD,AD,WEA,WA)    ACE mask 0x000116 = WriteData/AddFile, AppendData/AddSubdirectory, WriteExtendedAttributes, WriteAttributes
                       reading the file: allowed
```

`icacls`'s `(W)` is the *generic* write mapping, and it includes `Synchronize` (and `ReadPermissions`). Opening a file for reading also asks for `Synchronize`, so a deny on it blocks reads as well. The Explorer permission dialog, and .NET's `FileSystemAccessRule` (used by `Set-Acl`), avoid this: a *deny* rule they write has `Synchronize` removed, which is what the second line does by hand. If a "write-protected" share suddenly cannot be read either, check the mask of the deny ACE.

Notice also how Windows wrote that second mask in the SDDL printed in section 7: `DCLCRPCR`. Those are Active Directory right names (`DeleteChild`, `ListChildren`, `ReadProperty`, `ControlAccess`) — the same bits mean different things on different object types, and SDDL only has one set of abbreviations. Lab 16 returns to this.

```powershell
Remove-LabFolder $folder                   # resets the deny ACEs first, then deletes
"lab folder removed: $(-not (Test-Path -LiteralPath $folder))"
```

```text
lab folder removed: True
```

## 9. Experiment: Try It Yourself

You can experiment with:
- Adding an `(A;;FA;;;OW)` ACE to `denied.txt` and repeating section 8. Can the owner still rewrite the DACL?
- Writing a DACL with *only* inherited-looking ACEs (`ID` flag) and one explicit deny after them, and checking what `AreAccessRulesCanonical` says
- Running the random test with `MAXIMUM_ALLOWED` requests only, and counting how many distinct granted masks appear (`Group-Object` does the counting)
- Extending `Show-AccessWalk` to support `MAXIMUM_ALLOWED`
- Running `sc.exe sdshow Spooler` and parsing the service's security descriptor with `ConvertFrom-LabSddl`. Which mask means "start the service"?

Try modifying the code above and observe how the results change.

## 10. Conclusion

In this lab, you took a security descriptor apart, decoded access masks and generic rights, parsed SDDL by hand and checked the parser against Windows, implemented the access check, and verified it against the real `AccessCheck` on thousands of random cases — then watched order, ownership and generic rights change outcomes on real files.

Key takeaways:
- A security descriptor is an owner, a group, a DACL and a SACL. No DACL means no restrictions; an empty DACL means no access.
- Named permissions (Read, Modify, Full control) are fixed combinations of 32 rights bits; generic rights are shorthand mapped per object type.
- The access check walks the DACL in order and stops as soon as everything is granted, or as soon as a deny hits a right still needed.
- Canonical order (explicit deny, explicit allow, inherited deny, inherited allow) makes deny win — but only because it comes first.
- Deny-only groups match deny ACEs only. Generic rights inside an ACE match nothing.
- The owner can always read and change permissions, unless an `OWNER RIGHTS` ACE says otherwise.
- `icacls /deny (W)` also denies `Synchronize`, and with it, reading.

In the next lab, we will see how ACEs flow from folders to the files inside them, and compute effective access across a whole tree.
