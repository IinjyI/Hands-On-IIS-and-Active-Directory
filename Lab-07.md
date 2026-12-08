# Lab 07: NTFS Inheritance and Effective Access

Nobody sets permissions on every file of a website by hand. You set them on a few folders, and **inheritance** copies them down to everything inside — including files that do not exist yet. Most of the permission problems on a real IIS server are inheritance problems: an ACE that reaches further than intended, one that stops short, a folder that quietly stopped inheriting years ago, or a file that was *moved* into place and kept the permissions of where it came from.

In this lab we write the inheritance rules as a PowerShell function, test it against what NTFS actually writes on a thousand real files and folders, and then use it, together with Lab 06's access check, to answer the question administrators actually ask: *who can do what, where?*

We will cover the following topics:

- Inheritance flags, and Explorer's "Applies to" choices
- How an ACE is copied: generic rights, `CREATOR OWNER`, and NTFS's clean-up
- Implementing inheritance, and checking it against NTFS
- A real site tree, and where each ACE actually lands
- Explicit allow versus inherited deny
- Breaking inheritance: copy or remove
- Moving files: the stale-permissions trap
- Effective access for several principals across a tree

## 1. Inheritance Flags

![](Misc/lab07_inheritance.svg)

Every ACE has a flags field (Lab 06). Five of the flags are about inheritance:

| Flag | SDDL | icacls | Meaning |
|---|---|---|---|
| Object inherit | `OI` | `(OI)` | files inside get a copy |
| Container inherit | `CI` | `(CI)` | subfolders inside get a copy |
| No propagate | `NP` | `(NP)` | the copies themselves do not inherit further: one level only |
| Inherit only | `IO` | `(IO)` | not effective on this object; only a template for children |
| Inherited | `ID` | `(I)` | this ACE was copied from a parent, not set here |

The `ID` flag matters more than it looks. The canonical order from Lab 06 puts explicit ACEs before inherited ones, and Windows decides which is which by this flag. And when permissions are re-applied from a parent, Windows replaces the ACEs marked `ID` and leaves the others alone.

Explorer's *Advanced Security* dialog never shows these flags. It offers an "Applies to" list instead, and each choice is a flag combination. Rather than memorising the table, we can compute it: give a folder a single ACE with each combination, let the inheritance function build a small tree below it, and see where the ACE ends up *effective*. The module's `Get-LabInheritedAces` does the inheriting here; section 3 shows how it works.

```powershell
Import-Module .\WinLab.psm1 -Force

$OI = 0x1; $CI = 0x2; $NP = 0x4; $IO = 0x8; $ID = 0x10
$appliesTo = [ordered]@{
    'This folder only'                                  = ''
    'This folder, subfolders and files'                 = 'OICI'
    'This folder and subfolders'                        = 'CI'
    'This folder and files'                             = 'OI'
    'Subfolders and files only'                         = 'OICIIO'
    'Subfolders only'                                   = 'CIIO'
    'Files only'                                        = 'OIIO'
    'This folder, subfolders and files (one level: NP)' = 'OICINP'
}

function Test-EffectiveOn($Dacl, [string]$Sid) { @($Dacl | Where-Object { $_.Sid -eq $Sid -and -not ($_.Flags -band $IO) }).Count -gt 0 }

function Get-WhereItApplies([string]$FlagsText, [string]$Sid = 'S-1-5-32-545', [string]$Owner = 'S-1-5-18') {
    $flags = 0
    for ($i = 0; $i -lt $FlagsText.Length; $i += 2) { $flags = $flags -bor $AceFlags[$FlagsText.Substring($i, 2)] }
    $folder = @(New-LabAce -Type A -Flags $flags -Mask 0x1200A9 -Sid $Sid)
    $sub     = @(Get-LabInheritedAces $folder -Container -Owner $Owner)
    $file    = @(Get-LabInheritedAces $folder -Owner $Owner)
    $subsub  = @(Get-LabInheritedAces $sub -Container -Owner $Owner)
    $subfile = @(Get-LabInheritedAces $sub -Owner $Owner)
    foreach ($d in @(, $folder) + @(, $sub) + @(, $file) + @(, $subsub) + @(, $subfile)) { Test-EffectiveOn $d $Sid }
}

$columns = 'folder', 'subfolder', 'file', 'sub-sub', 'file in sub'
('{0,-52} {1,-7}' -f 'Applies to', 'flags') + -join ($columns | ForEach-Object { '{0,12}' -f $_ })
foreach ($label in $appliesTo.Keys) {
    $flags = $appliesTo[$label]
    $marks = -join (Get-WhereItApplies $flags | ForEach-Object { '{0,12}' -f $(if ($_) { 'yes' } else { '-' }) })
    '{0,-52} {1,-7}{2}' -f $label, $(if ($flags) { $flags } else { '(none)' }), $marks
}
```

```text
Applies to                                           flags        folder   subfolder        file     sub-sub file in sub
This folder only                                     (none)          yes           -           -           -           -
This folder, subfolders and files                    OICI            yes         yes         yes         yes         yes
This folder and subfolders                           CI              yes         yes           -         yes           -
This folder and files                                OI              yes           -         yes           -         yes
Subfolders and files only                            OICIIO            -         yes         yes         yes         yes
Subfolders only                                      CIIO              -         yes           -         yes           -
Files only                                           OIIO              -           -         yes           -         yes
This folder, subfolders and files (one level: NP)    OICINP          yes         yes         yes           -           -
```

Read the last row with care: `NP` stops the copies from being inheritable, so the ACE reaches the folder's direct children and no further. This is the "Only apply these permissions to objects and/or containers within this container" checkbox, and it surprises people every time it is ticked by accident.

## 2. What Happens When an ACE Is Copied

The copy is not always a plain copy. Three cases change the ACE on its way down:

1. **`CREATOR OWNER` and `CREATOR GROUP`** are placeholders. On the child, they are replaced by the child's actual owner (or primary group). This is how "users can create files, and edit the files they created" is set up.
2. **Generic rights** (`GenericAll`, `GenericRead`...) are mapped to specific rights on the child, because, as Lab 06 showed, an ACE with generic rights grants nothing.
3. In both cases, when the ACE must also keep flowing further down, the child gets *two* ACEs: one effective, mapped or substituted, and one inherit-only template, still generic or still `CREATOR OWNER`, to be copied again.

Lab 06 found exactly such templates on `C:\Windows`. Here is what a new subfolder of `C:\Windows` would receive:

```powershell
$me = (Get-LabToken).User
$windows = ConvertFrom-LabSddl (Get-LabSddl $env:SystemRoot)
$names = @{}
foreach ($sid in @($windows.Dacl | ForEach-Object { $_.Sid })) { $names[$sid] = Resolve-LabSid $sid }
$names[$me] = 'you (the creator)'

'ACEs on C:\Windows that are templates for children:'
$windows.Dacl | Where-Object { $_.Flags -band $IO } | Format-LabAce -Names $names | ForEach-Object { "    $_" }
"`nWhat a new subfolder created by you would inherit:"
Get-LabInheritedAces $windows.Dacl -Container -Owner $me -Group $me | Format-LabAce -Names $names | ForEach-Object { "    $_" }
```

```text
ACEs on C:\Windows that are templates for children:
    ALLOW NT SERVICE\TrustedInstaller  0x10000000 (CI)(IO)
    ALLOW NT AUTHORITY\SYSTEM          0x10000000 (OI)(CI)(IO)
    ALLOW BUILTIN\Administrators       0x10000000 (OI)(CI)(IO)
    ALLOW BUILTIN\Users                0xa0000000 (OI)(CI)(IO)
    ALLOW CREATOR OWNER                0x10000000 (OI)(CI)(IO)
    ALLOW APPLICATION PACKAGE AUTHORITY\ALL APPLICATION PACKAGES 0xa0000000 (OI)(CI)(IO)
    ALLOW APPLICATION PACKAGE AUTHORITY\ALL RESTRICTED APPLICATION PACKAGES 0xa0000000 (OI)(CI)(IO)

What a new subfolder created by you would inherit:
    ALLOW NT SERVICE\TrustedInstaller  F        (ID)
    ALLOW NT SERVICE\TrustedInstaller  0x10000000 (CI)(IO)(ID)
    ALLOW NT AUTHORITY\SYSTEM          F        (ID)
    ALLOW NT AUTHORITY\SYSTEM          0x10000000 (OI)(CI)(IO)(ID)
    ALLOW BUILTIN\Administrators       F        (ID)
    ALLOW BUILTIN\Administrators       0x10000000 (OI)(CI)(IO)(ID)
    ALLOW BUILTIN\Users                RX       (ID)
    ALLOW BUILTIN\Users                0xa0000000 (OI)(CI)(IO)(ID)
    ALLOW you (the creator)            F        (ID)
    ALLOW CREATOR OWNER                0x10000000 (OI)(CI)(IO)(ID)
    ALLOW APPLICATION PACKAGE AUTHORITY\ALL APPLICATION PACKAGES RX       (ID)
    ALLOW APPLICATION PACKAGE AUTHORITY\ALL APPLICATION PACKAGES 0xa0000000 (OI)(CI)(IO)(ID)
    ALLOW APPLICATION PACKAGE AUTHORITY\ALL RESTRICTED APPLICATION PACKAGES RX       (ID)
    ALLOW APPLICATION PACKAGE AUTHORITY\ALL RESTRICTED APPLICATION PACKAGES 0xa0000000 (OI)(CI)(IO)(ID)
```

`CREATOR OWNER` has become *you*, with Full control, and every generic template has turned into an effective ACE (`0x10000000` → `F`, `0xa0000000` → `RX`) plus a template for the next level.

## 3. Implementing Inheritance

The rules above translate into a short function. The first version of it, written straight from the documentation, was wrong on a few percent of real folders. Testing it against NTFS (section 4 shows the test) turned up a rule the documentation does not dwell on: **NTFS cleans up the inherited list**. Each inherited ACE has up to two jobs — to apply on this object, and to flow further down — and NTFS drops a job when an earlier ACE in the list already does it for the same trustee with at least the same rights. An ACE left with no job is not written at all; one left with only the flowing job becomes inherit-only.

For example, if a folder grants Users `Read & execute` to subfolders and files, *and* `Read` to subfolders only, a subfolder gets just the first ACE: the second adds nothing the first does not already do.

```powershell
function Get-LabEffectiveAce($Ace, [string]$Owner, [string]$Group, [string]$Mapping = 'File') {
    # the copy that applies on the child: placeholders replaced, generic rights mapped
    $sid = if ($Ace.Sid -eq $CREATOR_OWNER) { $Owner }
           elseif ($Ace.Sid -eq $CREATOR_GROUP) { if ($Group) { $Group } else { $Ace.Sid } }
           else { $Ace.Sid }
    New-LabAce -Type $Ace.Type -Flags $ID -Mask (ConvertTo-LabSpecificMask $Ace.Mask $Mapping) -Sid $sid
}

function Get-LabInheritedAces {
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$ParentDacl, [switch]$Container,
          [Parameter(Mandatory)][string]$Owner, [string]$Group, [string]$Mapping = 'File')
    $out = New-Object System.Collections.Generic.List[object]
    $covered = {        # does an earlier ACE already do this job, for the same trustee, with at least these rights?
        param($ace, [bool]$inheritable)
        foreach ($e in $out) {
            if ($e.Type -ne $ace.Type -or $e.Sid -ne $ace.Sid -or ($ace.Mask -band -bnot $e.Mask)) { continue }
            if (-not $inheritable -and -not ($e.Flags -band $IO)) { return $true }
            if ($inheritable -and ($e.Flags -band ($OI -bor $CI)) -and -not ($ace.Flags -band ($OI -bor $CI) -band -bnot $e.Flags)) { return $true }
        }
        $false
    }
    $add = {             # NTFS's clean-up: keep only the jobs nobody does yet
        param($ace)
        $appliesHere = -not ($ace.Flags -band $IO)
        $flowsDown = [bool]($ace.Flags -band ($OI -bor $CI))
        if ($appliesHere -and (& $covered $ace $false)) { $appliesHere = $false }
        if ($flowsDown -and (& $covered $ace $true)) { $flowsDown = $false }
        if (-not $appliesHere -and -not $flowsDown) { return }
        $flags = if ($flowsDown) { $ace.Flags } else { $ace.Flags -band -bnot ($OI -bor $CI -bor $IO) }
        if (-not $appliesHere) { $flags = $flags -bor $IO }
        $out.Add((New-LabAce -Type $ace.Type -Flags $flags -Mask $ace.Mask -Sid $ace.Sid))
    }
    foreach ($ace in $ParentDacl) {
        $f = $ace.Flags
        if ($Container) {
            if ($f -band $CI) {
                if ($f -band $NP) {                                          # stop here: effective on this child only
                    & $add (Get-LabEffectiveAce $ace $Owner $Group $Mapping)
                } elseif (($ace.Sid -in $CREATOR_OWNER, $CREATOR_GROUP) -or ($ace.Mask -band 0xF0000000L)) {
                    & $add (Get-LabEffectiveAce $ace $Owner $Group $Mapping)       # applies to the child...
                    & $add (New-LabAce -Type $ace.Type -Flags (($f -band ($OI -bor $CI)) -bor $IO -bor $ID) -Mask $ace.Mask -Sid $ace.Sid)  # ...and keeps flowing
                } else {
                    & $add (New-LabAce -Type $ace.Type -Flags (($f -band ($OI -bor $CI)) -bor $ID) -Mask $ace.Mask -Sid $ace.Sid)
                }
            } elseif (($f -band $OI) -and -not ($f -band $NP)) {             # files-only ACE passes through folders
                & $add (New-LabAce -Type $ace.Type -Flags ($OI -bor $IO -bor $ID) -Mask $ace.Mask -Sid $ace.Sid)
            }
        } elseif ($f -band $OI) {
            & $add (Get-LabEffectiveAce $ace $Owner $Group $Mapping)
        }
    }
    , $out.ToArray()
}
```

The leading comma on the last line returns the list as one array, even when it is empty or has a single ACE. Without it, PowerShell unrolls the array into the pipeline, and a caller that receives "nothing" cannot tell an empty DACL from no answer at all.

## 4. Testing It Against NTFS

The test builds real folder trees. For each trial it creates a folder with a random protected DACL — random allow and deny ACEs, random trustees (including `CREATOR OWNER`, `CREATOR GROUP` and an application pool SID), random inheritance flags and random rights (including generic ones) — then creates a subfolder, a sub-subfolder and a file at every level, and lets NTFS work out their DACLs. Then it compares, ACE for ACE, in order, what NTFS wrote with what `Get-LabInheritedAces` predicts.

```powershell
$rng = New-Object Random 23
function Get-Random1($List) { $List[$rng.Next($List.Count)] }
$trustees = 'BU', 'AU', 'IU', 'NU', 'CO', 'LS', 'NS', 'BG', 'SY', 'BA', 'CG', 'S-1-5-82-1-2-3-4-5'
$flagOptions = 'OICI', 'CI', 'OI', 'OIIO', 'CIIO', 'OICIIO', 'OICINP', 'CINP', 'OINP', '', 'OICIIONP'
$maskOptions = 'FA', 'FR', '0x1200a9', '0x1301bf', '0x100116', 'GA', 'GR', '0x10000', '0x110000'
$paths = 'sub', 'f.txt', 'sub\f.txt', 'sub\deeper', 'sub\deeper\f.txt'

$checked = 0; $exact = 0
for ($trial = 0; $trial -lt 200; $trial++) {
    $aces = "(A;OICI;FA;;;$me)"                         # keep ourselves able to create the tree
    for ($k = $rng.Next(2, 8); $k -gt 0; $k--) {
        $aces += '({0};{1};{2};;;{3})' -f (Get-Random1 'A', 'A', 'A', 'D'), (Get-Random1 $flagOptions), (Get-Random1 $maskOptions), (Get-Random1 $trustees)
    }
    $root = New-LabFolder "winlab-07-trial-$trial" "D:$aces"
    $null = New-Item -ItemType Directory -Path (Join-Path $root 'sub\deeper')
    foreach ($p in $paths) { if ($p.EndsWith('.txt')) { [IO.File]::Create((Join-Path $root $p)).Close() } }

    $rootDacl = (ConvertFrom-LabSddl (Get-LabSddl $root)).Dacl
    foreach ($p in $paths) {
        $predicted = $rootDacl
        foreach ($part in $p.Split('\')) {
            $predicted = Get-LabInheritedAces $predicted -Container:(-not $part.EndsWith('.txt')) -Owner $me -Group $me
        }
        $actual = (ConvertFrom-LabSddl (Get-LabSddl (Join-Path $root $p))).Dacl
        $checked++
        if ((($actual | ConvertTo-LabAceSddl) -join '') -eq (($predicted | ConvertTo-LabAceSddl) -join '')) { $exact++ }
    }
    Remove-LabFolder $root
}
"$exact of $checked real files and folders: Get-LabInheritedAces predicted the DACL exactly (every ACE, in order)"
```

```text
1000 of 1000 real files and folders: Get-LabInheritedAces predicted the DACL exactly (every ACE, in order)
```

Every one matches, so `Get-LabInheritedAces` can stand in for NTFS whenever we need to predict what a folder tree *will* look like — before creating it, or on a server we cannot touch. (The test passes the creator's SID as both owner and primary group, because that is what a local account's token supplies: `G:` in our own files' SDDL is our user SID.)

## 5. A Real Site Tree

Now a tree shaped like a real IIS site, built with `icacls` the way an administrator would:

```
Intranet\                 SYSTEM, Administrators, you: Full · Users: Read & execute · IIS_IUSRS: Read & execute
├── default.htm
├── web.config
├── bin\app.dll
├── App_Data\             + IIS AppPool\IntranetApp: Modify
│   └── orders.db
├── uploads\              + IIS AppPool\IntranetApp: Modify
│   └── report.pdf
└── admin\                inheritance removed; SYSTEM, Administrators, you only
    └── settings.json
```

The application pool account does not exist on this machine (Lab 04), so the obvious command fails:

```powershell
$pool = Get-LabAppPoolSid 'IntranetApp'
$site = New-LabFolder 'winlab-07' "D:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;$me)(A;OICI;0x1200a9;;;BU)(A;OICI;0x1200a9;;;S-1-5-32-568)"
$files = 'default.htm', 'web.config', 'bin\app.dll', 'App_Data\orders.db', 'uploads\report.pdf', 'admin\settings.json'
foreach ($f in $files) {
    $dir = Split-Path (Join-Path $site $f)
    if (-not (Test-Path -LiteralPath $dir)) { $null = New-Item -ItemType Directory -Path $dir }
}

$answer = icacls (Join-Path $site 'App_Data') /grant "*${pool}:(OI)(CI)(M)" 2>&1
"icacls exit code ${LASTEXITCODE}: $(@($answer | ForEach-Object { "$_".Trim() } | Where-Object { $_ })[0])"
```

```text
icacls exit code 1332: Successfully processed 0 files; Failed processing 1 files
```

`icacls` insists on translating every SID it is given into an account name, and refuses (error 1332) when it cannot — even when the SID is written out in full. On a real server the pool exists and `icacls ... /grant "IIS AppPool\IntranetApp:(OI)(CI)(M)"` works. Here, .NET's access-control classes, which take a `SecurityIdentifier` and never need a name, do the same job:

```powershell
function Grant-LabAccess {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Sid, [string]$Rights = 'Modify',
          [string]$Inheritance = 'ContainerInherit,ObjectInherit', [ValidateSet('Allow', 'Deny')][string]$Kind = 'Allow')
    $item = Get-Item -LiteralPath $Path
    $acl = $item.GetAccessControl('Access')              # the DACL only: Set-Acl would also try the SACL
    if ($item.PSIsContainer -eq $false) { $Inheritance = 'None' }
    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
        (New-Object System.Security.Principal.SecurityIdentifier $Sid), $Rights, $Inheritance, 'None', $Kind)
    $acl.AddAccessRule($rule)
    $item.SetAccessControl($acl)
}
```

`Get-Acl` and `Set-Acl` would work too, with one catch: `Set-Acl` writes back the whole security descriptor it was given, and when that includes the audit rules (the SACL), a non-elevated session is refused. Asking for the `'Access'` section only avoids it.

```powershell
foreach ($d in 'App_Data', 'uploads') { Grant-LabAccess (Join-Path $site $d) $pool 'Modify' }
$admin = Join-Path $site 'admin'
$null = icacls $admin /inheritance:r /grant '*S-1-5-18:(OI)(CI)(F)' '*S-1-5-32-544:(OI)(CI)(F)' "*${me}:(OI)(CI)(F)"
foreach ($f in $files) { Set-Content -LiteralPath (Join-Path $site $f) -Value 'placeholder' }

$folders = @($files | ForEach-Object { Split-Path $_ } | Where-Object { $_ } | Sort-Object -Unique)
$nodes = @('') + @($files | Where-Object { -not (Split-Path $_) } | Sort-Object)
foreach ($d in $folders) { $nodes += $d; $nodes += @($files | Where-Object { (Split-Path $_) -eq $d } | Sort-Object) }

$names = @{ $me = 'you'; $pool = 'IntranetApp pool'; 'S-1-5-18' = 'SYSTEM'; 'S-1-5-32-544' = 'Administrators'
            'S-1-5-32-545' = 'Users'; 'S-1-5-32-568' = 'IIS_IUSRS' }
$dacls = @{}
foreach ($n in $nodes) { $dacls[$n] = (ConvertFrom-LabSddl (Get-LabSddl (Join-Path $site $n))).Dacl }
foreach ($n in $nodes) {
    $depth = if ($n) { $n.Split('\').Count } else { 0 }
    $label = if ($n) { Split-Path $n -Leaf } else { 'Intranet' }
    if ($n -notmatch '\.') { $label += '\' }
    $entries = ($dacls[$n] | Where-Object { -not ($_.Flags -band $IO) } | ForEach-Object {
        '{0}:{1}{2}' -f $names[$_.Sid], (Format-LabRights $_.Mask), $(if ($_.Flags -band $ID) { '' } else { '*' }) }) -join ', '
    '{0}{1,-18} {2}' -f ('    ' * $depth), $label, $entries
}
"`n* = explicit ACE; everything else inherited"
```

```text
Intranet\          SYSTEM:F*, Administrators:F*, you:F*, Users:RX*, IIS_IUSRS:RX*
    default.htm        SYSTEM:F, Administrators:F, you:F, Users:RX, IIS_IUSRS:RX
    web.config         SYSTEM:F, Administrators:F, you:F, Users:RX, IIS_IUSRS:RX
    admin\             you:F*, Administrators:F*, SYSTEM:F*
        settings.json      you:F, Administrators:F, SYSTEM:F
    App_Data\          IntranetApp pool:M*, SYSTEM:F, Administrators:F, you:F, Users:RX, IIS_IUSRS:RX
        orders.db          IntranetApp pool:M, SYSTEM:F, Administrators:F, you:F, Users:RX, IIS_IUSRS:RX
    bin\               SYSTEM:F, Administrators:F, you:F, Users:RX, IIS_IUSRS:RX
        app.dll            SYSTEM:F, Administrators:F, you:F, Users:RX, IIS_IUSRS:RX
    uploads\           IntranetApp pool:M*, SYSTEM:F, Administrators:F, you:F, Users:RX, IIS_IUSRS:RX
        report.pdf         IntranetApp pool:M, SYSTEM:F, Administrators:F, you:F, Users:RX, IIS_IUSRS:RX

* = explicit ACE; everything else inherited
```

The same information as a picture, one column per trustee, showing where its ACEs are explicit, where they arrive by inheritance, and where they never reach:

```powershell
$shown = 'S-1-5-32-545', 'S-1-5-32-568', $pool, $me, 'S-1-5-32-544'
$cells = @(); $text = @()
foreach ($n in $nodes) {
    $rowCells = @(); $rowText = @()
    foreach ($sid in $shown) {
        $aces = @($dacls[$n] | Where-Object { $_.Sid -eq $sid -and -not ($_.Flags -band $IO) })
        if (-not $aces) { $rowCells += 'none'; $rowText += '' ; continue }
        $rowCells += $(if (@($aces | Where-Object { -not ($_.Flags -band $ID) })) { 'explicit' } else { 'inherited' })
        $rowText += ($aces | ForEach-Object { Format-LabRights $_.Mask }) -join ','
    }
    $cells += , $rowCells; $text += , $rowText
}
$label = { param($n) if (-not $n) { 'Intranet\' } elseif ($n -match '\.') { $n } else { "$n\" } }   # folders end in \
$rows = $nodes | ForEach-Object { & $label $_ }
Save-LabGrid -Path Misc/lab07_trustees.png -Title 'Where each trustee has an ACE' -Row $rows `
             -Column ($shown | ForEach-Object { $names[$_] }) -Cells $cells -Text $text -CellWidth 110 -Angle 20 `
             -Colors @{ explicit = '#2E7D32'; inherited = '#A5D6A7'; none = '#eeeeee' } `
             -Legend ([ordered]@{ 'explicit ACE' = '#2E7D32'; 'inherited ACE' = '#A5D6A7'; 'no ACE' = '#eeeeee' })
```

```text
saved Misc/lab07_trustees.png
```

![Where each trustee has an ACE](Misc/lab07_trustees.png)

And one trustee at a time:

![](Misc/lab07_inheritance.gif)
</br>
*Dark: an explicit ACE set on that object. Light: inherited from a parent. Grey: no ACE naming this trustee (it may still get access through a group: the pool is in `IIS_IUSRS`) — note how `admin\` cuts every trustee except the three it names, and how the application pool's Modify reaches into `App_Data\` and `uploads\` and nowhere else.*

## 6. Explicit Allow Beats Inherited Deny

Lab 06's canonical order puts explicit ACEs before inherited ones, whatever their type. So an *inherited* deny can be overridden by an *explicit* allow further down. Here a folder denies us writing to any file inside it; then one file gets an explicit allow:

```powershell
$locked = Join-Path $site 'locked'
$null = New-Item -ItemType Directory -Path $locked
foreach ($n in 'frozen.txt', 'exception.txt') { Set-Content -LiteralPath (Join-Path $locked $n) -Value 'data' }
$null = icacls $locked /deny "*${me}:(OI)(IO)(WD,AD)"
$null = icacls (Join-Path $locked 'exception.txt') /grant "*${me}:(WD,AD)"

foreach ($n in 'frozen.txt', 'exception.txt') {
    $p = Join-Path $locked $n
    $n
    (ConvertFrom-LabSddl (Get-LabSddl $p)).Dacl | Format-LabAce -Names $names | ForEach-Object { "     $_" }
    try { [IO.File]::AppendAllText($p, '!'); "     -> append: allowed`n" }
    catch [UnauthorizedAccessException] { "     -> append: denied`n" }
}
```

```text
frozen.txt
     DENY  you                          WD,AD    (ID)
     ALLOW SYSTEM                       F        (ID)
     ALLOW Administrators               F        (ID)
     ALLOW you                          F        (ID)
     ALLOW Users                        RX       (ID)
     ALLOW IIS_IUSRS                    RX       (ID)
     -> append: denied

exception.txt
     ALLOW you                          WD,AD
     DENY  you                          WD,AD    (ID)
     ALLOW SYSTEM                       F        (ID)
     ALLOW Administrators               F        (ID)
     ALLOW you                          F        (ID)
     ALLOW Users                        RX       (ID)
     ALLOW IIS_IUSRS                    RX       (ID)
     -> append: allowed
```

This is intended: the people closest to the data can make exceptions to a policy set higher up. It also means a deny on a parent folder is not a guarantee. If something *must* be blocked everywhere below a folder, the deny has to win on every path — which only removing access (rather than denying it), or explicit denies, can promise.

## 7. Breaking Inheritance: Copy or Remove

A folder can stop inheriting: the DACL gets the *protected* flag (`P` in SDDL). The question Explorer asks at that moment — *convert* inherited permissions into explicit ones, or *remove* them — is easy to answer carelessly. `icacls` has the same two choices:

```powershell
foreach ($option in '/inheritance:d', '/inheritance:r') {
    $folder = Join-Path $site ('break' + $option[-1])
    $null = New-Item -ItemType Directory -Path $folder
    $before = [regex]::Matches(((Get-LabSddl $folder) -split 'D:', 2)[1], '\(').Count
    $null = icacls $folder $option
    $after = ConvertFrom-LabSddl (Get-LabSddl $folder)
    "icacls $option   ($(if ($option[-1] -eq 'd') { 'copy inherited ACEs as explicit' } else { 'remove inherited ACEs' }))"
    "    before: $before ACEs, all inherited"
    "    after : DACL flags '$($after.DaclFlags)', $(@($after.Dacl).Count) ACEs"
    $after.Dacl | Format-LabAce -Names $names | ForEach-Object { "        $_" }
    ''
}
```

```text
icacls /inheritance:d   (copy inherited ACEs as explicit)
    before: 5 ACEs, all inherited
    after : DACL flags 'PAI', 5 ACEs
        ALLOW SYSTEM                       F        (OI)(CI)
        ALLOW Administrators               F        (OI)(CI)
        ALLOW you                          F        (OI)(CI)
        ALLOW Users                        RX       (OI)(CI)
        ALLOW IIS_IUSRS                    RX       (OI)(CI)

icacls /inheritance:r   (remove inherited ACEs)
    before: 5 ACEs, all inherited
    after : DACL flags 'PAI', 0 ACEs
```

`/inheritance:d` (Explorer's *Convert*) keeps access exactly as it was, now as explicit ACEs that no longer follow changes to the parent. `/inheritance:r` (*Remove*) leaves an empty DACL: nobody has access except the owner's implicit right to fix it (Lab 06). The `P` flag is the lasting change in both: from now on, nothing set above this folder will reach it. A forgotten protected folder deep inside a site is a common reason why "we granted the group access to the whole site" did not work.

## 8. Moving Files: The Stale Permissions Trap

What happens to a file's inherited ACEs when it is *moved* to a folder with different permissions? Here a file is created in a folder where Users may read, and moved to one where they may not:

```powershell
$public = Join-Path $site 'public'
$private = Join-Path $site 'private'
$null = New-Item -ItemType Directory -Path $public, $private
$null = icacls $private /inheritance:r /grant '*S-1-5-18:(OI)(CI)(F)' "*${me}:(OI)(CI)(F)"

function Get-UsersEntry([string]$Path) {
    $found = @((ConvertFrom-LabSddl (Get-LabSddl $Path)).Dacl | Where-Object { $_.Sid -eq 'S-1-5-32-545' })
    if ($found) { "Users: $(Format-LabRights $found[0].Mask)" } else { 'Users: no access' }
}

foreach ($case in @(('moved.pdf', 'move'), ('copied.pdf', 'copy'), ('moved-then-reset.pdf', 'move'))) {
    $src = Join-Path $public $case[0]
    Set-Content -LiteralPath $src -Value 'quarterly figures'
    $dst = Join-Path $private $case[0]
    if ($case[1] -eq 'move') { Move-Item -LiteralPath $src -Destination $dst } else { Copy-Item -LiteralPath $src -Destination $dst }
    '{0,-22} {1} into private\  ->  {2}' -f $case[0], $(if ($case[1] -eq 'move') { 'moved' } else { 'copied' }), (Get-UsersEntry $dst)
}

$fixed = Join-Path $private 'moved-then-reset.pdf'
$null = icacls $fixed /reset
'{0,-22} after icacls /reset  ->  {1}' -f 'moved-then-reset.pdf', (Get-UsersEntry $fixed)
```

```text
moved.pdf              moved into private\  ->  Users: RX
copied.pdf             copied into private\  ->  Users: no access
moved-then-reset.pdf   moved into private\  ->  Users: RX
moved-then-reset.pdf   after icacls /reset  ->  Users: no access
```

A move within a volume does not rewrite the security descriptor: the file keeps its old *inherited* ACEs, still marked `ID`, as if it were still in `public\`. A copy creates a new file, which inherits from its new parent. `icacls /reset` (or Explorer re-applying the parent's permissions) replaces the stale ACEs.

For IIS this is a real deployment hazard. A build copied to a staging folder and then *moved* into the site keeps the staging folder's permissions — which may be wider, or narrower, than the site's.

## 9. Effective Access

Finally, the question the whole lab leads to: for each principal, what can they actually do on each object in the tree? `Test-LabAccess` with `MAXIMUM_ALLOWED` (Lab 06) answers it per object. Our own token is real; the others are constructed (Lab 05), since we cannot log on as them:

```powershell
$principals = [ordered]@{
    'you (real token)' = Get-LabToken
    'IntranetApp pool' = New-LabToken -User $pool -Groups $WorkerGroups
    'a staff member'   = New-LabToken -User 'S-1-5-21-1-2-3-1105' -Groups 'S-1-1-0', 'S-1-5-11', 'S-1-5-4', 'S-1-5-32-545'
    'a guest'          = New-LabToken -User 'S-1-5-21-1-2-3-501' -Groups 'S-1-1-0', 'S-1-5-32-546'
}
$levels = @(@('-', 0L), @('R', 0x120089L), @('RX', 0x1200A9L), @('M', 0x1301BFL), @('F', 0x1F01FFL))   # icacls names
function Get-Level([int64]$Granted) {
    $best = 0
    for ($i = 0; $i -lt $levels.Count; $i++) { if (($Granted -band $levels[$i][1]) -eq $levels[$i][1]) { $best = $i } }
    $best
}

$tree = $nodes + 'locked\frozen.txt', 'private\moved.pdf', 'private\moved-then-reset.pdf'
$sddls = @{}; foreach ($n in $tree) { $sddls[$n] = Get-LabSddl (Join-Path $site $n) }
$cells = @(); $text = @(); $mismatches = 0
foreach ($who in $principals.Keys) {
    $row = foreach ($n in $tree) {
        $r = Test-LabAccess (ConvertFrom-LabSddl $sddls[$n]) $principals[$who] $MAXIMUM_ALLOWED
        if ($who -like 'you*') {
            $w = Test-LabWindowsAccess $sddls[$n] $MAXIMUM_ALLOWED
            if ($r.Allowed -ne $w.Allowed -or $r.Granted -ne $w.Granted) { $mismatches++ }
        }
        Get-Level $r.Granted
    }
    $cells += , @($row); $text += , @($row | ForEach-Object { $levels[$_][0] })
}
"for our own token, Test-LabAccess and Windows disagreed on $mismatches of $($tree.Count) objects"

Save-LabGrid -Path Misc/lab07_effective.png -Row @($principals.Keys) -CellWidth 52 -Angle 40 -Cells $cells -Text $text `
             -Column ($tree | ForEach-Object { & $label $_ }) `
             -Title 'Effective access: real DACLs, one real and three constructed tokens' `
             -Colors @{ '0' = '#eeeeee'; '1' = '#d9f0a3'; '2' = '#addd8e'; '3' = '#41ab5d'; '4' = '#006837' } `
             -Legend ([ordered]@{ '- none' = '#eeeeee'; 'R read' = '#d9f0a3'; 'RX read & execute' = '#addd8e'; 'M modify' = '#41ab5d'; 'F full' = '#006837' })
```

```text
for our own token, Test-LabAccess and Windows disagreed on 0 of 14 objects
saved Misc/lab07_effective.png
```

![Effective access across the site tree](Misc/lab07_effective.png)

The map reads like an audit:

- **The application pool** can modify `App_Data\` and `uploads\`, read the rest of the site, and cannot touch `admin\`. That is the least-privilege shape Lab 11 builds on purpose.
- **A staff member** reads everything Users can read — including `web.config`, which on a real server would often hold connection strings. Granting `Users` read on a site folder is a habit worth questioning.
- **A guest** has nothing, because nothing grants `Guests` or `Everyone` anything.
- **You** have full control everywhere except `locked\frozen.txt`, where section 6's inherited deny takes away writing.
- **`private\moved.pdf`** is readable by staff although `private\` grants them nothing: section 8's stale ACE, caught by the audit. Its reset twin is not.

```powershell
foreach ($path in $site, (Join-Path ([IO.Path]::GetTempPath()) 'winlab-06')) { Remove-LabFolder $path }
'lab folders removed'
```

```text
lab folders removed
```

## 10. Experiment: Try It Yourself

You can experiment with:
- Adding `CREATOR OWNER` with Modify `(OI)(CI)(IO)` to `uploads\`, creating a file there, and checking who the new file grants Modify to
- Adding a `Files only` deny for the application pool's Execute right on `uploads\`, and checking the effective-access map
- Running the random test with `NP` flags only, and with only deny ACEs
- Re-running section 8 with `[IO.File]::Move` instead of `Move-Item`, and across two drives if you have them. What changes?
- Building the effective-access map for `C:\inetpub` on a machine with IIS installed

Try modifying the code above and observe how the results change.

## 11. Conclusion

In this lab, you mapped Explorer's "Applies to" choices to inheritance flags, implemented inheritance as NTFS does it (clean-up included) and verified it on a thousand real objects, followed ACEs through a real site tree, and computed effective access for several principals.

Key takeaways:
- `OI` and `CI` say where copies go; `NP` stops after one level; `IO` makes an ACE a template only; `ID` marks a copy.
- `CREATOR OWNER` and generic rights are resolved when copied, leaving an effective ACE and a template.
- NTFS drops inherited ACEs that add nothing to earlier ones.
- An explicit allow beats an inherited deny, because explicit ACEs come first.
- Protecting a DACL (breaking inheritance) is a lasting cut; "remove" leaves nothing but the owner.
- A moved file keeps its old inherited ACEs until they are reset; a copied file inherits afresh.
- `icacls` refuses SIDs it cannot translate to a name; .NET's `SecurityIdentifier` (or the account's name, on the real server) works.
- Effective access is the access check run with `MAXIMUM_ALLOWED`, object by object.

In the next lab, we leave the file system and look at how a web request reaches Windows in the first place: HTTP, and the kernel driver that listens for it.
