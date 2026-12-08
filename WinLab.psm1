<#
WinLab: the lab bench for Hands-On IIS Hosting and Active Directory Permissions.

Every function in this module is built by hand, and explained, in one of the labs
first; the lab is named in each function's synopsis. From then on, later labs
import it from here instead of redefining it. That is the rule the series follows
throughout: build it by hand once, check it against Windows, then reuse it.

Nothing in here needs administrator rights, IIS, or an Active Directory domain.
It runs in Windows PowerShell 5.1, which every supported Windows version includes.
Import it from the repository folder:

    Import-Module .\WinLab.psm1 -Force
#>

# ---------------------------------------------------------------------------
# Privacy (Lab 05)
# ---------------------------------------------------------------------------

function Hide-LabEmail {
    <#
    .SYNOPSIS
    Mask e-mail addresses, such as a Microsoft account sign-in name, before printing (Lab 05).
    Addresses in the reserved .test domain (contoso.test) are examples and stay readable.
    #>
    param([Parameter(ValueFromPipeline)][AllowEmptyString()][AllowNull()][string]$Text)
    process { [regex]::Replace("$Text", '[\w.+-]+@(?!(?:[\w-]+\.)*test(?![\w.-]))[\w-]+(?:\.[\w-]+)+', '<email redacted>') }
}

# ---------------------------------------------------------------------------
# Security identifiers (Lab 04)
# ---------------------------------------------------------------------------

function ConvertTo-LabSidBytes {
    <#
    .SYNOPSIS
    String SID -> the binary form Windows stores in tokens, ACLs and AD (Lab 04).
    #>
    param([Parameter(Mandatory)][string]$Sid)
    $parts = $Sid.Split('-')
    if ($parts.Count -lt 3 -or $parts[0] -ne 'S') { throw "not a SID: '$Sid'" }
    $authority = [uint64]$parts[2]
    $subs = @($parts | Select-Object -Skip 3 | ForEach-Object { [uint32]$_ })
    $bytes = New-Object System.Collections.Generic.List[byte]
    $bytes.Add([byte]$parts[1])
    $bytes.Add([byte]$subs.Count)
    for ($i = 5; $i -ge 0; $i--) { $bytes.Add([byte](($authority -shr (8 * $i)) -band 0xFF)) }   # big-endian
    foreach ($s in $subs) { $bytes.AddRange([BitConverter]::GetBytes([uint32]$s)) }               # little-endian
    , $bytes.ToArray()
}

function ConvertFrom-LabSidBytes {
    <#
    .SYNOPSIS
    Binary SID -> 'S-1-5-...' (Lab 04).
    #>
    param([Parameter(Mandatory)][byte[]]$Bytes)
    [uint64]$authority = 0
    for ($i = 2; $i -lt 8; $i++) { $authority = ($authority -shl 8) -bor $Bytes[$i] }
    $auth = if ($authority -lt 4294967296) { "$authority" } else { '0x{0:x}' -f $authority }
    $subs = for ($i = 0; $i -lt $Bytes[1]; $i++) { '-' + [BitConverter]::ToUInt32($Bytes, 8 + 4 * $i) }
    "S-$($Bytes[0])-$auth" + ($subs -join '')
}

function ConvertTo-LabHex {
    <#
    .SYNOPSIS
    Bytes as space-separated hex pairs, e.g. '01 05 00 00' (Lab 04).
    #>
    param([Parameter(Mandatory)][AllowEmptyCollection()][byte[]]$Bytes)
    ($Bytes | ForEach-Object { '{0:x2}' -f $_ }) -join ' '
}

function Get-LabWindowsSidBytes {
    <#
    .SYNOPSIS
    Ask Windows (through .NET) for the binary form of a SID, to check ConvertTo-LabSidBytes (Lab 04).
    #>
    param([Parameter(Mandatory)][string]$Sid)
    $s = New-Object System.Security.Principal.SecurityIdentifier $Sid
    $bytes = New-Object byte[] $s.BinaryLength
    $s.GetBinaryForm($bytes, 0)
    , $bytes
}

function Get-LabVirtualSid {
    <#
    .SYNOPSIS
    S-1-5-<rid>- followed by the SHA-1 of the name, read as five 32-bit numbers (Lab 04).
    Service SIDs (S-1-5-80) hash the upper-cased name; IIS application pool SIDs (S-1-5-82) the lower-cased one.
    #>
    param([Parameter(Mandatory)][int]$PrefixRid, [Parameter(Mandatory)][string]$Name,
          [ValidateSet('Upper', 'Lower')][string]$Case = 'Upper')
    $text = if ($Case -eq 'Upper') { $Name.ToUpperInvariant() } else { $Name.ToLowerInvariant() }
    $sha1 = [System.Security.Cryptography.SHA1]::Create()
    $digest = $sha1.ComputeHash([Text.Encoding]::Unicode.GetBytes($text))
    $subs = 0..4 | ForEach-Object { [BitConverter]::ToUInt32($digest, 4 * $_) }
    "S-1-5-$PrefixRid-" + ($subs -join '-')
}

function Get-LabServiceSid {
    <#
    .SYNOPSIS
    The SID of 'NT SERVICE\<name>', as `sc.exe showsid` prints it (Lab 04).
    #>
    param([Parameter(Mandatory)][string]$Name)
    Get-LabVirtualSid -PrefixRid 80 -Name $Name -Case Upper
}

function Get-LabAppPoolSid {
    <#
    .SYNOPSIS
    The SID of 'IIS AppPool\<name>', the identity behind ApplicationPoolIdentity (Lab 04).
    #>
    param([Parameter(Mandatory)][string]$Name)
    Get-LabVirtualSid -PrefixRid 82 -Name $Name -Case Lower
}

# Two-letter SID aliases used in SDDL (Lab 06). Domain-relative ones (DA, DU...) need a domain SID.
$SddlSids = [ordered]@{
    WD = 'S-1-1-0'; CO = 'S-1-3-0'; CG = 'S-1-3-1'; OW = 'S-1-3-4'
    NU = 'S-1-5-2'; IU = 'S-1-5-4'; SU = 'S-1-5-6'; AN = 'S-1-5-7'
    PS = 'S-1-5-10'; AU = 'S-1-5-11'; RC = 'S-1-5-12'; SY = 'S-1-5-18'
    LS = 'S-1-5-19'; NS = 'S-1-5-20'; WR = 'S-1-5-33'
    BA = 'S-1-5-32-544'; BU = 'S-1-5-32-545'; BG = 'S-1-5-32-546'
    PU = 'S-1-5-32-547'; AO = 'S-1-5-32-548'; SO = 'S-1-5-32-549'
    PO = 'S-1-5-32-550'; BO = 'S-1-5-32-551'; RE = 'S-1-5-32-552'
    RU = 'S-1-5-32-554'; RD = 'S-1-5-32-555'; NO = 'S-1-5-32-556'
    IS = 'S-1-5-32-568'; ER = 'S-1-5-32-573'; AC = 'S-1-15-2-1'
}
$SddlDomainRids = @{ LA = 500; LG = 501; DA = 512; DU = 513; DG = 514; DC = 515
                     DD = 516; CA = 517; SA = 518; EA = 519; PA = 520 }

$WellKnownNames = @{
    'S-1-1-0' = 'Everyone'; 'S-1-3-0' = 'CREATOR OWNER'; 'S-1-3-1' = 'CREATOR GROUP'
    'S-1-3-4' = 'OWNER RIGHTS'; 'S-1-5-2' = 'NETWORK'; 'S-1-5-4' = 'INTERACTIVE'
    'S-1-5-6' = 'SERVICE'; 'S-1-5-7' = 'ANONYMOUS LOGON'; 'S-1-5-10' = 'SELF'
    'S-1-5-11' = 'Authenticated Users'; 'S-1-5-15' = 'This Organization'
    'S-1-5-17' = 'IUSR'; 'S-1-5-18' = 'SYSTEM'; 'S-1-5-19' = 'LOCAL SERVICE'
    'S-1-5-20' = 'NETWORK SERVICE'; 'S-1-5-32-544' = 'Administrators'
    'S-1-5-32-545' = 'Users'; 'S-1-5-32-546' = 'Guests'; 'S-1-5-32-568' = 'IIS_IUSRS'
}

function Get-LabFriendlyName {
    <#
    .SYNOPSIS
    A readable label for a SID: a name from -Names, a well-known name, or the SID itself (Lab 06).
    #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Sid, [hashtable]$Names)
    if ($Names -and $Names.ContainsKey($Sid)) { return $Names[$Sid] }
    if ($WellKnownNames.ContainsKey($Sid)) { return $WellKnownNames[$Sid] }
    $Sid
}

# ---------------------------------------------------------------------------
# Access masks (Lab 06). Masks are [int64] throughout: Windows PowerShell 5.1
# reads 0x80000000 as a negative [int], so the constants carry an L suffix.
# ---------------------------------------------------------------------------

$GENERIC_READ = 0x80000000L; $GENERIC_WRITE = 0x40000000L; $GENERIC_EXECUTE = 0x20000000L; $GENERIC_ALL = 0x10000000L
$MAXIMUM_ALLOWED = 0x02000000L; $ACCESS_SYSTEM_SECURITY = 0x01000000L
$DELETE = 0x10000L; $READ_CONTROL = 0x20000L; $WRITE_DAC = 0x40000L; $WRITE_OWNER = 0x80000L; $SYNCHRONIZE = 0x100000L

# name -> bit, for files and folders, in bit order
$FileRights = [ordered]@{
    'ReadData/ListDirectory' = 0x1L; 'WriteData/AddFile' = 0x2L; 'AppendData/AddSubdirectory' = 0x4L
    'ReadExtendedAttributes' = 0x8L; 'WriteExtendedAttributes' = 0x10L; 'Execute/Traverse' = 0x20L
    'DeleteSubdirectoriesAndFiles' = 0x40L; 'ReadAttributes' = 0x80L; 'WriteAttributes' = 0x100L
    'Delete' = $DELETE; 'ReadPermissions' = $READ_CONTROL; 'ChangePermissions' = $WRITE_DAC
    'TakeOwnership' = $WRITE_OWNER; 'Synchronize' = $SYNCHRONIZE
    'AccessSystemSecurity' = $ACCESS_SYSTEM_SECURITY; 'MaximumAllowed' = $MAXIMUM_ALLOWED
    'GenericAll' = $GENERIC_ALL; 'GenericExecute' = $GENERIC_EXECUTE
    'GenericWrite' = $GENERIC_WRITE; 'GenericRead' = $GENERIC_READ
}

# name -> bit, for Active Directory objects (Lab 16): the same bits, different meanings
$DsRights = [ordered]@{
    'CreateChild' = 0x1L; 'DeleteChild' = 0x2L; 'ListChildren' = 0x4L; 'Self (validated write)' = 0x8L
    'ReadProperty' = 0x10L; 'WriteProperty' = 0x20L; 'DeleteTree' = 0x40L; 'ListObject' = 0x80L
    'ControlAccess (extended right)' = 0x100L
    'Delete' = $DELETE; 'ReadPermissions' = $READ_CONTROL; 'ModifyPermissions' = $WRITE_DAC
    'ModifyOwner' = $WRITE_OWNER; 'GenericAll' = $GENERIC_ALL; 'GenericExecute' = $GENERIC_EXECUTE
    'GenericWrite' = $GENERIC_WRITE; 'GenericRead' = $GENERIC_READ
}

# GenericRead, GenericWrite, GenericExecute, GenericAll -> specific rights, per object type
$GenericMappings = @{
    File = @(0x120089L, 0x120116L, 0x1200A0L, 0x1F01FFL)
    Ds   = @(0x20094L, 0x20028L, 0x20004L, 0xF01FFL)
}

# The named file permissions, as icacls abbreviates them (largest first, so the best match wins)
$IcaclsNames = [ordered]@{ F = 0x1F01FFL; M = 0x1301BFL; RX = 0x1200A9L; R = 0x120089L; W = 0x100116L; D = 0x10000L }
$IcaclsSpecific = [ordered]@{ RD = 0x1L; WD = 0x2L; AD = 0x4L; REA = 0x8L; WEA = 0x10L; X = 0x20L
                              DC = 0x40L; RA = 0x80L; WA = 0x100L; DE = 0x10000L; RC = 0x20000L
                              WDAC = 0x40000L; WO = 0x80000L; S = 0x100000L }

function ConvertTo-LabRightNames {
    <#
    .SYNOPSIS
    Split an access mask into the names of its bits (Lab 06).
    #>
    param([Parameter(Mandatory)][int64]$Mask, [System.Collections.IDictionary]$Table = $FileRights)
    $known = 0L
    foreach ($e in $Table.GetEnumerator()) {
        $known = $known -bor $e.Value
        if ($Mask -band $e.Value) { $e.Key }
    }
    $unknown = $Mask -band -bnot $known
    if ($unknown) { '0x{0:x}' -f $unknown }
}

function ConvertTo-LabSpecificMask {
    <#
    .SYNOPSIS
    Replace generic bits with the specific rights they stand for (Lab 06).
    #>
    param([Parameter(Mandatory)][int64]$Mask, [ValidateSet('File', 'Ds')][string]$Mapping = 'File')
    $m = $GenericMappings[$Mapping]
    $out = $Mask -band -bnot ($GENERIC_READ -bor $GENERIC_WRITE -bor $GENERIC_EXECUTE -bor $GENERIC_ALL)
    if ($Mask -band $GENERIC_READ) { $out = $out -bor $m[0] }
    if ($Mask -band $GENERIC_WRITE) { $out = $out -bor $m[1] }
    if ($Mask -band $GENERIC_EXECUTE) { $out = $out -bor $m[2] }
    if ($Mask -band $GENERIC_ALL) { $out = $out -bor $m[3] }
    $out
}

function Format-LabRights {
    <#
    .SYNOPSIS
    icacls-style short name for a file access mask: F, M, RX, R, W, or the parts (Lab 07).
    #>
    param([Parameter(Mandatory)][int64]$Mask)
    foreach ($e in $IcaclsNames.GetEnumerator()) { if ($Mask -eq $e.Value) { return $e.Key } }
    $parts = New-Object System.Collections.Generic.List[string]
    $rest = $Mask -band -bnot $SYNCHRONIZE
    foreach ($e in $IcaclsNames.GetEnumerator()) {
        $v = $e.Value -band -bnot $SYNCHRONIZE
        if (($rest -band $v) -eq $v) { $parts.Add($e.Key); $rest = $rest -band -bnot $v }
    }
    foreach ($e in $IcaclsSpecific.GetEnumerator()) {                 # what is left, one right at a time
        if (($rest -band $e.Value) -and $e.Value -ne $SYNCHRONIZE) { $parts.Add($e.Key); $rest = $rest -band -bnot $e.Value }
    }
    if ($rest) { $parts.Add(('0x{0:x}' -f $rest)) }
    if ($parts.Count) { $parts -join ',' } else { '-' }
}

# ---------------------------------------------------------------------------
# SDDL and security descriptors (Lab 06)
# ---------------------------------------------------------------------------

$AceFlags = [ordered]@{ OI = 0x1; CI = 0x2; NP = 0x4; IO = 0x8; ID = 0x10; SA = 0x40; FA = 0x80 }
$OI = 0x1; $CI = 0x2; $NP = 0x4; $IO = 0x8; $ID = 0x10        # module-internal shorthands

$SddlRights = [ordered]@{
    GA = $GENERIC_ALL; GR = $GENERIC_READ; GW = $GENERIC_WRITE; GX = $GENERIC_EXECUTE
    RC = $READ_CONTROL; SD = $DELETE; WD = $WRITE_DAC; WO = $WRITE_OWNER
    CC = 0x1L; DC = 0x2L; LC = 0x4L; SW = 0x8L; RP = 0x10L; WP = 0x20L
    DT = 0x40L; LO = 0x80L; CR = 0x100L
    FA = 0x1F01FFL; FR = 0x120089L; FW = 0x120116L; FX = 0x1200A0L
    KA = 0xF003FL; KR = 0x20019L; KW = 0x20006L; KX = 0x20019L
}

if (-not (Get-TypeData -TypeName WinLab.Ace)) {
    Update-TypeData -TypeName WinLab.Ace -MemberType ScriptProperty -MemberName IsAllow -Value { $this.Type -in 'A', 'OA' }
    Update-TypeData -TypeName WinLab.Ace -MemberType ScriptProperty -MemberName IsDeny -Value { $this.Type -in 'D', 'OD' }
    Update-TypeData -TypeName WinLab.Ace -DefaultDisplayPropertySet Type, Flags, Mask, Sid
}

function New-LabAce {
    <#
    .SYNOPSIS
    One access control entry (Lab 06). Object ACEs (OA/OD) also carry GUIDs (Lab 16).
    Type: 'A' allow, 'D' deny, 'OA'/'OD' object allow/deny, 'AU' audit...
    #>
    param([Parameter(Mandatory)][string]$Type, [int]$Flags = 0, [int64]$Mask = 0,
          [Parameter(Mandatory)][string]$Sid, [string]$ObjectType, [string]$InheritedObjectType)
    [pscustomobject]@{
        PSTypeName = 'WinLab.Ace'; Type = $Type; Flags = $Flags; Mask = $Mask; Sid = $Sid
        ObjectType = $(if ($ObjectType) { $ObjectType.ToLowerInvariant() } else { $null })
        InheritedObjectType = $(if ($InheritedObjectType) { $InheritedObjectType.ToLowerInvariant() } else { $null })
    }
}

function ConvertTo-LabSddlSid {
    param([string]$Sid)
    foreach ($e in $SddlSids.GetEnumerator()) { if ($e.Value -eq $Sid) { return $e.Key } }
    $Sid
}

function ConvertTo-LabAceSddl {
    <#
    .SYNOPSIS
    An ACE back to its SDDL text (Lab 06).
    #>
    param([Parameter(Mandatory, ValueFromPipeline)]$Ace)
    process {
        $flags = ($AceFlags.GetEnumerator() | Where-Object { $Ace.Flags -band $_.Value } | ForEach-Object { $_.Key }) -join ''
        $rights = $null
        foreach ($k in 'FA', 'FR', 'FW', 'FX') { if ($SddlRights[$k] -eq $Ace.Mask) { $rights = $k; break } }
        if (-not $rights) { $rights = '0x{0:x}' -f $Ace.Mask }
        "($($Ace.Type);$flags;$rights;$($Ace.ObjectType);$($Ace.InheritedObjectType);$(ConvertTo-LabSddlSid $Ace.Sid))"
    }
}

function Format-LabAce {
    <#
    .SYNOPSIS
    One line per ACE: ALLOW/DENY, who, icacls-style rights, flags (Lab 06).
    #>
    param([Parameter(Mandatory, ValueFromPipeline)]$Ace, [hashtable]$Names)
    process {
        $kind = if ($Ace.Type -in 'A', 'OA') { 'ALLOW' } elseif ($Ace.Type -in 'D', 'OD') { 'DENY ' } else { $Ace.Type }
        $flags = ($AceFlags.GetEnumerator() | Where-Object { $Ace.Flags -band $_.Value } | ForEach-Object { "($($_.Key))" }) -join ''
        ('{0} {1,-28} {2,-8} {3}' -f $kind, (Get-LabFriendlyName $Ace.Sid $Names), (Format-LabRights $Ace.Mask), $flags).TrimEnd()
    }
}

function ConvertTo-LabSddl {
    <#
    .SYNOPSIS
    A security descriptor object back to SDDL (Lab 06).
    #>
    param([Parameter(Mandatory)]$SecurityDescriptor)
    $sd = $SecurityDescriptor
    $out = ''
    if ($sd.Owner) { $out += 'O:' + (ConvertTo-LabSddlSid $sd.Owner) }
    if ($sd.Group) { $out += 'G:' + (ConvertTo-LabSddlSid $sd.Group) }
    if ($null -eq $sd.Dacl) { $out += 'D:NO_ACCESS_CONTROL' }
    else { $out += 'D:' + $sd.DaclFlags + (($sd.Dacl | ForEach-Object { ConvertTo-LabAceSddl $_ }) -join '') }
    $out
}

function Resolve-LabSddlSid {
    param([string]$Text, [string]$DomainSid)
    $Text = $Text.Trim()
    if ($Text -match '^S-') { return $Text.ToUpperInvariant() }
    if ($SddlSids.Contains($Text)) { return $SddlSids[$Text] }
    if ($SddlDomainRids.ContainsKey($Text) -and $DomainSid) { return "$DomainSid-$($SddlDomainRids[$Text])" }
    $Text                                    # unknown alias: keep it visible rather than guess
}

function ConvertFrom-LabAce {
    <#
    .SYNOPSIS
    '(A;OICI;FA;;;SY)' -> an ACE object (Lab 06).
    #>
    param([Parameter(Mandatory)][string]$Text, [string]$DomainSid)
    $f = $Text.Trim('(', ')').Split(';')
    $flags = 0
    for ($i = 0; $i -lt $f[1].Length; $i += 2) { $flags = $flags -bor $AceFlags[$f[1].Substring($i, 2)] }
    $rights = $f[2].Trim()
    $mask = 0L
    if ($rights -match '^\d') { $mask = [int64]$rights }
    else { for ($i = 0; $i -lt $rights.Length; $i += 2) { $mask = $mask -bor $SddlRights[$rights.Substring($i, 2)] } }
    New-LabAce -Type $f[0] -Flags $flags -Mask $mask -Sid (Resolve-LabSddlSid $f[5] $DomainSid) `
               -ObjectType $f[3] -InheritedObjectType $f[4]
}

function ConvertFrom-LabSddl {
    <#
    .SYNOPSIS
    Parse a security descriptor string by hand (Lab 06). Dacl = $null is a NULL DACL: no restrictions at all.
    #>
    param([Parameter(Mandatory)][string]$Sddl, [string]$DomainSid)
    $parts = @{}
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

function New-LabSecurityDescriptor {
    <#
    .SYNOPSIS
    A security descriptor object from its parts; -Dacl $null is a NULL DACL (Lab 06).
    #>
    param([string]$Owner, [string]$Group, [AllowNull()][object[]]$Dacl, [string]$DaclFlags = '')
    [pscustomobject]@{ PSTypeName = 'WinLab.SecurityDescriptor'; Owner = $Owner; Group = $Group
                       Dacl = $(if ($null -eq $Dacl) { $null } else { , @($Dacl) }); DaclFlags = $DaclFlags
                       Sacl = $null; SaclFlags = '' }
}

# ---------------------------------------------------------------------------
# Tokens and the access check (Labs 05-06)
# ---------------------------------------------------------------------------

function New-LabToken {
    <#
    .SYNOPSIS
    The parts of an access token that the access check reads (Lab 05).
    Groups are enabled groups; DenyOnly groups match deny ACEs only (UAC, restricted tokens).
    #>
    param([Parameter(Mandatory)][string]$User, [string[]]$Groups = @(), [string[]]$DenyOnly = @(), [string]$Name = '')
    [pscustomobject]@{ PSTypeName = 'WinLab.Token'; User = $User; Groups = @($Groups); DenyOnly = @($DenyOnly); Name = $Name }
}

# The groups a worker process token typically carries; whoami /groups inside an application shows the exact set.
$WorkerGroups = @('S-1-1-0', 'S-1-5-11', 'S-1-5-6', 'S-1-5-32-545', 'S-1-5-32-568')   # Everyone, Authenticated
                                                                                    # Users, SERVICE, Users, IIS_IUSRS

function Get-LabPoolToken {
    <#
    .SYNOPSIS
    A model of the token of a worker process running as ApplicationPoolIdentity (Lab 11).
    #>
    param([Parameter(Mandatory)][string]$Pool)
    New-LabToken -User (Get-LabAppPoolSid $Pool) -Groups $WorkerGroups -Name "IIS AppPool\$Pool"
}

$OWNER_RIGHTS = 'S-1-3-4'
$CREATOR_OWNER = 'S-1-3-0'
$CREATOR_GROUP = 'S-1-3-1'

function Test-LabAccess {
    <#
    .SYNOPSIS
    Decide whether -Token gets -Desired access to an object protected by -SecurityDescriptor (Lab 06).
    Returns Allowed and Granted, like the Win32 AccessCheck function. Walks the DACL in order;
    a deny ACE only matters for rights not already granted.
    #>
    param([Parameter(Mandatory)]$SecurityDescriptor, [Parameter(Mandatory)]$Token,
          [Parameter(Mandatory)][int64]$Desired, [ValidateSet('File', 'Ds')][string]$Mapping = 'File')
    $sd = $SecurityDescriptor
    $result = { param($allowed, $granted) [pscustomobject]@{ Allowed = $allowed; Granted = [int64]$granted } }
    $want = ConvertTo-LabSpecificMask $Desired $Mapping
    $wantMax = [bool]($want -band $MAXIMUM_ALLOWED)
    $want = $want -band -bnot $MAXIMUM_ALLOWED

    if ($null -eq $sd.Dacl) {                                   # NULL DACL: everything is allowed
        $granted = if ($wantMax) { $GenericMappings[$Mapping][3] } else { $want }
        return & $result $true ($granted -bor $want)
    }
    $enabled = @($Token.User) + @($Token.Groups)
    $all = $enabled + @($Token.DenyOnly)
    $isOwner = $enabled -contains $sd.Owner
    $ownerRightsAce = @($sd.Dacl | Where-Object { $_.Sid -eq $OWNER_RIGHTS -and -not ($_.Flags -band $IO) }).Count -gt 0

    $granted = 0L; $denied = 0L; $remaining = $want
    if ($isOwner -and -not $ownerRightsAce) {                   # implicit owner rights
        $granted = $READ_CONTROL -bor $WRITE_DAC
        $remaining = $remaining -band -bnot $granted
    }
    foreach ($ace in $sd.Dacl) {
        if (($ace.Flags -band $IO) -or $ace.Type -notin 'A', 'D') { continue }   # inherit-only ACEs do not apply here
        $isDeny = $ace.Type -eq 'D'
        if ($ace.Sid -eq $OWNER_RIGHTS) { $applies = $isOwner }
        elseif ($isDeny) { $applies = $all -contains $ace.Sid }           # deny-only groups still match deny ACEs
        else { $applies = $enabled -contains $ace.Sid }
        if (-not $applies) { continue }
        if ($wantMax) {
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
    if ($wantMax) {
        if (($want -band -bnot $granted) -or -not $granted) { return & $result $false 0 }
        return & $result $true $granted
    }
    if (-not $remaining) { & $result $true $want } else { & $result $false 0 }
}

# ---------------------------------------------------------------------------
# Inheritance (Lab 07)
# ---------------------------------------------------------------------------

function Get-LabEffectiveAce {
    param($Ace, [string]$Owner, [string]$Group, [string]$Mapping = 'File')
    $sid = if ($Ace.Sid -eq $CREATOR_OWNER) { $Owner }
           elseif ($Ace.Sid -eq $CREATOR_GROUP) { if ($Group) { $Group } else { $Ace.Sid } }
           else { $Ace.Sid }
    New-LabAce -Type $Ace.Type -Flags $ID -Mask (ConvertTo-LabSpecificMask $Ace.Mask $Mapping) -Sid $sid
}

function Get-LabInheritedAces {
    <#
    .SYNOPSIS
    The inherited ACEs a new child object receives from its parent's DACL (Lab 07).
    Matches what NTFS writes, including its clean-up. An inherited ACE has two jobs: to apply
    here (unless IO) and to flow further down (if OI/CI). A job an earlier ACE of the same type
    already does for the same trustee, with at least the same rights, is dropped; an ACE left
    with no job is dropped entirely.
    #>
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$ParentDacl, [switch]$Container,
          [Parameter(Mandatory)][string]$Owner, [string]$Group, [string]$Mapping = 'File')
    $out = New-Object System.Collections.Generic.List[object]
    $covered = {
        param($ace, [bool]$inheritable)
        foreach ($e in $out) {
            if ($e.Type -ne $ace.Type -or $e.Sid -ne $ace.Sid -or ($ace.Mask -band -bnot $e.Mask)) { continue }
            if (-not $inheritable -and -not ($e.Flags -band $IO)) { return $true }
            if ($inheritable -and ($e.Flags -band ($OI -bor $CI)) -and -not ($ace.Flags -band ($OI -bor $CI) -band -bnot $e.Flags)) { return $true }
        }
        $false
    }
    $add = {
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
    $out.ToArray()
}

# ---------------------------------------------------------------------------
# Object-type access checks for directory objects (Lab 16)
# ---------------------------------------------------------------------------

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

# schemaIDGUIDs (classes, attributes, property sets) and rightsGuids (extended rights, validated writes)
# from the Active Directory schema documentation (Labs 16-19)
$SchemaGuids = @{
    'user' = 'bf967aba-0de6-11d0-a285-00aa003049e2'                       # classes
    'group' = 'bf967a9c-0de6-11d0-a285-00aa003049e2'
    'computer' = 'bf967a86-0de6-11d0-a285-00aa003049e2'
    'organizationalUnit' = 'bf967aa5-0de6-11d0-a285-00aa003049e2'
    'domainDNS' = '19195a5b-6da0-11d0-afd3-00c04fd930c9'
    'Personal-Information' = '77b5b886-944a-11d1-aebd-0000f80367c1'       # property sets
    'User-Account-Restrictions' = '4c164200-20c0-11d0-a768-00aa006e0529'
    'telephoneNumber' = 'bf967a49-0de6-11d0-a285-00aa003049e2'            # attributes
    'pwdLastSet' = 'bf967a0a-0de6-11d0-a285-00aa003049e2'
    'lockoutTime' = '28630ebf-41d5-11d1-a9c1-0000f80367c1'
    'member' = 'bf9679c0-0de6-11d0-a285-00aa003049e2'                     # also the Self-Membership validated write
    'servicePrincipalName' = 'f3a64788-5306-11d1-a9c5-0000f80367c1'       # also the Validated-SPN validated write
    'msDS-AllowedToActOnBehalfOfOtherIdentity' = '3f78c3e5-f79a-46bd-a0b8-9d18116ddc79'
    'User-Force-Change-Password' = '00299570-246d-11d0-a768-00aa006e0529'   # extended rights ("Reset Password")
    'User-Change-Password' = 'ab721a53-1e2f-11d0-9819-00aa0040529b'
    'DS-Replication-Get-Changes' = '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2'
    'DS-Replication-Get-Changes-All' = '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'
}
$PropertySetOf = @{ 'telephoneNumber' = 'Personal-Information'; 'pwdLastSet' = 'User-Account-Restrictions' }
$PRINCIPAL_SELF = 'S-1-5-10'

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

# ---------------------------------------------------------------------------
# Windows APIs through P/Invoke (Labs 04-07, 16). Add-Type compiles the Win32
# declarations below. Each public wrapper turns a failed call into an exception
# at once, while the Win32 error code is still fresh: by the time PowerShell
# runs its next statement, its own work has overwritten it. Everything else is
# PowerShell.
# ---------------------------------------------------------------------------

if (-not ('WinLab.Native' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
namespace WinLab {
    [StructLayout(LayoutKind.Sequential)]
    public struct GenericMapping { public uint GenericRead, GenericWrite, GenericExecute, GenericAll; }

    public static class Native {
        [DllImport("kernel32.dll")] public static extern IntPtr GetCurrentProcess();
        [DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr handle);
        [DllImport("kernel32.dll")] public static extern IntPtr LocalFree(IntPtr memory);
        [DllImport("kernel32.dll", SetLastError = true, EntryPoint = "OpenProcess")]
        static extern IntPtr _OpenProcess(uint access, bool inherit, uint pid);
        [DllImport("advapi32.dll", SetLastError = true, EntryPoint = "OpenProcessToken")]
        static extern bool _OpenProcessToken(IntPtr process, uint access, out IntPtr token);
        [DllImport("advapi32.dll", SetLastError = true, EntryPoint = "DuplicateToken")]
        static extern bool _DuplicateToken(IntPtr token, int level, out IntPtr duplicate);
        [DllImport("advapi32.dll", SetLastError = true, EntryPoint = "GetTokenInformation")]
        static extern bool _GetTokenInformation(IntPtr token, int infoClass, IntPtr buffer, uint length, out uint needed);
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "LookupPrivilegeNameW")]
        static extern bool _LookupPrivilegeName(string system, IntPtr luid, StringBuilder name, ref uint size);
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "ConvertStringSecurityDescriptorToSecurityDescriptorW")]
        static extern bool _SddlToSd(string sddl, uint revision, out IntPtr sd, IntPtr size);
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "ConvertSecurityDescriptorToStringSecurityDescriptorW")]
        static extern bool _SdToSddl(IntPtr sd, uint revision, uint info, out IntPtr sddl, IntPtr length);
        [DllImport("advapi32.dll", EntryPoint = "MapGenericMask")]
        static extern void _MapGenericMask(ref uint mask, ref GenericMapping mapping);
        [DllImport("advapi32.dll", SetLastError = true, EntryPoint = "AccessCheck")]
        static extern bool _AccessCheck(IntPtr sd, IntPtr token, uint desired, ref GenericMapping mapping,
            IntPtr privileges, ref uint privilegesLength, out uint granted, out bool status);
        [DllImport("advapi32.dll", SetLastError = true, EntryPoint = "AccessCheckByTypeResultList")]
        static extern bool _AccessCheckByTypeResultList(IntPtr sd, IntPtr principalSelfSid, IntPtr token, uint desired,
            IntPtr objectTypes, uint count, ref GenericMapping mapping, IntPtr privileges, ref uint privilegesLength,
            [Out] uint[] granted, [Out] uint[] status);
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "SetFileSecurityW")]
        static extern bool _SetFileSecurity(string path, uint info, IntPtr sd);
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "GetFileSecurityW")]
        static extern bool _GetFileSecurity(string path, uint info, IntPtr sd, uint length, out uint needed);

        static void Check(bool ok) { if (!ok) throw new Win32Exception(Marshal.GetLastWin32Error()); }

        public static IntPtr OpenProcess(uint access, uint pid) {
            IntPtr h = _OpenProcess(access, false, pid); Check(h != IntPtr.Zero); return h;
        }
        public static IntPtr OpenProcessToken(IntPtr process, uint access) {
            IntPtr t; Check(_OpenProcessToken(process, access, out t)); return t;
        }
        public static IntPtr DuplicateToken(IntPtr token, int level) {
            IntPtr d; Check(_DuplicateToken(token, level, out d)); return d;
        }
        // The buffer comes from Marshal.AllocHGlobal: free it with Marshal.FreeHGlobal.
        public static IntPtr GetTokenInformation(IntPtr token, int infoClass) {
            uint size;
            _GetTokenInformation(token, infoClass, IntPtr.Zero, 0, out size);    // asks for the size
            if (size == 0) throw new Win32Exception(Marshal.GetLastWin32Error());
            IntPtr buffer = Marshal.AllocHGlobal((int)size);
            if (!_GetTokenInformation(token, infoClass, buffer, size, out size)) {
                int error = Marshal.GetLastWin32Error(); Marshal.FreeHGlobal(buffer); throw new Win32Exception(error);
            }
            return buffer;
        }
        public static string LookupPrivilegeName(IntPtr luid) {
            var name = new StringBuilder(64); uint size = 64;
            Check(_LookupPrivilegeName(null, luid, name, ref size)); return name.ToString();
        }
        // The security descriptor comes from LocalAlloc: free it with LocalFree.
        public static IntPtr SddlToSecurityDescriptor(string sddl) {
            IntPtr sd; Check(_SddlToSd(sddl, 1, out sd, IntPtr.Zero)); return sd;
        }
        public static string SecurityDescriptorToSddl(IntPtr sd, uint info) {
            IntPtr text; Check(_SdToSddl(sd, 1, info, out text, IntPtr.Zero));
            try { return Marshal.PtrToStringUni(text); } finally { LocalFree(text); }
        }
        public static uint MapGenericMask(uint mask, GenericMapping mapping) {
            _MapGenericMask(ref mask, ref mapping); return mask;
        }
        public static bool AccessCheck(IntPtr sd, IntPtr token, uint desired, GenericMapping mapping, out uint granted) {
            IntPtr privileges = Marshal.AllocHGlobal(1024); uint length = 1024; bool status;
            try { Check(_AccessCheck(sd, token, desired, ref mapping, privileges, ref length, out granted, out status)); return status; }
            finally { Marshal.FreeHGlobal(privileges); }
        }
        public static void AccessCheckByTypeResultList(IntPtr sd, IntPtr self, IntPtr token, uint desired, IntPtr types,
                                                       uint count, GenericMapping mapping, uint[] granted, uint[] status) {
            IntPtr privileges = Marshal.AllocHGlobal(1024); uint length = 1024;
            try { Check(_AccessCheckByTypeResultList(sd, self, token, desired, types, count, ref mapping, privileges, ref length, granted, status)); }
            finally { Marshal.FreeHGlobal(privileges); }
        }
        public static void SetFileSecurity(string path, uint info, IntPtr sd) { Check(_SetFileSecurity(path, info, sd)); }
        // The buffer comes from Marshal.AllocHGlobal: free it with Marshal.FreeHGlobal.
        public static IntPtr GetFileSecurity(string path, uint info) {
            uint size;
            _GetFileSecurity(path, info, IntPtr.Zero, 0, out size);                // asks for the size
            if (size == 0) throw new Win32Exception(Marshal.GetLastWin32Error());
            IntPtr buffer = Marshal.AllocHGlobal((int)size);
            if (!_GetFileSecurity(path, info, buffer, size, out size)) {
                int error = Marshal.GetLastWin32Error(); Marshal.FreeHGlobal(buffer); throw new Win32Exception(error);
            }
            return buffer;
        }
    }
}
'@
}

$Marshal = [System.Runtime.InteropServices.Marshal]

function Invoke-LabNative {
    <#
    .SYNOPSIS
    Run a [WinLab.Native] call, and rethrow its Win32Exception rather than PowerShell's wrapper around it (Lab 05).
    #>
    param([Parameter(Mandatory)][scriptblock]$Call)
    try { & $Call }
    catch [System.Management.Automation.MethodInvocationException] {
        if ($_.Exception.InnerException) { throw $_.Exception.InnerException } else { throw }
    }
}

function Open-LabToken {
    <#
    .SYNOPSIS
    A query handle to a token (Lab 05): 'self' (this process), 'linked' (the other half of a UAC
    split token), or a process id. Close it with Close-LabHandle.
    #>
    param($Source = 'self')
    if ("$Source" -eq 'self') {                                    # 0xA = TOKEN_QUERY | TOKEN_DUPLICATE
        return Invoke-LabNative { [WinLab.Native]::OpenProcessToken([WinLab.Native]::GetCurrentProcess(), 0xA) }
    }
    if ("$Source" -eq 'linked') {
        $own = Open-LabToken 'self'
        try {
            $buffer = Read-LabTokenInfo $own 19                    # TokenLinkedToken: a handle
            try { return $Marshal::ReadIntPtr($buffer) } finally { $Marshal::FreeHGlobal($buffer) }
        } finally { Close-LabHandle $own }
    }
    $process = Invoke-LabNative { [WinLab.Native]::OpenProcess(0x1000, [uint32]$Source) }   # PROCESS_QUERY_LIMITED_INFORMATION
    try { Invoke-LabNative { [WinLab.Native]::OpenProcessToken($process, 0x8) } }              # TOKEN_QUERY
    finally { Close-LabHandle $process }
}

function Close-LabHandle { param([IntPtr]$Handle) [void][WinLab.Native]::CloseHandle($Handle) }

function Read-LabTokenInfo {
    <#
    .SYNOPSIS
    GetTokenInformation into unmanaged memory; free it with [Runtime.InteropServices.Marshal]::FreeHGlobal (Lab 05).
    #>
    param([IntPtr]$Handle, [int]$Class)
    Invoke-LabNative { [WinLab.Native]::GetTokenInformation($Handle, $Class) }
}

function ConvertFrom-LabSidPointer {
    <#
    .SYNOPSIS
    A SID in unmanaged memory -> 'S-1-5-...' (Lab 05).
    #>
    param([IntPtr]$Pointer)
    ([System.Security.Principal.SecurityIdentifier]::new($Pointer)).Value
}

function Get-LabTokenGroups {
    <#
    .SYNOPSIS
    The user SID and every group SID, with its attributes, read straight from a token (Lab 05).
    #>
    param($Source = 'self')
    $handle = Open-LabToken $Source
    try {
        $buffer = Read-LabTokenInfo $handle 1                      # TokenUser: a SID_AND_ATTRIBUTES
        try { $user = ConvertFrom-LabSidPointer ($Marshal::ReadIntPtr($buffer)) } finally { $Marshal::FreeHGlobal($buffer) }
        $buffer = Read-LabTokenInfo $handle 2                      # TokenGroups: a count, then SID_AND_ATTRIBUTES[]
        try {
            $count = $Marshal::ReadInt32($buffer)
            $size = [IntPtr]::Size                     # the DWORD count is padded to pointer size, and so is each entry
            $groups = for ($i = 0; $i -lt $count; $i++) {
                $offset = $size + $i * 2 * $size
                [pscustomobject]@{
                    Sid        = ConvertFrom-LabSidPointer ($Marshal::ReadIntPtr($buffer, $offset))
                    Attributes = [int64]$Marshal::ReadInt32($buffer, $offset + $size) -band 0xFFFFFFFFL
                }
            }
        } finally { $Marshal::FreeHGlobal($buffer) }
        [pscustomobject]@{ User = $user; Groups = @($groups) }
    } finally { Close-LabHandle $handle }
}

function Get-LabTokenPrivileges {
    <#
    .SYNOPSIS
    Every privilege in a token, with its attributes (Lab 05).
    #>
    param($Source = 'self')
    $handle = Open-LabToken $Source
    try {
        $buffer = Read-LabTokenInfo $handle 3                      # TokenPrivileges: a count, then LUID_AND_ATTRIBUTES[]
        try {
            $count = $Marshal::ReadInt32($buffer)
            for ($i = 0; $i -lt $count; $i++) {                    # LUID (8 bytes) + DWORD attributes
                $luid = [IntPtr]($buffer.ToInt64() + 4 + 12 * $i)
                [pscustomobject]@{
                    Name       = [WinLab.Native]::LookupPrivilegeName($luid)
                    Attributes = [int64]$Marshal::ReadInt32($buffer, 4 + 12 * $i + 8)
                }
            }
        } finally { $Marshal::FreeHGlobal($buffer) }
    } finally { Close-LabHandle $handle }
}

function Get-LabTokenValue {
    <#
    .SYNOPSIS
    A DWORD-sized token property, e.g. 18 = TokenElevationType, 20 = TokenElevation (Lab 05).
    #>
    param([Parameter(Mandatory)][int]$Class, $Source = 'self')
    $handle = Open-LabToken $Source
    try {
        $buffer = Read-LabTokenInfo $handle $Class
        try { [int64]$Marshal::ReadInt32($buffer) -band 0xFFFFFFFFL } finally { $Marshal::FreeHGlobal($buffer) }
    } finally { Close-LabHandle $handle }
}

function Get-LabToken {
    <#
    .SYNOPSIS
    A real token as a WinLab token: enabled groups and deny-only groups separated (Lab 05).
    #>
    param($Source = 'self')
    $t = Get-LabTokenGroups $Source
    $enabled = @($t.Groups | Where-Object { ($_.Attributes -band 0x4) -and -not ($_.Attributes -band 0x20) } | ForEach-Object { $_.Sid })
    $denyOnly = @($t.Groups | Where-Object { $_.Attributes -band 0x10 } | ForEach-Object { $_.Sid })
    $name = if ("$Source" -eq 'self') { 'you (this PowerShell process)' } else { "$Source" }
    New-LabToken -User $t.User -Groups $enabled -DenyOnly $denyOnly -Name $name
}

function Resolve-LabSid {
    <#
    .SYNOPSIS
    'S-1-5-32-544' -> 'BUILTIN\Administrators', or $null if Windows cannot map it (Lab 04).
    #>
    param([Parameter(Mandatory, ValueFromPipeline)][string]$Sid)
    process {
        try {
            $name = (New-Object System.Security.Principal.SecurityIdentifier $Sid).Translate([System.Security.Principal.NTAccount]).Value
            Hide-LabEmail $name
        } catch { $null }
    }
}

function New-LabNativeSd {
    param([string]$Sddl)
    Invoke-LabNative { [WinLab.Native]::SddlToSecurityDescriptor($Sddl) }
}

function Open-LabImpersonationToken {
    # AccessCheck needs an impersonation token: a duplicate of our own at SecurityImpersonation (2) level
    $own = Open-LabToken 'self'
    try { Invoke-LabNative { [WinLab.Native]::DuplicateToken($own, 2) } } finally { Close-LabHandle $own }
}

function New-LabGenericMapping {
    param([string]$Mapping)
    $m = $GenericMappings[$Mapping]
    $gm = New-Object WinLab.GenericMapping
    $gm.GenericRead = [uint32]$m[0]; $gm.GenericWrite = [uint32]$m[1]
    $gm.GenericExecute = [uint32]$m[2]; $gm.GenericAll = [uint32]$m[3]
    $gm
}

function Test-LabWindowsAccess {
    <#
    .SYNOPSIS
    The real Win32 AccessCheck, run with this process's own token (Lab 06).
    #>
    param([Parameter(Mandatory)][string]$Sddl, [Parameter(Mandatory)][int64]$Desired, [ValidateSet('File', 'Ds')][string]$Mapping = 'File')
    $gm = New-LabGenericMapping $Mapping
    $sd = New-LabNativeSd $Sddl
    try {
        $token = Open-LabImpersonationToken
        try {
            $want = [WinLab.Native]::MapGenericMask([uint32]$Desired, $gm)
            [uint32]$granted = 0
            $allowed = Invoke-LabNative { [WinLab.Native]::AccessCheck($sd, $token, $want, $gm, [ref]$granted) }
            [pscustomobject]@{ Allowed = [bool]$allowed; Granted = [int64]$granted }
        } finally { Close-LabHandle $token }
    } finally { [void][WinLab.Native]::LocalFree($sd) }
}

function Test-LabWindowsAccessByType {
    <#
    .SYNOPSIS
    The real AccessCheckByTypeResultList: one answer per node of an object-type tree (Lab 16).
    -Tree is a list of @{Level; Guid} in tree order: level 0 is the object's class, level 1 a
    property set or extended right, level 2 a property inside a set.
    #>
    param([Parameter(Mandatory)][string]$Sddl, [Parameter(Mandatory)][int64]$Desired,
          [Parameter(Mandatory)][object[]]$Tree, [string]$SelfSid)
    $gm = New-LabGenericMapping 'Ds'
    $n = $Tree.Count
    $entry = 2 * [IntPtr]::Size                      # WORD Level, WORD Sbz, padding, GUID* ObjectType
    $guids = $Marshal::AllocHGlobal(16 * $n)
    $list = $Marshal::AllocHGlobal($entry * $n)
    $self = [IntPtr]::Zero
    $sd = New-LabNativeSd $Sddl
    $token = Open-LabImpersonationToken
    try {
        for ($i = 0; $i -lt $n; $i++) {
            $guid = [IntPtr]($guids.ToInt64() + 16 * $i)
            $Marshal::Copy(([guid]$Tree[$i].Guid).ToByteArray(), 0, $guid, 16)   # .NET's byte order is GUID's memory layout
            $Marshal::WriteInt16($list, $entry * $i, [int16]$Tree[$i].Level)
            $Marshal::WriteInt16($list, $entry * $i + 2, 0)
            $Marshal::WriteIntPtr($list, $entry * $i + [IntPtr]::Size, $guid)
        }
        if ($SelfSid) {
            $bytes = Get-LabWindowsSidBytes $SelfSid
            $self = $Marshal::AllocHGlobal($bytes.Length)
            $Marshal::Copy($bytes, 0, $self, $bytes.Length)
        }
        $granted = New-Object uint32[] $n
        $status = New-Object uint32[] $n
        Invoke-LabNative { [WinLab.Native]::AccessCheckByTypeResultList($sd, $self, $token, [uint32]$Desired, $list, [uint32]$n, $gm, $granted, $status) }
        for ($i = 0; $i -lt $n; $i++) { [pscustomobject]@{ Allowed = $status[$i] -eq 0; Granted = [int64]$granted[$i] } }
    } finally {
        $Marshal::FreeHGlobal($guids); $Marshal::FreeHGlobal($list)
        if ($self -ne [IntPtr]::Zero) { $Marshal::FreeHGlobal($self) }
        [void][WinLab.Native]::LocalFree($sd); Close-LabHandle $token
    }
}

function Set-LabFileDacl {
    <#
    .SYNOPSIS
    Write a DACL to a file or folder exactly as given, in the given order (Lab 06).
    Windows tools always sort ACEs into canonical order; this deliberately does not, so the labs
    can show what happens when the order is wrong. -Protect $true blocks inheritance.
    #>
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Sddl, [bool]$Protect = $true)
    $sd = New-LabNativeSd $Sddl
    try {
        $info = 0x4L -bor $(if ($Protect) { 0x80000000L } else { 0x20000000L })   # DACL + (UN)PROTECTED_DACL
        Invoke-LabNative { [WinLab.Native]::SetFileSecurity($Path, [uint32]$info, $sd) }
    } finally { [void][WinLab.Native]::LocalFree($sd) }
}

function Get-LabSddl {
    <#
    .SYNOPSIS
    The owner, group and DACL of a file or folder as SDDL, exactly as stored (Lab 06).
    Read through the Win32 API rather than Get-Acl: Get-Acl's .Sddl is .NET's re-rendering of the
    ACL and can list the ACEs in a different order.
    #>
    param([Parameter(Mandatory)][string]$Path)
    $info = 0x7                                          # OWNER | GROUP | DACL
    $buffer = Invoke-LabNative { [WinLab.Native]::GetFileSecurity($Path, $info) }
    try { Invoke-LabNative { [WinLab.Native]::SecurityDescriptorToSddl($buffer, $info) } }
    finally { $Marshal::FreeHGlobal($buffer) }
}

function Get-LabWin32Message {
    <#
    .SYNOPSIS
    The system's text for a Win32 error code or HRESULT, e.g. 5 -> 'Access is denied' (Lab 10).
    IIS logs HRESULTs such as 0x8009030E as unsigned numbers (2148074254); both forms work.
    #>
    param([Parameter(Mandatory)][int64]$Code)
    if ($Code -gt 0x7FFFFFFFL) { $Code -= 0x100000000L }
    (New-Object ComponentModel.Win32Exception ([int]$Code)).Message.Trim()
}

function New-LabFolder {
    <#
    .SYNOPSIS
    A fresh folder under %TEMP% for a lab, optionally with a protected DACL from SDDL (Lab 06).
    #>
    param([Parameter(Mandatory)][string]$Name, [string]$Dacl)
    $path = Join-Path ([IO.Path]::GetTempPath()) $Name
    if (Test-Path -LiteralPath $path) { Remove-LabFolder $path }          # undo anything a previous run left
    $null = New-Item -ItemType Directory -Path $path
    if ($Dacl) {
        # P = protected, AI = auto-inherited (as icacls writes it); AR asks NTFS to honour AI
        if ($Dacl.StartsWith('D:(')) { $Dacl = 'D:PARAI' + $Dacl.Substring(2) }
        Set-LabFileDacl -Path $path -Sddl $Dacl -Protect $true
    }
    $path
}

function Grant-LabAccess {
    <#
    .SYNOPSIS
    Add an ACE for a SID through .NET, which, unlike icacls, accepts SIDs that do not
    resolve to an account on this machine, such as an application pool's (Lab 07).
    #>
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

function Remove-LabFolder {
    <#
    .SYNOPSIS
    Delete a lab folder, first resetting any ACLs that could get in the way (Lab 07).
    #>
    param([Parameter(Mandatory)][string]$Path)
    if (Test-Path -LiteralPath $Path) {
        $null = icacls.exe $Path /reset /T /Q
        Remove-Item -LiteralPath $Path -Recurse -Force
    }
}

# ---------------------------------------------------------------------------
# HTTP and HTTP.sys (Lab 08)
# ---------------------------------------------------------------------------

function Send-LabHttp {
    <#
    .SYNOPSIS
    Send bytes over a plain TCP connection and return everything the server sends back (Lab 08).
    A string request has its line endings turned into CRLF, as HTTP requires. Reading stops when the
    server closes the connection or stays silent for -TimeoutMs.
    #>
    param([Parameter(Mandatory)]$Request, [int]$Port = 8123, [string]$Server = '127.0.0.1', [int]$TimeoutMs = 5000)
    $latin1 = [Text.Encoding]::GetEncoding(28591)
    if ($Request -is [string]) { $bytes = $latin1.GetBytes(($Request -replace "`r`n", "`n" -replace "`n", "`r`n")) }
    else { $bytes = [byte[]]$Request }
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $client.Connect($Server, $Port)
        $client.ReceiveTimeout = $TimeoutMs
        $stream = $client.GetStream()
        $stream.Write($bytes, 0, $bytes.Length)
        $received = New-Object IO.MemoryStream
        $buffer = New-Object byte[] 65536
        while ($true) {
            try { $n = $stream.Read($buffer, 0, $buffer.Length) } catch { break }
            if ($n -le 0) { break }
            $received.Write($buffer, 0, $n)
        }
        $latin1.GetString($received.ToArray())
    } finally { $client.Close() }
}

# The program each listener process runs. It reports STARTED or FAILED on its first line of output,
# then answers every request with what it saw, until the process is stopped.
$ListenerProgram = @'
$ProgressPreference = 'SilentlyContinue'
$listener = New-Object System.Net.HttpListener
foreach ($p in $Prefixes) { $listener.Prefixes.Add($p) }
if ($Auth) { $listener.AuthenticationSchemes = [System.Net.AuthenticationSchemes]$Auth }
$listener.IgnoreWriteExceptions = $true
try { $listener.Start() } catch {
    $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }
    [Console]::Out.WriteLine("FAILED $($e.Message)"); [Console]::Out.Flush(); exit 1
}
[Console]::Out.WriteLine('STARTED'); [Console]::Out.Flush()
while ($listener.IsListening) {
    try { $ctx = $listener.GetContext() } catch { break }
    $r = $ctx.Request
    $user = 'anonymous'; $extra = ''
    if ($ctx.User) {
        $id = $ctx.User.Identity
        $user = "$($id.Name) ($($id.AuthenticationType))"
        if ($id -is [System.Security.Principal.WindowsIdentity]) {
            $extra = "impersonation: $($id.ImpersonationLevel)`ngroups: $(($id.Groups | ForEach-Object { $_.Value }) -join ' ')`n"
        } elseif ($id -is [System.Net.HttpListenerBasicIdentity]) {
            $extra = "password received: $([bool]$id.Password)`n"
        }
    }
    $body = "listener: $Name`nmethod: $($r.HttpMethod)`nraw url: $($r.RawUrl)`nurl: $($r.Url)`nhost: $($r.UserHostName)`nuser: $user`n$extra"
    $bytes = [Text.Encoding]::UTF8.GetBytes($body)
    try {
        $ctx.Response.ContentType = 'text/plain; charset=utf-8'
        $ctx.Response.OutputStream.Write($bytes, 0, $bytes.Length)
        $ctx.Response.Close()
    } catch { }
}
'@

function Start-LabListener {
    <#
    .SYNOPSIS
    A tiny web server in its own background PowerShell process (Lab 08). It uses .NET's
    HttpListener, a thin wrapper over the HTTP.sys API: the same kernel driver, URL registration
    and routing IIS uses. Each response says which listener answered and what it saw.
    Stop it with Stop-LabListener, or let Use-LabListener start and stop it around a script block.
    #>
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string[]]$Prefix, [string]$Auth)
    $quote = { param($s) "'" + $s.Replace("'", "''") + "'" }
    $script = "`$Name = $(& $quote $Name)`n`$Prefixes = @($((@($Prefix) | ForEach-Object { & $quote $_ }) -join ', '))`n" +
              "`$Auth = $(& $quote "$Auth")`n" + $ListenerProgram
    $info = New-Object System.Diagnostics.ProcessStartInfo
    $info.FileName = Join-Path $PSHOME 'powershell.exe'
    $info.Arguments = '-NoProfile -NonInteractive -OutputFormat Text -ExecutionPolicy Bypass -EncodedCommand ' +
                      [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($script))
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $process = [System.Diagnostics.Process]::Start($info)
    $first = $process.StandardOutput.ReadLine()         # blocks until the child reports, or exits
    if ($first -ne 'STARTED') {
        if (-not $process.HasExited) { $process.Kill() }
        $process.Dispose()
        $reason = if ($first -like 'FAILED *') { $first.Substring(7) } else { 'the listener process ended without reporting' }
        throw "Could not start listener '$Name': $reason"
    }
    [pscustomobject]@{ PSTypeName = 'WinLab.Listener'; Name = $Name; Prefix = $Prefix; Process = $process; Id = $process.Id }
}

function Stop-LabListener {
    <#
    .SYNOPSIS
    Stop a listener started by Start-LabListener; HTTP.sys releases its URL registrations (Lab 08).
    #>
    param([Parameter(Mandatory, ValueFromPipeline)]$Listener)
    process {
        $p = $Listener.Process
        try { if (-not $p.HasExited) { $p.Kill(); [void]$p.WaitForExit(5000) } } catch { }
        $p.Dispose()
    }
}

function Use-LabListener {
    <#
    .SYNOPSIS
    Start a listener, run a script block (which receives the listener as its argument), and stop
    the listener again, even if the block fails (Lab 08). Returns the block's output.
    #>
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string[]]$Prefix,
          [Parameter(Mandatory)][scriptblock]$ScriptBlock, [string]$Auth)
    $listener = Start-LabListener -Name $Name -Prefix $Prefix -Auth $Auth
    try { & $ScriptBlock $listener } finally { Stop-LabListener $listener }
}

# ---------------------------------------------------------------------------
# Active Directory: the contoso.test directory used in Labs 14-19
# ---------------------------------------------------------------------------

$ContosoDN = 'DC=contoso,DC=test'
$ContosoSid = 'S-1-5-21-1004336348-1177238915-682003330'      # made up; the same as Lab 12's CONTOSO
$ContosoToday = [datetime]::new(2026, 12, 1, 0, 0, 0, [DateTimeKind]::Utc)   # "today" in the directory, for repeatable results
$NeverExpires = 0x7FFFFFFFFFFFFFFFL

# name -> bit
$UacFlags = [ordered]@{
    SCRIPT = 0x1L; ACCOUNTDISABLE = 0x2L; HOMEDIR_REQUIRED = 0x8L; LOCKOUT = 0x10L; PASSWD_NOTREQD = 0x20L
    PASSWD_CANT_CHANGE = 0x40L; ENCRYPTED_TEXT_PWD_ALLOWED = 0x80L; TEMP_DUPLICATE_ACCOUNT = 0x100L
    NORMAL_ACCOUNT = 0x200L; INTERDOMAIN_TRUST_ACCOUNT = 0x800L; WORKSTATION_TRUST_ACCOUNT = 0x1000L
    SERVER_TRUST_ACCOUNT = 0x2000L; DONT_EXPIRE_PASSWORD = 0x10000L; MNS_LOGON_ACCOUNT = 0x20000L
    SMARTCARD_REQUIRED = 0x40000L; TRUSTED_FOR_DELEGATION = 0x80000L; NOT_DELEGATED = 0x100000L
    USE_DES_KEY_ONLY = 0x200000L; DONT_REQ_PREAUTH = 0x400000L; PASSWORD_EXPIRED = 0x800000L
    TRUSTED_TO_AUTH_FOR_DELEGATION = 0x1000000L; PARTIAL_SECRETS_ACCOUNT = 0x4000000L
}
$GroupTypeFlags = [ordered]@{ BUILTIN = 0x1L; GLOBAL = 0x2L; DOMAIN_LOCAL = 0x4L; UNIVERSAL = 0x8L; SECURITY = 0x80000000L }

# Name, OU, RID, userAccountControl, password age in days, last logon in days ago, extra attributes
$ContosoUsers = @(
    [pscustomobject]@{ Name = 'alice'; OU = 'Staff'; Rid = 1201; Uac = 0x200; PasswordAge = 30; LastLogon = 1; Extra = @{ displayName = 'Alice Smith'; department = 'Finance' } }
    [pscustomobject]@{ Name = 'bob'; OU = 'Staff'; Rid = 1202; Uac = 0x200; PasswordAge = 200; LastLogon = 2; Extra = @{ displayName = 'Bob Jones'; department = 'Sales' } }
    [pscustomobject]@{ Name = 'carol'; OU = 'Staff'; Rid = 1203; Uac = 0x200; PasswordAge = 10; LastLogon = 0; Extra = @{ displayName = 'Carol White'; department = 'HR' } }
    [pscustomobject]@{ Name = 'dave'; OU = 'Staff'; Rid = 1204; Uac = 0x10200; PasswordAge = 900; LastLogon = 3; Extra = @{ displayName = 'Dave Brown'; department = 'Finance'; title = 'Finance Manager' } }
    [pscustomobject]@{ Name = 'erin'; OU = 'IT'; Rid = 1205; Uac = 0x200; PasswordAge = 45; LastLogon = 1; Extra = @{ displayName = 'Erin Green'; department = 'IT' } }
    [pscustomobject]@{ Name = 'frank'; OU = 'Staff'; Rid = 1206; Uac = 0x202; PasswordAge = 400; LastLogon = 380; Extra = @{ displayName = 'Frank Old'; department = 'Sales'; description = 'left 2025' } }
    [pscustomobject]@{ Name = 'grace'; OU = 'Contractors'; Rid = 1207; Uac = 0x200; PasswordAge = 20; LastLogon = 120; Extra = @{ displayName = 'Grace Temp'; department = 'Finance'; accountExpires = -30 } }
    [pscustomobject]@{ Name = 'admin.erin'; OU = 'Admins'; Rid = 1208; Uac = 0x200; PasswordAge = 60; LastLogon = 5; Extra = @{ displayName = 'Erin Green (admin)'; adminCount = 1 } }
    [pscustomobject]@{ Name = 'svc-reports'; OU = 'Service Accounts'; Rid = 1301; Uac = 0x1010200; PasswordAge = 1500; LastLogon = 0
                       Extra = @{ servicePrincipalName = @('HTTP/web01', 'HTTP/web01.contoso.test')
                                  'msDS-AllowedToDelegateTo' = @('MSSQLSvc/sql01.contoso.test:1433', 'MSSQLSvc/sql01.contoso.test') } }
    [pscustomobject]@{ Name = 'svc-sql'; OU = 'Service Accounts'; Rid = 1302; Uac = 0x10200; PasswordAge = 2000; LastLogon = 0
                       Extra = @{ servicePrincipalName = @('MSSQLSvc/sql01.contoso.test:1433', 'MSSQLSvc/sql01.contoso.test') } }
    [pscustomobject]@{ Name = 'svc-intranet'; OU = 'Service Accounts'; Rid = 1303; Uac = 0x10200; PasswordAge = 700; LastLogon = 0
                       Extra = @{ servicePrincipalName = @('HTTP/intranet.contoso.test') } }
    [pscustomobject]@{ Name = 'svc-legacy'; OU = 'Service Accounts'; Rid = 1304; Uac = 0x490200; PasswordAge = 3000; LastLogon = 60
                       Extra = @{ servicePrincipalName = @('HTTP/legacy.contoso.test'); description = 'old CRM - temp pwd Winter2019!' } }
)

# Name, OU, RID, userAccountControl, primaryGroupID, SPNs
$ContosoComputers = @(
    [pscustomobject]@{ Name = 'DC01'; OU = 'Domain Controllers'; Rid = 1000; Uac = 0x82000; PrimaryGroup = 516; Spns = @('ldap/dc01.contoso.test', 'HOST/dc01.contoso.test', 'HOST/DC01') }
    [pscustomobject]@{ Name = 'WEB01'; OU = 'Servers'; Rid = 1101; Uac = 0x1000; PrimaryGroup = 515; Spns = @('HOST/web01.contoso.test', 'HOST/WEB01', 'HTTP/intranet.contoso.test') }
    [pscustomobject]@{ Name = 'FS01'; OU = 'Servers'; Rid = 1102; Uac = 0x1000; PrimaryGroup = 515; Spns = @('HOST/fs01.contoso.test', 'HOST/FS01', 'cifs/fs01.contoso.test') }
    [pscustomobject]@{ Name = 'SQL01'; OU = 'Servers'; Rid = 1103; Uac = 0x1000; PrimaryGroup = 515; Spns = @('HOST/sql01.contoso.test', 'HOST/SQL01') }
)

# Name, OU, RID, scope, members: user names, computer names + '$', or group names
$ContosoGroups = @(
    [pscustomobject]@{ Name = 'Domain Admins'; OU = 'Users'; Rid = 512; Scope = 'GLOBAL'; Members = @('admin.erin') }
    [pscustomobject]@{ Name = 'Domain Users'; OU = 'Users'; Rid = 513; Scope = 'GLOBAL'; Members = @() }        # members through primaryGroupID only (Lab 15)
    [pscustomobject]@{ Name = 'Domain Computers'; OU = 'Users'; Rid = 515; Scope = 'GLOBAL'; Members = @() }
    [pscustomobject]@{ Name = 'GG_Staff'; OU = 'Groups'; Rid = 1401; Scope = 'GLOBAL'; Members = @('alice', 'bob', 'carol', 'dave', 'erin', 'frank') }
    [pscustomobject]@{ Name = 'GG_Finance'; OU = 'Groups'; Rid = 1402; Scope = 'GLOBAL'; Members = @('alice', 'GG_Finance_Managers') }
    [pscustomobject]@{ Name = 'GG_Finance_Managers'; OU = 'Groups'; Rid = 1403; Scope = 'GLOBAL'; Members = @('dave') }
    [pscustomobject]@{ Name = 'GG_HR'; OU = 'Groups'; Rid = 1404; Scope = 'GLOBAL'; Members = @('carol') }
    [pscustomobject]@{ Name = 'GG_IT'; OU = 'Groups'; Rid = 1405; Scope = 'GLOBAL'; Members = @('erin') }
    [pscustomobject]@{ Name = 'GG_Reports_Admins'; OU = 'Groups'; Rid = 1406; Scope = 'GLOBAL'; Members = @('erin') }
    [pscustomobject]@{ Name = 'GG_Contractors'; OU = 'Groups'; Rid = 1407; Scope = 'GLOBAL'; Members = @('grace') }
    [pscustomobject]@{ Name = 'GG_Web_Servers'; OU = 'Groups'; Rid = 1408; Scope = 'GLOBAL'; Members = @('WEB01$') }
    [pscustomobject]@{ Name = 'UG_All_Finance'; OU = 'Groups'; Rid = 1450; Scope = 'UNIVERSAL'; Members = @('GG_Finance') }
    [pscustomobject]@{ Name = 'DL_Intranet_Read'; OU = 'Groups'; Rid = 1501; Scope = 'DOMAIN_LOCAL'; Members = @('GG_Staff', 'GG_Contractors') }
    [pscustomobject]@{ Name = 'DL_Reports_Read'; OU = 'Groups'; Rid = 1502; Scope = 'DOMAIN_LOCAL'; Members = @('GG_Finance', 'GG_HR', 'DL_Reports_Modify') }
    [pscustomobject]@{ Name = 'DL_Reports_Modify'; OU = 'Groups'; Rid = 1503; Scope = 'DOMAIN_LOCAL'; Members = @('GG_Reports_Admins') }
    [pscustomobject]@{ Name = 'DL_Finance_Share_Modify'; OU = 'Groups'; Rid = 1504; Scope = 'DOMAIN_LOCAL'; Members = @('UG_All_Finance') }
)

function ConvertTo-LabFileTime {
    <#
    .SYNOPSIS
    A date as a Windows FILETIME: 100-nanosecond ticks since 1601-01-01 UTC (Lab 14).
    #>
    param([Parameter(Mandatory)][datetime]$Date)
    $Date.ToFileTimeUtc()
}

# Attributes that hold several values; every other attribute is returned as a single value.
$MultiValued = @('objectClass', 'member', 'memberOf', 'servicePrincipalName', 'msDS-AllowedToDelegateTo',
                 'otherTelephone', 'proxyAddresses', 'msDS-HostServiceAccount', 'msDS-GroupMSAMembership')

# objectClass chains (most specific class last) and the objectCategory each class gets
$ClassChains = @{
    user = @('top', 'person', 'organizationalPerson', 'user')
    computer = @('top', 'person', 'organizationalPerson', 'user', 'computer')
    'msDS-GroupManagedServiceAccount' = @('top', 'person', 'organizationalPerson', 'user', 'computer', 'msDS-GroupManagedServiceAccount')
    group = @('top', 'group')
    organizationalUnit = @('top', 'organizationalUnit')
    container = @('top', 'container')
    domainDNS = @('top', 'domain', 'domainDNS')
}
$CategoryOf = @{ user = 'Person'; computer = 'Computer'; 'msDS-GroupManagedServiceAccount' = 'ms-DS-Group-Managed-Service-Account'
                 group = 'Group'; organizationalUnit = 'Organizational-Unit'; container = 'Container'; domainDNS = 'Domain-DNS' }
$CategoryShortNames = @{ person = 'Person'; computer = 'Computer'; group = 'Group'; organizationalUnit = 'Organizational-Unit'
                         container = 'Container'; domainDNS = 'Domain-DNS'; 'msDS-GroupManagedServiceAccount' = 'ms-DS-Group-Managed-Service-Account' }

function Split-LabDn {
    <#
    .SYNOPSIS
    A DN split into its RDNs, respecting escaped commas (Lab 14).
    #>
    param([Parameter(Mandatory)][string]$DistinguishedName)
    [regex]::Split($DistinguishedName, '(?<!\\),') | ForEach-Object { $_.Trim() }
}

function Get-LabParentDn {
    <#
    .SYNOPSIS
    The DN of an object's parent container (Lab 14).
    #>
    param([Parameter(Mandatory)][string]$DistinguishedName)
    (Split-LabDn $DistinguishedName | Select-Object -Skip 1) -join ','
}

function Get-LabDnName {
    <#
    .SYNOPSIS
    The value of a DN's first RDN: 'CN=alice,OU=Staff,...' -> 'alice' (Lab 14).
    #>
    param([Parameter(Mandatory, ValueFromPipeline)][string]$DistinguishedName)
    process { ((Split-LabDn $DistinguishedName)[0] -split '=', 2)[1] -replace '\\(.)', '$1' }
}

function New-LabValueList {
    param($Values)
    $list = New-Object System.Collections.Generic.List[object]
    foreach ($v in $Values) { $list.Add($v) }
    , $list
}

function ConvertTo-LabValueList {
    # One attribute's values as a list; a byte[] is one value, not a list of bytes
    param($Value)
    if ($Value -is [byte[]]) { $list = New-Object System.Collections.Generic.List[object]; $list.Add($Value); return , $list }
    New-LabValueList @($Value)
}

function New-LabDirectoryEntry {
    <#
    .SYNOPSIS
    Add an object to an in-memory directory, like New-ADObject (Labs 14-19).
    -ObjectClass is the most specific class; the chain above it is filled in.
    #>
    param([Parameter(Mandatory)]$Directory, [Parameter(Mandatory)][string]$DistinguishedName,
          [Parameter(Mandatory)][string]$ObjectClass, [hashtable]$Attribute = @{})
    if ($Directory.Entries.Contains($DistinguishedName)) { throw "entryAlreadyExists: $DistinguishedName" }
    $parent = Get-LabParentDn $DistinguishedName
    if ($Directory.Entries.Count -and -not $Directory.Entries.Contains($parent)) { throw "noSuchObject: the parent $parent does not exist" }
    if ($Attribute.ContainsKey('memberOf')) { throw 'memberOf is a back link: Active Directory computes it from the groups'' member attribute' }
    $entry = New-Object System.Collections.Specialized.OrderedDictionary ([StringComparer]::OrdinalIgnoreCase)
    $rdn = (Split-LabDn $DistinguishedName)[0] -split '=', 2
    $entry['objectClass'] = New-LabValueList $ClassChains[$ObjectClass]
    $entry[$rdn[0].ToLowerInvariant()] = New-LabValueList @($rdn[1])
    $entry['distinguishedName'] = New-LabValueList @($DistinguishedName)
    $entry['name'] = New-LabValueList @($rdn[1])
    $entry['objectCategory'] = New-LabValueList @("CN=$($CategoryOf[$ObjectClass]),CN=Schema,CN=Configuration,$($Directory.Root)")
    # A stable, made-up objectGUID: the first 16 bytes of the SHA-1 of the DN, marked as a version-5 GUID
    [byte[]]$guid = ([System.Security.Cryptography.SHA1]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($DistinguishedName.ToLowerInvariant())))[0..15]
    $guid[7] = ($guid[7] -band 0x0F) -bor 0x50
    $guid[8] = ($guid[8] -band 0x3F) -bor 0x80
    $entry['objectGUID'] = ConvertTo-LabValueList $guid
    foreach ($k in $Attribute.Keys) {
        $v = $Attribute[$k]
        if ($null -eq $v -or ($v -is [array] -and $v.Count -eq 0)) { continue }
        $entry[$k] = ConvertTo-LabValueList $v
    }
    $Directory.Entries[$DistinguishedName] = $entry
}

function Set-LabDirectoryEntry {
    <#
    .SYNOPSIS
    Change an object's attributes, like Set-ADObject: -Add and -Remove values, -Replace or -Clear attributes (Labs 15-19).
    #>
    param([Parameter(Mandatory)]$Directory, [Parameter(Mandatory)][string]$Identity,
          [hashtable]$Add = @{}, [hashtable]$Remove = @{}, [hashtable]$Replace = @{}, [string[]]$Clear = @())
    if (-not $Directory.Entries.Contains($Identity)) { throw "noSuchObject: $Identity" }
    $entry = $Directory.Entries[$Identity]
    foreach ($k in @($Add.Keys) + @($Remove.Keys) + @($Replace.Keys) + $Clear) {
        if ($k -eq 'memberOf') { throw 'memberOf is a back link: change the group''s member attribute instead' }
    }
    foreach ($k in $Clear) { $entry.Remove($k) }
    foreach ($k in $Replace.Keys) {
        $v = $Replace[$k]
        if ($null -eq $v -or ($v -is [array] -and $v.Count -eq 0)) { $entry.Remove($k) }
        else { $entry[$k] = ConvertTo-LabValueList $v }
    }
    foreach ($k in $Add.Keys) {
        if (-not $entry.Contains($k)) { $entry[$k] = New-LabValueList @() }
        foreach ($v in @($Add[$k])) {
            if (@($entry[$k] | Where-Object { "$_" -eq "$v" }).Count) { throw "attributeOrValueExists: $k already holds '$v'" }
            $entry[$k].Add($v)
        }
    }
    foreach ($k in $Remove.Keys) {
        foreach ($v in @($Remove[$k])) {
            $hit = @($entry[$k] | Where-Object { "$_" -eq "$v" })
            if (-not $hit.Count) { throw "noSuchAttribute: $k does not hold '$v'" }
            [void]$entry[$k].Remove($hit[0])
        }
        if ($entry[$k].Count -eq 0) { $entry.Remove($k) }
    }
}

function Remove-LabDirectoryEntry {
    <#
    .SYNOPSIS
    Delete an object; like AD, also drop it from every group's member list (Labs 15-19).
    #>
    param([Parameter(Mandatory)]$Directory, [Parameter(Mandatory)][string]$Identity)
    if (-not $Directory.Entries.Contains($Identity)) { throw "noSuchObject: $Identity" }
    $Directory.Entries.Remove($Identity)
    foreach ($e in $Directory.Entries.Values) {
        if ($e.Contains('member')) {
            foreach ($m in @($e['member'] | Where-Object { $_ -eq $Identity })) { [void]$e['member'].Remove($m) }
            if ($e['member'].Count -eq 0) { $e.Remove('member') }
        }
    }
}

function Get-LabEntryValues {
    # Every value of one attribute of one entry; memberOf is computed from the groups, as AD does.
    param($Directory, [string]$Dn, [string]$Attribute)
    if ($Attribute -eq 'memberOf') {
        foreach ($kv in $Directory.Entries.GetEnumerator()) {
            if ($kv.Value.Contains('member') -and ($kv.Value['member'] -contains $Dn)) { $kv.Key }
        }
        return
    }
    $entry = $Directory.Entries[$Dn]
    if ($entry.Contains($Attribute)) { foreach ($v in $entry[$Attribute]) { , $v } }
}

function ConvertFrom-LabLdapValue {
    # \xx escapes in a filter value -> the characters (or bytes, as Latin-1 characters) they stand for
    param([string]$Text)
    [regex]::Replace($Text, '\\([0-9a-fA-F]{2})', { param($m) [string][char][Convert]::ToInt32($m.Groups[1].Value, 16) })
}

function ConvertFrom-LabLdapFilter {
    <#
    .SYNOPSIS
    Parse an LDAP filter string (RFC 4515) into a tree of nodes (Lab 14).
    #>
    param([Parameter(Mandatory)][string]$Filter)
    $s = $Filter.Trim()
    if (-not $s.StartsWith('(')) { $s = "($s)" }
    $state = @{ Pos = 0 }
    $read = {
        if ($s[$state.Pos] -ne '(') { throw "bad filter at position $($state.Pos): expected '('" }
        $state.Pos++
        $c = $s[$state.Pos]
        if ($c -eq '&' -or $c -eq '|') {
            $state.Pos++
            $items = New-Object System.Collections.Generic.List[object]
            while ($state.Pos -lt $s.Length -and $s[$state.Pos] -eq '(') { $items.Add((& $read)) }
            if ($s[$state.Pos] -ne ')') { throw "bad filter at position $($state.Pos): expected ')'" }
            $state.Pos++
            return @{ Op = $(if ($c -eq '&') { 'and' } else { 'or' }); Items = $items.ToArray() }
        }
        if ($c -eq '!') {
            $state.Pos++
            $item = & $read
            if ($s[$state.Pos] -ne ')') { throw "bad filter at position $($state.Pos): expected ')'" }
            $state.Pos++
            return @{ Op = 'not'; Item = $item }
        }
        $end = $s.IndexOf(')', $state.Pos)
        if ($end -lt 0) { throw 'bad filter: missing )' }
        $text = $s.Substring($state.Pos, $end - $state.Pos)
        $state.Pos = $end + 1
        if ($text -match '^(?<attr>[^:=<>~]+):(?<rule>[0-9.]+):=(?<value>.*)$') {
            return @{ Op = 'ext'; Attr = $Matches.attr; Rule = $Matches.rule; Value = (ConvertFrom-LabLdapValue $Matches.value) }
        }
        if ($text -notmatch '^(?<attr>[^=<>~]+)(?<op>~=|>=|<=|=)(?<value>.*)$') { throw "bad filter item: ($text)" }
        $attr = $Matches.attr; $op = $Matches.op; $value = $Matches.value
        if ($op -eq '=' -and $value -eq '*') { return @{ Op = 'present'; Attr = $attr } }
        if ($op -eq '=' -and $value.Contains('*')) {
            $pattern = '^' + (($value -split '\*' | ForEach-Object { [regex]::Escape((ConvertFrom-LabLdapValue $_)) }) -join '.*') + '$'
            return @{ Op = 'substring'; Attr = $attr; Pattern = $pattern }
        }
        $name = @{ '=' = 'eq'; '>=' = 'ge'; '<=' = 'le'; '~=' = 'eq' }[$op]
        @{ Op = $name; Attr = $attr; Value = (ConvertFrom-LabLdapValue $value) }
    }
    $node = & $read
    if ($state.Pos -ne $s.Length) { throw "bad filter: unexpected text after position $($state.Pos)" }
    $node
}

function Test-LabValueEquals {
    param([string]$Attribute, $Stored, [string]$Wanted)
    if ($Stored -is [byte[]]) {
        if ($Attribute -eq 'objectSid' -and $Wanted -like 'S-*') { return (ConvertFrom-LabSidBytes $Stored) -eq $Wanted }
        return ([Text.Encoding]::GetEncoding(28591).GetString($Stored)) -ceq $Wanted
    }
    if ($Attribute -eq 'objectCategory' -and $Wanted -notmatch '=') {
        $cn = if ($CategoryShortNames.ContainsKey($Wanted)) { $CategoryShortNames[$Wanted] } else { $Wanted }
        return (Get-LabDnName "$Stored") -eq $cn
    }
    "$Stored" -eq $Wanted
}

function Get-LabChain {
    # Every DN reachable from $Dn by following $Attribute (member or memberOf) links, any number of times
    param($Directory, [string]$Dn, [string]$Attribute)
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $frontier = @($Dn)
    while ($frontier.Count) {
        $next = foreach ($d in $frontier) {
            if (-not $Directory.Entries.Contains($d)) { continue }
            foreach ($v in Get-LabEntryValues $Directory $d $Attribute) { if ($seen.Add("$v")) { "$v" } }
        }
        $frontier = @($next)
    }
    , @($seen)
}

function Test-LabFilter {
    param($Directory, [string]$Dn, $Node)
    switch ($Node.Op) {
        'and' { foreach ($i in $Node.Items) { if (-not (Test-LabFilter $Directory $Dn $i)) { return $false } }; return $true }
        'or' { foreach ($i in $Node.Items) { if (Test-LabFilter $Directory $Dn $i) { return $true } }; return $false }
        'not' { return -not (Test-LabFilter $Directory $Dn $Node.Item) }
    }
    $values = @(Get-LabEntryValues $Directory $Dn $Node.Attr)
    if ($Node.Op -eq 'present') { return $values.Count -gt 0 }
    if ($Node.Op -eq 'substring') { foreach ($v in $values) { if ("$v" -match $Node.Pattern) { return $true } }; return $false }
    if ($Node.Op -eq 'eq') { foreach ($v in $values) { if (Test-LabValueEquals $Node.Attr $v $Node.Value) { return $true } }; return $false }
    if ($Node.Op -in 'ge', 'le') {
        foreach ($v in $values) {
            $a = 0L; $b = 0L
            if ([int64]::TryParse("$v", [ref]$a) -and [int64]::TryParse($Node.Value, [ref]$b)) { $cmp = $a.CompareTo($b) }
            else { $cmp = [string]::Compare("$v", $Node.Value, $true) }
            if (($Node.Op -eq 'ge' -and $cmp -ge 0) -or ($Node.Op -eq 'le' -and $cmp -le 0)) { return $true }
        }
        return $false
    }
    if ($Node.Rule -eq '1.2.840.113556.1.4.803') {          # LDAP_MATCHING_RULE_BIT_AND
        $want = [int64]$Node.Value
        foreach ($v in $values) { if (([int64]$v -band $want) -eq $want) { return $true } }
        return $false
    }
    if ($Node.Rule -eq '1.2.840.113556.1.4.804') {          # LDAP_MATCHING_RULE_BIT_OR
        $want = [int64]$Node.Value
        foreach ($v in $values) { if ([int64]$v -band $want) { return $true } }
        return $false
    }
    if ($Node.Rule -eq '1.2.840.113556.1.4.1941') {         # LDAP_MATCHING_RULE_IN_CHAIN
        return (Get-LabChain $Directory $Dn $Node.Attr) -contains $Node.Value
    }
    throw "unsupported matching rule $($Node.Rule)"
}

function Search-LabDirectory {
    <#
    .SYNOPSIS
    An LDAP search on an in-memory directory: base, scope, filter, attributes (Labs 14-19).
    Results are objects with DistinguishedName plus the requested attributes; '*' asks for all.
    #>
    param([Parameter(Mandatory)]$Directory, [string]$SearchBase, [string]$Filter = '(objectClass=*)',
          [ValidateSet('Base', 'OneLevel', 'Subtree')][string]$Scope = 'Subtree', [string[]]$Property = @('sAMAccountName'))
    if (-not $SearchBase) { $SearchBase = $Directory.Root }
    if (-not $Directory.Entries.Contains($SearchBase)) { throw "noSuchObject: $SearchBase" }
    $tree = ConvertFrom-LabLdapFilter $Filter
    foreach ($dn in @($Directory.Entries.Keys)) {
        $inScope = switch ($Scope) {
            'Base' { $dn -eq $SearchBase }
            'OneLevel' { (Get-LabParentDn $dn) -eq $SearchBase -and $dn -ne $SearchBase }
            'Subtree' { $dn -eq $SearchBase -or $dn.EndsWith(",$SearchBase", [StringComparison]::OrdinalIgnoreCase) }
        }
        if (-not $inScope -or -not (Test-LabFilter $Directory $dn $tree)) { continue }
        $entry = $Directory.Entries[$dn]
        $all = $Property -contains '*'
        $names = if ($all) { @($entry.Keys) + @('memberOf') } else { $Property }
        $out = [ordered]@{ DistinguishedName = $dn }
        foreach ($name in $names) {
            if ($name -eq '*' -or $name -eq 'distinguishedName') { continue }
            $values = @(Get-LabEntryValues $Directory $dn $name)
            if ($all -and -not $values.Count) { continue }
            $key = if ($entry.Contains($name)) { @($entry.Keys | Where-Object { $_ -eq $name })[0] } else { $name }
            $out[$key] = if ($MultiValued -contains $name) { , $values } elseif ($values.Count) { , $values[0] } else { $null }   # the comma keeps a byte[] whole
        }
        [pscustomobject]$out
    }
}

function New-ContosoDirectory {
    <#
    .SYNOPSIS
    An in-memory LDAP directory for contoso.test (Labs 14-19). It evaluates LDAP filters,
    including AD's bitwise and in-chain matching rules, and computes memberOf from the groups'
    member attributes, as a domain controller does.
    #>
    $dir = [pscustomobject]@{
        PSTypeName = 'WinLab.Directory'; Server = 'dc01.contoso.test'; Root = $ContosoDN
        Entries = New-Object System.Collections.Specialized.OrderedDictionary ([StringComparer]::OrdinalIgnoreCase)
    }
    New-LabDirectoryEntry $dir $ContosoDN domainDNS @{ dc = 'contoso'; objectSid = (ConvertTo-LabSidBytes $ContosoSid) }
    foreach ($ou in 'Staff', 'IT', 'Contractors', 'Admins', 'Service Accounts', 'Groups', 'Servers', 'Domain Controllers') {
        New-LabDirectoryEntry $dir "OU=$ou,$ContosoDN" organizationalUnit
    }
    New-LabDirectoryEntry $dir "CN=Users,$ContosoDN" container
    $dnOf = @{}
    foreach ($u in $ContosoUsers) { $dnOf[$u.Name] = "CN=$($u.Name),OU=$($u.OU),$ContosoDN" }
    foreach ($c in $ContosoComputers) { $dnOf["$($c.Name)$"] = "CN=$($c.Name),OU=$($c.OU),$ContosoDN" }
    foreach ($g in $ContosoGroups) {
        $dnOf[$g.Name] = "CN=$($g.Name)," + $(if ($g.OU -eq 'Users') { 'CN=Users' } else { "OU=$($g.OU)" }) + ",$ContosoDN"
    }
    foreach ($u in $ContosoUsers) {
        $attrs = @{
            objectSid = (ConvertTo-LabSidBytes "$ContosoSid-$($u.Rid)"); sAMAccountName = $u.Name
            userPrincipalName = "$($u.Name)@contoso.test"; userAccountControl = $u.Uac; primaryGroupID = 513
            pwdLastSet = ConvertTo-LabFileTime $ContosoToday.AddDays(-$u.PasswordAge)
            lastLogonTimestamp = ConvertTo-LabFileTime $ContosoToday.AddDays(-$u.LastLogon)
            accountExpires = $NeverExpires
        }
        foreach ($k in $u.Extra.Keys) {
            $attrs[$k] = if ($k -eq 'accountExpires') { ConvertTo-LabFileTime $ContosoToday.AddDays($u.Extra[$k]) } else { $u.Extra[$k] }
        }
        New-LabDirectoryEntry $dir $dnOf[$u.Name] user $attrs
    }
    foreach ($c in $ContosoComputers) {
        New-LabDirectoryEntry $dir $dnOf["$($c.Name)$"] computer @{
            objectSid = (ConvertTo-LabSidBytes "$ContosoSid-$($c.Rid)"); sAMAccountName = "$($c.Name)$"
            dNSHostName = "$($c.Name.ToLowerInvariant()).contoso.test"; userAccountControl = $c.Uac
            primaryGroupID = $c.PrimaryGroup; servicePrincipalName = $c.Spns
            pwdLastSet = ConvertTo-LabFileTime $ContosoToday.AddDays(-12)
        }
    }
    foreach ($g in $ContosoGroups) {
        $type = @{ GLOBAL = 0x2L; DOMAIN_LOCAL = 0x4L; UNIVERSAL = 0x8L }[$g.Scope] -bor 0x80000000L
        $attrs = @{
            objectSid = (ConvertTo-LabSidBytes "$ContosoSid-$($g.Rid)"); sAMAccountName = $g.Name
            groupType = [int64]($type - 0x100000000L)                  # stored as a signed 32-bit number
            member = @($g.Members | ForEach-Object { $dnOf[$_] })
        }
        if ($g.Name -eq 'Domain Admins') { $attrs['adminCount'] = 1 }
        New-LabDirectoryEntry $dir $dnOf[$g.Name] group $attrs
    }
    $dir
}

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

# Everyone, Authenticated Users, NETWORK, This Organization, BUILTIN\Users (on members)
$WellKnownNetwork = @('S-1-1-0', 'S-1-5-11', 'S-1-5-2', 'S-1-5-15', 'S-1-5-32-545')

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

function Get-ContosoNames {
    <#
    .SYNOPSIS
    SID -> 'CONTOSO\name' for every account and group in the directory, for Get-LabFriendlyName (Lab 15).
    #>
    param([Parameter(Mandatory)]$Directory)
    $names = @{}
    foreach ($e in Search-LabDirectory $Directory -Filter '(objectSid=*)' -Property objectSid, sAMAccountName) {
        if ($e.sAMAccountName) { $names[(ConvertFrom-LabSidBytes $e.objectSid)] = "CONTOSO\$($e.sAMAccountName)" }
    }
    $names
}

# ---------------------------------------------------------------------------
# Charts: .NET Framework's built-in charting and System.Drawing, saved as PNG
# files under Misc/ (all labs)
# ---------------------------------------------------------------------------

function Resolve-LabPath {
    # A path relative to PowerShell's current location (which .NET's current directory does not follow)
    param([Parameter(Mandatory)][string]$Path)
    $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
}

function Save-LabChart {
    <#
    .SYNOPSIS
    Draw a bar, column or line chart with .NET's built-in charting and save it as a PNG.
    -Series is a list of @{ Name; Values; Color }, one value per category.
    A category may be '' to leave that point unlabelled (e.g. label only every sixth slot).
    #>
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][AllowEmptyString()][string[]]$Category,
        [Parameter(Mandatory)][object[]]$Series,
        [ValidateSet('Bar', 'StackedBar', 'Column', 'StackedColumn', 'Line')][string]$Type = 'Column',
        [string]$Title, [string]$XTitle, [string]$YTitle,
        [int]$Width = 820, [int]$Height = 380, [switch]$Labels, [double]$YMaximum = [double]::NaN
    )
    Add-Type -AssemblyName System.Windows.Forms, System.Windows.Forms.DataVisualization
    $ns = 'System.Windows.Forms.DataVisualization.Charting'
    $chart = New-Object "$ns.Chart"
    $chart.Width = $Width; $chart.Height = $Height
    $chart.BackColor = [Drawing.Color]::White
    $font = New-Object Drawing.Font('Segoe UI', 9)
    $grey = [Drawing.Color]::FromArgb(120, 120, 120)
    $area = New-Object "$ns.ChartArea" 'main'
    foreach ($axis in $area.AxisX, $area.AxisY) {
        $axis.LabelStyle.Font = $font
        $axis.LabelStyle.ForeColor = [Drawing.Color]::FromArgb(60, 60, 60)
        $axis.TitleFont = $font
        $axis.TitleForeColor = $grey
        $axis.LineColor = $grey
        $axis.MajorTickMark.LineColor = $grey
        $axis.MajorGrid.LineColor = [Drawing.Color]::FromArgb(232, 232, 232)
    }
    $area.AxisX.MajorGrid.Enabled = $false
    $area.AxisX.Interval = 1
    $area.AxisX.Title = $XTitle
    $area.AxisY.Title = $YTitle
    if (-not [double]::IsNaN($YMaximum)) { $area.AxisY.Maximum = $YMaximum }
    $chart.ChartAreas.Add($area)
    if ($Title) {
        $t = New-Object "$ns.Title" $Title
        $t.Font = New-Object Drawing.Font('Segoe UI', 11, [Drawing.FontStyle]::Bold)
        $t.ForeColor = [Drawing.Color]::FromArgb(40, 40, 40)
        $chart.Titles.Add($t)
    }
    $legend = New-Object "$ns.Legend" 'legend'
    $legend.Font = $font
    $legend.Docking = 'Bottom'
    $chart.Legends.Add($legend)
    $i = 0
    foreach ($s in $Series) {
        $name = if ($s.Name) { $s.Name } else { "series $i" }
        $plot = New-Object "$ns.Series" $name          # ($series would be $Series: names ignore case)
        $plot.ChartType = $Type
        if ($s.Color) { $plot.Color = [Drawing.ColorTranslator]::FromHtml($s.Color) }
        if ($Type -eq 'Line') { $plot.BorderWidth = 3; $plot.MarkerStyle = 'Circle'; $plot.MarkerSize = 7 }
        $plot.IsValueShownAsLabel = [bool]$Labels
        $plot.Font = $font
        for ($k = 0; $k -lt $Category.Count; $k++) {
            $point = $plot.Points.Add([double]$s.Values[$k])
            $point.AxisLabel = $Category[$k]
            if ([double]$s.Values[$k] -eq 0) { $point.IsValueShownAsLabel = $false }
        }
        $chart.Series.Add($plot)
        $i++
    }
    if (@($Series | Where-Object { $_.Name }).Count -eq 0) { $legend.Enabled = $false }
    $marks = @(for ($k = 0; $k -lt $Category.Count; $k++) { if ($Category[$k]) { $k } })
    if ($marks.Count -lt $Category.Count) {
        # Some slots are unlabelled: draw only the real labels, each centred on its point (points sit at 1..n)
        # and as wide as the gap to the next one, so the chart does not fall back to printing point numbers
        $gap = if ($marks.Count -gt 1) { $marks[1] - $marks[0] } else { $Category.Count }
        $area.AxisX.Minimum = 0.5; $area.AxisX.Maximum = $Category.Count + 0.5
        foreach ($k in $marks) { $null = $area.AxisX.CustomLabels.Add($k + 1 - $gap / 2, $k + 1 + $gap / 2, $Category[$k]) }
    }
    $full = Resolve-LabPath $Path
    $null = New-Item -ItemType Directory -Force -Path (Split-Path $full)
    $chart.SaveImage($full, 'Png')
    $chart.Dispose()
    "saved $Path"
}

function Save-LabGrid {
    <#
    .SYNOPSIS
    Draw a grid of coloured cells - one row per item, one column per check - and save it as a PNG.
    -Cells holds one array per row (build it with the unary comma, so one row stays an array);
    each cell's value is looked up in -Colors, and -Text optionally prints a label in each cell.
    -Legend is an ordered dictionary of label -> colour drawn under the grid.
    #>
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string[]]$Row,
        [Parameter(Mandatory)][string[]]$Column,
        [Parameter(Mandatory)][object[]]$Cells,
        [hashtable]$Colors = @{},
        [object[]]$Text,
        [string]$Title,
        [System.Collections.IDictionary]$Legend,
        [int]$CellWidth = 64, [int]$CellHeight = 26, [int]$Angle = 35
    )
    Add-Type -AssemblyName System.Drawing
    $font = New-Object Drawing.Font('Segoe UI', 9)
    $bold = New-Object Drawing.Font('Segoe UI', 11, [Drawing.FontStyle]::Bold)
    $measure = [Drawing.Graphics]::FromImage((New-Object Drawing.Bitmap 1, 1))
    $rowWidth = [int](($Row | ForEach-Object { $measure.MeasureString($_, $font).Width } | Measure-Object -Maximum).Maximum) + 12
    $colText = [int](($Column | ForEach-Object { $measure.MeasureString($_, $font).Width } | Measure-Object -Maximum).Maximum)
    $rad = $Angle * [Math]::PI / 180
    $titleHeight = if ($Title) { 34 } else { 8 }
    $colHeight = [int]($colText * [Math]::Sin($rad)) + 16
    $legendHeight = if ($Legend) { 34 } else { 8 }
    $gridWidth = $Column.Count * $CellWidth
    $width = [int]([Math]::Max($rowWidth + $gridWidth + [int]($colText * [Math]::Cos($rad)) + 10, 320))
    $height = $titleHeight + $colHeight + $Row.Count * $CellHeight + $legendHeight
    $bitmap = New-Object Drawing.Bitmap $width, $height
    $g = [Drawing.Graphics]::FromImage($bitmap)
    $g.SmoothingMode = 'AntiAlias'
    $g.TextRenderingHint = 'ClearTypeGridFit'
    $g.Clear([Drawing.Color]::White)
    $ink = New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(40, 40, 40))
    $white = [Drawing.Brushes]::White
    $line = New-Object Drawing.Pen ([Drawing.Color]::White), 2
    if ($Title) { $g.DrawString($Title, $bold, $ink, 8, 8) }
    $top = $titleHeight + $colHeight
    for ($c = 0; $c -lt $Column.Count; $c++) {           # column labels, slanted
        $state = $g.Save()
        $g.TranslateTransform($rowWidth + $c * $CellWidth + $CellWidth / 2, $top - 4)
        $g.RotateTransform(-$Angle)
        $g.DrawString($Column[$c], $font, $ink, 0, -$font.Height / 2)
        $g.Restore($state)
    }
    $center = New-Object Drawing.StringFormat
    $center.Alignment = 'Center'; $center.LineAlignment = 'Center'
    $right = New-Object Drawing.StringFormat
    $right.Alignment = 'Far'; $right.LineAlignment = 'Center'
    for ($r = 0; $r -lt $Row.Count; $r++) {
        $y = $top + $r * $CellHeight
        $g.DrawString($Row[$r], $font, $ink, (New-Object Drawing.RectangleF 0, $y, ($rowWidth - 8), $CellHeight), $right)
        $cellsOfRow = @($Cells[$r])
        for ($c = 0; $c -lt $Column.Count; $c++) {
            $value = "$($cellsOfRow[$c])"
            $html = if ($Colors.ContainsKey($value)) { $Colors[$value] } else { '#f2f2f2' }
            $color = [Drawing.ColorTranslator]::FromHtml($html)
            $rect = New-Object Drawing.RectangleF ($rowWidth + $c * $CellWidth), $y, $CellWidth, $CellHeight
            $g.FillRectangle((New-Object Drawing.SolidBrush $color), $rect)
            $g.DrawRectangle($line, $rect.X, $rect.Y, $rect.Width, $rect.Height)
            if ($Text) {
                $label = "$(@($Text[$r])[$c])"
                $dark = (0.299 * $color.R + 0.587 * $color.G + 0.114 * $color.B) -lt 140
                $g.DrawString($label, $font, $(if ($dark) { $white } else { $ink }), $rect, $center)
            }
        }
    }
    if ($Legend) {
        $x = $rowWidth; $y = $top + $Row.Count * $CellHeight + 10
        foreach ($e in $Legend.GetEnumerator()) {
            $g.FillRectangle((New-Object Drawing.SolidBrush ([Drawing.ColorTranslator]::FromHtml($e.Value))), $x, $y + 2, 14, 14)
            $g.DrawString($e.Key, $font, $ink, $x + 18, $y)
            $x += 18 + [int]$g.MeasureString($e.Key, $font).Width + 18
        }
    }
    $full = Resolve-LabPath $Path
    $null = New-Item -ItemType Directory -Force -Path (Split-Path $full)
    $bitmap.Save($full, [Drawing.Imaging.ImageFormat]::Png)
    $g.Dispose(); $bitmap.Dispose()
    "saved $Path"
}

Export-ModuleMember -Function * -Variable GENERIC_READ, GENERIC_WRITE, GENERIC_EXECUTE, GENERIC_ALL, MAXIMUM_ALLOWED,
    ACCESS_SYSTEM_SECURITY, DELETE, READ_CONTROL, WRITE_DAC, WRITE_OWNER, SYNCHRONIZE, FileRights, DsRights,
    GenericMappings, IcaclsNames, IcaclsSpecific, AceFlags, SddlSids, SddlDomainRids, SddlRights, WellKnownNames,
    WorkerGroups, OWNER_RIGHTS, CREATOR_OWNER, CREATOR_GROUP, SchemaGuids, PropertySetOf, PRINCIPAL_SELF,
    ContosoDN, ContosoSid, ContosoToday, NeverExpires, UacFlags, GroupTypeFlags, ContosoUsers, ContosoComputers,
    ContosoGroups, WellKnownNetwork
