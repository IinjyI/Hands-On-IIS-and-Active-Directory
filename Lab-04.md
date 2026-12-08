# Lab 04: Security Principals and SIDs

Windows never makes a security decision about a *name*. Every user, group, computer and service is a **security principal**, and every principal is identified by a **security identifier** — a SID. Names are labels that Windows looks up for the benefit of humans; access checks compare SIDs, ACLs store SIDs, tokens carry SIDs, and Active Directory hands out SIDs.

Most of the strange things you will see in permission dialogs — an entry that shows up as `S-1-5-21-...` instead of a name, a group that "exists" on one server and not another, an application pool identity you cannot find in any user list — make sense once you can read a SID.

We will cover the following topics:

- The anatomy of a SID, in text and in binary
- Parsing and encoding SIDs by hand, and checking the result against Windows
- Well-known SIDs that appear on every machine
- Local accounts, and the machine SID they share
- Why names are ambiguous and SIDs are not
- Virtual accounts: how service and application pool SIDs are computed
- Domain SIDs and relative identifiers

## 1. Anatomy of a SID

![](Misc/lab04_sid.svg)

A SID in its usual text form, `S-1-5-21-3623811015-3361044348-30300820-1013`, reads left to right from general to specific:

- **`S`** marks it as a SID; **`1`** is the revision (it has always been 1).
- **`5`** is the *identifier authority*. Almost everything you meet is issued by authority 5, `NT AUTHORITY`. A few universal SIDs come from others: `1` (the World authority, home of `Everyone`) and `3` (the Creator authority).
- Then come the **sub-authorities**. `21` means "a domain or computer identifier follows"; the next three numbers *are* that identifier, generated randomly when Windows was installed or the domain was created.
- The last number is the **RID** (relative identifier): the account's number within that domain or computer.

Here is the SID of the account running this lab. `whoami /user` prints it as text; .NET's `WindowsIdentity` class hands it to PowerShell as an object:

```powershell
Import-Module .\WinLab.psm1 -Force

$me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$parts = $me.Split('-')
[pscustomobject]@{
    'SID'                  = $me
    'revision'             = $parts[1]
    'identifier authority' = $parts[2]
    'sub-authorities'      = $parts[3..($parts.Count - 1)] -join ', '
    'machine identifier'   = $parts[4..6] -join '-'
    'RID'                  = $parts[-1]
} | Format-List
```

```text
SID                  : S-1-5-21-1111111111-2222222222-3333333333-1001
revision             : 1
identifier authority : 5
sub-authorities      : 21, 1111111111, 2222222222, 3333333333, 1001
machine identifier   : 1111111111-2222222222-3333333333
RID                  : 1001
```

A RID of `1001` is typical for the first account created on a machine during setup; the numbers below 1000 are reserved for built-in accounts, as we will see in section 4. (The machine identifier in the recorded outputs of this series is masked as `1111111111-2222222222-3333333333`; yours will show the real one.)

## 2. The Binary Form, by Hand

Tokens, ACLs on disk and Active Directory all store SIDs in a compact binary layout, shown in the lower half of the diagram above:

| Bytes | Field |
|---|---|
| 1 | revision (`01`) |
| 1 | number of sub-authorities |
| 6 | identifier authority, **big-endian** |
| 4 each | sub-authorities, **little-endian** |

The mixed byte order is a historical accident and a classic source of bugs: get either half wrong and you produce a perfectly valid-looking, completely different SID. Here is the conversion in both directions, plus a small helper to print bytes as hex:

```powershell
function ConvertTo-LabSidBytes {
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
    param([Parameter(Mandatory)][byte[]]$Bytes)
    [uint64]$authority = 0
    for ($i = 2; $i -lt 8; $i++) { $authority = ($authority -shl 8) -bor $Bytes[$i] }
    $auth = if ($authority -lt 4294967296) { "$authority" } else { '0x{0:x}' -f $authority }
    $subs = for ($i = 0; $i -lt $Bytes[1]; $i++) { '-' + [BitConverter]::ToUInt32($Bytes, 8 + 4 * $i) }
    "S-$($Bytes[0])-$auth" + ($subs -join '')
}

function ConvertTo-LabHex([byte[]]$Bytes) { ($Bytes | ForEach-Object { '{0:x2}' -f $_ }) -join ' ' }
```

Two PowerShell details are worth a second look. `[BitConverter]::GetBytes` and `ToUInt32` use the machine's byte order, which on every Windows machine is little-endian — exactly what the sub-authorities need. And the leading comma in `, $bytes.ToArray()` stops PowerShell from unrolling the array into the pipeline one byte at a time.

Rather than trust it, compare the bytes with the ones Windows itself produces. The module's `Get-LabWindowsSidBytes` asks .NET's `SecurityIdentifier` class, which hands the text to the Win32 function `ConvertStringSidToSid`, the one every Windows tool uses:

```powershell
$ours = ConvertTo-LabSidBytes $me
$theirs = Get-LabWindowsSidBytes $me
"ours    : $(ConvertTo-LabHex $ours)"
"Windows : $(ConvertTo-LabHex $theirs)"
"identical: $((ConvertTo-LabHex $ours) -eq (ConvertTo-LabHex $theirs)) | round trip: $((ConvertFrom-LabSidBytes $theirs) -eq $me)"
```

```text
ours    : 01 05 00 00 00 00 00 05 15 00 00 00 c7 35 3a 42 8e 6b 74 84 55 a1 ae c6 e9 03 00 00
Windows : 01 05 00 00 00 00 00 05 15 00 00 00 c7 35 3a 42 8e 6b 74 84 55 a1 ae c6 e9 03 00 00
identical: True | round trip: True
```

The same check over a range of very different SIDs — short ones, long ones, other identifier authorities:

```powershell
$samples = 'S-1-1-0', 'S-1-5-18', 'S-1-5-32-544', 'S-1-3-4', 'S-1-16-8192', 'S-1-15-2-1',
           'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464', $me
foreach ($sid in $samples) {
    $windows = Get-LabWindowsSidBytes $sid
    $ok = (ConvertTo-LabHex (ConvertTo-LabSidBytes $sid)) -eq (ConvertTo-LabHex $windows) -and (ConvertFrom-LabSidBytes $windows) -eq $sid
    '{0,-9} {1,2} bytes  {2}' -f $(if ($ok) { 'match' } else { 'DIFFERENT' }), $windows.Length, $sid
}
```

```text
match     12 bytes  S-1-1-0
match     12 bytes  S-1-5-18
match     16 bytes  S-1-5-32-544
match     12 bytes  S-1-3-4
match     12 bytes  S-1-16-8192
match     16 bytes  S-1-15-2-1
match     32 bytes  S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464
match     28 bytes  S-1-5-21-1111111111-2222222222-3333333333-1001
```

## 3. Well-Known SIDs

Some SIDs are the same on every Windows machine in the world. They are built into the security system, and a handful of them appear in almost every permission problem you will ever debug. `Resolve-LabSid` asks Windows for the name behind a SID:

```powershell
$wellKnown = [ordered]@{
    'S-1-1-0'      = 'everyone, including anonymous connections in some configurations'
    'S-1-5-11'     = 'any account that has authenticated'
    'S-1-5-7'      = 'an unauthenticated (null session) logon'
    'S-1-5-4'      = 'users logged on at the console or via Remote Desktop'
    'S-1-5-2'      = 'users logged on over the network'
    'S-1-5-6'      = 'processes running as a service'
    'S-1-5-18'     = 'the operating system itself'
    'S-1-5-19'     = 'a low-privilege built-in service account'
    'S-1-5-20'     = 'a service account that uses the computer account on the network'
    'S-1-5-17'     = 'IIS: the default anonymous user'
    'S-1-5-32-544' = 'local administrators'
    'S-1-5-32-545' = 'local users'
    'S-1-5-32-568' = 'IIS: every application pool identity'
    'S-1-3-0'      = 'placeholder: replaced by the creator of a new object (Lab 07)'
    'S-1-3-4'      = 'placeholder: whoever currently owns the object (Lab 06)'
}
foreach ($sid in $wellKnown.Keys) {
    $name = Resolve-LabSid $sid
    '{0,-14} {1,-34} {2}' -f $sid, $(if ($name) { $name } else { '(no name on this machine)' }), $wellKnown[$sid]
}
```

```text
S-1-1-0        Everyone                           everyone, including anonymous connections in some configurations
S-1-5-11       NT AUTHORITY\Authenticated Users   any account that has authenticated
S-1-5-7        NT AUTHORITY\ANONYMOUS LOGON       an unauthenticated (null session) logon
S-1-5-4        NT AUTHORITY\INTERACTIVE           users logged on at the console or via Remote Desktop
S-1-5-2        NT AUTHORITY\NETWORK               users logged on over the network
S-1-5-6        NT AUTHORITY\SERVICE               processes running as a service
S-1-5-18       NT AUTHORITY\SYSTEM                the operating system itself
S-1-5-19       NT AUTHORITY\LOCAL SERVICE         a low-privilege built-in service account
S-1-5-20       NT AUTHORITY\NETWORK SERVICE       a service account that uses the computer account on the network
S-1-5-17       NT AUTHORITY\IUSR                  IIS: the default anonymous user
S-1-5-32-544   BUILTIN\Administrators             local administrators
S-1-5-32-545   BUILTIN\Users                      local users
S-1-5-32-568   BUILTIN\IIS_IUSRS                  IIS: every application pool identity
S-1-3-0        CREATOR OWNER                      placeholder: replaced by the creator of a new object (Lab 07)
S-1-3-4        OWNER RIGHTS                       placeholder: whoever currently owns the object (Lab 06)
```

Note that `IUSR` and `IIS_IUSRS` resolve even though IIS is not installed on this machine: they are part of Windows itself, so that NTFS permissions granted to them mean the same thing on every server.

Because these SIDs are universal, an ACL that grants `S-1-5-32-545` read access means "local Users can read" on *any* machine, whatever language the group's name is displayed in. On a German server, `Users` is displayed as `Benutzer` — and a script that grants access to the *name* `"Users"` fails there, while one that uses the SID works everywhere. That is why `icacls` accepts SIDs with a `*` prefix (`*S-1-5-32-545:(R)`), and why the labs use them.

## 4. Local Accounts and the Machine SID

Every standalone Windows machine is its own small security domain. Its local accounts share the machine's identifier and differ only in their RID:

```powershell
$users = Get-LocalUser
foreach ($u in $users) { '{0,-22} RID {1,-5} {2}' -f $u.Name, $u.SID.Value.Split('-')[-1], $u.SID.Value }

$machineSid = @($users | ForEach-Object { $_.SID.AccountDomainSid.Value } | Sort-Object -Unique)
"`nmachine SID (shared prefix): $machineSid"
```

```text
Administrator          RID 500   S-1-5-21-1111111111-2222222222-3333333333-500
DefaultAccount         RID 503   S-1-5-21-1111111111-2222222222-3333333333-503
Guest                  RID 501   S-1-5-21-1111111111-2222222222-3333333333-501
me                     RID 1001  S-1-5-21-1111111111-2222222222-3333333333-1001
WDAGUtilityAccount     RID 504   S-1-5-21-1111111111-2222222222-3333333333-504

machine SID (shared prefix): S-1-5-21-1111111111-2222222222-3333333333
```

Every account has the same prefix — the **machine SID**, which `SecurityIdentifier` exposes as `AccountDomainSid` — and the RIDs follow a fixed scheme: `500` is always the built-in Administrator and `501` always Guest, whatever they have been renamed to (renaming the Administrator account is a common, and largely cosmetic, hardening step: its RID still gives it away). Accounts created by people start at `1000`.

Local *groups* come in two kinds. Built-in groups live under the fixed `BUILTIN` domain, `S-1-5-32`, which is identical on every machine; groups you create (or software creates) get the machine SID like users do:

```powershell
$groups = Get-LocalGroup
$builtin = @($groups | Where-Object { $_.SID.Value -like 'S-1-5-32-*' })
$created = @($groups | Where-Object { $_.SID.Value -notlike 'S-1-5-32-*' })
"$($builtin.Count) built-in groups under S-1-5-32, for example:"
$builtin | Select-Object -First 5 | ForEach-Object { '   {0,-14} {1}' -f $_.SID.Value, $_.Name }
"$($created.Count) group(s) created on this machine:"
$created | ForEach-Object { '   {0}  {1}' -f $_.SID.Value, $_.Name }
```

```text
22 built-in groups under S-1-5-32, for example:
   S-1-5-32-579   Access Control Assistance Operators
   S-1-5-32-544   Administrators
   S-1-5-32-586   Agent Users
   S-1-5-32-551   Backup Operators
   S-1-5-32-569   Cryptographic Operators
2 group(s) created on this machine:
   S-1-5-21-1111111111-2222222222-3333333333-1003  docker-users
   S-1-5-21-1111111111-2222222222-3333333333-1002  SQLServer2005SQLBrowserUser$MYPC
```

## 5. Names Are Ambiguous, SIDs Are Not

Three facts follow directly from "access checks compare SIDs":

1. **Renaming an account changes nothing.** The SID is the same, so every permission still applies.
2. **Deleting and re-creating an account with the same name creates a different principal.** The new account gets a new RID, and every permission granted to the old one is lost — and still sitting in the ACLs.
3. **Permissions can outlive the account they mention.** When Windows cannot translate a SID back into a name, tools show the raw SID instead. This is the "unknown account" entry you see in a folder's security tab after an account was deleted.

The third case is easy to reproduce. We invent a SID in this machine's domain that no account has, and ask Windows for its name:

```powershell
$orphan = "$machineSid-4242"
$name = Resolve-LabSid $orphan
"lookup of $orphan -> $(if ($name) { $name } else { 'nothing: Windows has no name for it' })"
```

```text
lookup of S-1-5-21-1111111111-2222222222-3333333333-4242 -> nothing: Windows has no name for it
```

The SID is perfectly valid, but nothing on this machine is called that. Windows will still store it in an ACL — and Lab 11 relies on exactly that.

## 6. Virtual Accounts: Computed SIDs

Since Windows Vista, services and IIS application pools can run as **virtual accounts**: identities that have a SID and can be granted permissions, but that nobody ever creates, and that have no password.

- Every service has one, named `NT SERVICE\<service name>`, under the authority prefix `S-1-5-80`.
- Every IIS application pool has one, named `IIS AppPool\<pool name>`, under `S-1-5-82`. This is the identity behind the default `ApplicationPoolIdentity` setting (Lab 11).

Their SIDs are not stored anywhere, and do not need to be: they are **computed from the name**. The algorithm is a SHA-1 hash of the name, in UTF-16, with the 20 hash bytes read as five 32-bit sub-authorities. Before trusting that description, test it. Windows' own `sc.exe showsid` command prints a service's SID, so we can compare — trying both upper- and lower-case names, since the description does not say:

```powershell
function Get-VirtualSid([int]$Prefix, [string]$Name, [string]$Case) {
    # SHA-1 of the name (UTF-16LE), read as five little-endian 32-bit sub-authorities
    $text = if ($Case -eq 'upper') { $Name.ToUpperInvariant() } else { $Name.ToLowerInvariant() }
    $digest = [Security.Cryptography.SHA1]::Create().ComputeHash([Text.Encoding]::Unicode.GetBytes($text))
    "S-1-5-$Prefix-" + ((0..4 | ForEach-Object { [BitConverter]::ToUInt32($digest, 4 * $_) }) -join '-')
}

function Get-ScShowSid([string]$Name) {
    $line = sc.exe showsid $Name | Where-Object { $_ -match 'SERVICE SID' }
    ($line -split ':', 2)[1].Trim()
}

foreach ($service in 'W3SVC', 'WAS', 'Spooler', 'EventLog', 'MSSQLSERVER') {
    $windows = Get-ScShowSid $service
    [pscustomobject]@{
        Service                   = $service
        'Upper-case hash matches' = (Get-VirtualSid 80 $service 'upper') -eq $windows
        'Lower-case hash matches' = (Get-VirtualSid 80 $service 'lower') -eq $windows
    }
}
```

```text
Service     Upper-case hash matches Lower-case hash matches
-------     ----------------------- -----------------------
W3SVC                          True                   False
WAS                            True                   False
Spooler                        True                   False
EventLog                       True                   False
MSSQLSERVER                    True                   False
```

Service SIDs hash the **upper-cased** name. `sc.exe showsid` computes the SID for any name — including `W3SVC` and `MSSQLSERVER` on a machine that has neither IIS nor SQL Server — because there is nothing to look up.

Application pool SIDs use the same idea under `S-1-5-82`, and the natural assumption is that they upper-case too. There is no `sc.exe showsid` for application pools, but the SID of IIS's built-in `DefaultAppPool` is well documented — it shows up in countless ACLs and Group Policy reports — as `S-1-5-82-3006700770-424185619-1745488364-794895919-4004696415`. Test both cases against it:

```powershell
$documented = 'S-1-5-82-3006700770-424185619-1745488364-794895919-4004696415'
foreach ($case in 'upper', 'lower') {
    $sid = Get-VirtualSid 82 'DefaultAppPool' $case
    '{0}-case hash: {1}  {2}' -f $case, $sid, ($sid -eq $documented)
}
```

```text
upper-case hash: S-1-5-82-3351764326-1707831393-3926725467-2775714168-1921910078  False
lower-case hash: S-1-5-82-3006700770-424185619-1745488364-794895919-4004696415  True
```

The assumption was wrong: **application pool SIDs hash the lower-cased name.** A SHA-1 match is not a coincidence, so this settles it. Writing this lab is how we found out; it is a good example of why each mechanism here is checked rather than described.

`WinLab.psm1` keeps both rules, as `Get-LabServiceSid` and `Get-LabAppPoolSid`. The practical consequence is that you can compute the SID of an application pool *before IIS exists* — and grant it permissions:

```powershell
$pool = 'IntranetApp'
foreach ($sid in (Get-LabAppPoolSid $pool), (Get-LabServiceSid 'Spooler')) {
    $name = Resolve-LabSid $sid
    '{0}  ->  {1}' -f $sid, $(if ($name) { $name } else { '(Windows has no name for it)' })
}
```

```text
S-1-5-82-3152846379-4061207315-1484892531-3676177521-726460046  ->  (Windows has no name for it)
S-1-5-80-3951239711-1671533544-1416304335-3763227691-3930497994  ->  NT SERVICE\Spooler
```

The service SID resolves to a name because the Spooler service is installed; the application pool SID does not, because there is no IIS here to answer for it. In Lab 11 we will grant `IIS AppPool\IntranetApp` access to a folder on this machine by its SID, and check the result with a simulated application-pool token.

## 7. Domain SIDs and Relative Identifiers

In an Active Directory domain, the structure is the same, but the identifier belongs to the **domain**, and RIDs are handed out by the domain controller that holds the *RID master* role. A domain user's SID looks exactly like a local one: `S-1-5-21-<domain identifier>-<RID>`.

Some RIDs have a fixed meaning in every domain, which is why `Domain Admins` is recognisable from its SID alone:

| RID | Principal |
|---|---|
| 500 | Administrator |
| 501 | Guest |
| 502 | `krbtgt` (the Kerberos service account, Lab 17) |
| 512 | Domain Admins |
| 513 | Domain Users |
| 515 | Domain Computers |
| 516 | Domain Controllers |
| 518 | Schema Admins (forest root domain only) |
| 519 | Enterprise Admins (forest root domain only) |

Active Directory stores every account's SID in the binary form from section 2, in the `objectSid` attribute. Lab 14 reads those bytes with the same `ConvertFrom-LabSidBytes` we wrote here.

## 8. Experiment: Try It Yourself

You can experiment with:
- Encoding a SID with the authority written big-endian *and* the sub-authorities big-endian, and seeing what `ConvertFrom-LabSidBytes` and `[Security.Principal.SecurityIdentifier]::new($bytes, 0)` make of the bytes
- Running `sc.exe showsid` for a service name that does not exist, such as `NoSuchService`. Does it still print a SID?
- Computing the SID of `IIS AppPool\DefaultAppPool` with different capitalisation (`defaultapppool`, `DEFAULTAPPPOOL`). Why do they all agree under the lower-case rule?
- Creating a local user (from an elevated prompt, with `New-LocalUser`), noting its SID, deleting it, re-creating it with the same name, and comparing

Try modifying the code above and observe how the results change.

## 9. Conclusion

In this lab, you took SIDs apart in text and binary form, checked a hand-written encoder against Windows, met the well-known SIDs, found your machine's SID, produced an orphaned SID, and computed the SIDs of virtual accounts — discovering along the way that services and application pools hash their names differently.

Key takeaways:
- Windows decides with SIDs. Names are display labels, and can be renamed or localised.
- A SID is `S-1-<authority>-<sub-authorities>`; for accounts it ends in a domain or machine identifier and a RID.
- The binary form mixes a big-endian authority with little-endian sub-authorities.
- Well-known SIDs (`Everyone`, `SYSTEM`, `Users`, `IUSR`, `IIS_IUSRS`...) are identical on every machine; use them in scripts instead of names.
- Deleting and re-creating an account makes a new SID; old permissions become orphaned SIDs.
- Virtual account SIDs are computed from the name: `NT SERVICE\x` hashes the upper-case name, `IIS AppPool\x` the lower-case name.

In the next lab, we will look at the object that carries your SIDs around: the access token.
