# Lab 05: Access Tokens and Privileges

When you log on, Windows works out who you are — your user SID, every group you belong to, directly or through nesting, and the privileges your account holds — and freezes the answer into an **access token**. Every process you start gets a copy. From then on, whenever a process tries to open a file, a registry key, another process or a service, Windows compares that token with the object's permissions.

A token is a *snapshot*. That single fact explains one of the most common support calls in Windows administration: "I added them to the group, and it still says access denied."

We will cover the following topics:

- What a token contains
- Reading your own token, with `whoami` and directly through the Win32 API
- Group attributes: enabled, mandatory, deny-only
- UAC and the split token, and how to look at its other half
- Privileges, and the ones that matter for IIS
- Integrity levels
- Why tokens are snapshots
- Who can read whose token
- The token model the rest of the series uses

## 1. What Is in a Token

![](Misc/lab05_token.svg)

The parts that matter for permissions:

- **User SID** — the account.
- **Group SIDs**, each with **attributes** saying how it may be used. Nested group membership is already flattened: if you are in `Finance`, and `Finance` is in `Reports-Readers`, both SIDs are in the token.
- **Privileges** — system-wide rights such as backing up files or impersonating clients. These are not permissions on any object; they are checked separately.
- **Integrity level** — a mandatory label (Low, Medium, High, System) that can block writes to objects with a higher label.
- **Owner, primary group and default DACL** — what new objects you create will get.
- **Type** — a *primary* token belongs to a process; an *impersonation* token is attached to a single thread that is temporarily acting as someone else. IIS uses impersonation tokens to act on behalf of authenticated users.

## 2. Reading Your Own Token

`whoami /groups` prints the groups in the current token. Asked for CSV, it turns straight into objects with `ConvertFrom-Csv`.

One row on this machine is the Microsoft account used to sign in to Windows, whose name is an e-mail address. Since these labs are published, `Hide-LabEmail` masks it. The SID next to it, `S-1-11-96-...`, is derived from the same account and is just as identifying, so the recorded outputs mask it too; when you run the lab you will see the real values.

```powershell
Import-Module .\WinLab.psm1 -Force

$rows = whoami /groups /fo csv | ConvertFrom-Csv
foreach ($r in $rows) {
    '{0,-48} {1,-46} {2}' -f (Hide-LabEmail $r.'Group Name'), $r.SID, $r.Attributes
}
```

```text
Mandatory Label\Medium Mandatory Level           S-1-16-8192
Everyone                                         S-1-1-0                                        Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\Local account and member of Administrators group S-1-5-114                                      Group used for deny only
MYPC\docker-users                                S-1-5-21-1111111111-2222222222-3333333333-1003 Mandatory group, Enabled by default, Enabled group
BUILTIN\Administrators                           S-1-5-32-544                                   Group used for deny only
BUILTIN\Users                                    S-1-5-32-545                                   Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\INTERACTIVE                         S-1-5-4                                        Mandatory group, Enabled by default, Enabled group
CONSOLE LOGON                                    S-1-2-1                                        Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\Authenticated Users                 S-1-5-11                                       Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\This Organization                   S-1-5-15                                       Mandatory group, Enabled by default, Enabled group
MicrosoftAccount\<email redacted>                S-1-11-96-(masked) Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\Local account                       S-1-5-113                                      Mandatory group, Enabled by default, Enabled group
LOCAL                                            S-1-2-0                                        Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\Cloud Account Authentication        S-1-5-64-36                                    Mandatory group, Enabled by default, Enabled group
```

`whoami` is a viewer. The structure it reads is available directly from the Win32 function `GetTokenInformation`, which returns the user SID, then an array of `(SID, attributes)` pairs. PowerShell cannot call a Win32 function by itself; `WinLab.psm1` declares the ones the series needs with `Add-Type`, which compiles a few lines of C# `DllImport` declarations into a .NET class, `[WinLab.Native]`. The declarations look like this:

```ps1
[DllImport("advapi32.dll", SetLastError = true)]
static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
[DllImport("advapi32.dll", SetLastError = true)]
static extern bool GetTokenInformation(IntPtr token, int infoClass, IntPtr buffer, uint length, out uint needed);
```

Each one is wrapped so that a failed call throws an exception straight away, with the right error message. (Fetching the error code later from PowerShell does not work reliably: between the call and your next statement, PowerShell itself makes calls that overwrite it.) Everything else — walking the memory the call returns — is PowerShell, using the `Marshal` class to read numbers and pointers out of unmanaged memory:

```powershell
function Get-LabTokenGroups {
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

$Marshal = [System.Runtime.InteropServices.Marshal]
```

Each `SID_AND_ATTRIBUTES` entry is a pointer to a SID followed by a 32-bit attribute word, padded to the pointer size: 16 bytes per entry in a 64-bit process. `Open-LabToken` (from the module) opens the token, and `ConvertFrom-LabSidPointer` hands the SID's address to .NET's `SecurityIdentifier` class to turn into text. Compare the result with `whoami`:

```powershell
$token = Get-LabTokenGroups
$whoamiSids = @($rows | ForEach-Object { $_.SID })
"token: user + $($token.Groups.Count) groups;  whoami listed $($whoamiSids.Count) groups"
foreach ($g in $token.Groups) {
    if ($whoamiSids -notcontains $g.Sid) { 'in the token but not shown by whoami: {0}  attributes=0x{1:x8}' -f $g.Sid, $g.Attributes }
}
```

```text
token: user + 15 groups;  whoami listed 14 groups
in the token but not shown by whoami: S-1-5-5-0-240522  attributes=0xc0000007
```

The raw read finds a group that `whoami /groups` does not show: `S-1-5-5-X-Y`, the **logon session SID**. Windows creates a unique one for every logon and puts it in the token, so that objects belonging to one logon session (its window station, for example) can be shared between that session's processes without being open to every other session of the same user. It is real, it is in every access check, and the usual tool hides it.

## 3. Group Attributes

Each group's attribute word is a set of flags. Decoding them shows the difference between being *in* a group and being able to *use* it:

```powershell
$GroupFlags = [ordered]@{
    'mandatory'               = 0x00000001L
    'enabled-by-default'      = 0x00000002L
    'enabled'                 = 0x00000004L
    'owner'                   = 0x00000008L
    'DENY-ONLY'               = 0x00000010L
    'integrity'               = 0x00000020L
    'integrity-enabled'       = 0x00000040L
    'resource (domain local)' = 0x20000000L
    'logon-id'                = 0xC0000000L
}
function Format-GroupAttributes([int64]$Attributes) {
    ($GroupFlags.GetEnumerator() | Where-Object { ($Attributes -band $_.Value) -eq $_.Value } | ForEach-Object { $_.Key }) -join ', '
}

foreach ($g in $token.Groups) {
    $name = Resolve-LabSid $g.Sid
    '{0,-44} 0x{1:x8}  {2}' -f $(if ($name) { $name } else { $g.Sid }), $g.Attributes, (Format-GroupAttributes $g.Attributes)
}
```

```text
S-1-16-8192                                  0x00000060  integrity, integrity-enabled
Everyone                                     0x00000007  mandatory, enabled-by-default, enabled
NT AUTHORITY\Local account and member of Administrators group 0x00000010  DENY-ONLY
MYPC\docker-users                            0x00000007  mandatory, enabled-by-default, enabled
BUILTIN\Administrators                       0x00000010  DENY-ONLY
BUILTIN\Users                                0x00000007  mandatory, enabled-by-default, enabled
NT AUTHORITY\INTERACTIVE                     0x00000007  mandatory, enabled-by-default, enabled
CONSOLE LOGON                                0x00000007  mandatory, enabled-by-default, enabled
NT AUTHORITY\Authenticated Users             0x00000007  mandatory, enabled-by-default, enabled
NT AUTHORITY\This Organization               0x00000007  mandatory, enabled-by-default, enabled
MicrosoftAccount\<email redacted>            0x00000007  mandatory, enabled-by-default, enabled
NT AUTHORITY\Local account                   0x00000007  mandatory, enabled-by-default, enabled
S-1-5-5-0-240522                             0xc0000007  mandatory, enabled-by-default, enabled, logon-id
LOCAL                                        0x00000007  mandatory, enabled-by-default, enabled
NT AUTHORITY\Cloud Account Authentication    0x00000007  mandatory, enabled-by-default, enabled
```

Two groups on this machine are **deny-only**: `BUILTIN\Administrators` and `Local account and member of Administrators group`. The account is an administrator, but this process cannot *use* that membership. A deny-only SID matches deny entries in an ACL, so "deny Administrators" still blocks it, but it never matches allow entries. Lab 06 implements exactly that rule.

## 4. UAC and the Split Token

Why would an administrator's token carry `Administrators` as deny-only? Because of **User Account Control**. When an administrator logs on, Windows creates *two* tokens: a full one, and a filtered one with administrative groups set to deny-only, administrative privileges removed, and the integrity level lowered from High to Medium. Programs run with the filtered token until you approve an elevation prompt.

The token records which half it is, and holds a link to the other half:

```powershell
$ElevationTypes = @{ 1 = 'default (UAC not applicable)'; 2 = 'full (elevated)'; 3 = 'limited (filtered)' }
$TokenElevationType = 18
"this process     : $($ElevationTypes[[int](Get-LabTokenValue $TokenElevationType)])"
"its linked token : $($ElevationTypes[[int](Get-LabTokenValue $TokenElevationType 'linked')])"
```

```text
this process     : limited (filtered)
its linked token : full (elevated)
```

Windows will hand a non-elevated process a handle to its linked token — at *identification* level, so it can be inspected but never used to act. That lets us look at the other half of the split directly:

```powershell
$limited = @{}; foreach ($g in (Get-LabTokenGroups 'self').Groups) { $limited[$g.Sid] = $g.Attributes }
$full = @{};    foreach ($g in (Get-LabTokenGroups 'linked').Groups) { $full[$g.Sid] = $g.Attributes }

$show = { param($a) if ($null -eq $a) { '(absent)' } else { Format-GroupAttributes $a } }
'{0,-44} {1,-28} {2}' -f 'group', 'limited token', 'full token'
foreach ($sid in @($limited.Keys) + @($full.Keys) | Sort-Object -Unique) {
    if ($limited[$sid] -ne $full[$sid]) {
        $name = Resolve-LabSid $sid
        '{0,-44} {1,-28} {2}' -f $(if ($name) { $name } else { $sid }), (& $show $limited[$sid]), (& $show $full[$sid])
    }
}
```

```text
group                                        limited token                full token
S-1-16-12288                                 (absent)                     integrity, integrity-enabled
S-1-16-8192                                  integrity, integrity-enabled (absent)
NT AUTHORITY\Local account and member of Administrators group DENY-ONLY                    mandatory, enabled-by-default, enabled
BUILTIN\Administrators                       DENY-ONLY                    mandatory, enabled-by-default, enabled, owner
```

Same user, same groups — but in the full token `Administrators` is enabled and marked *owner* (objects created while elevated are owned by the Administrators group, not by you), and the integrity label is High instead of Medium.

This is why "it works when I run it as administrator" is not an explanation, but a clue: the difference between the two runs is exactly this table.

## 5. Privileges

Privileges are a separate mechanism from permissions. A permission is attached to an *object* ("Users may read this folder"); a privilege is attached to an *account* and applies system-wide ("this account may back up any file"). Compare the two halves of the split token again:

```powershell
$state = { param($a) if ($null -eq $a) { '-' } elseif ($a -band 0x2) { 'enabled' } else { 'present, disabled' } }
$limitedPrivileges = @{}; foreach ($p in Get-LabTokenPrivileges 'self') { $limitedPrivileges[$p.Name] = $p.Attributes }
$fullPrivileges = @{};    foreach ($p in Get-LabTokenPrivileges 'linked') { $fullPrivileges[$p.Name] = $p.Attributes }
"limited token: $($limitedPrivileges.Count) privileges     full token: $($fullPrivileges.Count) privileges`n"

foreach ($name in 'SeChangeNotifyPrivilege', 'SeImpersonatePrivilege', 'SeBackupPrivilege', 'SeRestorePrivilege',
                  'SeTakeOwnershipPrivilege', 'SeSecurityPrivilege', 'SeDebugPrivilege', 'SeAssignPrimaryTokenPrivilege') {
    '{0,-32} {1,-20} {2}' -f $name, (& $state $limitedPrivileges[$name]), (& $state $fullPrivileges[$name])
}
```

```text
limited token: 5 privileges     full token: 24 privileges

SeChangeNotifyPrivilege          enabled              enabled
SeImpersonatePrivilege           -                    enabled
SeBackupPrivilege                -                    present, disabled
SeRestorePrivilege               -                    present, disabled
SeTakeOwnershipPrivilege         -                    present, disabled
SeSecurityPrivilege              -                    present, disabled
SeDebugPrivilege                 -                    present, disabled
SeAssignPrimaryTokenPrivilege    -                    -
```

A few of these come up again and again in IIS and file-server work:

| Privilege | What it allows | Why it matters here |
|---|---|---|
| `SeChangeNotifyPrivilege` | *Bypass traverse checking*: pass through folders you cannot open | A user can reach `D:\Sites\app\file.txt` with permission on the file alone, without permission on `D:\Sites`. Everyone has it by default. |
| `SeImpersonatePrivilege` | Act as a client after authenticating them | IIS worker processes hold it; it is how a request runs as the authenticated user (Lab 12). |
| `SeBackupPrivilege` / `SeRestorePrivilege` | Read / write any file, *ignoring its DACL* | Backup software, and the reason a DACL is not the last word. |
| `SeTakeOwnershipPrivilege` | Become the owner of any object | Combined with the owner's implicit rights (Lab 06), this is how an administrator regains access to anything. |
| `SeSecurityPrivilege` | Manage auditing and the security log | Needed to read or change an object's SACL. |

Note that most privileges in the full token are *present but disabled*. A program must explicitly enable a privilege before using it (`AdjustTokenPrivileges`) — a safety catch against using backup semantics by accident.

## 6. Integrity Levels

The last group in each token is its **mandatory label**:

| SID | Level | Typical holder |
|---|---|---|
| `S-1-16-4096` | Low | sandboxed browser content |
| `S-1-16-8192` | Medium | normal user programs, like this PowerShell session |
| `S-1-16-12288` | High | elevated programs |
| `S-1-16-16384` | System | services running as SYSTEM |

Objects carry a label too (Medium by default), with a *no-write-up* policy: a process cannot write to an object labelled higher than itself, whatever the DACL says. This check runs before the DACL is consulted. In day-to-day IIS work it rarely gets in the way, but it explains why a Medium process cannot modify files an elevated installer labelled High.

## 7. Tokens Are Snapshots

The token is built once, at logon. Group memberships, privileges and the user's SID are copied in, and never updated. So:

- **A user added to a group gets the new access only after a new logon.** Locking and unlocking the workstation is *not* a new logon. Signing out and back in is.
- **A service or application pool gets the new access only after it restarts** (for IIS, after the worker process recycles), because its token was built when it started.
- **Over the network, the snapshot is the Kerberos ticket** (Lab 17). A web server checks the groups recorded in the user's ticket, which can be hours old; `klist purge` on the client forces new tickets.

The same snapshot effect is also why group *nesting* costs nothing at access-check time: it was all flattened when the token was built.

## 8. Who Can Read Whose Token

In Lab 01, `Get-Process -IncludeUserName` refused to list the owners of processes. With the token-reading code above, we can ask each process directly, and count the answers:

```powershell
$owners = @{}
$processes = Get-Process
foreach ($p in $processes) {
    try {
        $sid = (Get-LabTokenGroups $p.Id).User
        $name = Resolve-LabSid $sid
        $owner = if ($name) { $name } else { 'unmapped SID' }
    } catch {
        $owner = "refused ($($_.Exception.Message))"
    }
    $owners[$owner] = 1 + [int]$owners[$owner]
}
"$($processes.Count) processes on this machine"
$owners.GetEnumerator() | Sort-Object Value -Descending | ForEach-Object { '{0,5}  {1}' -f $_.Value, $_.Key }
```

```text
441 processes on this machine
  237  MYPC\me
  203  refused (Access is denied)
    1  refused (The parameter is incorrect)
```

Every process whose token we could read runs as us. The others refused. A token is itself a securable object with its own DACL; tokens of services and other sessions grant `TOKEN_QUERY` to `SYSTEM` and `Administrators` — and our `Administrators` membership is deny-only. (The single "parameter is incorrect" is process 0, the System Idle Process, which is not a real process and cannot be opened at all.)

## 9. The Token Model for the Rest of the Series

Everything the access check needs from a token fits in a small structure: the user SID, the enabled group SIDs, and the deny-only group SIDs. Labs 06-19 use this model, either built from a real token or constructed by hand for principals we cannot log on as — an application pool identity, a domain user in the simulated directory, an anonymous visitor.

```powershell
function New-LabToken {
    param([Parameter(Mandatory)][string]$User, [string[]]$Groups = @(), [string[]]$DenyOnly = @(), [string]$Name = '')
    [pscustomobject]@{ PSTypeName = 'WinLab.Token'; User = $User; Groups = @($Groups); DenyOnly = @($DenyOnly); Name = $Name }
}

function Get-LabToken {
    param($Source = 'self')
    $t = Get-LabTokenGroups $Source
    $enabled = @($t.Groups | Where-Object { ($_.Attributes -band 0x4) -and -not ($_.Attributes -band 0x20) } | ForEach-Object { $_.Sid })
    $denyOnly = @($t.Groups | Where-Object { $_.Attributes -band 0x10 } | ForEach-Object { $_.Sid })
    $name = if ("$Source" -eq 'self') { 'you (this PowerShell process)' } else { "$Source" }
    New-LabToken -User $t.User -Groups $enabled -DenyOnly $denyOnly -Name $name
}
```

The integrity label is left out of the enabled groups (attribute `0x20`): it takes part in the mandatory integrity check, not in the DACL walk.

```powershell
$mine = Get-LabToken
"$($mine.Name): user $($mine.User)"
"   $($mine.Groups.Count) enabled groups, deny-only: $(($mine.DenyOnly | Resolve-LabSid) -join ', ')"

$pool = New-LabToken -User (Get-LabAppPoolSid 'IntranetApp') -Name 'IIS AppPool\IntranetApp (constructed)' `
                     -Groups 'S-1-1-0', 'S-1-5-11', 'S-1-5-6', 'S-1-5-32-545', 'S-1-5-32-568'
"`n$($pool.Name): user $($pool.User)"
"   groups: $(($pool.Groups | Resolve-LabSid) -join ', ')"
```

```text
you (this PowerShell process): user S-1-5-21-1111111111-2222222222-3333333333-1001
   12 enabled groups, deny-only: NT AUTHORITY\Local account and member of Administrators group, BUILTIN\Administrators

IIS AppPool\IntranetApp (constructed): user S-1-5-82-3152846379-4061207315-1484892531-3676177521-726460046
   groups: Everyone, NT AUTHORITY\Authenticated Users, NT AUTHORITY\SERVICE, BUILTIN\Users, BUILTIN\IIS_IUSRS
```

The constructed application pool token is a model, not a measurement: it is the set of groups such an identity typically carries (`Everyone`, `Authenticated Users`, `SERVICE`, `Users`, and `IIS_IUSRS`, which IIS adds to every worker process). On a server, `whoami /groups` run inside an application gives the exact list. Lab 11 uses this token to answer "can the application pool read this folder?" on a machine that has no application pools.

## 10. Experiment: Try It Yourself

You can experiment with:
- Running this lab from an elevated PowerShell window. Which half of the split token does `'self'` give you now, and what is `'linked'`?
- Starting a program as another user (`runas /user:...`) and reading its token with `Get-LabTokenGroups <pid>`. Is it allowed?
- Adding a user to a group, then comparing `whoami /groups` in an old console with one opened after signing out and in
- Finding a process whose token *can* be read even though it is not yours — try your own processes started at different integrity levels

Try modifying the code above and observe how the results change.

## 11. Conclusion

In this lab, you read your access token two ways, decoded group attributes, looked at both halves of a UAC split token, compared privileges between them, and measured which process tokens an ordinary session can read.

Key takeaways:
- A token holds the user SID, all group SIDs (nesting already flattened), privileges, and an integrity level.
- Deny-only groups match deny entries but never allow entries. UAC uses them to filter an administrator's token.
- `whoami /groups` does not show everything: the logon session SID is in the token too.
- Privileges are system-wide and separate from permissions; some, like `SeBackupPrivilege`, bypass DACLs entirely.
- Tokens are snapshots: group changes need a new logon, a service restart, or an application pool recycle.
- Tokens are securable objects themselves.

In the next lab, we will look at the other half of every access check — the security descriptor — and implement the access check itself.
