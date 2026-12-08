# Lab 17: Kerberos, SPNs and Delegation

In Lab 12, `Negotiate` on this workgroup machine always ended up as NTLM. In a domain, it is normally **Kerberos**: the browser gets a ticket for the web server from a domain controller and sends it in the `Authorization` header. Kerberos is faster than NTLM, and it is the only protocol that lets IIS pass a user's identity on to another server — but it depends on details that NTLM ignores: service principal names, which account holds which key, synchronised clocks, and delegation settings in Active Directory. When one of them is wrong, users see a login prompt or a 401, or the application connects to its database as `ANONYMOUS LOGON`.

This machine has no domain controller, so this lab builds a **model KDC** on top of the `contoso.test` directory: keys derived from passwords with PBKDF2, real authenticated encryption (AES with an HMAC, the construction Kerberos' AES encryption types use), real lookups of SPNs and delegation attributes in the directory. The message formats are simplified JSON, not the ASN.1 of RFC 4120, but the decisions — who can decrypt what, and what the KDC refuses — are those of Kerberos.

We will cover the following topics:

- Tickets, keys, and the three Kerberos exchanges
- Service principal names, duplicates, and the HOST mapping
- Which account must hold the SPN for IIS
- The PAC: groups inside the ticket
- Clock skew
- The double hop: constrained and resource-based delegation
- Service accounts: gMSAs and Protected Users

## 1. Three Exchanges

![](Misc/lab17_kerberos.svg)

Every account in the domain shares a secret with the domain controller's **KDC** (Key Distribution Center): a key derived from its password. Users have one, computers have one (their machine password), service accounts have one, and a special account, `krbtgt`, has the key that only the KDC knows.

1. **AS exchange** (*Authentication Service*), at logon: the user proves knowledge of their key and receives a **TGT** (ticket-granting ticket), encrypted with the `krbtgt` key, plus a session key.
2. **TGS exchange** (*Ticket-Granting Service*), for each service: the user presents the TGT and names the service by its **SPN** (service principal name). The KDC finds the account that owns the SPN and issues a **service ticket** encrypted with *that account's* key.
3. **AP exchange** (*Application*): the user sends the service ticket to the service, which decrypts it with its own key and learns who the user is — and, from the ticket's **PAC**, their groups.

The service never talks to the KDC, and the user never sees inside a ticket. Here is the machinery. Each key is split into two subkeys, one to encrypt and one to authenticate; a message sealed with one key and opened with another fails its HMAC check, which is how Kerberos notices a ticket encrypted for somebody else:

```powershell
Import-Module .\WinLab.psm1 -Force
$Realm = 'CONTOSO.TEST'
$Now = $ContosoToday.AddHours(9)                  # 09:00 on the directory's "today"
$MaxSkew = [TimeSpan]::FromMinutes(5)             # default Kerberos policy
$TgtLifetime = [TimeSpan]::FromHours(10)          # default maximum user ticket lifetime
$NOT_DELEGATED = 0x100000                         # "Account is sensitive and cannot be delegated"

function Stop-Kerberos([string]$Message) { throw [pscustomobject]@{ PSTypeName = 'KerberosError'; Message = $Message } }

$Rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
function New-RandomBytes([int]$Count) { $b = New-Object byte[] $Count; $Rng.GetBytes($b); , $b }

function ConvertTo-Key([string]$Password, [string]$Principal) {
    # The first step of Kerberos' AES string-to-key: PBKDF2-HMAC-SHA1, 4096 iterations, salted with realm + name
    $kdf = [System.Security.Cryptography.Rfc2898DeriveBytes]::new($Password, [Text.Encoding]::UTF8.GetBytes($Realm + $Principal), 4096)
    , $kdf.GetBytes(32)
}

function Get-Hmac([byte[]]$Key, [byte[]]$Data) { , ([System.Security.Cryptography.HMACSHA256]::new($Key)).ComputeHash($Data) }
function Get-SubKey([byte[]]$Key, [string]$Purpose) { Get-Hmac $Key ([Text.Encoding]::ASCII.GetBytes($Purpose)) }
function ConvertTo-Hex([byte[]]$Bytes) { [BitConverter]::ToString($Bytes).Replace('-', '').ToLowerInvariant() }

function Protect-Message([byte[]]$Key, $Message) {
    # Encrypt, then authenticate: AES-256-CBC with a random IV, then HMAC-SHA256 over IV and ciphertext
    $aes = [System.Security.Cryptography.AesManaged]::new()
    $aes.Key = Get-SubKey $Key 'encryption'
    $aes.GenerateIV()
    $plain = [Text.Encoding]::UTF8.GetBytes(($Message | ConvertTo-Json -Compress -Depth 6))
    $body = [byte[]]($aes.IV + $aes.CreateEncryptor().TransformFinalBlock($plain, 0, $plain.Length))
    , [byte[]]($body + (Get-Hmac (Get-SubKey $Key 'integrity') $body))
}

function Unprotect-Message([byte[]]$Key, [byte[]]$Blob, [string]$Failure) {
    # Check the HMAC first: the wrong key fails loudly, as in Kerberos
    $body = [byte[]]$Blob[0..($Blob.Length - 33)]
    $mac = [byte[]]$Blob[($Blob.Length - 32)..($Blob.Length - 1)]
    if ((ConvertTo-Hex (Get-Hmac (Get-SubKey $Key 'integrity') $body)) -ne (ConvertTo-Hex $mac)) { Stop-Kerberos $Failure }
    $aes = [System.Security.Cryptography.AesManaged]::new()
    $aes.Key = Get-SubKey $Key 'encryption'
    $aes.IV = [byte[]]$body[0..15]
    [Text.Encoding]::UTF8.GetString($aes.CreateDecryptor().TransformFinalBlock($body, 16, $body.Length - 16)) | ConvertFrom-Json
}

$Contoso = New-ContosoDirectory
$Names = Get-ContosoNames $Contoso
function Get-Dn([string]$Account) { (Search-LabDirectory $Contoso -Filter "(sAMAccountName=$Account)").DistinguishedName }

# Every account gets a random password; only the KDC (and each account itself) knows them.
$Passwords = @{}
foreach ($e in Search-LabDirectory $Contoso -Filter '(objectClass=user)') { $Passwords[$e.sAMAccountName] = [Convert]::ToBase64String((New-RandomBytes 18)) }
$Passwords['krbtgt'] = [Convert]::ToBase64String((New-RandomBytes 36))
"$($Passwords.Count) accounts with keys, including krbtgt"
```

```text
17 accounts with keys, including krbtgt
```

The KDC reads everything it needs from the directory: account flags, SPNs, the PAC's group list (built by Lab 15's `Get-ContosoToken`), and delegation settings. The PAC is signed twice: by the KDC with the `krbtgt` key, and, in each service ticket, with the service's key:

```powershell
$HostAliases = 'http', 'www', 'w3svc', 'cifs', 'rpcss'           # an excerpt of the domain's sPNMappings for HOST/
$Kdc = @{ Keys = @{}; Rbcd = @{} }                               # Rbcd: target account -> accounts it accepts delegation from
foreach ($k in $Passwords.Keys) { $Kdc.Keys[$k] = ConvertTo-Key $Passwords[$k] $k }

function Get-AccountFlags([string]$Account) { [int64](Search-LabDirectory $Contoso -Filter "(sAMAccountName=$Account)" -Property userAccountControl).userAccountControl }

function Get-SpnOwners([string]$Spn) {
    $owners = @(Search-LabDirectory $Contoso -Filter "(servicePrincipalName=$Spn)" | ForEach-Object { $_.sAMAccountName })
    $class, $hostName = $Spn.Split('/', 2)
    if (-not $owners.Count -and $HostAliases -contains $class) {
        $owners = @(Search-LabDirectory $Contoso -Filter "(servicePrincipalName=HOST/$hostName)" | ForEach-Object { $_.sAMAccountName })
    }
    , $owners
}

function Get-PacText($Pac) { "$($Pac.user)|$(@($Pac.groups) -join ',')|$($Pac.kdc_signature)" }

function New-Pac([string]$Account) {
    $token = Get-ContosoToken $Contoso $Account
    $pac = [ordered]@{ user = $token.User; groups = @($token.Groups | Where-Object { $Names.ContainsKey($_) }); kdc_signature = '' }
    $pac.kdc_signature = ConvertTo-Hex (Get-Hmac $Kdc.Keys['krbtgt'] ([Text.Encoding]::UTF8.GetBytes((Get-PacText $pac))))
    $pac
}

function Test-Clock([string]$Stamp) {
    $when = [DateTime]::Parse($Stamp, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind)
    if ([Math]::Abs(($when - $Now).TotalMinutes) -gt $MaxSkew.TotalMinutes) { Stop-Kerberos 'KRB_AP_ERR_SKEW: clock skew too great' }
}

function Invoke-AsExchange([string]$Account, [byte[]]$PreAuth) {
    $key = $Kdc.Keys[$Account]
    Test-Clock (Unprotect-Message $key $PreAuth 'KDC_ERR_PREAUTH_FAILED: wrong password').time
    if ((Get-AccountFlags $Account) -band 0x2) { Stop-Kerberos 'KDC_ERR_CLIENT_REVOKED: account disabled' }
    $session = ConvertTo-Hex (New-RandomBytes 32)
    $until = $Now.Add($TgtLifetime).ToString('o')
    $tgt = Protect-Message $Kdc.Keys['krbtgt'] @{ client = $Account; session = $session; pac = (New-Pac $Account); until = $until }
    , $tgt                                                     # two outputs, each a byte[] kept whole
    , (Protect-Message $key @{ session = $session; until = $until })
}

function ConvertFrom-Hex([string]$Hex) { , [byte[]]@(for ($i = 0; $i -lt $Hex.Length; $i += 2) { [Convert]::ToByte($Hex.Substring($i, 2), 16) }) }

function Open-Tgt([byte[]]$Tgt, [byte[]]$Authenticator) {
    $t = Unprotect-Message $Kdc.Keys['krbtgt'] $Tgt 'KRB_AP_ERR_MODIFIED: not a TGT from this KDC'
    $a = Unprotect-Message (ConvertFrom-Hex $t.session) $Authenticator 'KRB_AP_ERR_MODIFIED: bad authenticator'
    if ($a.client -ne $t.client) { Stop-Kerberos 'KRB_AP_ERR_BADMATCH' }
    Test-Clock $a.time
    $t
}

function Get-SpnOwner([string]$Spn) {
    $owners = Get-SpnOwners $Spn
    if (-not $owners.Count) { Stop-Kerberos "KDC_ERR_S_PRINCIPAL_UNKNOWN: no account has the SPN $Spn" }
    if ($owners.Count -gt 1) { Stop-Kerberos "duplicate SPN $Spn on $($owners -join ' and '): no ticket (event 11 on the DC)" }
    $owners[0]
}

function New-ServiceTicket([string]$Service, [string]$Client, $Pac, [string]$Spn) {
    $session = ConvertTo-Hex (New-RandomBytes 32)
    $signed = [ordered]@{ user = $Pac.user; groups = @($Pac.groups); kdc_signature = $Pac.kdc_signature; server_signature = '' }
    $signed.server_signature = ConvertTo-Hex (Get-Hmac $Kdc.Keys[$Service] ([Text.Encoding]::UTF8.GetBytes((Get-PacText $signed))))
    , (Protect-Message $Kdc.Keys[$Service] @{ client = $Client; spn = $Spn; session = $session; pac = $signed })
    $session
}

function Invoke-TgsExchange([byte[]]$Tgt, [byte[]]$Authenticator, [string]$Spn) {
    $t = Open-Tgt $Tgt $Authenticator
    $ticket, $session = New-ServiceTicket (Get-SpnOwner $Spn) $t.client $t.pac $Spn
    , $ticket
    , (Protect-Message (ConvertFrom-Hex $t.session) @{ session = $session })
}
'KDC ready'
```

```text
KDC ready
```

A client logs on with its password, then asks for service tickets; a service decrypts with *its own account's* key:

```powershell
function New-Authenticator($Client, [byte[]]$Session, [string]$As) {
    $name = if ($As) { $As } else { $Client.Account }
    Protect-Message $Session @{ client = $name; time = $Now.Add($Client.Offset).ToString('o') }
}

function Connect-Kerberos([string]$Account, [string]$Password, [int]$ClockOffsetMinutes = 0) {
    # Log on: the AS exchange. Returns the client, holding its TGT and session key.
    $client = @{ Account = $Account; Key = (ConvertTo-Key $Password $Account); Offset = [TimeSpan]::FromMinutes($ClockOffsetMinutes) }
    $preAuth = Protect-Message $client.Key @{ time = $Now.Add($client.Offset).ToString('o') }
    $tgt, $reply = Invoke-AsExchange $Account $preAuth
    $client.Tgt = $tgt
    $client.Session = ConvertFrom-Hex (Unprotect-Message $client.Key $reply 'KRB_AP_ERR_MODIFIED').session
    $client
}

function Get-ApRequest($Client, [string]$Spn) {
    # What the browser puts in Authorization: Negotiate ... (inside a SPNEGO wrapper)
    $ticket, $reply = Invoke-TgsExchange $Client.Tgt (New-Authenticator $Client $Client.Session) $Spn
    $session = ConvertFrom-Hex (Unprotect-Message $Client.Session $reply 'KRB_AP_ERR_MODIFIED').session
    @{ Ticket = $ticket; Authenticator = (New-Authenticator $Client $session) }
}

function New-KerberosService([string]$Account) { @{ Account = $Account; Key = (ConvertTo-Key $Passwords[$Account] $Account) } }

function Receive-ApRequest($Service, $Request) {
    # A server process accepting a ticket with the key of its one account. Returns the user and their groups.
    $t = Unprotect-Message $Service.Key $Request.Ticket "KRB_AP_ERR_MODIFIED: this ticket is not encrypted for $($Service.Account)"
    $a = Unprotect-Message (ConvertFrom-Hex $t.session) $Request.Authenticator 'KRB_AP_ERR_MODIFIED: bad authenticator'
    if ($a.client -ne $t.client) { Stop-Kerberos 'KRB_AP_ERR_BADMATCH' }
    Test-Clock $a.time
    if ((ConvertTo-Hex (Get-Hmac $Service.Key ([Text.Encoding]::UTF8.GetBytes((Get-PacText $t.pac))))) -ne $t.pac.server_signature) {
        Stop-Kerberos 'PAC signature invalid'
    }
    "$($t.client), groups: " + ((@($t.pac.groups) | ForEach-Object { $Names[$_].Split('\')[1] }) -join ', ')
}

function Invoke-Attempt([string]$Label, [scriptblock]$Action) {
    try { '{0,-52} {1}' -f $Label, (& $Action) }
    catch {
        if ($_.TargetObject.PSTypeNames -contains 'KerberosError') { '{0,-52} FAILED  {1}' -f $Label, $_.TargetObject.Message }
        else { throw }
    }
}
'client and service ready'
```

```text
client and service ready
```

## 2. Logging On

```powershell
Invoke-Attempt 'alice logs on with her password' { "TGT of $((Connect-Kerberos 'alice' $Passwords['alice']).Tgt.Length) bytes" }
Invoke-Attempt 'alice logs on with a wrong password' { Connect-Kerberos 'alice' 'not-her-password' }
Invoke-Attempt 'frank logs on (account disabled)' { Connect-Kerberos 'frank' $Passwords['frank'] }

$alice = Connect-Kerberos 'alice' $Passwords['alice']
Invoke-Attempt 'alice tries to read her own TGT' { Unprotect-Message $alice.Key $alice.Tgt 'cannot decrypt: encrypted with krbtgt' }
$inside = Unprotect-Message $Kdc.Keys['krbtgt'] $alice.Tgt ''
"`nwhat only the KDC can read in it: client=$($inside.client), valid until $($inside.until.Substring(0, 16)),"
"    groups in the PAC: $((@($inside.pac.groups) | ForEach-Object { $Names[$_].Split('\')[1] }) -join ', ')"
```

```text
alice logs on with her password                      TGT of 688 bytes
alice logs on with a wrong password                  FAILED  KDC_ERR_PREAUTH_FAILED: wrong password
frank logs on (account disabled)                     FAILED  KDC_ERR_CLIENT_REVOKED: account disabled
alice tries to read her own TGT                      FAILED  cannot decrypt: encrypted with krbtgt

what only the KDC can read in it: client=alice, valid until 2026-12-01T19:00,
    groups in the PAC: Domain Users, GG_Staff, GG_Finance, DL_Intranet_Read, UG_All_Finance, DL_Reports_Read, DL_Finance_Share_Modify
```

The TGT is opaque to alice: it is encrypted with the `krbtgt` key. That is why a user cannot add groups to their own ticket — and why the `krbtgt` key is the most valuable secret in the domain.

## 3. Service Principal Names

A browser that wants Kerberos for `http://intranet.contoso.test/` asks the KDC for a ticket to the SPN **`HTTP/intranet.contoso.test`**: the service class `HTTP` (for HTTP and HTTPS alike), a slash, and the host name from the URL. If the name is a DNS alias (CNAME), browsers by default use the canonical name it resolves to. The KDC looks the SPN up in the `servicePrincipalName` attribute of every account. Here are all the SPNs in contoso.test:

```powershell
function Get-SpnTable {
    $owners = [ordered]@{}
    foreach ($e in Search-LabDirectory $Contoso -Filter '(servicePrincipalName=*)' -Property sAMAccountName, servicePrincipalName) {
        foreach ($spn in $e.servicePrincipalName) {
            $key = $spn.ToLowerInvariant()
            if (-not $owners.Contains($key)) { $owners[$key] = New-Object System.Collections.Generic.List[string] }
            $owners[$key].Add($e.sAMAccountName)
        }
    }
    $owners
}

$table = Get-SpnTable
foreach ($spn in $table.Keys | Sort-Object) {
    '{0,-40} {1}{2}' -f $spn, ($table[$spn] -join ', '), $(if ($table[$spn].Count -gt 1) { '   <-- DUPLICATE' } else { '' })
}
```

```text
cifs/fs01.contoso.test                   FS01$
host/dc01                                DC01$
host/dc01.contoso.test                   DC01$
host/fs01                                FS01$
host/fs01.contoso.test                   FS01$
host/sql01                               SQL01$
host/sql01.contoso.test                  SQL01$
host/web01                               WEB01$
host/web01.contoso.test                  WEB01$
http/intranet.contoso.test               svc-intranet, WEB01$   <-- DUPLICATE
http/legacy.contoso.test                 svc-legacy
http/web01                               svc-reports
http/web01.contoso.test                  svc-reports
ldap/dc01.contoso.test                   DC01$
mssqlsvc/sql01.contoso.test              svc-sql
mssqlsvc/sql01.contoso.test:1433         svc-sql
```

`HTTP/intranet.contoso.test` is registered twice: on the computer account `WEB01$` and on the service account `svc-intranet` (someone registered it "for the app pool" and forgot the computer already had it). The KDC cannot know which key to use, so it issues nothing:

```powershell
Invoke-Attempt 'alice -> HTTP/intranet.contoso.test' { Get-ApRequest $alice 'HTTP/intranet.contoso.test' }
```

```text
alice -> HTTP/intranet.contoso.test                  FAILED  duplicate SPN HTTP/intranet.contoso.test on svc-intranet and WEB01$: no ticket (event 11 on the DC)
```

The browser then falls back to NTLM if the server offers it, so the site still "works" — until something needs Kerberos. `setspn -X` lists duplicates on a real domain, and `setspn -S` (rather than `-A`) checks for one before adding. Remove the stray registration and try again; this time the IIS server, which decrypts with `WEB01$`'s key (section 4 explains why), accepts the ticket:

```powershell
Set-LabDirectoryEntry $Contoso (Get-Dn 'svc-intranet') -Remove @{ servicePrincipalName = 'HTTP/intranet.contoso.test' }
$web01 = New-KerberosService 'WEB01$'
Invoke-Attempt 'alice -> HTTP/intranet.contoso.test -> WEB01' { Receive-ApRequest $web01 (Get-ApRequest $alice 'HTTP/intranet.contoso.test') }
Invoke-Attempt 'alice -> HTTP/intranet (short name) -> WEB01' { Receive-ApRequest $web01 (Get-ApRequest $alice 'HTTP/intranet') }
Invoke-Attempt 'alice -> HTTP/fs01.contoso.test -> FS01' { Receive-ApRequest (New-KerberosService 'FS01$') (Get-ApRequest $alice 'HTTP/fs01.contoso.test') }
```

```text
alice -> HTTP/intranet.contoso.test -> WEB01         alice, groups: Domain Users, GG_Staff, GG_Finance, DL_Intranet_Read, UG_All_Finance, DL_Reports_Read, DL_Finance_Share_Modify
alice -> HTTP/intranet (short name) -> WEB01         FAILED  KDC_ERR_S_PRINCIPAL_UNKNOWN: no account has the SPN HTTP/intranet
alice -> HTTP/fs01.contoso.test -> FS01              alice, groups: Domain Users, GG_Staff, GG_Finance, DL_Intranet_Read, UG_All_Finance, DL_Reports_Read, DL_Finance_Share_Modify
```

Two more lessons in those lines:

- **Every name users type needs its SPN.** Users who browse to `http://intranet/` ask for `HTTP/intranet`, which nobody has registered, and fall back to NTLM. Register `HTTP/intranet` on the same account (Lab 13's certificate listed both names for the same reason).
- **`HOST/` covers `HTTP/`.** FS01 has no `HTTP/` SPN, yet the ticket was issued — for `FS01$`. The domain's `sPNMappings` setting makes `HOST/name` stand in for `HTTP/name`, `CIFS/name` and dozens of other service classes. Every computer account has `HOST/` SPNs, so a site that runs as the machine needs no SPN work at all.

## 4. Which Account Must Hold the SPN

The key the KDC uses belongs to the SPN's owner; the key the server uses belongs to whatever account the server decrypts as. They must be the same. On IIS, the second account is not always the obvious one:

- By default, Windows authentication runs in **kernel mode**: HTTP.sys handles the ticket and decrypts it with the **computer account's** key, whatever the application pool identity is.
- With `useAppPoolCredentials="true"` on the `windowsAuthentication` section, it decrypts with the **application pool identity's** key — needed when several servers behind a load balancer share one host name, and for the delegation in section 7.

The Reports application on WEB01 runs as `svc-reports`, at `https://web01.contoso.test/reports`, and `HTTP/web01.contoso.test` is registered on `svc-reports`. All four combinations:

```powershell
$spn = 'HTTP/web01.contoso.test'
foreach ($registeredOn in 'svc-reports', 'WEB01$ (through HOST/)') {
    if ($registeredOn.StartsWith('WEB01$')) { Set-LabDirectoryEntry $Contoso (Get-Dn 'svc-reports') -Remove @{ servicePrincipalName = $spn } }
    foreach ($pair in @(@('WEB01$', 'kernel mode (default)'), @('svc-reports', 'useAppPoolCredentials=true'))) {
        $service = New-KerberosService $pair[0]
        Invoke-Attempt ('SPN on {0,-23} {1,-26}' -f $registeredOn, $pair[1]) { Receive-ApRequest $service (Get-ApRequest $alice $spn) }
    }
}
Set-LabDirectoryEntry $Contoso (Get-Dn 'svc-reports') -Add @{ servicePrincipalName = $spn }      # put it back
```

```text
SPN on svc-reports             kernel mode (default)      FAILED  KRB_AP_ERR_MODIFIED: this ticket is not encrypted for WEB01$
SPN on svc-reports             useAppPoolCredentials=true alice, groups: Domain Users, GG_Staff, GG_Finance, DL_Intranet_Read, UG_All_Finance, DL_Reports_Read, DL_Finance_Share_Modify
SPN on WEB01$ (through HOST/)  kernel mode (default)      alice, groups: Domain Users, GG_Staff, GG_Finance, DL_Intranet_Read, UG_All_Finance, DL_Reports_Read, DL_Finance_Share_Modify
SPN on WEB01$ (through HOST/)  useAppPoolCredentials=true FAILED  KRB_AP_ERR_MODIFIED: this ticket is not encrypted for svc-reports
```

The mismatches produce **`KRB_AP_ERR_MODIFIED`**: the server cannot decrypt a ticket that was encrypted for another account. The client logs it (event 4, source *Security-Kerberos*, naming the SPN), the browser shows a login prompt or falls back to NTLM, and the symptom often appears only after someone "fixes" an SPN or changes a pool identity. To match the configuration above, on WEB01:

```ps1
& "$env:windir\system32\inetsrv\appcmd.exe" set config 'Intranet/reports' `
    -section:system.webServer/security/authentication/windowsAuthentication `
    /useAppPoolCredentials:true /commit:apphost
```

## 5. The PAC: Groups Inside the Ticket

The service learned alice's groups without asking anybody: they travel in the ticket's **PAC** (Privilege Attribute Certificate), filled in by the KDC at logon and signed with the `krbtgt` key, then signed again with the service's key when the service ticket is issued. The server builds the user's token from it (Lab 05). That has a consequence Lab 15 warned about. Add alice to `GG_HR` in the directory:

```powershell
Set-LabDirectoryEntry $Contoso (Get-Dn 'GG_HR') -Add @{ member = (Get-Dn 'alice') }
Invoke-Attempt 'same logon session, new ticket for WEB01' {
    "GG_HR in the PAC: $((Receive-ApRequest $web01 (Get-ApRequest $alice 'HTTP/intranet.contoso.test')) -match 'GG_HR')" }
$aliceAgain = Connect-Kerberos 'alice' $Passwords['alice']
Invoke-Attempt 'after logging on again' {
    "GG_HR in the PAC: $((Receive-ApRequest $web01 (Get-ApRequest $aliceAgain 'HTTP/intranet.contoso.test')) -match 'GG_HR')" }
Set-LabDirectoryEntry $Contoso (Get-Dn 'GG_HR') -Remove @{ member = (Get-Dn 'alice') }
```

```text
same logon session, new ticket for WEB01             GG_HR in the PAC: False
after logging on again                               GG_HR in the PAC: True
```

The new service ticket copies the groups from the TGT, so the change appears only with a new TGT: log off and on, run `klist purge`, or wait up to ten hours for the TGT to expire. A user who was just given access and still gets 401 is usually holding an old ticket.

## 6. Clock Skew

Each request carries an *authenticator* — the client's name and current time, encrypted with the session key — so that a captured request cannot be replayed later. The receiver rejects authenticators more than 5 minutes off its own clock:

```powershell
foreach ($minutes in 0, 4, -4, 7, -12) {
    Invoke-Attempt ('bob, with his clock {0} min off, logs on' -f $minutes.ToString('+0;-0;0')) { $null = Connect-Kerberos 'bob' $Passwords['bob'] $minutes; 'OK' }
}
```

```text
bob, with his clock 0 min off, logs on               OK
bob, with his clock +4 min off, logs on              OK
bob, with his clock -4 min off, logs on              OK
bob, with his clock +7 min off, logs on              FAILED  KRB_AP_ERR_SKEW: clock skew too great
bob, with his clock -12 min off, logs on             FAILED  KRB_AP_ERR_SKEW: clock skew too great
```

Domain members synchronise their clocks with the domain hierarchy (the Windows Time service) precisely for this. A server whose clock drifts — a virtual machine restored from a snapshot, a host with time sync disabled — fails Kerberos while NTLM keeps working.

## 7. The Double Hop

The Reports application reads its data from SQL Server on SQL01, and it should do so **as the user**, so that SQL Server's own permissions apply. But the Reports app holds only alice's *service ticket for itself*, which SQL01 cannot decrypt, and no key of alice's. Without help from the KDC, the connection to SQL arrives with no user at all — the classic error is `Login failed for user 'NT AUTHORITY\ANONYMOUS LOGON'`.

**Delegation** is the KDC's permission for a service to obtain tickets *on behalf of* users. The modern forms:

- **Constrained delegation**: the front-end service account lists the SPNs it may delegate to, in `msDS-AllowedToDelegateTo`. `svc-reports` lists `MSSQLSvc/sql01.contoso.test:1433` (Lab 14).
- **Resource-based constrained delegation (RBCD)**: the *back-end* account lists which front ends it accepts, in `msDS-AllowedToActOnBehalfOfOtherIdentity` (Lab 16).

The service presents its own TGT and the user's ticket as evidence; the protocol extension is **S4U2Proxy**. Here is the KDC's side:

```powershell
function Invoke-S4U2Proxy($Front, [byte[]]$Evidence, [string]$TargetSpn) {
    # The front-end service (a logged-on client) asks for a ticket to -TargetSpn as the user in -Evidence
    $me = (Open-Tgt $Front.Tgt (New-Authenticator $Front $Front.Session)).client
    $userTicket = Unprotect-Message $Kdc.Keys[$me] $Evidence 'KRB_AP_ERR_MODIFIED: evidence ticket not for this service'
    $user = $userTicket.client
    $target = Get-SpnOwner $TargetSpn
    if ((Get-AccountFlags $user) -band $NOT_DELEGATED) { Stop-Kerberos "KDC_ERR_BADOPTION: $user is sensitive and cannot be delegated" }
    $allowed = @((Search-LabDirectory $Contoso -Filter "(sAMAccountName=$me)" -Property 'msDS-AllowedToDelegateTo').'msDS-AllowedToDelegateTo')
    if ($allowed -contains $TargetSpn) { $how = 'constrained delegation' }
    elseif (@($Kdc.Rbcd[$target]) -contains $me) { $how = 'resource-based constrained delegation' }
    else { Stop-Kerberos "KDC_ERR_BADOPTION: $me may not delegate to $TargetSpn" }
    $ticket, $session = New-ServiceTicket $target $user $userTicket.pac $TargetSpn
    $request = @{ Ticket = $ticket; Authenticator = (New-Authenticator $Front (ConvertFrom-Hex $session) $user) }
    "$target sees $(((Receive-ApRequest (New-KerberosService $target) $request) -split ',')[0])  ($how)"
}

$reports = Connect-Kerberos 'svc-reports' $Passwords['svc-reports']
$intranet = Connect-Kerberos 'WEB01$' $Passwords['WEB01$']
$Sql = 'MSSQLSvc/sql01.contoso.test:1433'

Invoke-Attempt 'Reports app -> SQL01 as alice' { Invoke-S4U2Proxy $reports (Get-ApRequest $alice 'HTTP/web01.contoso.test').Ticket $Sql }
Invoke-Attempt 'Reports app -> file share on FS01 as alice' { Invoke-S4U2Proxy $reports (Get-ApRequest $alice 'HTTP/web01.contoso.test').Ticket 'cifs/fs01.contoso.test' }
Invoke-Attempt 'Intranet (WEB01$) -> SQL01 as alice' { Invoke-S4U2Proxy $intranet (Get-ApRequest $alice 'HTTP/intranet.contoso.test').Ticket $Sql }

$Kdc.Rbcd['svc-sql'] = @('WEB01$')              # the SQL service's account now accepts delegation from WEB01$
Invoke-Attempt '... after svc-sql trusts WEB01$ (RBCD)' { Invoke-S4U2Proxy $intranet (Get-ApRequest $alice 'HTTP/intranet.contoso.test').Ticket $Sql }

$admin = Connect-Kerberos 'admin.erin' $Passwords['admin.erin']
Set-LabDirectoryEntry $Contoso (Get-Dn 'admin.erin') -Replace @{ userAccountControl = (0x200 -bor $NOT_DELEGATED) }
Invoke-Attempt 'Reports app -> SQL01 as admin.erin (sensitive)' { Invoke-S4U2Proxy $reports (Get-ApRequest $admin 'HTTP/web01.contoso.test').Ticket $Sql }
Set-LabDirectoryEntry $Contoso (Get-Dn 'admin.erin') -Replace @{ userAccountControl = 0x200 }
$Kdc.Rbcd.Clear()
```

```text
Reports app -> SQL01 as alice                        svc-sql sees alice  (constrained delegation)
Reports app -> file share on FS01 as alice           FAILED  KDC_ERR_BADOPTION: svc-reports may not delegate to cifs/fs01.contoso.test
Intranet (WEB01$) -> SQL01 as alice                  FAILED  KDC_ERR_BADOPTION: WEB01$ may not delegate to MSSQLSvc/sql01.contoso.test:1433
... after svc-sql trusts WEB01$ (RBCD)               svc-sql sees alice  (resource-based constrained delegation)
Reports app -> SQL01 as admin.erin (sensitive)       FAILED  KDC_ERR_BADOPTION: admin.erin is sensitive and cannot be delegated
```

Each refusal is the KDC enforcing a line in the directory:

- The Reports app may reach exactly the SPNs listed on `svc-reports` — SQL01, not the file share.
- The Intranet site runs as the machine, with no delegation configured, until the back end opts in with RBCD. The setting belongs on the account that owns the target SPN — SQL Server runs as `svc-sql`, so it goes there, not on `SQL01$`. RBCD is controlled by the *resource*, which is why write access to that attribute was a finding in Lab 16.
- Accounts marked *Account is sensitive and cannot be delegated* — and members of the **Protected Users** group — are never delegated, which is the right setting for administrator accounts.

The old form, **unconstrained delegation** (`TRUSTED_FOR_DELEGATION`, set on `svc-legacy` in Lab 14), is different in kind: the KDC puts a copy of the user's TGT into the service ticket, and the service can then act as that user towards *any* service in the domain. Domain controllers need it; nothing else should have it. Replace it with constrained delegation or RBCD.

`svc-reports` also has `TRUSTED_TO_AUTH_FOR_DELEGATION` (*protocol transition*): it may obtain a ticket to itself for a user who signed in some other way — a form, a certificate — and then delegate as above (**S4U2Self**). Useful for applications with forms authentication, and a reason to guard that account well.

## 8. Tickets on This Machine

On a domain member, `klist` lists the tickets in the current logon session: the TGT, and a service ticket for every SPN visited. This workgroup machine has none:

```powershell
klist | Where-Object { $_ -match 'Cached Tickets|Error' } | ForEach-Object { $_.Trim() }
```

```text
Cached Tickets: (0)
```

The commands to use on a domain member, in troubleshooting order:

| Command | Answers |
|---|---|
| `klist` | do I have a TGT, and a ticket for `HTTP/<site>`? |
| `klist purge` | start over with fresh tickets (and fresh groups) |
| `klist get HTTP/intranet.contoso.test` | can the KDC issue a ticket for this SPN at all? |
| `setspn -Q HTTP/intranet.contoso.test` | which account owns this SPN? |
| `setspn -X` | are there duplicate SPNs in the domain? |
| `setspn -S HTTP/intranet CONTOSO\WEB01$` | register an SPN, refusing duplicates |
| `Get-ADUser svc-reports -Properties msDS-AllowedToDelegateTo` | where may this account delegate? |

## 9. Service Accounts

The service accounts of contoso.test, from the directory:

```powershell
foreach ($e in Search-LabDirectory $Contoso -Filter '(sAMAccountName=svc-*)' -Property sAMAccountName, userAccountControl, pwdLastSet, servicePrincipalName) {
    $age = ($ContosoToday - [DateTime]::FromFileTimeUtc([int64]$e.pwdLastSet)).Days
    $traits = @(foreach ($t in @(@('password never expires', 0x10000), @('unconstrained delegation', 0x80000), @('protocol transition', 0x1000000))) {
        if ([int64]$e.userAccountControl -band $t[1]) { $t[0] } })
    '{0,-13} password {1,5} days old, {2} SPN(s); {3}' -f $e.sAMAccountName, $age, @($e.servicePrincipalName).Count, ($traits -join ', ')
}
```

```text
svc-reports   password  1500 days old, 2 SPN(s); password never expires, protocol transition
svc-sql       password  2000 days old, 2 SPN(s); password never expires
svc-intranet  password   700 days old, 0 SPN(s); password never expires
svc-legacy    password  3000 days old, 1 SPN(s); password never expires, unconstrained delegation
```

Passwords years old that never expire are the norm for service accounts, because changing one means updating every server and application that uses it, at the same moment. A service ticket is encrypted with a key derived from the service account's password, and any domain user can request one, so a service account's password must be long and random — in practice, managed by Windows rather than by people.

That is what a **group managed service account** (gMSA) is: an account whose password the domain controllers generate (long and random) and change automatically, every 30 days by default, and which only the computers you list may retrieve. An IIS application pool can run as one — identity `CONTOSO\gmsa-reports$`, password left empty — and SPNs and delegation settings work as for any account. On a domain with a KDS root key, roughly:

```ps1
New-ADServiceAccount -Name gmsa-reports -DNSHostName gmsa-reports.contoso.test `
    -PrincipalsAllowedToRetrieveManagedPassword GG_Web_Servers `
    -ServicePrincipalNames HTTP/web01.contoso.test
Set-ADServiceAccount gmsa-reports -Add @{ 'msDS-AllowedToDelegateTo' = 'MSSQLSvc/sql01.contoso.test:1433' }
Install-ADServiceAccount gmsa-reports          # on WEB01
Test-ADServiceAccount gmsa-reports             # True when WEB01 can retrieve the password
```

For people, the equivalent protection is the **Protected Users** group: its members cannot be delegated, cannot use NTLM or older Kerberos encryption types, and get TGTs that last 4 hours instead of 10. It suits administrator accounts, which should never need to be delegated to a web application anyway.

## 10. Experiment: Try It Yourself

You can experiment with:
- Registering `HTTP/intranet` on `WEB01$` with `Set-LabDirectoryEntry ... -Add @{ servicePrincipalName = 'HTTP/intranet' }` and repeating the short-name request in section 3
- Giving `svc-reports` and `WEB01$` the same SPN on purpose and checking that `Get-SpnTable` flags it
- Adding `cifs/fs01.contoso.test` to `svc-reports`' `msDS-AllowedToDelegateTo` and retrying the file-share delegation
- Changing `$MaxSkew` to 1 minute. Which clocks still work?
- Moving the Reports app to a different service account (say `svc-sql`) and working out every SPN and delegation change it needs

Try modifying the code above and observe how the results change.

## 11. Conclusion

In this lab, you built a model KDC on the contoso.test directory and used it to follow the AS, TGS and AP exchanges, find and fix a duplicate SPN, reproduce `KRB_AP_ERR_MODIFIED` from an SPN on the wrong account, watch group changes wait for a new TGT, reject skewed clocks, and decide the double hop with constrained and resource-based delegation.

Key takeaways:
- Tickets are encrypted with the key of the account that owns the SPN; the server must decrypt with that same account.
- IIS decrypts as the computer account in kernel mode, as the pool identity with `useAppPoolCredentials`.
- Duplicate or missing SPNs mean no Kerberos; browsers fall back to NTLM silently, until delegation is needed.
- Groups are in the PAC, fixed at logon; clocks must agree within 5 minutes.
- Delegation is the KDC's decision: constrained (front end lists targets), RBCD (back end lists front ends); never unconstrained; never for sensitive accounts.
- Service accounts should be gMSAs; administrators belong in Protected Users.

In the next lab, we turn to what an IIS server records: logs, status codes, and how to read them to diagnose and harden a site.
