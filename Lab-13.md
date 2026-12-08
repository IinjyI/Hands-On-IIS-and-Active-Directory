# Lab 13: HTTPS and Certificates

Everything in Labs 08-12 travelled in the clear: page contents, cookies, and — with Basic authentication — passwords. HTTPS wraps HTTP in **TLS**, which encrypts the connection and, just as importantly, proves to the browser that it is talking to the real server. That proof is a **certificate**, and nearly every HTTPS problem on an IIS server is a certificate problem: the wrong name, an untrusted issuer, a missing intermediate, an expired date, or the wrong certificate chosen for a host name.

In this lab we build a small certificate authority with .NET's `CertificateRequest` class, issue server certificates, run a real TLS server that chooses certificates by host name the way IIS does with SNI, and produce each of the common failures on purpose. We also ask Windows' own certificate chain engine what it thinks of our certificates, and look at the TLS bindings and trusted roots on this machine. Nothing is installed in a certificate store.

We will cover the following topics:

- What a TLS handshake checks
- Certificates: subject, SAN, EKU, validity, chains
- Building a root CA, an issuing CA and server certificates
- Windows' chain engine and trusted roots
- A TLS server with SNI, and the failures a browser reports
- HTTP.sys certificate bindings, and binding a certificate in IIS

## 1. The Handshake

![](Misc/lab13_tls.svg)

Before a single byte of HTTP is sent, the client says which host it wants (**SNI**, *Server Name Indication*, in its first message), the server answers with its certificate chain, and the client checks it:

1. **Name**: the host name the user typed must appear in the certificate's *Subject Alternative Name* (SAN) list. The old *Common Name* field is ignored by modern browsers.
2. **Chain**: the certificate must be signed by an intermediate CA, signed by a root CA the client trusts. The server must send the intermediates; the client already has the roots.
3. **Dates**: now must be within the validity period.
4. **Purpose**: if the certificate has an *Extended Key Usage* extension, it must include *server authentication*.

If any check fails, the browser shows a warning page and sends no HTTP at all. On IIS, the TLS part is done by HTTP.sys in the kernel (Lab 08), using certificates from the Windows certificate store.

## 2. Building a Small PKI

A real organisation has a root CA kept offline, and one or more issuing CAs (often Active Directory Certificate Services) that sign server certificates. Here is the same structure, built with the `CertificateRequest` class that .NET Framework 4.7.2 and later include:

```powershell
Import-Module .\WinLab.psm1 -Force
$ServerAuth = '1.3.6.1.5.5.7.3.1'
$ClientAuth = '1.3.6.1.5.5.7.3.2'

function New-LabCertificate {
    # Issue a certificate signed by -Issuer (which must hold its private key), or a self-signed one if there is no issuer.
    param([string]$Name, $Issuer, [switch]$Ca, [string[]]$San = @(), [string]$Eku = $ServerAuth,
          [int[]]$Valid = @(-1, 365), [int]$PathLength = -1)
    $key = [System.Security.Cryptography.RSA]::Create(2048)
    $request = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new("CN=$Name, O=Contoso Lab", $key,
        [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $extensions = $request.CertificateExtensions
    $extensions.Add([System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new([bool]$Ca, ($PathLength -ge 0), [Math]::Max($PathLength, 0), $true))
    $extensions.Add([System.Security.Cryptography.X509Certificates.X509SubjectKeyIdentifierExtension]::new($request.PublicKey, $false))
    if ($Issuer) {
        # .NET Framework has no class for the Authority Key Identifier, so it is written as DER bytes:
        # SEQUENCE (0x30) of one [0] keyIdentifier (0x80), holding the issuer's 20-byte subject key identifier
        $id = ($Issuer.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.14' }).SubjectKeyIdentifier
        $der = [byte[]](@(0x30, 0x16, 0x80, 0x14) + @(for ($i = 0; $i -lt 40; $i += 2) { [Convert]::ToByte($id.Substring($i, 2), 16) }))
        $extensions.Add([System.Security.Cryptography.X509Certificates.X509Extension]::new('2.5.29.35', $der, $false))
    }
    if ($Ca) {
        $extensions.Add([System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new([System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]'DigitalSignature, KeyCertSign, CrlSign', $true))
    } else {
        $names = [System.Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
        foreach ($s in $San) { $names.AddDnsName($s) }
        $extensions.Add($names.Build($false))
        if ($Eku) {
            $usages = New-Object System.Security.Cryptography.OidCollection
            [void]$usages.Add((New-Object System.Security.Cryptography.Oid $Eku))
            $extensions.Add([System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($usages, $false))
        }
    }
    $from = [DateTimeOffset]::UtcNow.AddDays($Valid[0])
    $to = [DateTimeOffset]::UtcNow.AddDays($Valid[1])
    if (-not $Issuer) { return $request.CreateSelfSigned($from, $to) }
    $serial = New-Object byte[] 16
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($serial)
    $serial[0] = $serial[0] -band 0x7F                                           # keep the serial number positive
    $certificate = $request.Create($Issuer, $from, $to, $serial)
    [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::CopyWithPrivateKey($certificate, $key)
}

$root = New-LabCertificate 'Contoso Lab Root CA' -Ca -Valid -730, 3650 -PathLength 1
$issuing = New-LabCertificate 'Contoso Lab Issuing CA' -Issuer $root -Ca -Valid -730, 1825 -PathLength 0
$intranet = New-LabCertificate 'intranet.contoso.test' -Issuer $issuing -San 'intranet.contoso.test', 'intranet'
$api = New-LabCertificate 'api.contoso.test' -Issuer $issuing -San 'api.contoso.test'

function Get-LabCertificateName($Certificate) { $Certificate.GetNameInfo('SimpleName', $false) }
function Get-LabSan($Certificate) {
    $e = $Certificate.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' }
    if ($e) { $e.Format($false) -replace 'DNS Name=', '' } else { '(none)' }
}

function Show-LabCertificate($Certificate) {
    "subject   $($Certificate.Subject)"
    "issuer    $($Certificate.Issuer)"
    'valid     {0:yyyy-MM-dd} to {1:yyyy-MM-dd}' -f $Certificate.NotBefore, $Certificate.NotAfter
    "thumbprint (SHA-1, what IIS and netsh call it)  $($Certificate.Thumbprint)"
    foreach ($e in $Certificate.Extensions) {
        switch ($e.Oid.Value) {
            '2.5.29.17' { "SAN       $(Get-LabSan $Certificate)" }
            '2.5.29.37' { "EKU       $(($e.EnhancedKeyUsages | ForEach-Object { $_.FriendlyName }) -join ', ')" }
            '2.5.29.19' { "CA        $($e.CertificateAuthority)" + $(if ($e.CertificateAuthority) { " (may sign $($e.PathLengthConstraint) more level(s) of CA)" }) }
        }
    }
}

foreach ($pair in @(@('root CA', $root), @('issuing CA', $issuing), @('server', $intranet))) {
    "--- $($pair[0])"
    Show-LabCertificate $pair[1]
    ''
}
```

```text
--- root CA
subject   CN=Contoso Lab Root CA, O=Contoso Lab
issuer    CN=Contoso Lab Root CA, O=Contoso Lab
valid     2024-12-08 to 2036-12-05
thumbprint (SHA-1, what IIS and netsh call it)  0E3E66051712A0220AC0D59C5E98B75E7E27495D
CA        True (may sign 1 more level(s) of CA)

--- issuing CA
subject   CN=Contoso Lab Issuing CA, O=Contoso Lab
issuer    CN=Contoso Lab Root CA, O=Contoso Lab
valid     2024-12-08 to 2031-12-07
thumbprint (SHA-1, what IIS and netsh call it)  A82B70564FE1553D06C3B3E0DCE3EE8C91010B10
CA        True (may sign 0 more level(s) of CA)

--- server
subject   CN=intranet.contoso.test, O=Contoso Lab
issuer    CN=Contoso Lab Issuing CA, O=Contoso Lab
valid     2026-12-07 to 2027-12-08
thumbprint (SHA-1, what IIS and netsh call it)  EEA10A332A0DFFEF0AB0343FC000FB461D13D807
CA        False
SAN       intranet.contoso.test, intranet
EKU       Server Authentication
```

The server certificate lists two names: the fully qualified one and the short `intranet` that users type on an internal network. A certificate is only valid for the names in its SAN, so leaving out a name people actually use is one of the most common certificate mistakes.

The two CAs start two years in the past. That is only so that section 5 can issue a certificate that has already expired: `CertificateRequest` refuses to issue a certificate that starts before its issuer does.

## 3. What Windows Thinks

The browser on a Windows client (Edge, Chrome) and HTTP.sys on the server use the **Windows chain engine** to validate certificates. We can ask it directly through .NET's `X509Chain`, giving it our intermediate and root as extra certificates, without installing anything:

```powershell
$chain = [System.Security.Cryptography.X509Certificates.X509Chain]::new()
$chain.ChainPolicy.RevocationMode = 'NoCheck'
[void]$chain.ChainPolicy.ExtraStore.Add($issuing)
[void]$chain.ChainPolicy.ExtraStore.Add($root)
"chain valid: $($chain.Build($intranet))"
$chain.ChainElements | ForEach-Object { "   element: $($_.Certificate.Subject)" }
$chain.ChainStatus | ForEach-Object { "   status : $($_.Status) - $($_.StatusInformation.Trim())" }
$chain.Reset()
```

```text
chain valid: False
   element: CN=intranet.contoso.test, O=Contoso Lab
   element: CN=Contoso Lab Issuing CA, O=Contoso Lab
   element: CN=Contoso Lab Root CA, O=Contoso Lab
   status : UntrustedRoot - A certificate chain processed, but terminated in a root certificate which is not trusted by the trust provider.
```

Windows assembles the full chain — leaf, issuing CA, root — and then refuses it: **`UntrustedRoot`**. Our root is not in the machine's *Trusted Root Certification Authorities* store, and nothing a server does can change that; the trust decision belongs to the client. In a company, the root of an internal CA is pushed to every machine's trusted roots by Group Policy (Active Directory Certificate Services does this automatically for its enterprise roots), which is why internal certificates work on domain-joined machines and fail on everything else.

How many roots does this machine trust? Reading the store needs no rights:

```powershell
$roots = @(Get-ChildItem Cert:\LocalMachine\Root)
$now = Get-Date
$years = @($roots | ForEach-Object { $_.NotAfter.Year } | Sort-Object)
"$($roots.Count) trusted root certificates in LocalMachine\Root; $(@($roots | Where-Object { $_.Subject -eq $_.Issuer }).Count) are self-signed"
"earliest expiry $($years[0]), latest $($years[-1]); already expired: $(@($roots | Where-Object { $_.NotAfter -lt $now }).Count)"

$decade = { param($year) if ($year -ge 2050) { '2050+' } else { "$([Math]::Floor($year / 10) * 10)s" } }
$first = [Math]::Floor($years[0] / 10) * 10
$labels = @(for ($d = $first; $d -lt 2050; $d += 10) { "${d}s" }) + '2050+'
$count = { param($label, $expired) @($roots | Where-Object { (& $decade $_.NotAfter.Year) -eq $label -and (($_.NotAfter -lt $now) -eq $expired) }).Count }
Save-LabChart -Path Misc/lab13_roots.png -Type StackedColumn -Labels -Height 300 -Category $labels `
    -Title 'Trusted root certificates on this machine, by the decade they expire' -XTitle 'expires in' -YTitle 'roots' -Series @(
        @{ Name = 'already expired'; Color = '#C44E52'; Values = @($labels | ForEach-Object { & $count $_ $true }) }
        @{ Name = 'still valid'; Color = '#4C72B0'; Values = @($labels | ForEach-Object { & $count $_ $false }) })
```

```text
67 trusted root certificates in LocalMachine\Root; 63 are self-signed
earliest expiry 1999, latest 3025; already expired: 13
saved Misc/lab13_roots.png
```

![](Misc/lab13_roots.png)

Root certificates live for decades; server certificates for a year or less. Several roots in the store have already expired — Windows keeps them so that old signatures (on software, for example) can still be checked, but they cannot vouch for a new TLS certificate.

## 4. A TLS Server with SNI

HTTP.sys needs administrator rights to bind a certificate to a port, so for a live handshake we use .NET's `SslStream` over a plain socket instead. It runs on **SChannel**, the same Windows TLS implementation HTTP.sys uses. Three pieces:

- **The server's identity.** SChannel uses the private key through Windows' key storage, so a key that exists only in memory fails with *No credentials are available in the security package*. `New-ServerIdentity` round-trips the certificate through a PFX, which stores the key in the user's key folder. Without the `PersistKeySet` flag, Windows deletes that key again when the certificate object is disposed, which the last block does.
- **SNI.** .NET Framework's `SslStream` has no SNI callback, so the server *peeks* at the client's first message, the `ClientHello`, before handing the socket to TLS, and reads the host name from it. `Get-TlsServerName` walks the bytes: record header, handshake header, version, random, session id, cipher suites, compression methods, then the extensions, until it finds `server_name` (type 0). The name is in clear text: the server has to choose a certificate before any keys exist. That is also why a network observer can see which site you visit, and what the newer *Encrypted Client Hello* addresses.
- **The client's checks.** `Test-ServerCertificate` makes section 1's four checks with the Windows chain engine, as a client that trusts our lab root, as a domain-joined machine would after Group Policy installed it.

```powershell
$Identities = New-Object System.Collections.Generic.List[object]
function New-ServerIdentity($Certificate) {
    $pfx = $Certificate.Export('Pfx', 'lab')
    $identity = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($pfx, 'lab', [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::UserKeySet)
    $Identities.Add($identity)
    $identity
}

function Get-TlsServerName([byte[]]$Hello) {
    if ($Hello.Count -lt 44 -or $Hello[0] -ne 0x16 -or $Hello[5] -ne 0x01) { return $null }   # TLS handshake record, ClientHello
    $p = 5 + 4 + 2 + 32                                    # record header, handshake header, version, random
    $p += 1 + $Hello[$p]                                   # session id
    $p += 2 + ($Hello[$p] * 256 + $Hello[$p + 1])          # cipher suites
    $p += 1 + $Hello[$p]                                   # compression methods
    $end = $p + 2 + ($Hello[$p] * 256 + $Hello[$p + 1])
    $p += 2
    while ($p + 4 -le $end -and $p + 4 -le $Hello.Count) {  # extensions: type, length, data
        $type = $Hello[$p] * 256 + $Hello[$p + 1]
        $length = $Hello[$p + 2] * 256 + $Hello[$p + 3]
        $p += 4
        if ($type -eq 0) {                                 # server_name: list length, name type 0, name length, name
            return [Text.Encoding]::ASCII.GetString($Hello, $p + 5, $Hello[$p + 3] * 256 + $Hello[$p + 4])
        }
        $p += $length
    }
    $null
}

$TlsServerLoop = {
    param($Listener, $Default, $ByName, $ParserText, $Log)
    Set-Item function:Get-TlsServerName $ParserText
    while ($true) {
        try { $socket = $Listener.AcceptSocket() } catch { return }       # the listener was stopped
        $ssl = $null
        try {
            $hello = New-Object byte[] 16389
            for ($try = 0; $try -lt 200; $try++) {                        # wait for the whole ClientHello record
                $n = $socket.Receive($hello, 0, $hello.Length, [Net.Sockets.SocketFlags]::Peek)
                if ($n -eq 0 -or ($n -ge 5 -and $n -ge 5 + $hello[3] * 256 + $hello[4])) { break }
                Start-Sleep -Milliseconds 5
            }
            if ($n -eq 0) { continue }
            $name = Get-TlsServerName ([byte[]]$hello[0..($n - 1)])
            $Log.Add($(if ($name) { $name } else { '(none)' }))
            $certificate = if ($name -and $ByName.ContainsKey($name)) { $ByName[$name] } else { $Default }
            $ssl = [Net.Security.SslStream]::new([Net.Sockets.NetworkStream]::new($socket, $true), $false)
            $ssl.AuthenticateAsServer($certificate, $false, [Security.Authentication.SslProtocols]::None, $false)
            $request = New-Object byte[] 4096
            $null = $ssl.Read($request, 0, $request.Length)
            $reply = [Text.Encoding]::ASCII.GetBytes("HTTP/1.1 200 OK`r`nContent-Length: 2`r`nConnection: close`r`n`r`nok")
            $ssl.Write($reply, 0, $reply.Length)
        } catch {
        } finally {
            if ($ssl) { $ssl.Dispose() } else { $socket.Close() }
        }
    }
}

function Start-TlsServer($Default, [hashtable]$ByName = @{}) {
    # Serve TLS on a free loopback port, in a background runspace. -ByName maps SNI host names to certificates.
    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
    $listener.Start()
    $log = [Collections.ArrayList]::Synchronized((New-Object Collections.ArrayList))
    $shell = [powershell]::Create()
    $null = $shell.AddScript($TlsServerLoop.ToString()).AddArgument($listener).AddArgument($Default).AddArgument($ByName).AddArgument(${function:Get-TlsServerName}.ToString()).AddArgument($log)
    [pscustomobject]@{ Port = $listener.LocalEndpoint.Port; Listener = $listener; Shell = $shell; Handle = $shell.BeginInvoke(); Log = $log }
}

function Stop-TlsServer($Server) {
    $Server.Listener.Stop()
    $null = $Server.Shell.EndInvoke($Server.Handle)
    $Server.Shell.Dispose()
}

function Test-ServerCertificate($Certificate, [Net.Security.SslPolicyErrors]$Errors, [string]$HostName, $Trust, [object[]]$Known) {
    # Return the problems a client finds; none means the certificate is accepted.
    # -Trust: the root this client trusts besides the machine's own; -Known: other certificates it already has.
    if ($Errors -band [Net.Security.SslPolicyErrors]::RemoteCertificateNameMismatch) {
        "name mismatch: the certificate lists $(Get-LabSan $Certificate), not $HostName"
    }
    $chain = [System.Security.Cryptography.X509Certificates.X509Chain]::new()
    $chain.ChainPolicy.RevocationMode = 'NoCheck'
    [void]$chain.ChainPolicy.ApplicationPolicy.Add((New-Object System.Security.Cryptography.Oid $ServerAuth))
    foreach ($c in $Known) { [void]$chain.ChainPolicy.ExtraStore.Add($c) }
    if ($Trust) {
        [void]$chain.ChainPolicy.ExtraStore.Add($Trust)
        $chain.ChainPolicy.VerificationFlags = 'AllowUnknownCertificateAuthority'
    }
    $null = $chain.Build($Certificate)
    $status = @($chain.ChainStatus | ForEach-Object { "$($_.Status)" })
    $top = $chain.ChainElements[$chain.ChainElements.Count - 1].Certificate
    if ($status -contains 'PartialChain') {
        "incomplete chain: no certificate for $(Get-LabCertificateName $top)'s issuer, $($top.GetNameInfo('SimpleName', $true))"
    } elseif ($status -contains 'UntrustedRoot' -and -not ($Trust -and $top.Thumbprint -eq $Trust.Thumbprint)) {
        "untrusted root: the chain ends at $(Get-LabCertificateName $top), which this client does not trust"
    }
    if ($status -contains 'NotTimeValid') {
        if ($Certificate.NotAfter -lt (Get-Date)) { 'expired on {0:yyyy-MM-dd}' -f $Certificate.NotAfter }
        else { 'not valid until {0:yyyy-MM-dd}' -f $Certificate.NotBefore }
    }
    if ($status -contains 'NotValidForUsage') {
        $eku = $Certificate.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.37' }
        "wrong purpose: the certificate is for $(($eku.EnhancedKeyUsages | ForEach-Object { $_.FriendlyName }) -join ', ')"
    }
    $chain.Reset()
}

function Connect-TlsServer([int]$Port, [string]$HostName, $Trust = $root, [object[]]$Known = @($issuing)) {
    $client = [Net.Sockets.TcpClient]::new('127.0.0.1', $Port)
    $seen = @{ Problems = @() }
    $check = [Net.Security.RemoteCertificateValidationCallback] {
        param($sender, $certificate, $chain, $errors)
        $presented = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($certificate.GetRawCertData())
        $seen.Problems = @(Test-ServerCertificate $presented $errors $HostName $Trust $Known)
        $seen.Problems.Count -eq 0
    }
    $ssl = [Net.Security.SslStream]::new($client.GetStream(), $false, $check)
    try {
        $ssl.AuthenticateAsClient($HostName, $null, [Security.Authentication.SslProtocols]::None, $false)
        $request = [Text.Encoding]::ASCII.GetBytes("GET / HTTP/1.1`r`nHost: $HostName`r`n`r`n")
        $ssl.Write($request, 0, $request.Length)
        $reply = New-Object byte[] 200
        $n = $ssl.Read($reply, 0, $reply.Length)
        $protocol = "$($ssl.SslProtocol)" -replace '^Tls(\d)(\d)$', 'TLS $1.$2'
        '{0}  via {1}, certificate for {2}' -f [Text.Encoding]::ASCII.GetString($reply, 0, $n).Split("`r")[0], $protocol, (Get-LabCertificateName ([System.Security.Cryptography.X509Certificates.X509Certificate2]::new($ssl.RemoteCertificate)))
    } catch {
        if ($seen.Problems.Count) { 'REFUSED: ' + ($seen.Problems -join '; ') } else { "FAILED: $($_.Exception.GetBaseException().Message)" }
    } finally {
        $ssl.Dispose(); $client.Close()
    }
}

$servers = @(Start-TlsServer -Default (New-ServerIdentity $intranet) -ByName @{ 'api.contoso.test' = (New-ServerIdentity $api) })
foreach ($name in 'intranet.contoso.test', 'intranet', 'api.contoso.test') {
    '{0,-24} {1}' -f $name, (Connect-TlsServer $servers[0].Port $name)
}
"`nhost names the server read from each ClientHello: $($servers[0].Log -join ', ')"
```

```text
intranet.contoso.test    HTTP/1.1 200 OK  via TLS 1.3, certificate for intranet.contoso.test
intranet                 HTTP/1.1 200 OK  via TLS 1.3, certificate for intranet.contoso.test
api.contoso.test         HTTP/1.1 200 OK  via TLS 1.3, certificate for api.contoso.test

host names the server read from each ClientHello: intranet.contoso.test, intranet, api.contoso.test
```

One port, one IP address, two sites, each with its own certificate: that is what SNI made possible. Before SNI, the server had to pick a certificate before knowing which host the client wanted, so every HTTPS site needed its own IP address.

There is one thing our server does not do: send the issuing CA's certificate. SChannel builds the chain it sends from the machine's certificate stores, and our issuing CA is in none of them. Bundling it into the PFX does not help; only certificates in the stores count. So the clients above succeeded because they already had the issuing CA (the `-Known` parameter). Domain members typically get their enterprise CAs' certificates from Active Directory, so they would too. The next section shows what happens to a client that does not.

## 5. The Failures

Now each of the classic mistakes. The expired and the client-authentication-only certificates get servers of their own; SChannel serves both without complaint, because refusing them is the client's job:

```powershell
$expired = New-LabCertificate 'intranet.contoso.test' -Issuer $issuing -San 'intranet.contoso.test' -Valid -400, -35
$clientOnly = New-LabCertificate 'intranet.contoso.test' -Issuer $issuing -San 'intranet.contoso.test' -Eku $ClientAuth
$servers += Start-TlsServer -Default (New-ServerIdentity $expired)
$servers += Start-TlsServer -Default (New-ServerIdentity $clientOnly)

$cases = @(
    @('a name the certificate does not list', $servers[0], 'www.contoso.test', $root, @($issuing)),
    @('a client that does not trust the lab root', $servers[0], 'intranet.contoso.test', $null, @($issuing, $root)),
    @('an expired certificate', $servers[1], 'intranet.contoso.test', $root, @($issuing)),
    @('a client that never saw the intermediate', $servers[0], 'intranet.contoso.test', $root, @()),
    @('a client-authentication-only certificate', $servers[2], 'intranet.contoso.test', $root, @($issuing)))
foreach ($c in $cases) {
    '{0,-42} {1}' -f $c[0], (Connect-TlsServer $c[1].Port $c[2] -Trust $c[3] -Known $c[4])
}
```

```text
a name the certificate does not list       REFUSED: name mismatch: the certificate lists intranet.contoso.test, intranet, not www.contoso.test
a client that does not trust the lab root  REFUSED: untrusted root: the chain ends at Contoso Lab Root CA, which this client does not trust
an expired certificate                     REFUSED: expired on 2026-11-03
a client that never saw the intermediate   REFUSED: incomplete chain: no certificate for intranet.contoso.test's issuer, Contoso Lab Issuing CA
a client-authentication-only certificate   REFUSED: wrong purpose: the certificate is for Client Authentication
```

Each message maps to a browser warning and to a fix:

| Failure | Browser says (roughly) | Fix |
|---|---|---|
| name mismatch | `NET::ERR_CERT_COMMON_NAME_INVALID` | reissue with every name users type in the SAN |
| untrusted root | `NET::ERR_CERT_AUTHORITY_INVALID` | deploy the root to clients (Group Policy), or use a public CA |
| expired | `NET::ERR_CERT_DATE_INVALID` | renew, and monitor expiry dates |
| incomplete chain (missing intermediate) | often works on some clients, fails on others | install the intermediate in the server's *Intermediate Certification Authorities* store, so HTTP.sys sends it |
| wrong purpose | `ERR_SSL_SERVER_CERT_BAD_FORMAT` or similar | request a certificate from a *Web Server* template |

The missing-intermediate case deserves its warning: some clients have the intermediate cached from another site, or download it themselves from the address in the certificate's *Authority Information Access* extension, so the error appears only for *some* users — the most confusing kind of bug. Section 4's clients and this one differ only in what they already knew.

## 6. Clients Without SNI

What does a client that sends no SNI get from our server? A client sends no SNI when it connects to an IP address rather than a name:

```powershell
$servers[0].Log.Clear()
"no SNI: $(Connect-TlsServer $servers[0].Port '127.0.0.1')"
"host name the server read from the ClientHello: $($servers[0].Log -join ', ')"
```

```text
no SNI: REFUSED: name mismatch: the certificate lists intranet.contoso.test, intranet, not 127.0.0.1
host name the server read from the ClientHello: (none)
```

The default certificate — here the Intranet one, which the client then refuses because `127.0.0.1` is not among its names. On IIS, what a client without SNI gets is decided by the binding type. An HTTPS binding with **Require Server Name Indication** (`sslFlags="1"`) is registered in HTTP.sys as a *hostname:port* binding and only answers clients that send that name; a binding without it is an *IP:port* binding, and its certificate is the one sent to everybody who does not match an SNI binding. A server with only SNI bindings and an old client gets no certificate at all and drops the connection.

## 7. HTTP.sys Certificate Bindings

On Windows, HTTPS certificates are attached to endpoints in HTTP.sys, not to websites. `netsh http show sslcert` lists them (no administrator rights needed to read):

```powershell
$text = (netsh http show sslcert) -join "`n"
$pattern = '(?ms)^\s*(IP:port|Hostname:port|Central Certificate Store)\s*:\s*(\S+)\s*\n\s*Certificate Hash\s*:\s*(\S*).*?Certificate Store Name\s*:\s*(\S+)'
$bindings = @([regex]::Matches($text, $pattern) | ForEach-Object {
    [pscustomobject]@{ Kind = $_.Groups[1].Value; Endpoint = $_.Groups[2].Value; Hash = $_.Groups[3].Value; Store = $_.Groups[4].Value } })
"$($bindings.Count) certificate binding(s) on this machine"
foreach ($group in $bindings | Group-Object Kind, Store) {
    $ports = @($group.Group | ForEach-Object { [int]$_.Endpoint.Split(':')[-1] } | Sort-Object)
    $span = if ($ports.Count -eq 1) { "$($ports[0])" } else { "$($ports[0])-$($ports[-1])" }
    '    {0,3} x {1,-14} ports {2,-12} store {3,-4} using {4} distinct certificate(s)' -f $group.Count, $group.Group[0].Kind, $span,
        $group.Group[0].Store, @($group.Group | ForEach-Object { $_.Hash } | Sort-Object -Unique).Count
}
```

```text
100 certificate binding(s) on this machine
    100 x IP:port        ports 44300-44399  store MY   using 1 distinct certificate(s)
```

On this machine they are a block of IP:port bindings on ports 44300-44399 sharing one certificate: the range Visual Studio's IIS Express uses for HTTPS development sites. Each binding names a certificate by thumbprint, in a store (`MY` = *LocalMachine\Personal*). On a server, binding an IIS site to a certificate writes one of these. The two usual ways, for the Intranet site of Lab 09 (to run elevated on the server; printed here, not run):

```powershell
$thumbprint = $intranet.Thumbprint
@"
# PowerShell, WebAdministration module
New-WebBinding -Name 'Intranet' -Protocol https -Port 443 -HostHeader 'intranet.contoso.test' -SslFlags 1
(Get-WebBinding -Name 'Intranet' -Protocol https -HostHeader 'intranet.contoso.test').AddSslCertificate('$thumbprint', 'My')

# or HTTP.sys directly (the appid is any GUID that identifies the owner; IIS uses its own)
netsh http add sslcert hostnameport=intranet.contoso.test:443 certhash=$thumbprint appid='{4dc3e181-e14b-4a21-b022-59fc669b0914}' certstorename=MY
"@
```

```text
# PowerShell, WebAdministration module
New-WebBinding -Name 'Intranet' -Protocol https -Port 443 -HostHeader 'intranet.contoso.test' -SslFlags 1
(Get-WebBinding -Name 'Intranet' -Protocol https -HostHeader 'intranet.contoso.test').AddSslCertificate('EEA10A332A0DFFEF0AB0343FC000FB461D13D807', 'My')

# or HTTP.sys directly (the appid is any GUID that identifies the owner; IIS uses its own)
netsh http add sslcert hostnameport=intranet.contoso.test:443 certhash=EEA10A332A0DFFEF0AB0343FC000FB461D13D807 appid='{4dc3e181-e14b-4a21-b022-59fc669b0914}' certstorename=MY
```

Two operational notes go with this:

- **Private keys.** The TLS handshake is performed by the system on behalf of HTTP.sys, so the application pool identity does *not* need access to the certificate's private key for HTTPS. It needs it only when the application itself uses a certificate (to call an API with a client certificate, say); then grant the pool *Read* on that key (certificate console → *Manage Private Keys*), not on all keys.
- **Redirect and HSTS.** Serving HTTPS is not enough if users still reach the site over HTTP. Redirect port 80 to HTTPS (IIS's HTTP Redirect or URL Rewrite), and send `Strict-Transport-Security` so browsers stop trying HTTP at all. Basic authentication, as Lab 12 showed, must never run over plain HTTP.

```powershell
foreach ($s in $servers) { Stop-TlsServer $s }
foreach ($identity in $Identities) { $identity.Dispose() }        # deletes the keys the PFX imports stored
'servers stopped, keys deleted'
```

```text
servers stopped, keys deleted
```

## 8. Experiment: Try It Yourself

You can experiment with:
- Issuing a certificate with only the Common Name and no SAN (`-San @()`). What does the client say?
- Making the issuing CA's `-PathLength` 0 and using it to sign another CA, then a leaf under that. Which check fails?
- Issuing a certificate valid from next week (`-Valid 7, 365`), and connecting to it
- Adding `api.contoso.test` to the Intranet certificate's SAN (a multi-name certificate) and serving it without `-ByName`
- Calling `Test-ServerCertificate` with `-Trust` set to a self-signed certificate of your own, and removing the thumbprint comparison. What does `AllowUnknownCertificateAuthority` really accept?

Try modifying the code above and observe how the results change.

## 9. Conclusion

In this lab, you built a root CA, an issuing CA and server certificates, had Windows' chain engine evaluate them, ran a TLS server that reads SNI from the ClientHello and picks a certificate by it, reproduced the five classic certificate failures, listed HTTP.sys certificate bindings, and looked at the trusted roots on this machine.

Key takeaways:
- A client checks the name (SAN), the chain to a trusted root, the dates and the purpose (EKU) before any HTTP is sent.
- Trust is the client's decision: internal roots reach clients through Group Policy; servers must send intermediates, and SChannel sends only those in the machine's stores.
- SNI lets one IP and port serve many HTTPS sites; IIS's *Require SNI* makes hostname:port bindings, others are IP:port defaults.
- HTTPS certificates are bound to endpoints in HTTP.sys by thumbprint; the pool identity does not need the private key for that.
- Missing names, missing intermediates and expiry are the everyday failures; monitor expiry dates.

In the next lab, we turn to the directory that holds the users, groups and computers all of this has been about: Active Directory.
