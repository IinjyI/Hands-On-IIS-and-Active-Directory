# Lab 08: HTTP and HTTP.sys

Before IIS runs a line of configuration, before any authentication or any file permission, a request has to reach Windows and be handed to the right process. On Windows that is the job of **HTTP.sys**, a kernel-mode driver. It owns the listening sockets, parses every request, rejects the malformed ones, and routes the rest to whichever process registered for that URL. IIS is one such process; WinRM, Windows Admin Center, print services and any .NET `HttpListener` are others, all sharing port 80 and 443 through it.

This lab works with HTTP.sys directly. We will run small web servers built on it, talk to them byte by byte, and measure what it does to requests before any application sees them.

We will cover the following topics:

- HTTP as text: a request and a response, byte by byte
- HTTP.sys's place in Windows
- URL reservations: who may listen on which URL
- Routing: host names, longest prefixes, and URL canonicalization
- What HTTP.sys rejects on its own, and its size limits, measured
- Keep-alive and pipelining
- How IIS bindings become HTTP.sys registrations

## 1. HTTP Is Text

An HTTP/1.1 request is a few lines of text: a request line (method, path, version), headers, and a blank line. To see one, we need a server. The module's `Start-LabListener` starts a tiny one in a background PowerShell process, using .NET's `HttpListener` class — a thin wrapper over the HTTP.sys API, so the requests go through exactly the machinery IIS uses. Its responses say which listener answered and what it saw. `Use-LabListener` starts one, runs a script block, and stops it again, even if the block fails.

`Send-LabHttp` is the client: it opens a TCP connection, sends bytes, and returns everything that comes back. `Invoke-WebRequest` would be shorter, but it adds headers of its own, follows redirects and hides the raw response; here nothing is added or hidden:

```powershell
Import-Module .\WinLab.psm1 -Force

function Send-LabHttp {
    param([Parameter(Mandatory)]$Request, [int]$Port = 8123, [string]$Server = '127.0.0.1', [int]$TimeoutMs = 5000)
    $latin1 = [Text.Encoding]::GetEncoding(28591)          # one byte per character, both ways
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
        while ($true) {                                     # until the server closes, or goes quiet
            try { $n = $stream.Read($buffer, 0, $buffer.Length) } catch { break }
            if ($n -le 0) { break }
            $received.Write($buffer, 0, $n)
        }
        $latin1.GetString($received.ToArray())
    } finally { $client.Close() }
}
```

HTTP requires `CRLF` line endings; the function writes the requests below with plain newlines and converts them.

```powershell
$request = @"
GET /hello?name=world HTTP/1.1
Host: localhost:8123
User-Agent: hands-on-lab
Connection: close


"@
Use-LabListener first 'http://localhost:8123/' { Send-LabHttp $request }
```

```text
HTTP/1.1 200 OK
Transfer-Encoding: chunked
Content-Type: text/plain; charset=utf-8
Server: Microsoft-HTTPAPI/2.0
Date: Tue, 08 Dec 2026 07:41:12 GMT
Connection: close

88
listener: first
method: GET
raw url: /hello?name=world
url: http://localhost:8123/hello?name=world
host: localhost:8123
user: anonymous

0
```

The response mirrors the request: a status line, headers, a blank line, a body. A few details are worth noticing:

- **`Server: Microsoft-HTTPAPI/2.0`** is the signature of HTTP.sys. When this header appears on an *error* page from an IIS server, the request never reached IIS: HTTP.sys answered it alone.
- **`Transfer-Encoding: chunked`**: the body arrives in pieces, each preceded by its length in hex, ending with a zero-length chunk.
- The *raw url* is exactly what was sent; the *url* is HTTP.sys's reconstruction from the Host header and the path.

## 2. HTTP.sys in Windows

![](Misc/lab08_httpsys.svg)

Since Windows Server 2003, the TCP listener is not in the web server process at all. HTTP.sys is a kernel driver; processes *register URL prefixes* with it, and it maintains a **request queue** for each. One consequence is easy to check: while our listener is running, the process listening on its port is not PowerShell.

```powershell
function Get-Listening([int]$Port) {
    $found = @(Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue)
    if (-not $found) { return 'nothing listening' }
    ($found | ForEach-Object { "$($_.LocalAddress) port $($_.LocalPort), owned by process $($_.OwningProcess)" }) -join '; '
}
"before  : $(Get-Listening 8123)"
Use-LabListener first 'http://localhost:8123/' {
    param($listener)
    "running : $(Get-Listening 8123)    (our PowerShell listener is process $($listener.Id))"
}
"after   : $(Get-Listening 8123)"
```

```text
before  : nothing listening
running : :: port 8123, owned by process 4    (our PowerShell listener is process 49512)
after   : nothing listening
```

The socket belongs to process 4, the kernel (`System`), and it exists only while some process has a URL registered on that port. Two more details: the socket is bound to `::`, every address, IPv4 and IPv6 — the `localhost` in the prefix is matched against the request's *Host header*, not used to choose a network interface. Whether a remote machine can connect is up to the firewall.

`netsh http show servicestate` lists every request queue and its registered URLs. It does not need administrator rights:

```powershell
$state = Use-LabListener first 'http://localhost:8123/', 'http://localhost:8123/api/' {
    netsh http show servicestate view=requestq verbose=no | Out-String
}
$queues = @(($state -split '(?m)^Request queue name:') | Select-Object -Skip 1)     # one block per queue
"$($queues.Count) request queues on this machine right now. Ours:`n"
$ours = $queues | Where-Object { $_ -match 'LOCALHOST:8123' } | Select-Object -First 1
$keep = 'State:', 'Max requests', 'Active processes', 'ID:', 'Registered URLs', 'HTTP://'
foreach ($line in $ours -split "`r?`n") {
    $trimmed = $line.Trim()
    if (@($keep | Where-Object { $trimmed.StartsWith($_) }).Count -or $line -match 'processes attached') { $line.TrimEnd() }
}
```

```text
2 request queues on this machine right now. Ours:

    State: Active
    Max requests: 1000
    Number of active processes attached: 1
        ID: 61792, image: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
        State: Active
            Registered URLs:
                HTTP://LOCALHOST:8123/
                HTTP://LOCALHOST:8123/API/
            State: Active
```

On an IIS server this list has one queue per application pool, named after the pool, holding every URL of every site in it.

## 3. URL Reservations: Who May Listen Where

If any program could register any URL, a user's program could grab `http://+:80/` and impersonate the company's web server. So HTTP.sys checks every registration against **URL reservations** (also called URL ACLs): each reserved URL prefix carries a security descriptor saying who may register under it. They are listed by `netsh http show urlacl`, and their DACLs are SDDL (Lab 06), with two rights that matter: `GX` (*GenericExecute*) means **listen**, `GW` (*GenericWrite*) means **delegate** (pass the right on).

```powershell
$text = netsh http show urlacl | Out-String
$reservations = [regex]::Matches($text, '(?s)Reserved URL\s*:\s*(\S+).*?SDDL:\s*(\S+)')

"$($reservations.Count) URL reservations on this machine`n"
'{0,-58} {1}' -f 'reserved URL', 'who may listen'
foreach ($r in $reservations) {
    $url = $r.Groups[1].Value; $sddl = $r.Groups[2].Value
    $listeners = @((ConvertFrom-LabSddl $sddl).Dacl |
        Where-Object { $_.IsAllow -and ($_.Mask -band 0x30000000L) } |                      # GX or GA
        ForEach-Object { $name = Resolve-LabSid $_.Sid; if ($name) { $name } else { $_.Sid } })
    '{0,-58} {1}' -f $url, $(if ($listeners) { $listeners -join ', ' } else { "(nobody: $sddl)" })
}
```

```text
16 URL reservations on this machine

reserved URL                                               who may listen
http://*:5357/                                             BUILTIN\Users, NT AUTHORITY\LOCAL SERVICE
http://+:80/Temporary_Listen_Addresses/                    Everyone
https://*:5358/                                            BUILTIN\Users, NT AUTHORITY\LOCAL SERVICE
http://*:2869/                                             NT AUTHORITY\LOCAL SERVICE
https://+:5986/wsman/                                      NT SERVICE\WinRM, NT SERVICE\Wecsvc
http://+:47001/wsman/                                      NT SERVICE\WinRM, NT SERVICE\Wecsvc
http://+:5985/wsman/                                       NT SERVICE\WinRM, NT SERVICE\Wecsvc
https://+:443/sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/  NT SERVICE\SstpSvc, BUILTIN\Administrators, NT AUTHORITY\SYSTEM
http://+:80/0131501b-d67f-491b-9a40-c4bf27bcb4d4/          NT AUTHORITY\NETWORK SERVICE
https://+:443/C574AC30-5794-4AEE-B1BB-6651C5315029/        NT AUTHORITY\NETWORK SERVICE
http://+:80/116B50EB-ECE2-41ac-8429-9F9E963361B7/          NT AUTHORITY\NETWORK SERVICE
http://+:10247/apps/                                       NT AUTHORITY\Authenticated Users
https://+:10245/WMPNSSv4/                                  NT SERVICE\WMPNetworkSvc
http://+:10243/WMPNSSv4/                                   NT SERVICE\WMPNetworkSvc
https://+:3392/rdp/                                        NT SERVICE\TermService
http://+:10246/MDEServer/                                  NT AUTHORITY\Authenticated Users
```

Each entry is a door someone left open on purpose: WinRM's `/wsman/` for the `NT SERVICE\WinRM` account, Windows Media Player network sharing, and one with a recognisable name, `http://+:80/Temporary_Listen_Addresses/`, which any user may listen under. It exists so that ordinary programs (originally WCF clients receiving callbacks) can receive HTTP without administrator rights.

On a server, an administrator adds a reservation with `netsh http add urlacl url=http://+:8080/api/ user=CONTOSO\svc-api`. IIS does not need any: its registrations are made by the Windows Process Activation Service, running as `SYSTEM`.

What can an ordinary, non-elevated user register *without* a reservation? Each listener runs in its own process, so we can measure the rules for one process and for two:

```powershell
function Test-Listeners([object[]]$Specs) {
    # Start listeners one after another, keeping the earlier ones running; report each result
    $running = @()
    try {
        foreach ($s in $Specs) {
            try {
                $running += Start-LabListener $s[0] $s[1]
                '    {0}  {1,-46} registered' -f $s[0], $s[1]
            } catch {
                '    {0}  {1,-46} refused: {2}' -f $s[0], $s[1], ("$_" -replace "^Could not start listener '\w+': ", '')
            }
        }
    } finally { $running | Stop-LabListener }
}

$experiments = [ordered]@{
    'all host names, port 8125'                 = @(, @('p1', 'http://+:8125/'))
    'weak wildcard, port 8125'                  = @(, @('p1', 'http://*:8125/'))
    'localhost, port 8125'                      = @(, @('p1', 'http://localhost:8125/'))
    '127.0.0.1, port 8125'                      = @(, @('p1', 'http://127.0.0.1:8125/'))
    'Temporary_Listen_Addresses'                = @(, @('p1', 'http://+:80/Temporary_Listen_Addresses/'))
    'two processes, localhost, different paths' = @(@('p1', 'http://localhost:8125/'), @('p2', 'http://localhost:8125/api/'))
    'two processes, localhost and 127.0.0.1'    = @(@('p1', 'http://localhost:8125/'), @('p2', 'http://127.0.0.1:8125/'))
    'two processes, localhost, different ports' = @(@('p1', 'http://localhost:8125/'), @('p2', 'http://localhost:8126/'))
    'two processes, under the reservation'      = @(@('p1', 'http://+:80/Temporary_Listen_Addresses/'),
                                                    @('p2', 'http://+:80/Temporary_Listen_Addresses/api/'))
}
foreach ($title in $experiments.Keys) { $title; Test-Listeners $experiments[$title] }
```

```text
all host names, port 8125
    p1  http://+:8125/                                 refused: Access is denied
weak wildcard, port 8125
    p1  http://*:8125/                                 refused: Access is denied
localhost, port 8125
    p1  http://localhost:8125/                         registered
127.0.0.1, port 8125
    p1  http://127.0.0.1:8125/                         registered
Temporary_Listen_Addresses
    p1  http://+:80/Temporary_Listen_Addresses/        registered
two processes, localhost, different paths
    p1  http://localhost:8125/                         registered
    p2  http://localhost:8125/api/                     refused: Access is denied
two processes, localhost and 127.0.0.1
    p1  http://localhost:8125/                         registered
    p2  http://127.0.0.1:8125/                         refused: Access is denied
two processes, localhost, different ports
    p1  http://localhost:8125/                         registered
    p2  http://localhost:8126/                         registered
two processes, under the reservation
    p1  http://+:80/Temporary_Listen_Addresses/        registered
    p2  http://+:80/Temporary_Listen_Addresses/api/    registered
```

The pattern:

- **Without a reservation, only loopback names are allowed** to a non-administrator, and only for **one process per host and port**: a second process is refused even for a different path, even for `127.0.0.1` instead of `localhost`.
- **Under a reservation that grants listen**, several processes can share a port and even nest inside each other's paths, each with its own request queue.

The second case is the shape of a real IIS server: many application pools, one port, a different URL namespace each.

The one-process rule is why `Start-LabListener` starts a separate process for each listener. Two `HttpListener`s in the *same* process may both register `localhost:8125`, which would hide exactly the behaviour measured here.

## 4. Routing

When a request arrives, HTTP.sys picks the registration whose prefix matches best. We can watch it decide by running two listeners under the shared reservation, one for the "site" and one for an "app" below it:

```powershell
$T = '/Temporary_Listen_Addresses'

function Send-Ask([string]$Path, [string]$HostName = 'localhost', [int]$Port = 80, [string]$Version = 'HTTP/1.1') {
    $headers = if ($HostName) { "Host: $HostName`n" } else { '' }
    $response = Send-LabHttp "GET $Path $Version`n${headers}Connection: close`n`n" -Port $Port
    [pscustomobject]@{
        Status = ($response -split "`r`n", 2)[0].Replace('HTTP/1.1 ', '')
        Who    = if ($response -match 'listener: (\S+)') { $Matches[1] } else { '(HTTP.sys)' }
        Seen   = if ($response -match 'url: (\S+)') { $Matches[1] } else { '' }
    }
}

$routingTests = @(
    @("$T/",                     'anything.example', 'any Host matches a strong wildcard (+)'),
    @("$T/app/report",           'localhost',        'longest matching prefix wins'),
    @("$T/APP/report",           'localhost',        'matching is case-insensitive'),
    @("$T/app",                  'localhost',        'the prefix matches without its trailing slash'),
    @("$T/application",          'localhost',        '...but only at a segment boundary'),
    @("$T/app/../secret",        'localhost',        '".." is resolved before routing'),
    @("$T/app/%2e%2e/secret",    'localhost',        'even when percent-encoded'),
    @("$T/a%2fpp/x",             'localhost',        'an encoded slash becomes a real one'),
    @('/elsewhere',              'localhost',        'no registration matches')
)
Use-LabListener site "http://+:80$T/" {
    Use-LabListener app "http://+:80$T/app/" {
        '{0,-46} {1,-17} {2,-14} {3,-12} {4}' -f 'path', 'Host', 'status', 'answered by', 'what it means'
        foreach ($t in $routingTests) {
            $a = Send-Ask $t[0] $t[1]
            '{0,-46} {1,-17} {2,-14} {3,-12} {4}' -f $t[0], $t[1], $a.Status, $a.Who, $t[2]
        }
    }
}
```

```text
path                                           Host              status         answered by  what it means
/Temporary_Listen_Addresses/                   anything.example  200 OK         site         any Host matches a strong wildcard (+)
/Temporary_Listen_Addresses/app/report         localhost         200 OK         app          longest matching prefix wins
/Temporary_Listen_Addresses/APP/report         localhost         200 OK         app          matching is case-insensitive
/Temporary_Listen_Addresses/app                localhost         200 OK         app          the prefix matches without its trailing slash
/Temporary_Listen_Addresses/application        localhost         200 OK         site         ...but only at a segment boundary
/Temporary_Listen_Addresses/app/../secret      localhost         200 OK         site         ".." is resolved before routing
/Temporary_Listen_Addresses/app/%2e%2e/secret  localhost         200 OK         site         even when percent-encoded
/Temporary_Listen_Addresses/a%2fpp/x           localhost         200 OK         site         an encoded slash becomes a real one
/elsewhere                                     localhost         404 Not Found  (HTTP.sys)   no registration matches
```

Two of these rows deserve attention.

**`..` is resolved before routing.** A request for `/app/../secret` is delivered to the *site*, not the app, as the URL `/secret`. HTTP.sys canonicalizes every URL — decoding percent-escapes, resolving dot segments — before choosing a destination, so an application never receives a path that climbs out of its own namespace. This is one reason path-traversal attacks against IIS rarely work at the HTTP layer.

**An encoded slash becomes a real one.** `%2f` decodes to `/`. If an application makes security decisions on the raw URL while the file system sees the decoded one, the two can disagree; IIS request filtering (Lab 12) can refuse such URLs outright.

Now the Host header. A registration for `http://localhost:8125/` matches only requests that *say* `localhost`:

```powershell
$hostTests = @(
    @('localhost:8125', 'HTTP/1.1', 'exact host match'),
    @('127.0.0.1:8125', 'HTTP/1.1', 'same machine, different name'),
    @('example.com',    'HTTP/1.1', 'a name nobody registered'),
    @('',               'HTTP/1.1', 'HTTP/1.1 requires a Host header'),
    @('',               'HTTP/1.0', 'HTTP/1.0 has none to match')
)
$page = Use-LabListener local 'http://localhost:8125/' {
    foreach ($t in $hostTests) {
        $a = Send-Ask '/' $t[0] -Port 8125 -Version $t[1]
        Write-Host ('Host: {0,-16} {1}   {2,-16} {3,-12} {4}' -f $(if ($t[0]) { $t[0] } else { '(none)' }), $t[1], $a.Status, $a.Who, $t[2])
    }
    Send-LabHttp "GET / HTTP/1.1`nHost: example.com`nConnection: close`n`n" -Port 8125
}
$body = ($page -split "`r`n`r`n", 2)[1]
"`nThe page HTTP.sys sends back: $((($body -replace '<[^>]+>', ' ') -split '\s+' | Where-Object { $_ }) -join ' ')"
```

```text
Host: localhost:8125   HTTP/1.1   200 OK           local        exact host match
Host: 127.0.0.1:8125   HTTP/1.1   400 Bad Request  (HTTP.sys)   same machine, different name
Host: example.com      HTTP/1.1   400 Bad Request  (HTTP.sys)   a name nobody registered
Host: (none)           HTTP/1.1   400 Bad Request  (HTTP.sys)   HTTP/1.1 requires a Host header
Host: (none)           HTTP/1.0   400 Bad Request  (HTTP.sys)   HTTP/1.0 has none to match

The page HTTP.sys sends back: Bad Request Bad Request - Invalid Hostname HTTP Error 400. The request hostname is invalid.
```

(`Write-Host` prints straight away; the block's other output, the page, is what `Use-LabListener` returns.)

This is **host-header routing**, the mechanism behind IIS's site bindings: one IP address and one port can serve any number of sites, told apart by the name the client asked for. The documentation for prefixes ([UrlPrefix Strings](https://learn.microsoft.com/en-us/windows/win32/http/urlprefix-strings)) defines three kinds of host:

| Host in the prefix | Kind | Matches | Precedence |
|---|---|---|---|
| `+` | strong wildcard | every request, whatever the Host | checked first |
| `intranet.contoso.test`, `10.10.0.20` | explicit | requests naming that host | second |
| `*` | weak wildcard | anything not matched above | last |

The "Bad Request - Invalid Hostname" page, with `Server: Microsoft-HTTPAPI/2.0`, is what users see when a DNS name points at a server but no site has a binding for it. IIS never saw the request, so it is not in IIS's logs — only in HTTP.sys's own error log (Lab 18).

## 5. What HTTP.sys Rejects on Its Own

HTTP.sys validates requests before queuing them. Each of these malformed or oversized requests is answered by the driver itself:

```powershell
$probes = [ordered]@{
    'a well-formed request'          = "GET / HTTP/1.1`nHost: localhost:8125`nConnection: close`n`n"
    'an unknown method (BREW)'       = "BREW / HTTP/1.1`nHost: localhost:8125`nConnection: close`n`n"
    'not HTTP at all'                = "hello`n`n"
    'a NUL byte in the path (%00)'   = "GET /a%00b HTTP/1.1`nHost: localhost:8125`nConnection: close`n`n"
    'a 260-character path segment'  = "GET /$('b' * 260) HTTP/1.1`nHost: localhost:8125`nConnection: close`n`n"
    'a 261-character path segment'  = "GET /$('b' * 261) HTTP/1.1`nHost: localhost:8125`nConnection: close`n`n"
    'a 20,000-byte header'           = "GET / HTTP/1.1`nHost: localhost:8125`nX-Big: $('a' * 20000)`nConnection: close`n`n"
}
Use-LabListener local 'http://localhost:8125/' {
    foreach ($label in $probes.Keys) {
        $response = Send-LabHttp $probes[$label] -Port 8125
        $status = ($response -split "`r`n", 2)[0].Replace('HTTP/1.1 ', '')
        $reason = if ($response -match '<h2>(.*?)</h2>') { $Matches[1] } else { '' }
        $who = if ($response -match 'listener:') { 'the application' } else { 'HTTP.sys' }
        '{0,-34} {1,-18} {2,-16} {3}' -f $label, $status, $who, $reason
    }
}
```

```text
a well-formed request              200 OK             the application
an unknown method (BREW)           200 OK             the application
not HTTP at all                    400 Bad Request    HTTP.sys         Bad Request - Invalid Verb
a NUL byte in the path (%00)       400 Bad Request    HTTP.sys         Bad Request - Invalid URL
a 260-character path segment       200 OK             the application
a 261-character path segment       400 Bad Request    HTTP.sys         Bad Request - Invalid URL
a 20,000-byte header               400 Bad Request    HTTP.sys         Bad Request - Request Too Long
```

Unknown methods pass (the application decides what `BREW` means); everything else here is stopped in the kernel. The limits are registry settings under `HKLM\SYSTEM\CurrentControlSet\Services\HTTP\Parameters`, documented in [HTTP.sys registry settings for Windows](https://learn.microsoft.com/en-us/troubleshoot/developer/webapps/iis/iisadmin-service-inetinfo/httpsys-registry-windows). Which are set on this machine?

```powershell
$setHere = @((Get-Item 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters').Property)
"values set on this machine: $(if ($setHere) { $setHere -join ', ' } else { 'none (defaults apply)' })"
```

```text
values set on this machine: none (defaults apply)
```

Nothing is set on this machine, so the defaults apply. Rather than take the defaults on trust, we can measure them. A binary search on the size of one header finds the largest request HTTP.sys accepts; padding the request with a second header shows whether the limit is per header or for the request as a whole:

```powershell
function New-RequestWith([string]$Pad, [int]$Size) { "GET / HTTP/1.1`nHost: localhost:8125`n${Pad}X-Big: $('a' * $Size)`nConnection: close`n`n" }

function Find-LargestHeader([string]$Pad = '') {
    $lo = 100; $hi = 70000
    while ($lo -lt $hi) {
        $mid = [int][Math]::Floor(($lo + $hi + 1) / 2)
        if ((Send-LabHttp (New-RequestWith $Pad $mid) -Port 8125).StartsWith('HTTP/1.1 200')) { $lo = $mid } else { $hi = $mid - 1 }
    }
    $lo
}

Use-LabListener local 'http://localhost:8125/' {
    foreach ($pad in '', "X-Pad: $('p' * 1000)`n", "X-Pad: $('p' * 10000)`n") {
        $biggest = Find-LargestHeader $pad
        $total = (New-RequestWith $pad $biggest).Replace("`n", "`r`n").Length
        'other headers {0,6:n0} bytes: largest X-Big value {1,6:n0}   whole request {2:n0} bytes' -f $pad.Length, $biggest, $total
    }
}
```

```text
other headers      0 bytes: largest X-Big value 16,315   whole request 16,383 bytes
other headers  1,008 bytes: largest X-Big value 15,306   whole request 16,383 bytes
other headers 10,008 bytes: largest X-Big value  6,306   whole request 16,383 bytes
```

The largest value shrinks byte for byte as other headers grow: the binding limit is the **total size of the request line and headers**, 16,383 bytes here, consistent with the documented 16 KB default of `MaxRequestBytes`. (`MaxFieldLength`, the per-header limit, has the same default, so with default settings the total is always reached first.)

This limit has a famous victim. When a Windows user authenticates to IIS with Kerberos, their ticket travels in the `Authorization` header, and the ticket contains every group SID in the user's token (Lab 05). A user in a few hundred groups produces a header large enough to cross 16 KB, and gets `400 Bad Request — Request Too Long` from a server that works for everyone else. Lab 15 computes when that happens.

## 6. Keep-Alive and Pipelining

HTTP/1.1 keeps the connection open after a response unless told otherwise, so a client can send several requests on one TCP connection. Here are two requests sent back to back, in one write, on one connection:

```powershell
$both = Use-LabListener local 'http://localhost:8125/' {
    Send-LabHttp ("GET /one HTTP/1.1`nHost: localhost:8125`n`n" + "GET /two HTTP/1.1`nHost: localhost:8125`nConnection: close`n`n") -Port 8125
}
foreach ($m in [regex]::Matches($both, '(?s)HTTP/1\.1 .*?\r\n0\r\n\r\n')) {
    $block = $m.Value
    $connection = if ($block -match 'Connection: (\w+)') { $Matches[1] } else { '(none: stays open)' }
    $rawUrl = if ($block -match 'raw url: (\S+)') { $Matches[1] } else { '?' }
    '{0} | raw url: {1} | connection header: {2}' -f ($block -split "`r`n")[0], $rawUrl, $connection
}
```

```text
HTTP/1.1 200 OK | raw url: /one | connection header: (none: stays open)
HTTP/1.1 200 OK | raw url: /two | connection header: close
```

Both answered, in order, on one connection. Connection reuse matters for authentication: NTLM authenticates the *connection* rather than each request (Lab 12), which is why proxies and load balancers that do not preserve connections can break Windows authentication.

## 7. How IIS Uses HTTP.sys

An IIS site **binding** has three parts — IP address, port, host name — written `ip:port:host`. When a site starts, the Windows Process Activation Service turns each binding into a URL prefix and registers it in the site's application pool queue. For bindings on all addresses (`*`), which are the usual kind, the translation follows from the table in section 4:

```powershell
function ConvertTo-UrlPrefix([string]$Protocol, [string]$Binding) {
    # IIS binding 'ip:port:host' -> the HTTP.sys URL prefix registered for it (all-addresses bindings)
    $ip, $port, $hostName = $Binding.Split(':', 3)
    if ($ip -ne '*') { return '(IP-specific: a prefix form that also pins the address; see netsh on a real server)' }
    "${Protocol}://$(if ($hostName) { $hostName } else { '*' }):$port/"   # a host name is explicit; no host is the weak wildcard
}

$bindings = @(@('http', '*:80:'), @('http', '*:80:intranet.contoso.test'), @('https', '*:443:intranet.contoso.test'),
              @('http', '*:8080:'), @('http', '10.10.0.20:80:'))
foreach ($b in $bindings) { '{0,-5} {1,-30} -> {2}' -f $b[0], $b[1], (ConvertTo-UrlPrefix $b[0] $b[1]) }
```

```text
http  *:80:                          -> http://*:80/
http  *:80:intranet.contoso.test     -> http://intranet.contoso.test:80/
https *:443:intranet.contoso.test    -> https://intranet.contoso.test:443/
http  *:8080:                        -> http://*:8080/
http  10.10.0.20:80:                 -> (IP-specific: a prefix form that also pins the address; see netsh on a real server)
```

Two practical consequences follow:

- The **Default Web Site** binding `*:80:` becomes the weak wildcard `http://*:80/`. Every request on port 80 that no other site claims lands there — which is why a misspelled host name often shows the default IIS page instead of an error.
- A site bound to a host name, and a non-IIS program that registered `http://+:80/` (strong wildcard), cannot both win: the strong wildcard takes everything. If IIS sites suddenly stop answering after some other software was installed, `netsh http show servicestate` shows who registered what.

On a machine with IIS installed, this block lists the real IIS request queues:

```powershell
if (-not (Get-Service W3SVC -ErrorAction SilentlyContinue)) {
    'IIS is not installed here: skipping. On an IIS server this prints each application pool queue and its URLs.'
} else {
    $state = netsh http show servicestate view=requestq verbose=no | Out-String
    foreach ($block in ($state -split 'Request queue name:') | Select-Object -Skip 1) {
        $name = ($block -split "`r?`n")[0].Trim()
        $urls = [regex]::Matches($block, '(?m)^\s+(HTTPS?://\S+)') | ForEach-Object { $_.Groups[1].Value }
        if ($urls -and $name -notmatch 'unnamed') { "${name}: $($urls -join ', ')" }
    }
}
```

```text
IIS is not installed here: skipping. On an IIS server this prints each application pool queue and its URLs.
```

## 8. Experiment: Try It Yourself

You can experiment with:
- Registering `http://localhost:8125/` in two processes at once from an elevated PowerShell window. Is the one-process-per-port rule an administrator rule too?
- Finding the longest *URL* (rather than path segment) HTTP.sys accepts, by binary search like section 5
- Sending a request with `Transfer-Encoding: chunked` and a body to the listener, built by hand
- Sending `Host: LOCALHOST:8125` (upper case) and `Host: localhost.:8125` (trailing dot). Which match?
- On a machine with IIS: comparing `netsh http show servicestate` with the bindings in IIS Manager

Try modifying the code above and observe how the results change.

## 9. Conclusion

In this lab, you ran web servers on HTTP.sys, read requests and responses byte by byte, listed URL reservations and decoded their SDDL, measured who may register which URLs, watched HTTP.sys route by host and by longest prefix, and measured what it rejects before any application sees a request.

Key takeaways:
- HTTP.sys, in the kernel, owns the sockets (process 4), parses and validates requests, and routes them to registered request queues.
- URL reservations are ACLs on URL namespaces: `GX` means listen. Non-administrators can listen on loopback names, one process per port, or under reservations that allow them.
- Routing is by Host header and longest prefix, case-insensitive, after the URL is canonicalized (`..` and `%2e%2e` resolved, `%2f` decoded).
- Strong wildcard `+` beats explicit hosts, which beat weak wildcard `*`.
- `Server: Microsoft-HTTPAPI/2.0` on an error page means HTTP.sys answered and IIS never saw the request.
- Request line plus headers are limited to 16 KB by default: Kerberos tickets of users in many groups can exceed it.
- IIS bindings `ip:port:host` become HTTP.sys URL prefixes registered by WAS for each application pool.

In the next lab, we will look at IIS itself: sites, applications, virtual directories, application pools, and how a URL becomes a file on disk.
