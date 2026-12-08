# Lab 01: Introduction to IIS Hosting and Active Directory Permissions

Somebody in Finance types `https://intranet/reports/q3.pdf` into a browser. Half a second later they either see the report or an error page. In that half second, at least six separate pieces of Windows made a decision about the request — and when the answer is wrong, the error page almost never says which one.

This series of labs takes those pieces apart one at a time, builds each mechanism by hand in PowerShell, checks it against what Windows actually does, and then puts them back together.

We will cover the following topics:

- What this series is about, who it is for, and what you will be able to do
- The journey of a request, from the browser to a file on disk
- The two identities in every request, and why mixing them up causes most permission bugs
- Every process runs as someone: looking at your own identity
- What this machine can and cannot do, and how the labs adapt to it
- A first permission check, end to end, on a real file
- A map of the series

## 1. What This Series Is About

**IIS** (Internet Information Services) is the web server built into Windows and Windows Server. Organizations run their intranets, internal business applications, APIs and many public websites on it, and those applications often stay in service for years. **Active Directory** is the directory most organizations use to manage the people and computers that work there: user accounts, groups, servers, and the passwords and Kerberos tickets that prove who someone is.

The two meet whenever a company application runs on IIS and staff sign in to it with their Windows accounts — which describes most internal web applications in a Windows organization. At that point, who may see what is no longer decided in one place. It is decided by the file permissions on the server, the account the application runs as, the IIS configuration, the group memberships in the directory, and the protocol that carries the user's identity from their browser to the server.

This series is about that question: **who can do what on a Windows web server, and why.** It is the question behind the tickets every administrator of such a server receives:

- "Alice can open the Q3 report, but Bob, who is in Finance too, gets *401 Unauthorized*."
- "The site worked until the service account's password was changed."
- "The application works on the developer's machine and fails with *Access is denied* on the server."
- "Users get a login prompt, when the site is supposed to sign them in automatically."
- "Who gave Everyone read access to the HR folder, and since when?"

Each of these has a precise answer, but finding it means knowing which layer made the decision and how that layer reasons. The series takes the layers one at a time:

1. **The Windows security model** — the identifiers (SIDs) behind every user and group, the access token every process carries, and the permissions (ACLs) on every file. Everything else is built on this.
2. **IIS** — the kernel listener HTTP.sys, sites and application pools, the configuration system, and the authentication, authorization and HTTPS steps that every request passes through.
3. **Active Directory** — the directory itself, groups and how they nest, permissions on the directory's own objects, and Kerberos, the protocol behind single sign-on.

**By the end of the series, you will be able to:**

- Predict whether a given person can open a given file on a web server, explain why, and check the prediction against Windows.
- Set up an IIS site with the right application pool identity, authentication, authorization and HTTPS.
- Design Active Directory groups that keep permissions manageable as people join, move and leave.
- Make Kerberos single sign-on work for a web application, including the "double hop" from the web server to a database.
- Read IIS and HTTP.sys logs to find which layer refused a request, and why.
- Audit a deployment for the mistakes that cause no visible problem until a second mistake meets them.

**Who it is for.** System administrators who run IIS, developers who deploy to it, and anyone who manages access in Active Directory and wants to understand what happens underneath the management consoles. You should be comfortable using Windows and a command prompt. All the code is Windows PowerShell, the version built into every Windows machine; Lab 03 is a refresher on the parts of it the series leans on, and no previous knowledge of IIS, Active Directory or Windows security is assumed.

**The running example.** From the IIS labs onwards, the examples follow one fictional company, Contoso, with the domain `contoso.test`. Its people — alice and dave in Finance, carol in HR, bob in Sales, erin in IT — appear throughout the series, along with its web server `WEB01` and its intranet. In Lab 19, the capstone, you design and build Contoso's reports site from its requirements, using everything from the previous labs.

## 2. The Journey of a Request

![](Misc/lab01_journey.svg)

Follow the request from left to right:

| Hop | The question it answers | Where it is covered |
|---|---|---|
| **HTTP.sys** | Is this a valid HTTP request, and which site's queue does it belong to? | Lab 08 |
| **w3wp.exe** | Which worker process runs this application, and *as whom*? | Labs 09-11 |
| **Authentication** | Who is the person at the other end? | Lab 12, Lab 17 |
| **Authorization** | Is that person allowed this URL? | Lab 12 |
| **Handler + NTFS** | Can the identity doing the work actually open the file? | Labs 04-07 |
| **Active Directory** | Which groups is the person in, and can the server prove who they are? | Labs 14-17 |

Every one of those hops can say no, and each says it differently: a `400` from HTTP.sys, a `503` when the worker process is down, a `401` from authentication, a `401` or `403` from authorization, a `500` or `401.3` from the file system. Learning to read which hop refused is most of the troubleshooting skill (Lab 18).

## 3. Two Identities in Every Request

There are always two security principals involved, and almost every permission problem in IIS comes from confusing them:

1. **The client identity** — the person (or program) making the request. It is *anonymous* until something authenticates it.
2. **The process identity** — the account the worker process `w3wp.exe` runs as. By default this is a virtual account named after the application pool, such as `IIS AppPool\DefaultAppPool`.

Which one is used when the server touches a file depends on the configuration:

| Situation | Identity that opens the file |
|---|---|
| Anonymous request, IIS default settings | `IUSR` (the anonymous user account) |
| Anonymous request, anonymous identity set to the pool identity | the application pool identity |
| Windows authentication, static file | the authenticated user |
| Windows authentication, ASP.NET Core application code | the application pool identity (unless the code impersonates) |
| Any request, the app writes a log file or reads `web.config` | the application pool identity |

So "I granted the user access and it still fails" usually means the *process* identity is the one being checked, and "it works for me but not for them" usually means the *client* identity is. Lab 11 makes this concrete.

## 4. Every Process Runs as Someone

Windows never acts on behalf of "the computer" in the abstract. Every process carries an **access token** naming a user and a list of groups, and every access check compares that token against the object's permissions. The PowerShell session running this lab is no exception.

Every lab starts by importing `WinLab.psm1`, the series' lab bench: a PowerShell module that collects the functions the labs build by hand, so that later labs can reuse them. Run the labs from the repository folder, so that `.\WinLab.psm1` is found. Native programs such as `whoami` and `icacls` need no help: PowerShell runs them directly.

```powershell
Import-Module .\WinLab.psm1 -Force

"This session runs as : $(whoami)"
"Its process id       : $PID"
''
whoami /user
```

```text
This session runs as : MYPC\me
Its process id       : 54776

USER INFORMATION
----------------

User Name      SID
============== ==============================================
MYPC\me S-1-5-21-1111111111-2222222222-3333333333-1001
```

The last line is the important one. The account name (`COMPUTER\user`) is for humans; the **SID** (security identifier) next to it is what Windows actually compares. Names can be renamed; SIDs never change. Lab 04 takes SIDs apart byte by byte.

Now ask a question that touches *other* processes: who owns them? `Get-Process` can answer that — if it is allowed to.

```powershell
try {
    Get-Process -IncludeUserName -ErrorAction Stop | Select-Object -First 5 | Format-Table -AutoSize
} catch {
    "Refused: $($_.Exception.Message)"
}
```

```text
Refused: The 'IncludeUserName' parameter requires elevated user rights. Try running the command again in a session that has been opened with elevated user rights (that is, Run as Administrator).
```

PowerShell refuses before it even tries. Finding out who owns a process means opening that process's *token*, and opening another account's process token is itself a permission-checked operation that an ordinary, non-elevated session is not allowed to perform. You just met your first access check without touching a file. Lab 05 explains why an administrator account still gets this error until it is *elevated*.

## 5. What This Machine Can Do

The labs are written to run on an ordinary Windows workstation, without administrator rights, without IIS installed and without an Active Directory domain. Where a lab *does* need one of those, the code checks first and says so rather than failing.

Here is what this particular machine has. The outputs throughout the series were produced on it, so this tells you what to expect.

```powershell
$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()

[pscustomobject]@{
    'Windows edition'             = (Get-CimInstance Win32_OperatingSystem).Caption
    'PowerShell version'          = $PSVersionTable.PSVersion.ToString()
    'Running elevated (as admin)' = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    'IIS installed'               = Test-Path "$env:SystemRoot\System32\inetsrv\appcmd.exe"
    'Joined to a domain'          = (Get-CimInstance Win32_ComputerSystem).PartOfDomain
    'AD PowerShell module'        = [bool](Get-Module -ListAvailable ActiveDirectory)
} | Format-List
```

```text
Windows edition             : Microsoft Windows 11 Pro
PowerShell version          : 5.1.26100.10068
Running elevated (as admin) : False
IIS installed               : False
Joined to a domain          : False
AD PowerShell module        : False
```

On a machine like this one, the series still runs almost everything for real:

- **The Windows security model** (Labs 04-07) uses the real Win32 APIs — tokens, SIDs, security descriptors and the real `AccessCheck` function — none of which need administrator rights.
- **HTTP, HTTP.sys and authentication** (Labs 08, 12) run real servers on `localhost`, including a real HTTP.sys listener that performs real Windows authentication.
- **TLS** (Lab 13) builds a real certificate authority and real HTTPS servers.
- **IIS configuration** (Labs 09-11) is real XML in the real format, processed by code we write; the blocks that need a live IIS check for it first.
- **Active Directory** (Labs 14-17) runs LDAP queries — the real filter syntax, including Active Directory's own matching rules — against an in-memory directory, and checks object permissions with the same Windows API a domain controller uses.

Lab 02 shows how to build a full lab with a real domain controller and IIS server in virtual machines, if you want to run the "live" blocks too.

## 6. A First Permission Check, End to End

Before any theory, watch one happen. We create a file, write an explicit *deny read* rule for ourselves with `icacls`, and then try to read the file — the same thing a web application does when it serves a file.

```powershell
$folder = New-LabFolder 'winlab-01'
$report = Join-Path $folder 'q3-report.txt'
Set-Content -Path $report -Value 'Q3 revenue: up 4%'

$me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value

icacls $report /deny "*${me}:(R)"
try {
    Get-Content -Path $report -ErrorAction Stop
} catch {
    "`nReading the file failed: $($_.Exception.Message)"
}
```

```text
processed file: C:\Users\me\AppData\Local\Temp\winlab-01\q3-report.txt
Successfully processed 1 files; Failed processing 0 files

Reading the file failed: Access to the path 'C:\Users\me\AppData\Local\Temp\winlab-01\q3-report.txt' is denied.
```

That "access denied" is the bottom of the stack. In IIS the same failure surfaces as `401.3` (static file, Windows authentication) or as a `500` with "Access is denied" in the application's error log. The cause is identical: a token was compared against a list of rules, and a rule said no.

Notice that we can still undo it — even though we just denied ourselves access to the file:

```powershell
icacls $report /remove:d "*$me"
"`nAfter removing the deny rule: $(Get-Content -Path $report)"
```

```text
processed file: C:\Users\me\AppData\Local\Temp\winlab-01\q3-report.txt
Successfully processed 1 files; Failed processing 0 files

After removing the deny rule: Q3 revenue: up 4%
```

How can you change the permissions on a file you are denied access to? Because you **own** it, and the owner of an object is always allowed to read and change its permissions, whatever the permissions say. That rule — and the exact order in which Windows reads the rules — is the subject of Lab 06.

Every lab removes the folders it creates once it is done with them:

```powershell
Remove-LabFolder $folder
"lab folder removed: $(-not (Test-Path $folder))"
```

```text
lab folder removed: True
```

## 7. How These Labs Are Built

Each lab follows the same pattern:

1. **Build the mechanism by hand** in plain PowerShell — a SID parser, an access check, an inheritance engine, a config merger, an LDAP filter, a Kerberos exchange.
2. **Check it against Windows.** Where Windows has an API for the same decision, the lab calls it and compares the answers, often over thousands of random cases. Several sections exist because the comparison disagreed with the first draft.
3. **Reuse it.** Once a mechanism has been built and verified, later labs import it from `WinLab.psm1` instead of redefining it.

Each lab comes as two files: `Lab-NN.md`, which you are reading, and `Lab-NN.ps1`, the same code as one script you can run from top to bottom. Every lab has been **run end to end** on the machine described above, and the output under each code block is real: `scripts/Build-Lab.ps1` ran the blocks in order and recorded what each one printed, masking only the machine's name, the user's name and the machine's SID. Where a block needed IIS or a domain that this machine does not have, the output says so.

## 8. Series Map

The 19 labs build in five stages:

| Stage | Labs | What you will be able to do |
|---|---|---|
| **1 · Foundations** | 01-03 | Set up the environment, and drive Windows from PowerShell |
| **2 · The Windows security model** | 04-07 | Read SIDs, tokens and ACLs, and predict any NTFS access decision |
| **3 · IIS hosting** | 08-13 | Route requests, configure sites and pools, pick identities, authenticate, authorize, and serve HTTPS |
| **4 · Active Directory** | 14-17 | Query a directory, design groups, delegate permissions on directory objects, and make Kerberos work for web apps |
| **5 · Production** | 18-19 | Read logs, diagnose failures, harden a server, and secure a whole application end to end |

## 9. Experiment: Try It Yourself

You can experiment with:
- Denying yourself `(W)` instead of `(R)` on the test file, then trying to append to it with `Add-Content` — and to read it
- Running `whoami /groups` and finding `BUILTIN\Administrators`. What does its *Attributes* column say?
- Running the same blocks from an elevated (Run as administrator) PowerShell window, and comparing the survey and the `Get-Process -IncludeUserName` result
- Opening the test file's *Properties → Security → Advanced* dialog while the deny rule is in place. Which entry is listed first?

Try modifying the code above and observe how the results change.

## 10. Conclusion

In this lab, you saw what the series is about and who it is for, followed a request from the browser to the disk, met the two identities involved in every request, looked at your own identity, and watched a real access check refuse — and then let the owner fix it.

Key takeaways:
- A single request passes through at least six decision points: HTTP.sys, the worker process, authentication, authorization, the handler, and the file system.
- Every request involves two identities: the **client** and the **worker process**. Most permission bugs come from granting access to the wrong one.
- Windows makes every decision with SIDs, not names.
- Even reading information about another process is a permission-checked operation.
- The owner of an object can always change its permissions, which is why "I denied myself" is recoverable.

In the next lab, we will set up the environment the rest of the series runs in, and see how to build a full lab with a domain controller and an IIS server if you want one.
