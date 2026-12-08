# Hands-On Labs for IIS Hosting and Active Directory Permissions

This repository contains a series of hands-on labs on how Windows decides who may do what, for anyone who hosts web applications on IIS or manages access in Active Directory. The labs start from the security model every Windows machine shares — SIDs, tokens, ACLs and the access check — then follow a request through HTTP.sys and IIS, and end with the Active Directory side: groups, permissions on directory objects, and Kerberos.

Every mechanism is built by hand in PowerShell and then checked against Windows itself. The access check, for instance, is implemented from scratch in Lab 06 and compared with Windows' own `AccessCheck` over thousands of random cases.

The whole series is Markdown and PowerShell. It runs on the Windows PowerShell 5.1 that comes with Windows, with nothing to install. The labs can also be read online, with their recorded output, at [iinjyi.github.io/Hands-On-IIS-and-Active-Directory](https://iinjyi.github.io/Hands-On-IIS-and-Active-Directory/).

## Getting Started

Lab 02 walks through the setup in detail. In short, clone the repository and open PowerShell in its folder:

```powershell
git clone https://github.com/IinjyI/Hands-On-IIS-and-Active-Directory.git
cd Hands-On-IIS-and-Active-Directory
```

Each lab is two files. `Lab-NN.md` holds the explanations, every code block, and the output each block printed when the lab was recorded, so you can read it here without running anything. `Lab-NN.ps1` is the same code as one script. Every lab imports the series' module, `WinLab.psm1`, from the repository folder. Run the blocks one at a time (paste them into a console, or select them in VS Code and press `F8`), or a whole lab at once:

```powershell
powershell -ExecutionPolicy Bypass -File .\Lab-06.ps1
```

The labs need Windows 10, Windows 11 or Windows Server, and **no administrator rights**. They never install IIS or change system settings. They read your own token, create and remove folders under `%TEMP%`, and run small HTTP.sys listeners on `localhost:8123`. Active Directory is simulated by an in-memory directory in `WinLab.psm1` that evaluates LDAP filters, including Active Directory's own matching rules, the way a domain controller does, so no domain is needed either. Blocks that need IIS or a domain check first and say so when they skip. Lab 02 also describes an optional two-machine lab (a domain controller and an IIS server) for running the designs for real.

After changing a lab, `.\scripts\Build-Lab.ps1 -Lab 6` runs it end to end in a fresh PowerShell process, records each block's output in `Lab-06.md` (masking what identifies your machine), and regenerates `Lab-06.ps1`.

## Topics Covered

### 1. Foundations
- Introduction: the journey of a request, and the two identities in every request.
- Environment Setup: Windows PowerShell 5.1, the execution policy, and checking what your machine can run.
- PowerShell Refresher: objects, errors and idempotent scripts — the PowerShell the series is written in.

### 2. The Windows Security Model
- Security Principals and SIDs: the identifiers behind every name.
- Access Tokens and Privileges: what a process carries when it asks for access.
- Security Descriptors and the Access Check: how Windows decides, implemented by hand.
- NTFS Inheritance and Effective Access: how permissions flow down a folder tree.

### 3. IIS Hosting
- HTTP and HTTP.sys: the kernel listener in front of IIS.
- IIS Architecture: sites, applications, virtual directories and pools.
- The IIS Configuration System: the configuration hierarchy, locking and 500.19.
- Application Pools and Identities: who the worker process runs as.
- Authentication and Authorization: the IIS pipeline, URL authorization and request filtering.
- HTTPS and Certificates: certificates, chains, SNI and HTTP.sys bindings.

### 4. Active Directory
- Active Directory and LDAP: querying a directory and reading its raw attributes.
- Groups, Nesting and AGDLP: from group memberships to a token.
- Permissions on Directory Objects: object ACEs and delegation.
- Kerberos, SPNs and Delegation: making single sign-on work for web applications.

### 5. Production
- Logs, Troubleshooting and Hardening: finding the line that says why.
- Capstone: a complete IIS site secured with Active Directory, from requirements to audits.

## Labs

### 1. Introduction to IIS Hosting and Active Directory Permissions
- The journey of a request from the browser to a file on disk, the two identities in every request, your own identity, and a first permission check on a real file.

### 2. Environment Setup
- What you need (and why administrator rights are not on the list), getting the labs, the execution policy and the mark of the web, two text-encoding traps, checking which labs run fully on your machine, and an optional real lab with a domain controller and an IIS server.

### 3. PowerShell Refresher for Administrators
- Objects rather than text, exchanging objects as JSON and its traps, filtering left, errors and exit codes, native programs and encoded commands, idempotent scripts, and modules, including the series' own.

### 4. Security Principals and SIDs
- The anatomy of a SID in text and binary, well-known SIDs, the machine SID, why names are ambiguous, and how service and application pool SIDs are computed.

### 5. Access Tokens and Privileges
- Reading your own token through the Win32 API, group attributes, UAC's split token, privileges, integrity levels, and why tokens are snapshots.

### 6. Security Descriptors and the Access Check
- Access masks, SDDL, the access check algorithm implemented by hand and verified against Windows, why ACE order matters, and the owner's implicit rights.

### 7. NTFS Inheritance and Effective Access
- Inheritance flags, how an ACE is copied to a child, breaking inheritance, explicit allow versus inherited deny, the move-file trap, and effective access across a tree.

### 8. HTTP and HTTP.sys
- HTTP byte by byte, URL reservations, routing and canonicalization, what HTTP.sys rejects on its own and its size limits (measured), and how IIS bindings become HTTP.sys registrations.

### 9. IIS Architecture
- HTTP.sys, WAS, W3SVC and worker processes; sites, applications and virtual directories; resolving a URL to a file; static files, default documents and 403.14.

### 10. The IIS Configuration System
- The configuration hierarchy, merging collections with `add`, `remove` and `clear`, `<location>` tags, locking, and decoding the 500.19 family.

### 11. Application Pools and Identities
- Identity types, `ApplicationPoolIdentity` and `IIS_IUSRS`, three permission designs measured on real folders, the anonymous user, and recycling and rapid-fail protection.

### 12. Authentication and Authorization
- The pipeline stages and their status codes, Basic and Windows authentication, IIS's and ASP.NET's URL authorization and where they disagree, request filtering, and the whole pipeline with real ACLs.

### 13. HTTPS and Certificates
- What a TLS handshake checks, building a CA hierarchy and server certificates, Windows' chain engine, a TLS server with SNI, and HTTP.sys certificate bindings.

### 14. Active Directory and LDAP
- Distinguished names, searches and filter syntax, SIDs, GUIDs and FILETIMEs in raw form, the bitwise matching rules implemented by hand, and the queries administrators run every week.

### 15. Groups, Nesting and AGDLP
- Group types and scopes, nested membership and cycles, from memberships to a token, AGDLP on a real folder, and token size: when group membership breaks HTTP authentication.

### 16. Permissions on Directory Objects
- Directory rights, object ACEs, the object-type access check verified against Windows, delegating rights on an OU, AdminSDHolder, and auditing for rights that lead to domain takeover.

### 17. Kerberos, SPNs and Delegation
- The three Kerberos exchanges on a model KDC, SPNs and duplicates, which account must hold the SPN for IIS, the PAC, clock skew, constrained and resource-based delegation, gMSAs and Protected Users.

### 18. Logs, Troubleshooting and Hardening
- Where failures are recorded, parsing W3C logs, status, substatus and win32 codes, telling handshakes from failures, triaging a day of logs, the real HTTP.sys error log, and a hardening audit.

### 19. Capstone: Contoso Reports
- A complete deployment from requirements: AGDLP groups and a gMSA, protected folder ACLs, the IIS configuration, every persona through every gate, audits, seven realistic mistakes and which audit catches each, and a provisioning script generated from the design.

## Conclusion

The labs build in five stages:

1. **Foundations (Labs 1-3).** A working environment, and the PowerShell the rest of the series is written in.
2. **The Windows security model (Labs 4-7).** SIDs, tokens, security descriptors and inheritance — enough to predict any NTFS access decision, and to check the prediction against Windows.
3. **IIS hosting (Labs 8-13).** Routing requests, configuring sites and pools, choosing identities, authenticating, authorizing, and serving HTTPS.
4. **Active Directory (Labs 14-17).** Querying the directory, designing groups, delegating permissions on directory objects, and making Kerberos work for web applications.
5. **Production (Labs 18-19).** Reading logs, diagnosing failures, hardening a server, and securing a whole application end to end.

A few ideas recur throughout, and they are worth naming:

- **Every request has two identities.** The worker process runs as the pool identity; static files are opened as the authenticated user. Most permission bugs come from asking about the wrong one.
- **Names are labels; SIDs are identities.** ACLs, tokens and Kerberos tickets all carry SIDs, and a renamed or recreated account is a different principal.
- **Tokens are snapshots.** Group changes take effect at the next logon — or with Kerberos, the next ticket — not when the change is made.
- **Order decides.** ACE order in a DACL, deny-first URL authorization, the merging of configuration levels: the same rules in a different order give a different answer.
- **Layers protect each other, and hide each other's drift.** Check outcomes against requirements, and audit the design separately.
- **Build it by hand once, then check it against Windows.** Every lab implements the mechanism, compares it with what Windows actually does, and then uses Windows' own tools.

Each lab ends with an experiment section. Those are the point — the code is meant to be broken and rebuilt.

## References

- [1] [IIS documentation](https://learn.microsoft.com/en-us/iis/): Microsoft's documentation for Internet Information Services.
- [2] [Access Control](https://learn.microsoft.com/en-us/windows/win32/secauthz/access-control): the Windows security model — SIDs, tokens, security descriptors and the access check.
- [3] [Security Descriptor Definition Language](https://learn.microsoft.com/en-us/windows/win32/secauthz/security-descriptor-definition-language): the SDDL format used throughout Labs 06-07 and 15-16.
- [4] [HTTP Server API](https://learn.microsoft.com/en-us/windows/win32/http/http-api-start-page): the API behind HTTP.sys, including URL prefixes and the errors HTTP.sys logs.
- [5] [Understanding IIS URL Authorization](https://learn.microsoft.com/en-us/iis/manage/configuring-security/understanding-iis-url-authorization): the rule evaluation that Lab 12 reproduces.
- [6] [Application Pool Identities](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities): virtual accounts and `IIS_IUSRS`.
- [7] [Active Directory Schema](https://learn.microsoft.com/en-us/windows/win32/adschema/active-directory-schema): classes, attributes, property sets and extended rights.
- [8] [Kerberos Constrained Delegation Overview](https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview): constrained and resource-based delegation.
- [9] [Group Managed Service Accounts Overview](https://learn.microsoft.com/en-us/windows-server/security/group-managed-service-accounts/group-managed-service-accounts-overview): service accounts with passwords nobody knows.
- [10] [Search Filter Syntax](https://learn.microsoft.com/en-us/windows/win32/adsi/search-filter-syntax): LDAP filters and Active Directory's matching rules, which the in-memory directory of Labs 14-19 implements.

## Additional Resources

- [Sysinternals Process Monitor](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon): the tool for finding which file and which identity a 401.3 is about.
- [Sysinternals AccessChk](https://learn.microsoft.com/en-us/sysinternals/downloads/accesschk): effective permissions from the command line.
- [Windows Server documentation](https://learn.microsoft.com/en-us/windows-server/): for building the optional lab domain of Lab 02.
- [Wireshark](https://www.wireshark.org/): watching HTTP, TLS and Kerberos on the wire.

## Projects to implement (Optional)

<details>
<summary>Project 1: A Permission Report for a Folder Tree</summary>

- Description: Build a tool that reports who can do what anywhere in a folder tree, and flags what breaks the design rules.
- Steps:
    1. Walk a folder tree and read each folder's security descriptor (Lab 06).
    2. Separate explicit ACEs from inherited ones, and note where inheritance is broken (Lab 07).
    3. Resolve each SID to a name, and expand groups to their members (Labs 04, 15).
    4. Report effective access for a list of people or groups, using the access check (Lab 06).
    5. Flag ACEs for individual users, broad groups such as Everyone, and folders the pool identity cannot read (Lab 19).
    6. Export the report as CSV or HTML.

</details>

<details>
<summary>Project 2: Deploy Contoso Reports for Real</summary>

- Description: Build the optional two-machine lab of Lab 02 and deploy the capstone design on it.
- Steps:
    1. Install a domain controller and a member server with IIS, from the Windows Server evaluation media.
    2. Create the users and groups of the `contoso.test` directory (Lab 14).
    3. Run the provisioning script generated in Lab 19, after reading it.
    4. Sign in as each persona and compare the results with the access matrix.
    5. Use `klist` to confirm Kerberos tickets for the site's SPN, and then break it on purpose (Lab 17).
    6. Run the Lab 19 audits against the real directory and configuration.

</details>

<details>
<summary>Project 3: An IIS Log Watcher</summary>

- Description: Turn the triage of Lab 18 into a tool that watches real logs and raises useful alerts.
- Steps:
    1. Parse W3C site logs and the HTTP.sys error log incrementally, as they grow.
    2. Ignore completed authentication handshakes (Lab 18).
    3. Alert on repeated `401.1` for one account, bursts of `404.7`/`404.8` from one address, and any `500.19`.
    4. Correlate a gap in a site's traffic with `503` entries in HTTPERR and WAS events.
    5. Add a daily summary of status codes by application.
    6. Test every alert against a synthetic log with known incidents.

</details>
