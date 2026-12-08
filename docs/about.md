---
title: About & References
description: How the Hands-On IIS Hosting and Active Directory Permissions labs are structured, the ideas that recur across them, and further reading.
---

# About & References

## How the labs build

The 19 labs build in five stages:

1. **Foundations (Labs 1-3).** A working environment, and the PowerShell the rest of the series is written in.
2. **The Windows security model (Labs 4-7).** SIDs, tokens, security descriptors and inheritance — enough to predict any NTFS access decision, and to check the prediction against Windows.
3. **IIS hosting (Labs 8-13).** Routing requests, configuring sites and pools, choosing identities, authenticating, authorizing, and serving HTTPS.
4. **Active Directory (Labs 14-17).** Querying the directory, designing groups, delegating permissions on directory objects, and making Kerberos work for web applications.
5. **Production (Labs 18-19).** Reading logs, diagnosing failures, hardening a server, and securing a whole application end to end.

## Ideas that recur throughout

A few ideas show up again and again, and they are worth naming:

- **Every request has two identities.** The worker process runs as the pool identity; static files are opened as the authenticated user. Most permission bugs come from asking about the wrong one ([Lab 01](labs/Lab-01.md), [Lab 11](labs/Lab-11.md)).
- **Names are labels; SIDs are identities.** ACLs, tokens and Kerberos tickets all carry SIDs, and a renamed or recreated account is a different principal ([Lab 04](labs/Lab-04.md)).
- **Tokens are snapshots.** Group changes take effect at the next logon — or with Kerberos, the next ticket — not when the change is made ([Lab 05](labs/Lab-05.md), [Lab 17](labs/Lab-17.md)).
- **Order decides.** ACE order in a DACL, deny-first URL authorization, the merging of configuration levels: the same rules in a different order give a different answer ([Lab 06](labs/Lab-06.md), [Lab 10](labs/Lab-10.md), [Lab 12](labs/Lab-12.md)).
- **Layers protect each other, and hide each other's drift.** Check outcomes against requirements, and audit the design separately ([Lab 19](labs/Lab-19.md)).
- **Build it by hand once, then check it against Windows.** Every lab implements the mechanism, compares it with what Windows actually does, and then uses Windows' own tools.

Each lab ends with an experiment section. Those are the point — the code is meant to be broken and rebuilt.

## References

1. [IIS documentation](https://learn.microsoft.com/en-us/iis/) — Microsoft's documentation for Internet Information Services.
2. [Access Control](https://learn.microsoft.com/en-us/windows/win32/secauthz/access-control) — the Windows security model: SIDs, tokens, security descriptors and the access check.
3. [Security Descriptor Definition Language](https://learn.microsoft.com/en-us/windows/win32/secauthz/security-descriptor-definition-language) — the SDDL format used throughout Labs 06-07 and 15-16.
4. [HTTP Server API](https://learn.microsoft.com/en-us/windows/win32/http/http-api-start-page) — the API behind HTTP.sys, including URL prefixes and the errors HTTP.sys logs.
5. [Understanding IIS URL Authorization](https://learn.microsoft.com/en-us/iis/manage/configuring-security/understanding-iis-url-authorization) — the rule evaluation that Lab 12 reproduces.
6. [Application Pool Identities](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities) — virtual accounts and `IIS_IUSRS`.
7. [Active Directory Schema](https://learn.microsoft.com/en-us/windows/win32/adschema/active-directory-schema) — classes, attributes, property sets and extended rights.
8. [Kerberos Constrained Delegation Overview](https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview) — constrained and resource-based delegation.
9. [Group Managed Service Accounts Overview](https://learn.microsoft.com/en-us/windows-server/security/group-managed-service-accounts/group-managed-service-accounts-overview) — service accounts with passwords nobody knows.
10. [Search Filter Syntax](https://learn.microsoft.com/en-us/windows/win32/adsi/search-filter-syntax) — LDAP filters and Active Directory's matching rules, which the in-memory directory of Labs 14-19 implements.

## Additional resources

- [Sysinternals Process Monitor](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon) — the tool for finding which file and which identity a 401.3 is about.
- [Sysinternals AccessChk](https://learn.microsoft.com/en-us/sysinternals/downloads/accesschk) — effective permissions from the command line.
- [Windows Server documentation](https://learn.microsoft.com/en-us/windows-server/) — for building the optional lab domain of Lab 02.
- [Wireshark](https://www.wireshark.org/) — watching HTTP, TLS and Kerberos on the wire.

## License

This project is [MIT licensed](https://github.com/IinjyI/Hands-On-IIS-and-Active-Directory/blob/master/LICENSE).
