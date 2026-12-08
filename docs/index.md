---
title: Hands-On IIS Hosting and Active Directory Permissions
description: A free, hands-on series of 19 PowerShell labs on how Windows decides who may do what — SIDs, tokens, ACLs and the access check, HTTP.sys and IIS, authentication, HTTPS, Active Directory groups, directory permissions, Kerberos and delegation — with every lab run and its output recorded, diagrams, and charts.
---

# Hands-On IIS Hosting and Active Directory Permissions

A free, hands-on series of **19 PowerShell labs** on how Windows decides who may do what. It starts with the security model every Windows machine shares, follows a request through HTTP.sys and IIS, and ends with the Active Directory side: groups, permissions on directory objects, and Kerberos. Every mechanism is implemented by hand in PowerShell before Windows' own tools take over.

Every lab in this series has been **run end to end** on Windows PowerShell 5.1, without administrator rights: the output under each code block is real output from a real run. The models are checked against Windows itself. [Lab 06](labs/Lab-06.md) compares its hand-written access check with Windows' `AccessCheck` over thousands of random cases, and [Lab 08](labs/Lab-08.md) measures HTTP.sys's header limit to the byte rather than quoting it.

[Get started](getting-started.md){ .md-button .md-button--primary }
[View on GitHub](https://github.com/IinjyI/Hands-On-IIS-and-Active-Directory){ .md-button }

## What's covered

The 19 labs build in five stages.

### 1 · Foundations
A working environment, and the PowerShell the rest of the series is written in.

- [01 · Introduction to IIS Hosting and Active Directory Permissions](labs/Lab-01.md) — the journey of a request, and the two identities in every request.
- [02 · Environment Setup](labs/Lab-02.md)
- [03 · PowerShell Refresher for Administrators](labs/Lab-03.md)

### 2 · The Windows security model
SIDs, tokens, security descriptors and inheritance — enough to predict any NTFS access decision, and to check the prediction against Windows.

- [04 · Security Principals and SIDs](labs/Lab-04.md)
- [05 · Access Tokens and Privileges](labs/Lab-05.md)
- [06 · Security Descriptors and the Access Check](labs/Lab-06.md)
- [07 · NTFS Inheritance and Effective Access](labs/Lab-07.md)

### 3 · IIS hosting
Routing requests, configuring sites and pools, choosing identities, authenticating, authorizing, and serving HTTPS.

- [08 · HTTP and HTTP.sys](labs/Lab-08.md)
- [09 · IIS Architecture](labs/Lab-09.md)
- [10 · The IIS Configuration System](labs/Lab-10.md)
- [11 · Application Pools and Identities](labs/Lab-11.md)
- [12 · Authentication and Authorization](labs/Lab-12.md)
- [13 · HTTPS and Certificates](labs/Lab-13.md)

### 4 · Active Directory
Querying the directory, designing groups, delegating permissions on directory objects, and making Kerberos work for web applications.

- [14 · Active Directory and LDAP](labs/Lab-14.md)
- [15 · Groups, Nesting and AGDLP](labs/Lab-15.md)
- [16 · Permissions on Directory Objects](labs/Lab-16.md)
- [17 · Kerberos, SPNs and Delegation](labs/Lab-17.md)

### 5 · Production
Reading logs, diagnosing failures, hardening a server, and securing a whole application end to end.

- [18 · Logs, Troubleshooting and Hardening](labs/Lab-18.md)
- [19 · Capstone: Contoso Reports](labs/Lab-19.md) — from requirements to a deployment, its audits, and seven realistic mistakes.

See [About & References](about.md) for the ideas that recur across all 19 labs, and further reading.

## Why this series

- **Build it by hand, then check it against Windows.** SID parsing, the access check, ACL inheritance, URL authorization, LDAP's bitwise filters, a model KDC — each is implemented from scratch in PowerShell and compared with what Windows actually does.
- **Nothing to install.** The labs run on the Windows PowerShell 5.1 that comes with Windows, and the .NET Framework under it, with no modules to download.
- **Real where it can be, simulated where it must be.** The labs run on an ordinary Windows machine with no administrator rights: real tokens, real ACLs on real folders, real HTTP.sys listeners, real certificates and TLS, and real logs. Active Directory runs as an in-memory directory that evaluates LDAP filters the way a domain controller does.
- **Diagrams, charts and animations, not walls of text.** Hand-authored SVG diagrams, animations, and charts drawn by the labs themselves sit alongside the code, in `Misc/`.
- **Free and open source**, under the [MIT license](https://github.com/IinjyI/Hands-On-IIS-and-Active-Directory/blob/master/LICENSE).
