---
title: Hands-On IIS Hosting and Active Directory Permissions
description: A free, hands-on series of 19 runnable notebooks on how Windows decides who may do what — SIDs, tokens, ACLs and the access check, HTTP.sys and IIS, authentication, HTTPS, Active Directory groups, directory permissions, Kerberos and delegation — with every notebook executed, diagrams, and animations.
---

# Hands-On IIS Hosting and Active Directory Permissions

A free, hands-on series of **19 Jupyter notebooks** on how Windows decides who may do what. It starts with the security model every Windows machine shares, follows a request through HTTP.sys and IIS, and ends with the Active Directory side: groups, permissions on directory objects, and Kerberos. Every mechanism is implemented by hand before Windows' own tools take over.

Every notebook in this series has been **executed end to end** on Windows, without administrator rights: what you see on this site is real output from real runs. The models are checked against Windows itself. [Lab 06](labs/Lab-06.ipynb) compares its hand-written access check with Windows' `AccessCheck` over thousands of random cases, and [Lab 08](labs/Lab-08.ipynb) measures HTTP.sys's header limit to the byte rather than quoting it.

[Get started :material-arrow-right:](getting-started.md){ .md-button .md-button--primary }
[View on GitHub :fontawesome-brands-github:](https://github.com/IinjyI/Hands-On-IIS-and-Active-Directory){ .md-button }

## What's covered

The 19 labs build in five stages.

### 1 · Foundations
A working environment, and driving Windows from Python and PowerShell.

- [01 · Introduction to IIS Hosting and Active Directory Permissions](labs/Lab-01.ipynb) — the journey of a request, and the two identities in every request.
- [02 · Environment Setup](labs/Lab-02.ipynb)
- [03 · PowerShell Refresher for Administrators](labs/Lab-03.ipynb)

### 2 · The Windows security model
SIDs, tokens, security descriptors and inheritance — enough to predict any NTFS access decision, and to check the prediction against Windows.

- [04 · Security Principals and SIDs](labs/Lab-04.ipynb)
- [05 · Access Tokens and Privileges](labs/Lab-05.ipynb)
- [06 · Security Descriptors and the Access Check](labs/Lab-06.ipynb)
- [07 · NTFS Inheritance and Effective Access](labs/Lab-07.ipynb)

### 3 · IIS hosting
Routing requests, configuring sites and pools, choosing identities, authenticating, authorizing, and serving HTTPS.

- [08 · HTTP and HTTP.sys](labs/Lab-08.ipynb)
- [09 · IIS Architecture](labs/Lab-09.ipynb)
- [10 · The IIS Configuration System](labs/Lab-10.ipynb)
- [11 · Application Pools and Identities](labs/Lab-11.ipynb)
- [12 · Authentication and Authorization](labs/Lab-12.ipynb)
- [13 · HTTPS and Certificates](labs/Lab-13.ipynb)

### 4 · Active Directory
Querying the directory, designing groups, delegating permissions on directory objects, and making Kerberos work for web applications.

- [14 · Active Directory and LDAP](labs/Lab-14.ipynb)
- [15 · Groups, Nesting and AGDLP](labs/Lab-15.ipynb)
- [16 · Permissions on Directory Objects](labs/Lab-16.ipynb)
- [17 · Kerberos, SPNs and Delegation](labs/Lab-17.ipynb)

### 5 · Production
Reading logs, diagnosing failures, hardening a server, and securing a whole application end to end.

- [18 · Logs, Troubleshooting and Hardening](labs/Lab-18.ipynb)
- [19 · Capstone: Contoso Reports](labs/Lab-19.ipynb) — from requirements to a deployment, its audits, and seven realistic mistakes.

See [About & References](about.md) for the ideas that recur across all 19 labs, and further reading.

## Why this series

- **Build it by hand, then check it against Windows.** SID parsing, the access check, ACL inheritance, URL authorization, LDAP's bitwise filters, a model KDC — each is implemented from scratch and compared with what Windows actually does.
- **Real where it can be, simulated where it must be.** The labs run on an ordinary Windows machine with no administrator rights: real tokens, real ACLs on real folders, real HTTP.sys listeners and real logs. Active Directory runs as an in-memory LDAP directory with a real domain controller's schema.
- **Diagrams and animations, not walls of text.** Hand-authored SVG diagrams and generated GIFs sit alongside the code, in `Misc/`.
- **Free and open source**, under the [MIT license](https://github.com/IinjyI/Hands-On-IIS-and-Active-Directory/blob/main/LICENSE).
