---
title: Getting Started
description: Run the Hands-On IIS Hosting and Active Directory Permissions labs locally in Windows PowerShell 5.1, with nothing to install and without administrator rights.
---

# Getting Started

There is nothing to install. [Lab 02 · Environment Setup](labs/Lab-02.md) covers the details; this page is the short version.

## What you need

- **Windows 10, Windows 11 or Windows Server.** The security model, HTTP.sys and the Win32 APIs the labs call are Windows components.
- **Windows PowerShell 5.1**, built into every supported Windows version. Every lab is written for it.
- **No administrator rights.** The labs never install IIS or change system settings.
- Optionally, **Visual Studio Code** with the PowerShell extension, which runs a selected block with `F8`.

## Getting the labs

```powershell
git clone https://github.com/IinjyI/Hands-On-IIS-and-Active-Directory.git
cd Hands-On-IIS-and-Active-Directory
```

Each lab is two files:

- `Lab-NN.md` holds the explanations, every code block, and the output each block printed when the lab was recorded. It is what this site shows.
- `Lab-NN.ps1` is the same code as one script.

Every lab imports the series' module, `WinLab.psm1`, from the repository folder. Run the blocks one at a time from that folder — paste them into a console, or select them in VS Code and press `F8` — or a whole lab at once:

```powershell
powershell -ExecutionPolicy Bypass -File .\Lab-06.ps1
```

If PowerShell says *running scripts is disabled on this system*, or refuses a script you downloaded as a ZIP, [Lab 02](labs/Lab-02.md) explains the execution policy and the mark of the web, and how to deal with both.

## What runs where

| Part of the series | On an ordinary Windows machine |
|---|---|
| SIDs, tokens, ACLs, the access check (Labs 04-07) | Fully: your own token, and folders the labs create and remove under `%TEMP%` |
| HTTP.sys (Labs 08, 12, 15, 18) | Fully: small listeners on `localhost:8123`, and the real HTTP.sys error log |
| IIS configuration and pools (Labs 09-11) | Worked from a realistic `applicationHost.config`, serving real files from a lab folder; blocks that need a live IIS check for it and skip if there is none |
| Certificates and TLS (Lab 13) | Fully: a CA hierarchy and a TLS server built in the lab with .NET |
| Active Directory (Labs 14-17, 19) | On an in-memory directory, in `WinLab.psm1`, that evaluates LDAP filters as a domain controller does; no domain needed |

Every block that needs something your machine lacks checks first and says why it skipped. Lab 02 also describes an optional lab with a domain controller and an IIS server, for running the designs for real.

Every lab on this site already carries its own output, so you can read a lab end to end without running it first. Running it yourself is where the [experiment sections](about.md) at the end of each lab come in.

!!! note "Outputs show the machine they ran on"
    The labs read real identities — your account's SID, its groups, your machine's SID. The recorded output masks the computer name, user name, machine SID and e-mail addresses of the machine it was recorded on; run the labs and they show yours. Before sharing output of your own, check it for anything you would rather keep private.

## Changing a lab

`Lab-NN.md` is the source of each lab. After changing its code, re-record its output and regenerate `Lab-NN.ps1` with the build script, which runs every block in a fresh PowerShell process and masks what identifies your machine:

```powershell
.\scripts\Build-Lab.ps1 -Lab 6
```
