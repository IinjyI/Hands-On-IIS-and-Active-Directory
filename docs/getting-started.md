---
title: Getting Started
description: Set up the envIIS conda environment to run the Hands-On IIS Hosting and Active Directory Permissions labs locally, without administrator rights.
---

# Getting Started

[Lab 02 · Environment Setup](labs/Lab-02.ipynb) walks through installing Miniconda from scratch. If you already have it, this is the whole setup.

## What you need

- **Windows 10, Windows 11 or Windows Server.** The security model, HTTP.sys and the Win32 APIs the labs call are Windows components.
- **Windows PowerShell 5.1**, built into every supported Windows version. The labs call it from Python.
- **No administrator rights.** The labs never install IIS or change system settings.

## Create the environment

```bash
conda create -n envIIS python=3.12 -y
```

```bash
conda activate envIIS && pip install jupyter ipykernel matplotlib ldap3 cryptography
```

## Running the labs

Clone the repository and start Jupyter from its folder, so that the notebooks can import the series' helper module, `winlab.py`:

```bash
git clone https://github.com/IinjyI/Hands-On-IIS-and-Active-Directory.git
cd Hands-On-IIS-and-Active-Directory
conda activate envIIS
jupyter lab
```

## What runs where

| Part of the series | On an ordinary Windows machine |
|---|---|
| SIDs, tokens, ACLs, the access check (Labs 04-07) | Fully: your own token, and folders the labs create and remove under `%TEMP%` |
| HTTP.sys (Labs 08, 12, 15, 18) | Fully: small listeners on `localhost:8123`, and the real HTTP.sys error log |
| IIS configuration and pools (Labs 09-11) | Worked from a realistic `applicationHost.config`, serving real files from a lab folder; cells that need a live IIS check for it and skip if there is none |
| Certificates and TLS (Lab 13) | Fully: a CA hierarchy and a TLS server built in the lab |
| Active Directory (Labs 14-17, 19) | On an in-memory LDAP directory with a real domain controller's schema; no domain needed |

Every cell that needs something your machine lacks checks first and says why it skipped. Lab 02 also describes an optional lab with a domain controller and an IIS server, for running the designs for real.

Every notebook on this site already carries its own output, so you can read a lab end to end without running it first. Running it yourself is where the [experiment sections](about.md) at the end of each lab come in.

!!! note "Outputs show the machine they ran on"
    The labs read real identities — your account's SID, its groups, your machine's SID. The published notebooks show those of the machine they were executed on; run them and they show yours. Before sharing your own executed copies, check them for anything you would rather keep private.
