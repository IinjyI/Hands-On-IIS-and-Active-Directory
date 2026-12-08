# Lab 02: Environment Setup

The labs need two things: Windows, and the Windows PowerShell that comes with it. That is enough for every lab to run, because the series is designed around what an ordinary, non-administrator Windows account can do. There is nothing to install.

If you want to go further and run the blocks that need a *live* IIS server or a *real* Active Directory domain, the second half of this lab shows how to build that too, in virtual machines on your own computer.

We will cover the following topics:

- What you need, and why administrator rights are not on the list
- Getting the labs, and the execution policy that decides whether PowerShell will run them
- The mark of the web: why a downloaded script is treated differently
- Two text-encoding traps, and how the labs avoid them
- Checking which labs will run fully on your machine
- Optional: building a real lab with a domain controller and an IIS server

## 1. What You Need

| Requirement | Why |
|---|---|
| **Windows 10, Windows 11, or Windows Server** | The security model, HTTP.sys and the Win32 APIs the labs call are Windows components. |
| **Windows PowerShell 5.1** | Built into every supported Windows version. Every lab is written for it. |
| **An editor (optional)** | Visual Studio Code with the PowerShell extension runs a selected block with `F8`, which suits the labs well. The PowerShell console works too. |
| **Git (optional)** | To clone the repository. Downloading it as a ZIP works as well; section 3 explains the one extra step that needs. |

**Administrator rights are deliberately not required.** Everything a lab needs — reading tokens, calling `AccessCheck`, changing permissions on files you own, listening on `localhost` through HTTP.sys, Windows authentication over loopback — is available to an ordinary user. That is a design choice, and it is also a lesson: most of what an administrator *thinks* needs admin rights, does not.

The labs are written for Windows PowerShell 5.1 (`powershell.exe`), not PowerShell 7 (`pwsh.exe`): 5.1 is on every Windows machine, including servers where installing anything is a change request. Most blocks run unchanged in PowerShell 7 as well.

## 2. Getting the Labs

Clone the repository, and open PowerShell in its folder:

```ps1
git clone https://github.com/IinjyI/Hands-On-IIS-and-Active-Directory.git
cd Hands-On-IIS-and-Active-Directory
```

Each lab is two files. `Lab-NN.md` holds the explanations, every code block, and the output each block printed when the lab was recorded. `Lab-NN.ps1` is the same code as one script. You can run the blocks one by one (paste them into a console, or select them in VS Code and press `F8`), or the whole lab at once:

```ps1
powershell -ExecutionPolicy Bypass -File .\Lab-06.ps1
```

Every lab begins by importing the series' module, `WinLab.psm1`, which holds the functions the labs build by hand. Here it is, along with the versions this series was recorded with:

```powershell
Import-Module .\WinLab.psm1 -Force

$module = Get-Module WinLab
$netRelease = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full').Release

[pscustomobject]@{
    'WinLab.psm1'                = "{0} functions, {1} variables" -f $module.ExportedFunctions.Count, $module.ExportedVariables.Count
    'PowerShell'                 = $PSVersionTable.PSVersion.ToString()
    'PowerShell edition'         = $PSVersionTable.PSEdition
    '.NET Framework release key' = "$netRelease (528040 or higher is 4.8)"
    'Process architecture'       = if ([Environment]::Is64BitProcess) { '64-bit' } else { '32-bit' }
} | Format-List
```

```text
WinLab.psm1                : 76 functions, 38 variables
PowerShell                 : 5.1.26100.10068
PowerShell edition         : Desktop
.NET Framework release key : 533509 (528040 or higher is 4.8)
Process architecture       : 64-bit
```

## 3. Execution Policy

The first time you import the module or run a `.ps1` file, PowerShell may refuse with *"running scripts is disabled on this system"*. That is the **execution policy**: a setting that decides which script files PowerShell will run. It is not a security boundary — anyone can paste the same code into a console — but a safety catch against running a script by accident.

The policy can be set at five scopes, and the most specific one that is defined wins:

```powershell
Get-ExecutionPolicy -List | Format-Table -AutoSize
"Effective policy in this session: $(Get-ExecutionPolicy)"
```

```text
        Scope ExecutionPolicy
        ----- ---------------
MachinePolicy       Undefined
   UserPolicy       Undefined
      Process          Bypass
  CurrentUser       Undefined
 LocalMachine    RemoteSigned

Effective policy in this session: Bypass
```

`Process` is this PowerShell session only; `CurrentUser` and `LocalMachine` are stored in the registry; the two `*Policy` scopes come from Group Policy and override everything else. On Windows client editions the built-in default is `Restricted` (no scripts at all); on Windows Server it is `RemoteSigned`. Two common ways to run the labs:

```ps1
# This session only: nothing is stored
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass

# Your account, from now on: local scripts run, downloaded ones must be signed or unblocked
Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
```

Neither needs administrator rights. `RemoteSigned` is the sensible permanent choice, and it raises the obvious question: how does PowerShell know which scripts are *remote*?

## 4. The Mark of the Web

When a browser, or Windows' ZIP extractor, saves a file that came from the internet, it attaches a small hidden **alternate data stream** to it, called `Zone.Identifier`. The stream records the security zone the file came from: zone 3 is the internet. `RemoteSigned` refuses unsigned scripts carrying that mark.

To see it happen without downloading anything, we write a tiny script and then attach the same stream a browser would:

```powershell
$folder = New-LabFolder 'winlab-02'
$script = Join-Path $folder 'hello.ps1'
Set-Content -Path $script -Value "'hello from a script'"

# What a browser writes next to a downloaded file
Set-Content -Path $script -Stream Zone.Identifier -Value "[ZoneTransfer]`r`nZoneId=3"

Get-Item -Path $script -Stream * | Select-Object Stream, Length | Format-Table -AutoSize
Get-Content -Path $script -Stream Zone.Identifier
```

```text
Stream          Length
------          ------
:$DATA              23
Zone.Identifier     26

[ZoneTransfer]
ZoneId=3
```

Every NTFS file has the unnamed `:$DATA` stream that holds its contents; this one now has a second one. Now run it in a fresh PowerShell process under `RemoteSigned`:

```powershell
$run = {
    $lines = @(powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File $script 2>&1 | ForEach-Object { "$_" })
    # an error spans several lines, then lists its details on lines starting with "+": keep the message
    ((($lines | Where-Object { $_ -notmatch '^\s*\+' }) -join ' ') -replace '\s+', ' ').Trim()
}

"With the mark of the web:"
& $run

Unblock-File -Path $script
"`nAfter Unblock-File:"
& $run
"`nstreams now: $((Get-Item -Path $script -Stream * | ForEach-Object { $_.Stream }) -join ', ')"
```

```text
With the mark of the web:
File C:\Users\me\AppData\Local\Temp\winlab-02\hello.ps1 cannot be loaded. The file C:\Users\me\AppData\Local\Temp\winlab-02\hello.ps1 is not digitally signed. You cannot run this script on the current system. For more information about running scripts and setting execution policy, see about_Execution_Policies at https:/go.microsoft.com/fwlink/?LinkID=135170.

After Unblock-File:
hello from a script

streams now: :$DATA
```

`Unblock-File` simply deletes the `Zone.Identifier` stream. If you download the repository as a ZIP rather than cloning it, Windows marks every extracted file, so unblock them once:

```ps1
Get-ChildItem -Recurse | Unblock-File
```

Files created by `git clone` are never marked: git writes them itself, not a browser.

```powershell
Remove-LabFolder $folder
```

## 5. Two Text-Encoding Traps

Most of the series reads text that Windows produces: account names, folder names, descriptions from the directory. Plain ASCII survives anything; a user's display name with an accent, a folder called `Données` or an em dash in a description field does not always. There are two places where Windows PowerShell 5.1 quietly damages such text.

**Trap 1: script files without a byte-order mark.** Windows PowerShell 5.1 reads a `.ps1` file as UTF-8 only if the file starts with a UTF-8 byte-order mark (BOM). Without one, it reads the file in the system's legacy *ANSI* code page. Editors today save UTF-8 *without* a BOM by default. Here is the same one-line script saved both ways, and run:

```powershell
$folder = New-LabFolder 'winlab-02'
$text = 'Café — 3 Ω ✓'
$noBom = Join-Path $folder 'no-bom.ps1'
$withBom = Join-Path $folder 'with-bom.ps1'
[IO.File]::WriteAllText($noBom, "'$text'", (New-Object Text.UTF8Encoding $false))
[IO.File]::WriteAllText($withBom, "'$text'", (New-Object Text.UTF8Encoding $true))

"written            : $text"
"UTF-8 without BOM  : $(& $noBom)"
"UTF-8 with BOM     : $(& $withBom)"
```

```text
written            : Café — 3 Ω ✓
UTF-8 without BOM  : CafÃ© â€” 3 Î© âœ“
UTF-8 with BOM     : Café — 3 Ω ✓
```

Each non-ASCII character was stored as two or three UTF-8 bytes, and each byte was read back as a separate ANSI character. That is why every `Lab-NN.ps1` and the build script save their files with a BOM.

**Trap 2: output from native programs.** When PowerShell captures what a program like `cmd`, `icacls` or `whoami` prints, it decodes the bytes with `[Console]::OutputEncoding`, which defaults to the console's **OEM code page**: a legacy 256-character set from the MS-DOS era. Programs writing to a pipe use the same code page, so characters outside it must be converted before they leave the program:

```powershell
$oem = [int](Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Nls\CodePage').OEMCP
$encoding = [Text.Encoding]::GetEncoding($oem)
$bytes = $encoding.GetBytes($text)

'{0,-22}: {1}' -f 'OEM code page', $oem
'{0,-22}: {1}' -f 'what was written', $text
'{0,-22}: {1}' -f "bytes in code page $oem", (($bytes | ForEach-Object { '{0:x2}' -f $_ }) -join ' ')
'{0,-22}: {1}' -f 'decoded again', $encoding.GetString($bytes)
```

```text
OEM code page         : 437
what was written      : Café — 3 Ω ✓
bytes in code page 437: 43 61 66 82 20 2d 20 33 20 ea 20 fb
decoded again         : Café - 3 Ω √
```

Look closely at the last line. There is no error and no `?`: the em dash came back as a hyphen and the check mark as a square-root sign. (The `é` and the `Ω` survived only because code page 437 happens to have them; other OEM code pages do not.) Windows applies a **best-fit mapping**, quietly substituting look-alike characters for ones the code page does not have — *before the bytes leave the program*, so no choice of decoding afterwards can recover them. A script that reads user display names, folder names or directory descriptions this way corrupts data silently, and only on some machines.

The labs stay out of this trap by asking .NET and the Win32 APIs directly, which hand over UTF-16 strings, and by reading native programs only for plain account names and paths. When you do need a native program's non-ASCII output, set `[Console]::OutputEncoding = [Text.Encoding]::UTF8` first and use a program that honours it.

```powershell
Remove-LabFolder $folder
```

## 6. Which Labs Will Run Fully Here

Each lab runs on any Windows machine, but a few blocks do more when IIS is installed, when the shell is elevated, or when the machine belongs to a domain. This block reads your machine and prints what to expect.

```powershell
$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
$have = @{
    admin  = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    iis    = Test-Path "$env:SystemRoot\System32\inetsrv\appcmd.exe"
    domain = (Get-CimInstance Win32_ComputerSystem).PartOfDomain
}

$labs = @(   # extras unlock the optional "live" blocks
    @{ Labs = '01-07'; Topic = 'Foundations and the Windows security model'; Extras = @() }
    @{ Labs = '08';    Topic = 'HTTP and HTTP.sys';                          Extras = @() }
    @{ Labs = '09-11'; Topic = 'IIS sites, configuration and app pools';     Extras = @('iis', 'admin') }
    @{ Labs = '12';    Topic = 'Authentication and authorization';           Extras = @() }
    @{ Labs = '13';    Topic = 'HTTPS and certificates';                     Extras = @() }
    @{ Labs = '14-16'; Topic = 'Active Directory, groups, object permissions'; Extras = @('domain') }
    @{ Labs = '17';    Topic = 'Kerberos and delegation';                    Extras = @('domain') }
    @{ Labs = '18-19'; Topic = 'Troubleshooting, hardening, capstone';       Extras = @('iis') }
)
foreach ($lab in $labs) {
    $missing = @($lab.Extras | Where-Object { -not $have[$_] })
    $status = if ($missing.Count) { 'runs; live blocks skipped (need ' + ($lab.Extras -join ' + ') + ')' } else { 'runs fully' }
    [pscustomobject]@{ Labs = $lab.Labs; Topic = $lab.Topic; 'On this machine' = $status }
}
```

```text
Labs  Topic                                        On this machine
----  -----                                        ---------------
01-07 Foundations and the Windows security model   runs fully
08    HTTP and HTTP.sys                            runs fully
09-11 IIS sites, configuration and app pools       runs; live blocks skipped (need iis + admin)
12    Authentication and authorization             runs fully
13    HTTPS and certificates                       runs fully
14-16 Active Directory, groups, object permissions runs; live blocks skipped (need domain)
17    Kerberos and delegation                      runs; live blocks skipped (need domain)
18-19 Troubleshooting, hardening, capstone         runs; live blocks skipped (need iis)
```

## 7. Optional: Building a Real Lab

Everything in this series runs without the setup below. Build it when you want to see the "live" blocks run against a real IIS server and a real domain, or to try the experiments at the end of each lab on real infrastructure.

The target is three machines on a private network:

| Machine | Role | Software |
|---|---|---|
| `DC01` | Domain controller for `lab.contoso.test`, and its DNS server | Windows Server 2025 (evaluation), AD DS role |
| `WEB01` | Web server, joined to the domain | Windows Server 2025 (evaluation), Web Server (IIS) role |
| your PC (or `CLIENT01`) | Browser and admin tools | Windows 11 Pro, RSAT |

Windows Server evaluation editions are free for 180 days from the Microsoft Evaluation Center. The `.test` top-level domain is reserved for exactly this kind of use, so it will never collide with a real name on the internet (avoid `.local`, which collides with multicast DNS).

### 7.1. Create the virtual machines (Hyper-V, elevated PowerShell)

```ps1
Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V -All   # then reboot
New-VMSwitch -Name LabNet -SwitchType Internal

foreach ($name in 'DC01', 'WEB01') {
    New-VM -Name $name -Generation 2 -MemoryStartupBytes 2GB -SwitchName LabNet `
           -NewVHDPath "C:\Hyper-V\$name.vhdx" -NewVHDSizeBytes 60GB
    Add-VMDvdDrive -VMName $name -Path 'C:\ISO\WindowsServer2025-eval.iso'
    Set-VMFirmware -VMName $name -FirstBootDevice (Get-VMDvdDrive -VMName $name)
    Start-VM $name
}
```

Install Windows Server on both (choose *Desktop Experience* if you want IIS Manager's GUI).

### 7.2. Promote the domain controller (on DC01)

```ps1
Rename-Computer -NewName DC01 -Restart
New-NetIPAddress -InterfaceAlias Ethernet -IPAddress 10.10.0.10 -PrefixLength 24
Install-WindowsFeature AD-Domain-Services -IncludeManagementTools
Install-ADDSForest -DomainName lab.contoso.test -DomainNetbiosName LAB -InstallDns `
                   -SafeModeAdministratorPassword (Read-Host -AsSecureString 'DSRM password')
```

### 7.3. Build the web server (on WEB01)

```ps1
Rename-Computer -NewName WEB01 -Restart
New-NetIPAddress -InterfaceAlias Ethernet -IPAddress 10.10.0.20 -PrefixLength 24
Set-DnsClientServerAddress -InterfaceAlias Ethernet -ServerAddresses 10.10.0.10
Add-Computer -DomainName lab.contoso.test -Restart
Install-WindowsFeature Web-Server, Web-Windows-Auth, Web-Basic-Auth, Web-Url-Auth, `
                       Web-Http-Tracing, Web-Mgmt-Console, Web-Scripting-Tools
```

### 7.4. Tools on your own PC

```ps1
# Active Directory PowerShell module and consoles (elevated)
Add-WindowsCapability -Online -Name Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0
```

### 7.5. Just IIS, no domain

If you only want the IIS blocks of Labs 09-11 to run live, you do not need virtual machines at all: Windows 10 and 11 Pro include IIS as an optional feature. From an elevated PowerShell:

```ps1
Enable-WindowsOptionalFeature -Online -All -FeatureName IIS-WebServerRole, IIS-WebServer, `
    IIS-WindowsAuthentication, IIS-BasicAuthentication, IIS-URLAuthorization, `
    IIS-HttpTracing, IIS-ManagementConsole, IIS-ManagementScriptingTools
```

Then run the labs from an elevated PowerShell window for the blocks that change IIS configuration.

## 8. Experiment: Try It Yourself

You can experiment with:
- Changing `$text` in section 5 to include text your OEM code page does not cover (Arabic, Chinese, emoji): does best-fit find a look-alike, or does it fall back to `?`
- Running `chcp` in a console to see your console's code page number, and `[Console]::OutputEncoding` to see what PowerShell will decode with
- Setting `ZoneId=2` (trusted sites) instead of 3 in section 4. Does `RemoteSigned` still refuse the script?
- Building only `DC01` from section 7, and running Lab 14's LDAP filters against it with `[adsisearcher]` instead of the in-memory directory
- Re-running the readiness block from an elevated PowerShell window and seeing which status changes

Try modifying the code above and observe how the results change.

## 9. Conclusion

In this lab, you got the labs and the module they share, saw how the execution policy and the mark of the web decide whether a script runs, met two ways Windows PowerShell quietly damages non-ASCII text, checked which labs run fully on your machine, and saw how to build a complete lab with a domain controller and an IIS server.

Key takeaways:
- The series runs on an ordinary Windows account with nothing to install. Most security work does not need administrator rights.
- The execution policy is a safety catch, not a security boundary. `RemoteSigned` for your own account, or `Bypass` for one session, runs the labs.
- Downloaded files carry a `Zone.Identifier` stream, the mark of the web. `Unblock-File` removes it.
- Windows PowerShell 5.1 reads a `.ps1` file as UTF-8 only if it has a byte-order mark, and decodes native programs' output in the OEM code page, where missing characters are silently swapped for look-alikes.
- A full lab — domain controller, web server, client — is three evaluation VMs and about twenty lines of PowerShell.

In the next lab, we will brush up on the PowerShell the rest of the series relies on: objects and the pipeline, native programs and their quoting, and structured data.
