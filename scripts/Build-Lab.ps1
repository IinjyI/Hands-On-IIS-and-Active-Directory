<#
.SYNOPSIS
Run labs end to end and refresh the output recorded in them.

.DESCRIPTION
Lab-NN.md is the source of every lab. This script reads it, runs every ```powershell
block in order in one fresh Windows PowerShell process (so each block sees what the
earlier ones defined, as when you run the lab yourself), and writes each block's output
into the ```text block that follows it. Blocks fenced as ```ps1 are shown, never run.
It then regenerates Lab-NN.ps1 from the same blocks.

Before it records anything, it masks what identifies the machine it ran on: the
computer name, the user name and full name, the machine SID and e-mail addresses.

.EXAMPLE
.\scripts\Build-Lab.ps1 -Lab 6

.EXAMPLE
.\scripts\Build-Lab.ps1 -Lab (1..19)
#>
param(
    [Parameter(Mandatory)][int[]]$Lab,
    [int]$Width = 110,
    [int]$TimeoutMinutes = 15
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$utf8 = New-Object System.Text.UTF8Encoding $false
$utf8Bom = New-Object System.Text.UTF8Encoding $true

# --- What to mask in recorded output -------------------------------------------------------
$masks = New-Object System.Collections.Generic.List[object]
function Add-Mask([string]$Pattern, [string]$Replacement) { $masks.Add(@($Pattern, $Replacement)) }

$me = [System.Security.Principal.WindowsIdentity]::GetCurrent()
if ($me.User.Value -match '^(S-1-5-21-)(\d+)-(\d+)-(\d+)-\d+$') {
    $real = $Matches[2..4]
    $fake = '1111111111', '2222222222', '3333333333'
    Add-Mask ([regex]::Escape("S-1-5-21-$($real -join '-')")) "S-1-5-21-$($fake -join '-')"
    for ($i = 0; $i -lt 3; $i++) {
        Add-Mask "\b$($real[$i])\b" $fake[$i]
        $hexReal = ([BitConverter]::GetBytes([uint32]$real[$i]) | ForEach-Object { '{0:x2}' -f $_ }) -join ' '
        $hexFake = ([BitConverter]::GetBytes([uint32]$fake[$i]) | ForEach-Object { '{0:x2}' -f $_ }) -join ' '
        Add-Mask ("(?i)" + [regex]::Escape($hexReal)) $hexFake
    }
}
try {
    $fullName = ([adsi]"WinNT://$env:COMPUTERNAME/$env:USERNAME,user").FullName.ToString()
    if ($fullName -and $fullName.Length -gt 2) { Add-Mask ("(?i)" + [regex]::Escape($fullName)) 'Lab User' }
} catch { }
Add-Mask '[\w.+-]+@(?!(?:[\w-]+\.)*test(?![\w.-]))[\w-]+(?:\.[\w-]+)+' '<email redacted>'    # .test is reserved for examples (RFC 2606): contoso.test stays readable
Add-Mask 'S-1-11-96-\d+(?:-\d+)+' 'S-1-11-96-(masked)'          # a Microsoft account's SID identifies the account
Add-Mask ("(?i)\b" + [regex]::Escape($env:COMPUTERNAME) + "\b") 'MYPC'
Add-Mask ("(?i)(?<=\\|\b)" + [regex]::Escape($env:USERNAME) + "\b") 'me'

function Protect-Output([string]$Text) {
    # Where the masked value ends a column (the rest of its word, then a run of two or more
    # spaces), the run grows or shrinks by the change in length, so the next column stays put.
    foreach ($m in $masks) {
        $replacement = $m[1]
        $Text = [regex]::Replace($Text, "(?:$($m[0]))(?<tail>\S*)(?<pad> {2,})?", {
            param($match)
            $tail = $match.Groups['tail'].Value
            $pad = $match.Groups['pad']
            if (-not $pad.Success) { return $replacement + $tail }
            $width = $match.Length - $replacement.Length - $tail.Length     # what the spaces must fill
            $replacement + $tail + (' ' * [Math]::Max(1, $width))
        })
    }
    $Text
}

# --- Reading a lab ---------------------------------------------------------------------------
function Read-Lab([string]$Path) {
    # The document as a list of items: prose (text) and fenced blocks (lang + body).
    $lines = ([IO.File]::ReadAllText($Path, $utf8) -replace "`r`n", "`n").Split("`n")
    $items = New-Object System.Collections.Generic.List[object]
    $prose = New-Object System.Collections.Generic.List[string]
    $i = 0
    while ($i -lt $lines.Count) {
        if ($lines[$i] -match '^```(\S*)\s*$') {
            $lang = $Matches[1]
            $body = New-Object System.Collections.Generic.List[string]
            $i++
            while ($i -lt $lines.Count -and $lines[$i] -ne '```') { $body.Add($lines[$i]); $i++ }
            $items.Add(@{ Kind = 'prose'; Text = ($prose -join "`n") })
            $prose.Clear()
            $items.Add(@{ Kind = 'block'; Lang = $lang; Text = ($body -join "`n") })
        } else { $prose.Add($lines[$i]) }
        $i++
    }
    $items.Add(@{ Kind = 'prose'; Text = ($prose -join "`n") })
    # A ```text block right after a ```powershell block (blank lines between) is that block's old output: drop it.
    $out = New-Object System.Collections.Generic.List[object]
    for ($k = 0; $k -lt $items.Count; $k++) {
        $item = $items[$k]
        if ($item.Kind -eq 'block' -and $item.Lang -eq 'text' -and $k -ge 2 -and
            $items[$k - 1].Kind -eq 'prose' -and $items[$k - 1].Text.Trim() -eq '' -and
            $items[$k - 2].Kind -eq 'block' -and $items[$k - 2].Lang -eq 'powershell') {
            $out.RemoveAt($out.Count - 1)            # the blank lines between them
            continue
        }
        $out.Add($item)
    }
    , $out
}

# --- Running a lab ---------------------------------------------------------------------------
$formatter = @'
$__fmt = {
    process {
        if ($_ -is [System.Management.Automation.ErrorRecord]) {
            if ($_.FullyQualifiedErrorId -like 'NativeCommandError*') { "$($_.Exception.Message)" }
            else { "ERROR: $($_.Exception.Message)" }
        }
        elseif ($_ -is [System.Management.Automation.InformationRecord]) { "$($_.MessageData)" }
        elseif ($_ -is [System.Management.Automation.WarningRecord]) { "WARNING: $($_.Message)" }
        elseif ($_ -is [System.Management.Automation.VerboseRecord] -or $_ -is [System.Management.Automation.DebugRecord]) { }
        else { $_ }
    }
}
'@

function Invoke-Lab($Items, [string]$Name) {
    $cells = @($Items | Where-Object { $_.Kind -eq 'block' -and $_.Lang -eq 'powershell' })
    $tmp = Join-Path ([IO.Path]::GetTempPath()) "winlab-build-$Name"
    $null = New-Item -ItemType Directory -Force -Path $tmp
    $runner = Join-Path $tmp 'runner.ps1'
    $outFile = Join-Path $tmp 'output.txt'
    if (Test-Path $outFile) { Remove-Item $outFile }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine("`$ErrorActionPreference = 'Continue'")
    [void]$sb.AppendLine("`$ProgressPreference = 'SilentlyContinue'")
    [void]$sb.AppendLine("Set-Location -LiteralPath '$($root.Replace("'", "''"))'")
    [void]$sb.AppendLine("`$__out = '$($outFile.Replace("'", "''"))'")
    [void]$sb.AppendLine("`$__utf8 = New-Object System.Text.UTF8Encoding `$false")
    [void]$sb.AppendLine($formatter)
    for ($c = 0; $c -lt $cells.Count; $c++) {
        [void]$sb.AppendLine("[IO.File]::AppendAllText(`$__out, `"@@CELL $c@@`n`", `$__utf8)")
        [void]$sb.AppendLine('$__lines = try { . {')
        [void]$sb.AppendLine($cells[$c].Text)
        [void]$sb.AppendLine("} *>&1 | & `$__fmt | Out-String -Width $Width -Stream } catch { `"ERROR: `$(`$_.Exception.Message)`" }")
        [void]$sb.AppendLine('[IO.File]::AppendAllText($__out, ((@($__lines) -join "`n") + "`n"), $__utf8)')
    }
    [IO.File]::WriteAllText($runner, $sb.ToString(), $utf8Bom)

    $p = Start-Process powershell.exe -ArgumentList '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', "`"$runner`"" `
                      -WorkingDirectory $root -PassThru -NoNewWindow `
                      -RedirectStandardOutput (Join-Path $tmp 'stdout.txt') -RedirectStandardError (Join-Path $tmp 'stderr.txt')
    if (-not $p.WaitForExit($TimeoutMinutes * 60000)) { $p.Kill(); throw "$Name timed out after $TimeoutMinutes minutes" }
    $stderr = (Get-Content -Raw (Join-Path $tmp 'stderr.txt') -ErrorAction SilentlyContinue)
    $text = if (Test-Path $outFile) { [IO.File]::ReadAllText($outFile, $utf8) } else { '' }
    $outputs = @{}
    foreach ($m in [regex]::Matches($text, '(?s)@@CELL (\d+)@@\n(.*?)(?=@@CELL \d+@@\n|\z)')) { $outputs[[int]$m.Groups[1].Value] = $m.Groups[2].Value }
    Remove-Item -Recurse -Force $tmp
    @{ Cells = $cells; Outputs = $outputs; Stderr = $stderr }
}

function Format-Output([string]$Text) {
    $lines = (Protect-Output $Text).Split("`n") | ForEach-Object { $_.TrimEnd() }
    $kept = New-Object System.Collections.Generic.List[string]
    foreach ($l in $lines) {                                    # collapse runs of blank lines
        if ($l -eq '' -and ($kept.Count -eq 0 -or $kept[$kept.Count - 1] -eq '')) { continue }
        $kept.Add($l)
    }
    while ($kept.Count -and $kept[$kept.Count - 1] -eq '') { $kept.RemoveAt($kept.Count - 1) }
    $kept -join "`n"
}

# --- Writing a lab ---------------------------------------------------------------------------
function Write-Lab($Items, $Run, [string]$MdPath, [string]$Ps1Path, [string]$Title) {
    $md = New-Object System.Text.StringBuilder
    $ps = New-Object System.Text.StringBuilder
    $file = Split-Path -Leaf $MdPath
    [void]$ps.AppendLine("# $Title")
    [void]$ps.AppendLine('# Hands-On IIS Hosting and Active Directory Permissions')
    [void]$ps.AppendLine('#')
    [void]$ps.AppendLine("# The code of $file, block by block, generated by scripts\Build-Lab.ps1. The explanations,")
    [void]$ps.AppendLine("# and the output each block printed when the lab was recorded, are in $file.")
    [void]$ps.AppendLine('# Each block runs in the script''s own scope (the leading dot), so later blocks see what earlier')
    [void]$ps.AppendLine('# ones defined, and prints its own output (Out-Host), exactly as the lab shows it. Run it with:')
    [void]$ps.AppendLine('#')
    [void]$ps.AppendLine("#     powershell -ExecutionPolicy Bypass -File .\$([IO.Path]::GetFileName($Ps1Path))")
    [void]$ps.AppendLine('')
    [void]$ps.AppendLine('Set-Location -LiteralPath $PSScriptRoot')
    $heading = $null; $lastHeading = $null; $cell = 0; $errors = @()
    for ($k = 0; $k -lt $Items.Count; $k++) {
        $item = $Items[$k]
        if ($item.Kind -eq 'prose') {
            [void]$md.Append($item.Text)
            foreach ($l in $item.Text.Split("`n")) { if ($l -match '^##\s+(.*)$') { $heading = $Matches[1].Trim() } }
            if ($k -lt $Items.Count - 1) { [void]$md.Append("`n") }
            continue
        }
        [void]$md.Append("``````$($item.Lang)`n$($item.Text)`n```````n")
        if ($item.Lang -ne 'powershell') { continue }
        $output = Format-Output ([string]$Run.Outputs[$cell])
        if ($output -match '(?m)^ERROR: ') { $errors += "block $($cell + 1): " + (($output -split "`n" | Where-Object { $_ -like 'ERROR: *' }) -join ' / ') }
        if ($output) { [void]$md.Append("`n``````text`n$output`n```````n") }
        if ($heading -ne $lastHeading -and $heading) {
            [void]$ps.AppendLine('')
            [void]$ps.AppendLine('#endregion' * [int]($null -ne $lastHeading))
            [void]$ps.AppendLine("#region $heading")
            $lastHeading = $heading
        }
        [void]$ps.AppendLine('')
        [void]$ps.AppendLine('. {')
        [void]$ps.AppendLine($item.Text)
        [void]$ps.AppendLine('} | Out-Host')
        $cell++
    }
    if ($lastHeading) { [void]$ps.AppendLine(''); [void]$ps.AppendLine('#endregion') }
    $mdText = $md.ToString().TrimEnd() + "`n"
    [IO.File]::WriteAllText($MdPath, $mdText, $utf8)
    [IO.File]::WriteAllText($Ps1Path, ($ps.ToString() -replace "`r`n", "`n" -replace "(?m)^\n(?=\n)", ''), $utf8Bom)
    , $errors
}

foreach ($n in $Lab) {
    $name = 'Lab-{0:D2}' -f $n
    $mdPath = Join-Path $root "$name.md"
    $ps1Path = Join-Path $root "$name.ps1"
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $items = Read-Lab $mdPath
    $titleLine = ([IO.File]::ReadAllText($mdPath, $utf8) -split "`n" | Where-Object { $_ -match '^# ' } | Select-Object -First 1)
    $title = if ($titleLine) { $titleLine.Substring(2).Trim() } else { $name }
    # A block that does not parse would stop the whole runner: find it first, and leave the lab untouched.
    $parseErrors = @()
    $blocks = @($items | Where-Object { $_.Kind -eq 'block' -and $_.Lang -eq 'powershell' })
    for ($c = 0; $c -lt $blocks.Count; $c++) {
        $tokens = $null; $problems = $null
        $null = [System.Management.Automation.Language.Parser]::ParseInput($blocks[$c].Text, [ref]$tokens, [ref]$problems)
        foreach ($e in $problems) { $parseErrors += "block $($c + 1), line $($e.Extent.StartLineNumber): $($e.Message)" }
    }
    if ($parseErrors) {
        "${name}: not run, $($parseErrors.Count) parse error(s); the lab was left unchanged"
        foreach ($e in $parseErrors) { "    $e" }
        continue
    }
    $run = Invoke-Lab $items $name
    if ($run.Outputs.Count -lt $run.Cells.Count) {
        "${name}: the runner stopped after $($run.Outputs.Count) of $($run.Cells.Count) blocks; the lab was left unchanged"
        if ($run.Stderr) { "    stderr: $($run.Stderr.Trim())" }
        continue
    }
    $errors = Write-Lab $items $run $mdPath $ps1Path $title
    $status = if ($errors.Count) { "$($errors.Count) block(s) with errors" } else { 'no errors' }
    "{0}: {1} blocks run in {2:n0} s, {3}" -f $name, $run.Cells.Count, $timer.Elapsed.TotalSeconds, $status
    foreach ($e in $errors) { "    $e" }
    if ($run.Stderr) { "    stderr: $($run.Stderr.Trim())" }
}
