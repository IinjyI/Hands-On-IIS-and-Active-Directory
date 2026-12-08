<#
.SYNOPSIS
Stage the labs for the documentation site: copy Lab-*.md and Misc/ into docs/labs/.

.DESCRIPTION
The labs live at the repository root, next to Misc/ and WinLab.psm1, so that they run from
there. MkDocs builds only what is under docs/, so this script copies them into docs/labs/
right before the site is built. The copies are not committed (see .gitignore) and are
recreated on every build, on GitHub or locally:

    ./scripts/Prepare-Docs.ps1
    mkdocs build --strict

The image links in the labs (Misc/...) stay as they are: docs/labs/Misc/ sits next to the
copies, and MkDocs adjusts relative links for its one-folder-per-page URLs. Each copy gets a
note under its title linking to the lab's files in the repository, including the Lab-NN.ps1
script, which the site does not host.

Runs on Windows PowerShell 5.1 and on PowerShell 7 (pwsh), which GitHub's build machines have.
#>
$ErrorActionPreference = 'Stop'
$repo = 'https://github.com/IinjyI/Hands-On-IIS-and-Active-Directory/blob/master'
$root = Split-Path -Parent $PSScriptRoot
$out = Join-Path (Join-Path $root 'docs') 'labs'
$utf8 = New-Object System.Text.UTF8Encoding $false

if (Test-Path -LiteralPath $out) { Remove-Item -LiteralPath $out -Recurse -Force }
$null = New-Item -ItemType Directory -Path $out

$labs = @(Get-ChildItem -LiteralPath $root -Filter 'Lab-*.md' | Sort-Object Name)
if (-not $labs.Count) { throw "no Lab-*.md files found under $root" }
foreach ($lab in $labs) {
    $text = [IO.File]::ReadAllText($lab.FullName)
    $script = $lab.BaseName + '.ps1'
    $note = @(
        '',
        '!!! tip "Run it yourself"',
        "    This page is [$($lab.Name)]($repo/$($lab.Name)) from the repository, with the output each block printed when the lab was recorded. [$script]($repo/$script) is the same code as one script. Run the blocks, or the script, from the repository folder, next to ``WinLab.psm1``: see [Getting Started](../getting-started.md)."
    ) -join "`n"
    $newline = $text.IndexOf("`n")                     # the note goes right under the lab's title
    if (-not $text.StartsWith('# ') -or $newline -lt 0) { throw "$($lab.Name) does not start with a '# ' title" }
    $staged = $text.Substring(0, $newline + 1) + $note + "`n" + $text.Substring($newline + 1)
    [IO.File]::WriteAllText((Join-Path $out $lab.Name), $staged, $utf8)
}
"copied $($labs.Count) labs -> docs/labs"

$misc = Join-Path $root 'Misc'
if (Test-Path -LiteralPath $misc) {
    Copy-Item -LiteralPath $misc -Destination (Join-Path $out 'Misc') -Recurse
    "copied $(@(Get-ChildItem -LiteralPath (Join-Path $out 'Misc') -Recurse -File).Count) diagrams, charts and animations -> docs/labs/Misc"
} else {
    Write-Warning "$misc not found: the labs' images will be missing"
}
