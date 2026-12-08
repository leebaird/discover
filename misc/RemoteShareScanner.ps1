# Remote Share Scanner
#
# by Lee Baird (@discoverscripts)
#
# Lists folders + files on each share, and displays contents of any .txt files found.
# Skips unresponsive hosts quickly (no long hangs on dead IPs).
#
# Usage:
#   powershell -ExecutionPolicy Bypass -File .\RemoteShareScanner.ps1
#
# Optional:
#   -IpFile "myips.txt" -OutputFile "results.txt" -Username "COMPUTER\User" -Password "pass" -MaxDepth 2 -ConnectTimeoutSeconds 10
#   -IncludeAdminShares
#       Only when set: if no regular shares were parsed, try C$.
#       A parse miss does not fall through to C$ on its own.
#
# Exit code 0: at least one host returned a share list.
# Exit code 1: IP file missing, no addresses, net.exe missing, or every host failed.

param(
    [string]$IpFile = "ips.txt",
    [string]$OutputFile = "share_scan_results.txt",
    [string]$Username = "",
    [string]$Password = "",
    [int]$MaxDepth = 2,
    [int]$MaxItemsPerShare = 200,
    [int]$ConnectTimeoutSeconds = 10,
    [switch]$IncludeAdminShares
)

$ErrorActionPreference = "Continue"

function Write-SummaryLine {
    param($Text)
    Write-Host $Text
    Add-Content -Path $OutputFile -Value $Text
}

function Format-ProcessArguments {
    param([string[]]$ArgumentList)
    # CommandLineToArgvW: backslashes are literal unless they precede a quote.
    $parts = @()
    foreach ($arg in $ArgumentList) {
        $text = [string]$arg
        if ($text.Length -gt 0 -and $text -notmatch '[\s"]') {
            $parts += $text
            continue
        }
        $builder = New-Object System.Text.StringBuilder
        [void]$builder.Append('"')
        $pendingSlashes = 0
        foreach ($ch in $text.ToCharArray()) {
            if ($ch -eq '\') {
                $pendingSlashes++
                continue
            }
            if ($ch -eq '"') {
                [void]$builder.Append(('\' * (($pendingSlashes * 2) + 1)))
                [void]$builder.Append('"')
                $pendingSlashes = 0
                continue
            }
            if ($pendingSlashes -gt 0) {
                [void]$builder.Append(('\' * $pendingSlashes))
                $pendingSlashes = 0
            }
            [void]$builder.Append($ch)
        }
        if ($pendingSlashes -gt 0) {
            [void]$builder.Append(('\' * ($pendingSlashes * 2)))
        }
        [void]$builder.Append('"')
        $parts += $builder.ToString()
    }
    return ($parts -join ' ')
}

function Get-OemEncoding {
    try {
        $codePage = [System.Globalization.CultureInfo]::CurrentCulture.TextInfo.OEMCodePage
        return [System.Text.Encoding]::GetEncoding($codePage)
    } catch {
        return [System.Text.Encoding]::Default
    }
}

function Read-TaskText {
    param($Task, [int]$WaitMs = 2000)
    if ($null -eq $Task) { return "" }
    try {
        if (-not $Task.Wait($WaitMs)) { return "" }
        return [string]$Task.Result
    } catch {
        return ""
    }
}

function Invoke-NativeWithTimeout {
    param(
        [string]$FilePath,
        [string[]]$ArgumentList,
        [int]$TimeoutSeconds = 10
    )

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath
    $psi.Arguments = (Format-ProcessArguments -ArgumentList $ArgumentList)
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    # net.exe writes the OEM code page. UTF-8 would corrupt non-ASCII share names.
    try {
        $encoding = Get-OemEncoding
        $psi.StandardOutputEncoding = $encoding
        $psi.StandardErrorEncoding = $encoding
    } catch {
        # Older runtimes have no encoding properties. ASCII share names still parse.
    }

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    $stdoutTask = $null
    $stderrTask = $null

    try {
        if (-not $proc.Start()) {
            return [pscustomobject]@{ TimedOut = $false; ExitCode = $null; Output = "Failed to start $FilePath" }
        }
        try { $proc.StandardInput.Close() } catch {}
        $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
        $stderrTask = $proc.StandardError.ReadToEndAsync()

        $timeoutMs = $TimeoutSeconds * 1000
        if (-not $proc.WaitForExit($timeoutMs)) {
            try { $proc.Kill() } catch {}
            # WaitForExit(int) returns a bool. An uncaptured value is returned to the caller.
            try { $null = $proc.WaitForExit(5000) } catch {}
            return [pscustomobject]@{
                TimedOut = $true
                ExitCode = $null
                Output   = "TIMEOUT: Command exceeded $TimeoutSeconds seconds"
            }
        }

        try { $proc.WaitForExit() } catch {}
        $stdout = Read-TaskText $stdoutTask
        $stderr = Read-TaskText $stderrTask
        $text = (@($stdout, $stderr) | Where-Object { $_ -and $_.Trim() -ne "" }) -join "`n"
        return [pscustomobject]@{
            TimedOut = $false
            ExitCode = $proc.ExitCode
            Output   = $text.Trim()
        }
    } catch {
        try { $proc.Kill() } catch {}
        return [pscustomobject]@{ TimedOut = $false; ExitCode = $null; Output = "Failed to run ${FilePath}: $_" }
    } finally {
        # Assign so finally output is not appended to the returned object.
        $null = Read-TaskText $stdoutTask
        $null = Read-TaskText $stderrTask
        try { $proc.Dispose() } catch {}
    }
}

function Test-CommandSucceeded {
    param($Result)
    return ($null -ne $Result -and -not $Result.TimedOut -and $Result.ExitCode -eq 0)
}

function Format-CommandOutput {
    param($Result)
    if ($null -eq $Result) { return "(no result)" }
    if ($Result.TimedOut) { return [string]$Result.Output }
    $text = [string]$Result.Output
    if ([string]::IsNullOrWhiteSpace($text)) {
        if ($null -eq $Result.ExitCode) { return "no exit code and no output" }
        return "exit $($Result.ExitCode), no output"
    }
    return (($text -split '\r?\n' | Where-Object { $_.Trim() -ne "" }) -join " ")
}

function Invoke-Net {
    param([string[]]$NetArguments)
    Invoke-NativeWithTimeout -FilePath $NetExe -ArgumentList $NetArguments -TimeoutSeconds $ConnectTimeoutSeconds
}

function Test-Port {
    param(
        [string]$Computer,
        [int]$Port = 445,
        [int]$TimeoutMs = 3000
    )
    # Connected stays false until EndConnect. WaitOne alone cannot decide success.
    $tcp = $null
    $wait = $null
    try {
        $tcp = New-Object System.Net.Sockets.TcpClient
        $iar = $tcp.BeginConnect($Computer, $Port, $null, $null)
        $wait = $iar.AsyncWaitHandle
        if (-not $wait.WaitOne($TimeoutMs)) {
            return $false
        }
        $tcp.EndConnect($iar)
        return $true
    } catch {
        return $false
    } finally {
        if ($wait) { $wait.Close() }
        if ($tcp) { $tcp.Close() }
    }
}

function Get-UncRelativePath {
    param(
        [string]$FullName,
        [string]$UncRoot
    )
    $full = $FullName.TrimEnd('\')
    $root = $UncRoot.TrimEnd('\')
    if ($full.Equals($root, [System.StringComparison]::OrdinalIgnoreCase)) {
        return "\"
    }
    $prefix = $root + "\"
    if ($full.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        return $full.Substring($root.Length)
    }
    return $FullName
}

function Get-NetViewShares {
    param([string]$Text)
    # The name column is fixed width. A share such as "Shared Docs" is not one token.
    $parsed = $false
    $shares = New-Object System.Collections.Generic.List[string]
    $lines = @($Text -split '\r?\n')
    $headerIndex = -1
    $typeColumn = -1
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $line = [string]$lines[$i]
        $idx = $line.IndexOf('Type')
        if ($idx -gt 0 -and $line.Substring(0, $idx) -match 'Share name') {
            $headerIndex = $i
            $typeColumn = $idx
            $parsed = $true
            break
        }
    }
    if (-not $parsed) {
        return [pscustomobject]@{ Parsed = $false; Shares = [string[]]@() }
    }
    for ($i = $headerIndex + 1; $i -lt $lines.Count; $i++) {
        $line = [string]$lines[$i]
        if ($line.Length -le $typeColumn) { continue }
        $name = $line.Substring(0, $typeColumn).Trim()
        if (-not $name) { continue }
        $typeToken = (($line.Substring($typeColumn).Trim()) -split '\s+', 2)[0]
        if ($typeToken -ne 'Disk' -and $typeToken -ne 'Print') { continue }
        if ($name -match '^(IPC\$|ADMIN\$)$') { continue }
        $shares.Add($name)
    }
    return [pscustomobject]@{ Parsed = $true; Shares = [string[]]$shares.ToArray() }
}

function Invoke-WithTimeout {
    param(
        [scriptblock]$Script,
        [object[]]$ArgumentList,
        [int]$TimeoutSeconds
    )
    # A stalled share must not hold the rest of the scan.
    $ps = [powershell]::Create()
    try {
        $null = $ps.AddScript([string]$Script)
        foreach ($arg in $ArgumentList) {
            $null = $ps.AddArgument($arg)
        }
        $handle = $ps.BeginInvoke()
        $waitMs = $TimeoutSeconds * 1000
        if ($waitMs -lt 1) { $waitMs = 1000 }
        if (-not $handle.AsyncWaitHandle.WaitOne($waitMs)) {
            try { $ps.Stop() } catch {}
            return [pscustomobject]@{ TimedOut = $true; Value = $null; Error = $null }
        }
        try {
            $value = @($ps.EndInvoke($handle))
        } catch {
            return [pscustomobject]@{ TimedOut = $false; Value = $null; Error = "$_" }
        }
        return [pscustomobject]@{ TimedOut = $false; Value = $value; Error = $null }
    } finally {
        try { $ps.Dispose() } catch {}
    }
}

# Initialize output
if (Test-Path $OutputFile) { Remove-Item $OutputFile -Force }
Write-SummaryLine ""
Write-SummaryLine "Remote Share Scanner"
Write-SummaryLine "by Lee Baird (@discoverscripts)"
Write-SummaryLine "$(Get-Date)"
$adminFallback = $(if ($IncludeAdminShares) { "on" } else { "off" })
Write-SummaryLine "Max depth: $MaxDepth"
Write-SummaryLine "Connect timeout: ${ConnectTimeoutSeconds}s"
Write-SummaryLine "C$ fallback: $adminFallback"
Write-SummaryLine ""

if ($ConnectTimeoutSeconds -lt 1) {
    Write-SummaryLine "ERROR: ConnectTimeoutSeconds must be at least 1."
    exit 1
}

$NetExe = Join-Path $env:SystemRoot "System32\net.exe"
if (-not (Test-Path -LiteralPath $NetExe)) {
    Write-SummaryLine "ERROR: net.exe not found at '$NetExe'."
    exit 1
}

if (-not (Test-Path $IpFile)) {
    Write-SummaryLine "ERROR: IP file '$IpFile' not found."
    exit 1
}

$ips = @(Get-Content $IpFile | Where-Object { $_.Trim() -ne "" -and $_ -notmatch "^\s*#" })
if ($ips.Count -eq 0) {
    Write-SummaryLine "ERROR: No IP addresses in '$IpFile'."
    exit 1
}

$hostsAttempted = 0
$hostsSucceeded = 0
$portTimeoutMs = $ConnectTimeoutSeconds * 1000

foreach ($ip in $ips) {
    $ip = $ip.Trim()
    $hostsAttempted++
    $ipcConnected = $false

    Write-SummaryLine "$ip"
    Write-SummaryLine "========================================"

    try {
        Write-SummaryLine "Checking port 445."
        if (-not (Test-Port -Computer $ip -Port 445 -TimeoutMs $portTimeoutMs)) {
            Write-SummaryLine "Port 445 not reachable."
            Write-SummaryLine ""
            continue
        }
        Write-SummaryLine "Port 445 is open."

        # net view has no credential switch. A session has to exist first.
        # A second logon fails with error 1219 while an old session to that host exists.
        if ($Username) {
            Write-SummaryLine "  Clearing existing connections to this host before the credential logon."
            $deleteResult = Invoke-Net -NetArguments @("use", "\\$ip", "/delete", "/y")
            if ($deleteResult.TimedOut) {
                Write-SummaryLine "  ERROR clearing existing connections: $(Format-CommandOutput $deleteResult)"
                Write-SummaryLine ""
                continue
            }

            Write-SummaryLine "  Authenticating to IPC$ (timeout ${ConnectTimeoutSeconds}s)."
            $authResult = Invoke-Net -NetArguments @("use", "\\$ip\IPC`$", "/user:$Username", $Password)
            if (-not (Test-CommandSucceeded $authResult)) {
                Write-SummaryLine "  Authentication failed: $(Format-CommandOutput $authResult)"
                Write-SummaryLine ""
                continue
            }
            $ipcConnected = $true
            Write-SummaryLine "  Authenticated."
        }

        Write-SummaryLine "Listing shares."
        $viewResult = Invoke-Net -NetArguments @("view", "\\$ip")
        if (-not (Test-CommandSucceeded $viewResult)) {
            Write-SummaryLine "  ERROR listing shares: $(Format-CommandOutput $viewResult)"
            Write-SummaryLine ""
            continue
        }

        $parsedShares = Get-NetViewShares -Text $viewResult.Output
        if (-not $parsedShares.Parsed) {
            Write-SummaryLine "  ERROR: Could not read the share table. The header was missing or not English."
            Write-SummaryLine ""
            continue
        }

        $hostsSucceeded++
        $shares = @($parsedShares.Shares)
        Write-SummaryLine "Shares:"
        foreach ($shareName in $shares) {
            Write-SummaryLine "  - $shareName"
        }

        if ($shares.Count -eq 0) {
            if ($IncludeAdminShares) {
                Write-SummaryLine "  No regular shares found. Attempting C$ because -IncludeAdminShares was set."
                $shares = @("C$")
            } else {
                Write-SummaryLine "  No regular shares found."
                Write-SummaryLine ""
                continue
            }
        }

        foreach ($share in $shares) {
            $unc = "\\$ip\$share"
            Write-SummaryLine "`n--- Share: $share ($unc) ---"
            Write-SummaryLine "  Connecting (timeout ${ConnectTimeoutSeconds}s)."

            # Reuse the IPC$ session. Passing /user again hits error 1219.
            $connectResult = Invoke-Net -NetArguments @("use", $unc)
            if (-not (Test-CommandSucceeded $connectResult)) {
                Write-SummaryLine "  Connection failed: $(Format-CommandOutput $connectResult)"
                continue
            }
            Write-SummaryLine "  Connected."

            try {
                $listing = Invoke-WithTimeout -TimeoutSeconds $ConnectTimeoutSeconds -ArgumentList @($unc, $MaxDepth, $MaxItemsPerShare) -Script {
                    param($Path, $Depth, $MaxItems)
                    Get-ChildItem -LiteralPath $Path -Recurse -Depth $Depth -ErrorAction SilentlyContinue |
                        Select-Object -First $MaxItems -Property FullName, PSIsContainer, Length, Extension
                }
                if ($listing.TimedOut) {
                    Write-SummaryLine "  Listing timed out after ${ConnectTimeoutSeconds}s."
                } elseif ($listing.Error) {
                    Write-SummaryLine "  Error listing contents: $($listing.Error)"
                } else {
                    $items = @($listing.Value | Where-Object { $null -ne $_ })
                    if ($items.Count -eq 0) {
                        Write-SummaryLine "  (empty or inaccessible)"
                    } else {
                        $folders = @($items | Where-Object { $_.PSIsContainer })
                        $files   = @($items | Where-Object { -not $_.PSIsContainer })

                        Write-SummaryLine "`n  Folders ($($folders.Count)):"
                        foreach ($folder in $folders) {
                            $rel = Get-UncRelativePath -FullName $folder.FullName -UncRoot $unc
                            Write-SummaryLine "    [DIR]  $rel"
                        }

                        Write-SummaryLine "`n  Files ($($files.Count)):"
                        foreach ($file in $files) {
                            $rel = Get-UncRelativePath -FullName $file.FullName -UncRoot $unc
                            $size = "{0:N0}" -f $file.Length
                            Write-SummaryLine "    [FILE] $rel  ($size bytes)"
                        }

                        $txtFiles = @($files | Where-Object { $_.Extension -eq ".txt" })
                        if ($txtFiles.Count -gt 0) {
                            Write-SummaryLine "`n  === .txt file contents ==="
                            foreach ($txt in $txtFiles) {
                                Write-SummaryLine "`n  FILE: $($txt.FullName)"
                                Write-SummaryLine "  ----------------------------------------"
                                $read = Invoke-WithTimeout -TimeoutSeconds $ConnectTimeoutSeconds -ArgumentList @($txt.FullName) -Script {
                                    param($Path)
                                    Get-Content -LiteralPath $Path -TotalCount 150 -ErrorAction Stop
                                }
                                if ($read.TimedOut) {
                                    Write-SummaryLine "  ERROR reading: timed out after ${ConnectTimeoutSeconds}s."
                                } elseif ($read.Error) {
                                    Write-SummaryLine "  ERROR reading: $($read.Error)"
                                } else {
                                    $content = @($read.Value | Where-Object { $null -ne $_ })
                                    if ($content.Count -eq 0) {
                                        Write-SummaryLine "  (empty)"
                                    } else {
                                        $content | ForEach-Object { Write-SummaryLine "  $_" }
                                    }
                                }
                                Write-SummaryLine "  ----------------------------------------"
                            }
                        }
                    }
                }
            } catch {
                Write-SummaryLine "  Error listing contents: $_"
            } finally {
                Invoke-Net -NetArguments @("use", $unc, "/delete", "/y") | Out-Null
            }
        }

        Write-SummaryLine ""
    } finally {
        if ($ipcConnected) {
            try {
                Invoke-Net -NetArguments @("use", "\\$ip\IPC`$", "/delete", "/y") | Out-Null
            } catch {
                Write-SummaryLine "  Warning: disconnect failed: $_"
            }
        }
    }
}

Write-SummaryLine "========================================"
Write-SummaryLine ""
Write-SummaryLine "Scan Complete: $(Get-Date)"
Write-SummaryLine ""
Write-SummaryLine "Hosts enumerated: $hostsSucceeded of $hostsAttempted"
Write-Host "`nFull results written to: $OutputFile"
if ($hostsSucceeded -eq 0) { exit 1 }
