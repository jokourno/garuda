function createEnv {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter(Mandatory = $true)]
        [string]$Key,

        [Parameter(Mandatory = $true)]
        [string]$Value
    )

    $resolvedPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    $parentDir    = Split-Path -Parent $resolvedPath

    if (-not [string]::IsNullOrWhiteSpace($parentDir) -and -not (Test-Path -LiteralPath $parentDir)) {
        New-Item -Path $parentDir -ItemType Directory -Force | Out-Null
    }

    $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
    $initialLines = [string[]]@(
        "# Garuda Security Observation Tool - Environment Configuration",
        "$Key=$Value"
    )
    [System.IO.File]::WriteAllLines($resolvedPath, $initialLines, $utf8NoBom)

    if (-not $IsWindows -and ('System.IO.UnixFileMode' -as [type])) {
        [System.IO.File]::SetUnixFileMode(
            $resolvedPath,
            ([System.IO.UnixFileMode]::UserRead -bor [System.IO.UnixFileMode]::UserWrite)
        )
    }
}

function updateEnv {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter(Mandatory = $true)]
        [string]$Key,

        [Parameter(Mandatory = $true)]
        [string]$Value
    )

    $resolvedPath  = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    $existingLines = [System.IO.File]::ReadAllLines($resolvedPath)
    $updatedLines  = [System.Collections.Generic.List[string]]::new($existingLines.Count + 1)
    $keyPattern    = "^\s*$([regex]::Escape($Key))\s*="
    $isReplaced    = $false

    foreach ($line in $existingLines) {
        if ($line -match $keyPattern) {
            if (-not $isReplaced) {
                $updatedLines.Add("$Key=$Value")
                $isReplaced = $true
            }
        }
        else {
            $updatedLines.Add($line)
        }
    }

    if (-not $isReplaced) {
        $updatedLines.Add("$Key=$Value")
    }

    $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
    $tempPath  = "$resolvedPath.tmp"

    try {
        [System.IO.File]::WriteAllLines($tempPath, [string[]]$updatedLines.ToArray(), $utf8NoBom)

        if (-not $IsWindows -and ('System.IO.UnixFileMode' -as [type])) {
            [System.IO.File]::SetUnixFileMode(
                $tempPath,
                ([System.IO.UnixFileMode]::UserRead -bor [System.IO.UnixFileMode]::UserWrite)
            )
        }

        [System.IO.File]::Move($tempPath, $resolvedPath, $true)
    }
    finally {
        if (Test-Path -LiteralPath $tempPath) {
            Remove-Item -LiteralPath $tempPath -Force -ErrorAction SilentlyContinue
        }
    }
}

function setEnv {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string]$KeyName = 'ABUSEIPDB_API_KEY',

        [Parameter(Mandatory = $false)]
        [string]$EnvPath
    )

    $chaStyle = if ($script:Cha) { $script:Cha } elseif ($global:Cha) { $global:Cha } else { @{} }
    $penStyle = if ($script:Pen) { $script:Pen } elseif ($global:Pen) { $global:Pen } else { @{} }

    if ([string]::IsNullOrWhiteSpace($EnvPath)) {
        $srcDir  = Split-Path -Parent $PSScriptRoot
        $EnvPath = Join-Path $srcDir "Support" ".env"
    }

    $displayPath = Join-Path "Support" ".env"
    $isEnvExists = Test-Path -LiteralPath $EnvPath
    $actionLabel = if ($isEnvExists) { "Updating" } else { "Creating" }

    Write-Host "[*] $actionLabel configuration $KeyName in $displayPath" @chaStyle
    $rawInput = Read-Host "    Paste your API Key here (leave blank and press Enter to cancel)"

    $cleanValue = if ([string]::IsNullOrEmpty($rawInput)) {
        ""
    }
    else {
        (($rawInput -replace '[\x00-\x1F\x7F]', '').Trim() -replace '^["'']+|["'']+$', '').Trim()
    }

    if ([string]::IsNullOrWhiteSpace($cleanValue)) {
        Write-Host "[!] Empty input. Writing to $displayPath has been cancelled." @penStyle
        return $false
    }

    try {
        if ($isEnvExists) {
            updateEnv -Path $EnvPath -Key $KeyName -Value $cleanValue
            Write-Host "[+] Successfully updated $KeyName in $displayPath." @chaStyle
        }
        else {
            createEnv -Path $EnvPath -Key $KeyName -Value $cleanValue
            Write-Host "[+] Successfully created $displayPath and saved $KeyName." @chaStyle
        }

        [System.Environment]::SetEnvironmentVariable($KeyName, $cleanValue, 'Process')
        return $true
    }
    catch {
        Write-Host "[!] Failed to save configuration .env: $($_.Exception.Message)" @penStyle
        return $false
    }
}