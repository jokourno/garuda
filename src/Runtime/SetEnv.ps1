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

    $parentDir = Split-Path -Parent $Path
    if (-not (Test-Path -LiteralPath $parentDir)) {
        New-Item -Path $parentDir -ItemType Directory -Force | Out-Null
    }

    $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
    $initialLines = [string[]]@(
        "# Garuda Security Observation Tool - Environment Configuration",
        "$Key=$Value"
    )
    [System.IO.File]::WriteAllLines($Path, $initialLines, $utf8NoBom)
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

    $existingLines = [System.IO.File]::ReadAllLines($Path)
    $updatedLines  = [System.Collections.Generic.List[string]]::new()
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
    [System.IO.File]::WriteAllLines($Path, [string[]]$updatedLines.ToArray(), $utf8NoBom)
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
        $EnvPath = Join-Path $srcDir "Support\.env"
    }

    $isEnvExists = Test-Path -LiteralPath $EnvPath
    $actionLabel = if ($isEnvExists) { "Memperbarui" } else { "Membuat" }

    Write-Host "[*] $actionLabel konfigurasi $KeyName pada Support\.env" @chaStyle
    $rawInput = Read-Host "    Paste API Key Anda di sini (kosongkan lalu Enter untuk batal)"

    $cleanValue = if ([string]::IsNullOrEmpty($rawInput)) {
        ""
    }
    else {
        (($rawInput -replace '[\x00-\x1F\x7F]', '').Trim() -replace '^["'']+|["'']+$', '').Trim()
    }

    if ([string]::IsNullOrWhiteSpace($cleanValue)) {
        Write-Host "[!] Input kosong. Penulisan ke Support\.env dibatalkan." @penStyle
        return $false
    }

    try {
        if ($isEnvExists) {
            updateEnv -Path $EnvPath -Key $KeyName -Value $cleanValue
            Write-Host "[+] Berhasil memperbarui $KeyName di Support\.env." @chaStyle
        }
        else {
            createEnv -Path $EnvPath -Key $KeyName -Value $cleanValue
            Write-Host "[+] Berhasil membuat Support\.env dan menyimpan $KeyName." @chaStyle
        }

        [System.Environment]::SetEnvironmentVariable($KeyName, $cleanValue, 'Process')
        return $true
    }
    catch {
        Write-Host "[!] Gagal menyimpan konfigurasi .env: $($_.Exception.Message)" @penStyle
        return $false
    }
}