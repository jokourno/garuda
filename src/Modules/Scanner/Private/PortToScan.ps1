function portToScan {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [switch]$QuickScan,

        [Parameter(Mandatory = $false)]
        [string[]]$Ports,

        [Parameter(Mandatory = $false)]
        [int]$PMin = 1,

        [Parameter(Mandatory = $false)]
        [int]$PMax = 65535,

        [Parameter(Mandatory = $false)]
        [switch]$HasRange
    )

    $hasSpecificPortInput = (@($Ports | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })).Count -gt 0

    if ($QuickScan) {
        $configPath = [System.IO.Path]::Combine($PSScriptRoot, '..', '..', '..', 'Support', 'QuickScanPorts.psd1')

        if (Test-Path -LiteralPath $configPath -PathType Leaf) {
            try {
                $configData = Import-PowerShellDataFile -Path $configPath -ErrorAction Stop
                $validPorts = [System.Collections.Generic.HashSet[int]]::new()
                foreach ($p in @($configData.QuickScanPorts)) {
                    $parsedPort = 0
                    if ([int]::TryParse([string]$p, [ref]$parsedPort) -and $parsedPort -ge 1 -and $parsedPort -le 65535) {
                        [void]$validPorts.Add($parsedPort)
                    }
                }
                return [int[]]@($validPorts | Sort-Object)
            }
            catch {
                Write-Warning "[Garuda] Failed to read configuration QuickScanPorts.psd1: $_"
            }
        }
        else {
            Write-Warning "[Garuda] QuickScan configuration file not found in: $configPath"
        }
        return [int[]]@()
    }

    if ($hasSpecificPortInput -and -not $HasRange) {
        $validPorts = [System.Collections.Generic.HashSet[int]]::new()
        foreach ($entry in $Ports) {
            if ([string]::IsNullOrWhiteSpace($entry)) { continue }
            foreach ($token in ($entry -split ',')) {
                $trimmed = $token.Trim()
                if ([string]::IsNullOrWhiteSpace($trimmed)) { continue }

                $parsedPort = 0
                if ([int]::TryParse($trimmed, [ref]$parsedPort) -and $parsedPort -ge 1 -and $parsedPort -le 65535) {
                    [void]$validPorts.Add($parsedPort)
                }
                else {
                    Write-Warning "[Garuda] Ignoring invalid port: '$trimmed' (valid range: 1-65535)."
                }
            }
        }
        return [int[]]@($validPorts | Sort-Object)
    }

    if (-not $hasSpecificPortInput) {
        if ($PMin -ge 1 -and $PMax -le 65535 -and $PMin -le $PMax) {
            return [int[]]($PMin..$PMax)
        }
        else {
            Write-Warning "[Garuda] Invalid port range ($PMin-$PMax). Valid range is 1-65535 and PMin must be <= PMax."
            return [int[]]@()
        }
    }

    # Combined mode: -pMin/-pMax + -ports (deduplicated and sorted)
    $combinedPorts = [System.Collections.Generic.HashSet[int]]::new()

    if ($PMin -ge 1 -and $PMax -le 65535 -and $PMin -le $PMax) {
        for ($p = $PMin; $p -le $PMax; $p++) {
            [void]$combinedPorts.Add($p)
        }
    }
    else {
        Write-Warning "[Garuda] Invalid port range ($PMin-$PMax). Valid range is 1-65535 and PMin must be <= PMax."
    }

    foreach ($entry in $Ports) {
        if ([string]::IsNullOrWhiteSpace($entry)) { continue }
        foreach ($token in ($entry -split ',')) {
            $trimmed = $token.Trim()
            if ([string]::IsNullOrWhiteSpace($trimmed)) { continue }

            $parsedPort = 0
            if ([int]::TryParse($trimmed, [ref]$parsedPort) -and $parsedPort -ge 1 -and $parsedPort -le 65535) {
                [void]$combinedPorts.Add($parsedPort)
            }
            else {
                Write-Warning "[Garuda] Ignoring invalid port: '$trimmed' (valid range: 1-65535)."
            }
        }
    }

    $sortedPorts = [int[]]::new($combinedPorts.Count)
    $combinedPorts.CopyTo($sortedPorts)
    [System.Array]::Sort($sortedPorts)
    return $sortedPorts
}