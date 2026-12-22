function populatePortsHash {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string]$PortListPath
    )

    $portsHashTable = @{}

    if (-not (Test-Path -LiteralPath $PortListPath -PathType Leaf)) {
        Write-Warning "[Garuda] Port list file not found: $PortListPath"
        return $portsHashTable
    }

    $reader = $null
    try {
        $reader = [System.IO.StreamReader]::new($PortListPath, [System.Text.Encoding]::UTF8)
        while ($null -ne ($line = $reader.ReadLine())) {
            if ([string]::IsNullOrWhiteSpace($line)) { continue }

            $parts = $line.Split('|', 4)
            if ($parts.Count -lt 4) { continue }
            if ($parts[1].Trim() -ne 'tcp') { continue }

            $port = 0
            if ([int]::TryParse($parts[0].Trim(), [ref]$port) -and $port -ge 1 -and $port -le 65535) {
                $portsHashTable[$port] = [string[]]@($parts[2].Trim(), $parts[3].Trim())
            }
            else {
                Write-Debug "Failed to process line: $line"
            }
        }
    }
    catch {
        Write-Warning "[Garuda] An error occurred while reading the port file: $_"
    }
    finally {
        if ($null -ne $reader) { $reader.Dispose() }
    }

    return $portsHashTable
}