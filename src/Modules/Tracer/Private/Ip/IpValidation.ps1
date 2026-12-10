function Test-PublicIpAddress {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$Target,

        [hashtable]$PenStyle = @{}
    )

    $trimmedTarget = $Target.Trim()
    $parsedIp = $null

    if (-not [System.Net.IPAddress]::TryParse($trimmedTarget, [ref]$parsedIp)) {
        Write-Host "[!] Invalid IP address format: '$(ConvertTo-SanitizedText $Target)'" @PenStyle
        return $null
    }

    if ($parsedIp.IsIPv4MappedToIPv6) {
        $parsedIp = $parsedIp.MapToIPv4()
    }

    if ($parsedIp.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork -and
        $trimmedTarget -notmatch '^\d{1,3}(\.\d{1,3}){3}$' -and
        $trimmedTarget -notmatch '^::ffff:') {
        Write-Host "[!] The IPv4 format must consist of all 4 octets: '$(ConvertTo-SanitizedText $Target)'" @PenStyle
        return $null
    }

    $bytes = $parsedIp.GetAddressBytes()
    $isPrivateOrLocal = [System.Net.IPAddress]::IsLoopback($parsedIp) -or $parsedIp.Equals([System.Net.IPAddress]::IPv6None)

    if (-not $isPrivateOrLocal) {
        if ($parsedIp.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
            if ($bytes[0] -in 0, 10, 127 -or
                ($bytes[0] -eq 100 -and $bytes[1] -ge 64 -and $bytes[1] -le 127) -or
                ($bytes[0] -eq 172 -and $bytes[1] -ge 16 -and $bytes[1] -le 31) -or
                ($bytes[0] -eq 192 -and $bytes[1] -eq 168) -or
                ($bytes[0] -eq 169 -and $bytes[1] -eq 254) -or
                ($bytes[0] -eq 192 -and $bytes[1] -eq 0 -and $bytes[2] -eq 2) -or
                ($bytes[0] -eq 198 -and $bytes[1] -eq 51 -and $bytes[2] -eq 100) -or
                ($bytes[0] -eq 203 -and $bytes[1] -eq 0 -and $bytes[2] -eq 113) -or
                $bytes[0] -ge 224) {
                $isPrivateOrLocal = $true
            }
        }
        elseif ($parsedIp.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
            if ($parsedIp.IsIPv6LinkLocal -or $parsedIp.IsIPv6SiteLocal -or $parsedIp.IsIPv6Multicast -or
                (($bytes[0] -band 0xFE) -eq 0xFC) -or
                ($bytes[0] -eq 0x20 -and $bytes[1] -eq 0x01 -and $bytes[2] -eq 0x0d -and $bytes[3] -eq 0xb8)) {
                $isPrivateOrLocal = $true
            }
        }
    }

    $cleanIp = ConvertTo-SanitizedText $parsedIp.ToString()
    if ($isPrivateOrLocal) {
        Write-Host "[!] Skipped: IP Address '$cleanIp' not a public IP that can be checked on AbuseIPDB." @PenStyle
        return $null
    }

    return $cleanIp
}