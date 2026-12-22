function Get-LocalEndpointInfo {
    [CmdletBinding()]
    param(
        [switch]$IncludeDown
    )

    $primaryIp = $null
    $udp = [System.Net.Sockets.UdpClient]::new()
    try {
        $udp.Connect('8.8.8.8', 53)
        $primaryIp = ($udp.Client.LocalEndPoint -as [System.Net.IPEndPoint])?.Address.ToString()
    }
    catch {
        Write-Debug "Primary route probe skipped: $($_.Exception.Message)"
    }
    finally {
        $udp.Dispose()
    }

    $interfaces = [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() |
        Where-Object {
            $_.NetworkInterfaceType -notin @('Loopback', 'Tunnel') -and
            ($IncludeDown -or $_.OperationalStatus -eq 'Up')
        }

    foreach ($nic in $interfaces) {
        $ipProps = $nic.GetIPProperties()

        $ipv4List = @($ipProps.UnicastAddresses |
            Where-Object { $_.Address.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork } |
            ForEach-Object { "$($_.Address)/$($_.PrefixLength)" })

        $ipv6List = @($ipProps.UnicastAddresses |
            Where-Object { $_.Address.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6 } |
            ForEach-Object { "$($_.Address)/$($_.PrefixLength)" })

        $gateways = @($ipProps.GatewayAddresses |
            Where-Object { $_.Address.ToString() -ne '0.0.0.0' } |
            ForEach-Object { $_.Address.ToString() })

        $dnsList = @($ipProps.DnsAddresses | ForEach-Object { $_.ToString() })

        $macBytes = $nic.GetPhysicalAddress().GetAddressBytes()
        $mac = if ($macBytes.Length -gt 0) {
            ($macBytes | ForEach-Object { $_.ToString('X2') }) -join ':'
        } else { 'N/A' }

        $isPrimary = $false
        if ($primaryIp) {
            $isPrimary = @($ipProps.UnicastAddresses | Where-Object { $_.Address.ToString() -eq $primaryIp }).Count -gt 0
        }

        [pscustomobject]@{
            Interface   = $nic.Name
            Type        = $nic.NetworkInterfaceType.ToString()
            Status      = $nic.OperationalStatus.ToString()
            IsPrimary   = $isPrimary
            IPv4        = if ($ipv4List) { $ipv4List -join ', ' } else { 'N/A' }
            IPv6        = if ($ipv6List) { $ipv6List -join ', ' } else { 'N/A' }
            Gateway     = if ($gateways) { $gateways -join ', ' } else { 'N/A' }
            DNS         = if ($dnsList) { $dnsList -join ', ' } else { 'N/A' }
            MACAddress  = $mac
            SpeedMbps   = if ($nic.Speed -gt 0) { [Math]::Round($nic.Speed / 1MB, 0) } else { $null }
            Description = $nic.Description
        }
    }
}