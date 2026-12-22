. "$([System.IO.Path]::Combine($PSScriptRoot, 'Private', 'InternetProtocolRange.ps1'))"
. "$([System.IO.Path]::Combine($PSScriptRoot, 'Private', 'DiscoverSummary.ps1'))"
. "$([System.IO.Path]::Combine($PSScriptRoot, 'Private', 'LocalEndpointInfo.ps1'))"

function discover {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$targets
    )

    function Test-IsStrictIPv4 {
        param([string]$Value)
        return ($Value -match '\A(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\z')
    }

    function Test-IsValidTarget {
        param([string]$Value)
        if ([string]::IsNullOrWhiteSpace($Value)) { return $false }

        if ($Value -match '\A[\d.]+\z') {
            return (Test-IsStrictIPv4 -Value $Value)
        }

        if ($Value.Contains(':')) {
            $parsedV6 = $null
            return ([System.Net.IPAddress]::TryParse($Value, [ref]$parsedV6) -and
                    $parsedV6.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6)
        }

        return ($Value.Length -le 253 -and
                $Value -match '\A[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*\z')
    }

    function Test-IsInternalAddress {
        param([string]$Value)
        $base = ($Value -split '/')[0]
        $parsed = $null
        if (-not [System.Net.IPAddress]::TryParse($base, [ref]$parsed)) {
            return $false
        }

        if ($parsed.IsIPv4MappedToIPv6) {
            $parsed = $parsed.MapToIPv4()
        }

        if ([System.Net.IPAddress]::IsLoopback($parsed)) {
            return $true
        }

        if ($parsed.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
            $b = $parsed.GetAddressBytes()
            return (
                ($b[0] -eq 10) -or
                ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or
                ($b[0] -eq 192 -and $b[1] -eq 168) -or
                ($b[0] -eq 169 -and $b[1] -eq 254) -or
                ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127)
            )
        }

        if ($parsed.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
            $b = $parsed.GetAddressBytes()
            return ($parsed.IsIPv6LinkLocal -or (($b[0] -band 0xFE) -eq 0xFC))
        }

        return $false
    }

    function Get-NeighborTable {
        $table = [hashtable]::new([System.StringComparer]::OrdinalIgnoreCase)

        if ($IsWindows -and (Get-Command Get-NetNeighbor -ErrorAction SilentlyContinue)) {
            $neighbors = Get-NetNeighbor -AddressFamily IPv4 -ErrorAction SilentlyContinue |
                Where-Object {
                    $_.State -notin @('Unreachable', 'Incomplete') -and
                    -not [string]::IsNullOrWhiteSpace($_.LinkLayerAddress) -and
                    $_.LinkLayerAddress -notin @('00-00-00-00-00-00', '00:00:00:00:00:00')
                }
            foreach ($entry in $neighbors) {
                $table[$entry.IPAddress] = $entry.LinkLayerAddress
            }
        }
        elseif ($IsLinux -and (Get-Command ip -ErrorAction SilentlyContinue)) {
            foreach ($line in (ip neigh show 2>$null)) {
                if ($line -match '\A(?<ip>\d{1,3}(?:\.\d{1,3}){3})\s+.*?\blladdr\s+(?<mac>(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2})\b') {
                    $mac = $matches['mac']
                    if ($mac -notmatch '\A(?:00[:-]){5}00\z') {
                        $table[$matches['ip']] = $mac
                    }
                }
            }
        }
        elseif ($IsMacOS -and (Get-Command arp -ErrorAction SilentlyContinue)) {
            foreach ($line in (arp -an 2>$null)) {
                if ($line -match '\((?<ip>\d{1,3}(?:\.\d{1,3}){3})\)\s+at\s+(?<mac>[0-9a-fA-F]{1,2}(?::[0-9a-fA-F]{1,2}){5})\b') {
                    $normalizedMac = (($matches['mac'] -split ':') | ForEach-Object { $_.PadLeft(2, '0') }) -join ':'
                    if ($normalizedMac -ne '00:00:00:00:00:00') {
                        $table[$matches['ip']] = $normalizedMac
                    }
                }
            }
        }

        return $table
    }

    function Test-TcpFallback {
        param(
            [string]$Address,
            [int[]]$Ports = @(443, 80),
            [int]$TimeoutMs = 1000
        )

        $parsedAddr = $null
        $isIp       = [System.Net.IPAddress]::TryParse($Address, [ref]$parsedAddr)
        if ($isIp -and $parsedAddr.IsIPv4MappedToIPv6) {
            $parsedAddr = $parsedAddr.MapToIPv4()
        }
        $family     = if ($isIp) { $parsedAddr.AddressFamily } else { [System.Net.Sockets.AddressFamily]::InterNetwork }
        $connectDst = if ($isIp) { $parsedAddr } else { $Address }

        $tcpEntries = [System.Collections.Generic.List[hashtable]]::new($Ports.Count)
        $stopwatch  = [System.Diagnostics.Stopwatch]::StartNew()
        try {
            foreach ($port in $Ports) {
                $client = [System.Net.Sockets.TcpClient]::new($family)
                try {
                    $ar = $client.BeginConnect($connectDst, $port, $null, $null)
                    $tcpEntries.Add(@{
                        Port   = $port
                        Client = $client
                        AR     = $ar
                        Handle = $ar.AsyncWaitHandle
                    })
                }
                catch [System.Net.Sockets.SocketException], [System.ArgumentException] {
                    $client.Dispose()
                    Write-Debug "TCP init failed for ${Address}:${port} - $($_.Exception.Message)"
                }
            }

            while ($tcpEntries.Count -gt 0) {
                $remaining = $TimeoutMs - [int]$stopwatch.ElapsedMilliseconds
                if ($remaining -le 0) { break }

                $idx = if ($tcpEntries.Count -eq 1) {
                    if ($tcpEntries[0].Handle.WaitOne($remaining)) { 0 } else { [System.Threading.WaitHandle]::WaitTimeout }
                }
                else {
                    [System.Threading.WaitHandle[]]$handles = [System.Threading.WaitHandle[]]::new($tcpEntries.Count)
                    for ($h = 0; $h -lt $tcpEntries.Count; $h++) {
                        $handles[$h] = $tcpEntries[$h].Handle
                    }
                    [System.Threading.WaitHandle]::WaitAny($handles, $remaining)
                }

                if ($idx -eq [System.Threading.WaitHandle]::WaitTimeout) { break }

                $done = $tcpEntries[$idx]
                $tcpEntries.RemoveAt($idx)
                try {
                    if ($done.Client.Connected) {
                        $done.Client.EndConnect($done.AR)
                        $remoteIp = $null
                        if ($done.Client.Client.RemoteEndPoint -is [System.Net.IPEndPoint]) {
                            $remoteIp = $done.Client.Client.RemoteEndPoint.Address.ToString()
                        }
                        return [pscustomobject]@{
                            Method     = "TCP/$($done.Port)"
                            ResolvedIP = $remoteIp
                        }
                    }
                }
                catch [System.Net.Sockets.SocketException] {
                    Write-Debug "TCP connect failed for ${Address}:$($done.Port) - $($_.Exception.Message)"
                }
                finally {
                    $done.Client.Dispose()
                    if ($null -ne $done.Handle) { $done.Handle.Dispose() }
                }
            }
        }
        finally {
            $stopwatch.Stop()
            foreach ($entry in $tcpEntries) {
                if ($null -ne $entry.Client) { $entry.Client.Dispose() }
                if ($null -ne $entry.Handle) { $entry.Handle.Dispose() }
            }
        }

        return [pscustomobject]@{
            Method     = "None"
            ResolvedIP = $null
        }
    }

    function Set-DtoProtocol {
        param(
            $Dto,
            [string]$Method
        )
        if ($Method -match '\AICMP \(TTL:(\d+|\?)\)\z') {
            $Dto.Protocol = "ICMP"
            if ($matches[1] -ne '?') {
                $Dto.TTL = [int]$matches[1]
            }
        }
        else {
            $Dto.Protocol = $Method
        }
    }

    $getIpSortKey = {
        param([string]$Address)
        $parsed = $null
        if ([System.Net.IPAddress]::TryParse($Address, [ref]$parsed) -and
            $parsed.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
            $b = $parsed.GetAddressBytes()
            return [uint64](
                ([uint64]$b[0] -shl 24) -bor
                ([uint64]$b[1] -shl 16) -bor
                ([uint64]$b[2] -shl 8) -bor
                ([uint64]$b[3])
            )
        }
        return [uint64]::MaxValue
    }

    $seenTargets  = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $cleanTargets = [System.Collections.Generic.List[string]]::new()
    foreach ($raw in $targets) {
        if ($null -eq $raw) { continue }
        $trimmed = $raw.Trim()
        if ($trimmed -and $seenTargets.Add($trimmed)) {
            $cleanTargets.Add($trimmed)
        }
    }
    if ($cleanTargets.Count -eq 0) {
        Write-Host "`n[*] Conclusion: Tidak ada target valid yang diberikan untuk pemindaian." @Cha
        return
    }

    $localIPs = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() |
        Where-Object { $_.OperationalStatus -eq 'Up' -and $_.NetworkInterfaceType -ne 'Loopback' } |
        ForEach-Object { $_.GetIPProperties().UnicastAddresses } |
        Where-Object { $_.Address.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork } |
        ForEach-Object { [void]$localIPs.Add($_.Address.ToString()) }

    $hostResults          = [System.Collections.ArrayList]::new()
    $dtoMeta              = [System.Collections.Generic.List[hashtable]]::new()
    $addedHosts           = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $reachableTargets     = [System.Collections.Concurrent.ConcurrentDictionary[string, string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $resolvedIpMap        = [hashtable]::new([System.StringComparer]::OrdinalIgnoreCase)
    $validNonLocalTargets = [System.Collections.Generic.List[string]]::new()
    $showMac              = $false
    $runClassification    = $false
    $askedInternalOptions = $false
    $shownLocalEndpoints  = $false

    foreach ($target in $cleanTargets) {
        if ($target -in @('localhost', '127.0.0.1', '::1')) {
            if (-not $shownLocalEndpoints) {
                $localEndpoints = @(Get-LocalEndpointInfo | Sort-Object -Property IsPrimary -Descending)

                if ($localEndpoints.Count -eq 0) {
                    Write-Host " [*] No active local network interfaces found." @Cha
                }
                else {
                    Write-Host "`nLocal Endpoints ($target):" @Net
                    foreach ($ep in $localEndpoints) {
                        $tag = if ($ep.IsPrimary) { " [Primary Route]" } else { "" }
                        Write-Host "`n Interface : $($ep.Interface)$tag" @Inc
                        Write-Host " Type      : $($ep.Type)"
                        Write-Host " IPv4      : $($ep.IPv4)"
                        if ($ep.IPv6 -ne 'N/A') {
                            Write-Host " IPv6      : $($ep.IPv6)"
                        }
                        Write-Host " Gateway   : $($ep.Gateway)"
                        Write-Host " DNS       : $($ep.DNS)"
                        Write-Host " MAC       : $($ep.MACAddress)"
                        if ($ep.SpeedMbps) {
                            Write-Host " Speed     : $($ep.SpeedMbps) Mbps"
                        }
                    }

                    $primary = $localEndpoints | Where-Object { $_.IsPrimary } | Select-Object -First 1
                    $localConclusion = if ($primary) {
                        "Ditemukan $($localEndpoints.Count) interface aktif; jalur utama (default route) menggunakan $($primary.Interface) dengan IP $($primary.IPv4) dan gateway $($primary.Gateway)."
                    }
                    else {
                        "Ditemukan $($localEndpoints.Count) interface aktif, tetapi tidak terdeteksi rute default menuju jaringan luar (mode offline/terisolasi)."
                    }
                    Write-Host "`n[*] Conclusion: $localConclusion" @Cha
                }
                $shownLocalEndpoints = $true
            }
            continue
        }

        if ($target -match "/") {
            $ipRange = @(internetProtocolRange -Subnet $target)
            $validNonLocalTargets.Add($target)
            $pendingIps = @($ipRange | Where-Object { -not $reachableTargets.ContainsKey($_) })

            if ($pendingIps.Count -gt 0) {
                $totalPending = $pendingIps.Count
                $progressStep = [Math]::Max(1, [int]($totalPending / 100))
                $doneCount    = 0

                try {
                    $pendingIps | ForEach-Object -Parallel {
                        $ip = $_
                        $localResult = $using:reachableTargets
                        $method = "None"
                        $pingSender = $null

                        try {
                            $pingSender = [System.Net.NetworkInformation.Ping]::new()
                            for ($i = 0; $i -lt 2; $i++) {
                                $reply = $pingSender.Send($ip, 1000)
                                if ($reply.Status -eq [System.Net.NetworkInformation.IPStatus]::Success) {
                                    $ttl = if ($null -ne $reply.Options -and $reply.Options.Ttl -gt 0) { $reply.Options.Ttl } else { $null }

                                    if ($null -eq $ttl) {
                                        $pingOut = if ($IsWindows) {
                                            ping -n 1 -w 1000 $ip 2>$null | Out-String
                                        }
                                        elseif ($IsMacOS) {
                                            ping -c 1 -W 1000 $ip 2>$null | Out-String
                                        }
                                        else {
                                            ping -c 1 -W 1 $ip 2>$null | Out-String
                                        }

                                        if ($pingOut -match 'ttl=(\d+)') {
                                            $ttl = $matches[1]
                                        }
                                        else {
                                            $ttl = "?"
                                        }
                                    }

                                    $method = "ICMP (TTL:$ttl)"
                                    break
                                }
                            }
                        }
                        catch [System.Net.NetworkInformation.PingException],
                              [System.Net.Sockets.SocketException],
                              [System.ComponentModel.Win32Exception] {
                            Write-Debug "ICMP failed for $ip - $($_.Exception.Message)"
                        }
                        finally {
                            if ($null -ne $pingSender) { $pingSender.Dispose() }
                        }

                        if ($method -eq "None") {
                            $tcpEntries = [System.Collections.Generic.List[hashtable]]::new(2)
                            $stopwatch  = [System.Diagnostics.Stopwatch]::StartNew()
                            try {
                                foreach ($port in @(443, 80)) {
                                    $tcpClient = [System.Net.Sockets.TcpClient]::new()
                                    try {
                                        $ar = $tcpClient.BeginConnect($ip, $port, $null, $null)
                                        $tcpEntries.Add(@{
                                            Port   = $port
                                            Client = $tcpClient
                                            AR     = $ar
                                            Handle = $ar.AsyncWaitHandle
                                        })
                                    }
                                    catch [System.Net.Sockets.SocketException], [System.ArgumentException] {
                                        $tcpClient.Dispose()
                                        Write-Debug "TCP init failed for ${ip}:${port} - $($_.Exception.Message)"
                                    }
                                }

                                while ($tcpEntries.Count -gt 0) {
                                    $remaining = 1000 - [int]$stopwatch.ElapsedMilliseconds
                                    if ($remaining -le 0) { break }

                                    $idx = if ($tcpEntries.Count -eq 1) {
                                        if ($tcpEntries[0].Handle.WaitOne($remaining)) { 0 } else { [System.Threading.WaitHandle]::WaitTimeout }
                                    }
                                    else {
                                        [System.Threading.WaitHandle[]]$handles = [System.Threading.WaitHandle[]]::new($tcpEntries.Count)
                                        for ($h = 0; $h -lt $tcpEntries.Count; $h++) {
                                            $handles[$h] = $tcpEntries[$h].Handle
                                        }
                                        [System.Threading.WaitHandle]::WaitAny($handles, $remaining)
                                    }

                                    if ($idx -eq [System.Threading.WaitHandle]::WaitTimeout) { break }

                                    $done = $tcpEntries[$idx]
                                    $tcpEntries.RemoveAt($idx)
                                    try {
                                        if ($done.Client.Connected) {
                                            $done.Client.EndConnect($done.AR)
                                            $method = "TCP/$($done.Port)"
                                            break
                                        }
                                    }
                                    catch [System.Net.Sockets.SocketException] {
                                        Write-Debug "TCP connect failed for ${ip}:$($done.Port) - $($_.Exception.Message)"
                                    }
                                    finally {
                                        $done.Client.Dispose()
                                        if ($null -ne $done.Handle) { $done.Handle.Dispose() }
                                    }
                                }
                            }
                            finally {
                                $stopwatch.Stop()
                                foreach ($entry in $tcpEntries) {
                                    if ($null -ne $entry.Client) { $entry.Client.Dispose() }
                                    if ($null -ne $entry.Handle) { $entry.Handle.Dispose() }
                                }
                            }
                        }

                        $localResult[$ip] = $method
                        $true
                    } @ThrottleCreat | ForEach-Object {
                        $doneCount++
                        if (($doneCount % $progressStep -eq 0) -or $doneCount -eq $totalPending) {
                            $pct = [int](($doneCount / $totalPending) * 100)
                            Write-Progress -Activity "Discovering hosts in $target" -Status "$doneCount / $totalPending checked" -PercentComplete $pct
                        }
                    }
                }
                finally {
                    Write-Progress -Activity "Discovering hosts in $target" -Completed
                }
            }

            $reachableCount   = 0
            $isInternalSubnet = Test-IsInternalAddress -Value $target

            if ($isInternalSubnet -and -not $askedInternalOptions) {
                $hasReachable = $false
                foreach ($ip in $ipRange) {
                    $probeResult = $null
                    if ($reachableTargets.TryGetValue($ip, [ref]$probeResult) -and $probeResult -ne "None") {
                        $hasReachable = $true
                        break
                    }
                }
                if ($hasReachable) {
                    Write-Host " [*] Internal IP Detected ($target)." @Cha
                    if ((Read-Host " [*] Show MAC Address? (Y/N)") -match '^[Yy]') { $showMac = $true }
                    if ((Read-Host " [*] Discover Switch & Router / Device OS? (Y/N)") -match '^[Yy]') { $runClassification = $true }
                    $askedInternalOptions = $true
                }
            }

            foreach ($ip in $ipRange) {
                $detectedMethod = $null
                if (-not $reachableTargets.TryGetValue($ip, [ref]$detectedMethod)) {
                    $detectedMethod = "None"
                }

                if ($detectedMethod -ne "None") {
                    $reachableCount++
                    if (-not $addedHosts.Add($ip)) { continue }

                    $dto = [HostResult]::new($ip)
                    $dto.IsReachable = $true
                    Set-DtoProtocol -Dto $dto -Method $detectedMethod

                    [void]$hostResults.Add($dto)
                    $dtoMeta.Add(@{
                        Dto        = $dto
                        LookupIp   = $ip
                        IsInternal = $isInternalSubnet
                    })
                }
            }

            if ($reachableCount -eq 0) {
                Write-Host " [*] Layer 3 ICMP Checked." @Dim
                Write-Host " [*] Layer 4 TCP Checked." @Dim
                Write-Host " [*] All IPs in subnet $target are not reachable." @Cha
            }
        }
        else {
            if (-not (Test-IsValidTarget -Value $target)) {
                Write-Host "$target is not reachable" @Cha
                continue
            }

            $validNonLocalTargets.Add($target)
            $resolvedIp = $null
            $method = $null

            if (-not $reachableTargets.TryGetValue($target, [ref]$method)) {
                $method = "None"
                $pingSingle = $null
                try {
                    $pingSingle = [System.Net.NetworkInformation.Ping]::new()
                    for ($i = 0; $i -lt 2; $i++) {
                        $reply = $pingSingle.Send($target, 1000)
                        if ($reply.Status -eq [System.Net.NetworkInformation.IPStatus]::Success) {
                            if ($null -ne $reply.Address -and $reply.Address.ToString() -ne '0.0.0.0') {
                                $resolvedIp = $reply.Address.ToString()
                            }

                            $ttl = if ($null -ne $reply.Options -and $reply.Options.Ttl -gt 0) { $reply.Options.Ttl } else { $null }

                            if ($null -eq $ttl) {
                                $pingOut = if ($IsWindows) {
                                    ping -n 1 -w 1000 $target 2>$null | Out-String
                                }
                                elseif ($IsMacOS) {
                                    ping -c 1 -W 1000 $target 2>$null | Out-String
                                }
                                else {
                                    ping -c 1 -W 1 $target 2>$null | Out-String
                                }

                                if ($pingOut -match 'ttl=(\d+)') {
                                    $ttl = $matches[1]
                                }
                                else {
                                    $ttl = "?"
                                }
                            }

                            $method = "ICMP (TTL:$ttl)"
                            break
                        }
                    }
                }
                catch [System.Net.NetworkInformation.PingException],
                      [System.Net.Sockets.SocketException],
                      [System.ComponentModel.Win32Exception] {
                    Write-Debug "ICMP failed for $target - $($_.Exception.Message)"
                }
                finally {
                    if ($null -ne $pingSingle) { $pingSingle.Dispose() }
                }

                if ($method -eq "None") {
                    Write-Host " [*] Layer ICMP possible blocked for $target." @Cha
                    Write-Host " [*] Attempting Layer 4 (TCP)..." @Inc
                    $tcpResult = Test-TcpFallback -Address $target -Ports @(443, 80) -TimeoutMs 1000
                    $method = $tcpResult.Method
                    if ($tcpResult.ResolvedIP) {
                        $resolvedIp = $tcpResult.ResolvedIP
                    }
                }

                $reachableTargets[$target] = $method
            }

            if ($method -ne "None") {
                $lookupIp         = if ($resolvedIp) { $resolvedIp } else { $target }
                $resolvedIpMap[$target] = $lookupIp
                $isInternalSingle = Test-IsInternalAddress -Value $lookupIp

                if ($isInternalSingle -and -not $askedInternalOptions) {
                    Write-Host " [*] Internal IP Detected ($target)." @Cha
                    if ((Read-Host " [*] Show MAC Address? (Y/N)") -match '^[Yy]') { $showMac = $true }
                    if ((Read-Host " [*] Discover Switch & Router / Device OS? (Y/N)") -match '^[Yy]') { $runClassification = $true }
                    $askedInternalOptions = $true
                }

                if ($addedHosts.Add($target)) {
                    $dto = [HostResult]::new($target)
                    $dto.IsReachable = $true
                    Set-DtoProtocol -Dto $dto -Method $method

                    [void]$hostResults.Add($dto)
                    $dtoMeta.Add(@{
                        Dto        = $dto
                        LookupIp   = $lookupIp
                        IsInternal = $isInternalSingle
                    })
                }
            }
            else {
                Write-Host "$target is not reachable" @Cha
            }
        }
    }

    $nonLocalTargets = @($cleanTargets | Where-Object { $_ -notin @('localhost', '127.0.0.1', '::1') })
    if ($nonLocalTargets.Count -eq 0) {
        return
    }

    if ($validNonLocalTargets.Count -eq 0) {
        Write-Host "`n[*] Conclusion: Tidak ada target valid yang dapat dipindai." @Cha
        return
    }

    if (($showMac -or $runClassification) -and $dtoMeta.Count -gt 0) {
        $hasInternalDto = $false
        foreach ($item in $dtoMeta) {
            if ($item.IsInternal) {
                $hasInternalDto = $true
                break
            }
        }

        $neighborTable = if ($hasInternalDto) {
            Get-NeighborTable
        }
        else {
            $null
        }

        foreach ($item in $dtoMeta) {
            $macResult = if ($item.IsInternal -and $null -ne $neighborTable -and $neighborTable.ContainsKey($item.LookupIp)) {
                $neighborTable[$item.LookupIp]
            }
            else {
                $null
            }
            $item.Dto.MACAddress = if ($macResult) { $macResult } else { "N/A" }

            if ($runClassification) {
                $item.Dto.InferClassification($localIPs.Contains($item.LookupIp))
            }
        }
    }

    if ($VerbosePreference -ne 'SilentlyContinue') {
        Write-Host "`nReachable Hosts:" @Net
        foreach ($ip in ($reachableTargets.Keys | Sort-Object -Property { & $getIpSortKey $_ }, { $_ })) {
            $probeResult = $null
            if ($reachableTargets.TryGetValue($ip, [ref]$probeResult) -and $probeResult -ne "None") {
                Write-Host " - $ip ($probeResult)"
            }
        }
    }

    hostResultTable -Results $hostResults -ShowMac $showMac -ShowClassification $runClassification

    $scopeTargets = @($validNonLocalTargets | ForEach-Object {
        if ($resolvedIpMap.ContainsKey($_)) { $resolvedIpMap[$_] } else { $_ }
    })
    $internalTargetList = @($scopeTargets | Where-Object { Test-IsInternalAddress -Value $_ })
    $publicTargetList   = @($scopeTargets | Where-Object { -not (Test-IsInternalAddress -Value $_) })

    $scopeSegmentText = if ($internalTargetList.Count -gt 0 -and $publicTargetList.Count -eq 0) {
        "internal"
    }
    elseif ($publicTargetList.Count -gt 0 -and $internalTargetList.Count -eq 0) {
        "publik"
    }
    else {
        "campuran (internal dan publik)"
    }

    $summaryParams = @{
        Targets           = @($validNonLocalTargets)
        HostResults       = $hostResults
        TotalScannedCount = $reachableTargets.Count
        ScopeSegment      = $scopeSegmentText
        LocalIPs          = @($localIPs)
        ShowMac           = $showMac
        RunClassification = $runClassification
    }
    $conclusionParagraph = Get-DiscoverSummary @summaryParams

    Write-Host "`n[*] Conclusion: $conclusionParagraph" @Cha
}