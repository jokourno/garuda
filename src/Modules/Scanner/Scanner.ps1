. "$([System.IO.Path]::Combine($PSScriptRoot, 'Private', 'ScannerApplication.ps1'))"
. "$([System.IO.Path]::Combine($PSScriptRoot, 'Private', 'PopulatePortsHash.ps1'))"
. "$([System.IO.Path]::Combine($PSScriptRoot, 'Private', 'UpdatePortDatabase.ps1'))"
. "$([System.IO.Path]::Combine($PSScriptRoot, 'Private', 'PortToScan.ps1'))"
. "$([System.IO.Path]::Combine($PSScriptRoot, 'Private', 'ScannerSummary.ps1'))"

function scanner {
    [CmdletBinding()]
    param(
        [string[]]$targets,
        [switch]$quickScan,
        [int]$pMin = 1,
        [int]$pMax = 65535,
        [string[]]$ports
    )

    $hasPMin = $PSBoundParameters.ContainsKey('pMin')
    $hasPMax = $PSBoundParameters.ContainsKey('pMax')

    function Test-IsInternalIPAddress {
        param([System.Net.IPAddress]$Address)
        if ($null -eq $Address) { return $false }

        $addr = if ($Address.IsIPv4MappedToIPv6) { $Address.MapToIPv4() } else { $Address }
        if ([System.Net.IPAddress]::IsLoopback($addr)) { return $true }

        if ($addr.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
            $b = $addr.GetAddressBytes()
            return (
                ($b[0] -eq 10) -or
                ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or
                ($b[0] -eq 192 -and $b[1] -eq 168) -or
                ($b[0] -eq 169 -and $b[1] -eq 254) -or
                ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127)
            )
        }

        if ($addr.IsIPv6LinkLocal) { return $true }
        $v6Bytes = $addr.GetAddressBytes()
        return (($v6Bytes[0] -band 0xFE) -eq 0xFC)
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
                [uint64]$b[3]
            )
        }
        return [uint64]::MaxValue
    }

    function scannerTransport {
        $seenTargets  = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $cleanTargets = [System.Collections.Generic.List[string]]::new()
        foreach ($rawTarget in $targets) {
            $trimmed = if ($null -ne $rawTarget) { $rawTarget.Trim() } else { "" }
            if (-not [string]::IsNullOrWhiteSpace($trimmed) -and $seenTargets.Add($trimmed)) {
                $cleanTargets.Add($trimmed)
            }
        }

        if ($cleanTargets.Count -eq 0) {
            Write-Host "You must specify at least one target with -targets.`nExiting now." @Pen
            return
        }

        $portsHashTable = updatePortDatabase

        $hasSpecificPortInput = (@($ports | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })).Count -gt 0
        $hasRange             = ($hasPMin -or $hasPMax)
        $portScanParams = @{
            QuickScan = $quickScan
            Ports     = $ports
            PMin      = $pMin
            PMax      = $pMax
            HasRange  = $hasRange
        }
        $portsToScan = @(portToScan @portScanParams)
        $totalPorts  = $portsToScan.Count

        $specificPorts = [int[]]@()
        if (-not $quickScan -and $hasSpecificPortInput) {
            if (-not $hasRange) {
                $specificPorts = $portsToScan
            }
            else {
                $specificPortSet = [System.Collections.Generic.HashSet[int]]::new()
                foreach ($entry in $ports) {
                    if ([string]::IsNullOrWhiteSpace($entry)) { continue }
                    foreach ($token in ($entry -split ',')) {
                        $trimmed = $token.Trim()
                        $parsedPort = 0
                        if ([int]::TryParse($trimmed, [ref]$parsedPort) -and $parsedPort -ge 1 -and $parsedPort -le 65535) {
                            [void]$specificPortSet.Add($parsedPort)
                        }
                    }
                }
                $specArr = [int[]]::new($specificPortSet.Count)
                $specificPortSet.CopyTo($specArr)
                [System.Array]::Sort($specArr)
                $specificPorts = $specArr
            }
        }

        $result            = [System.Collections.Concurrent.ConcurrentDictionary[string, object]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $resolvedTargetMap = [hashtable]::new([System.StringComparer]::OrdinalIgnoreCase)
        $resolvedIpObjMap  = [hashtable]::new([System.StringComparer]::OrdinalIgnoreCase)

        foreach ($target in $cleanTargets) {
            try {
                $addresses = [System.Net.Dns]::GetHostAddresses($target)
                if ($null -eq $addresses -or $addresses.Count -eq 0) {
                    throw "No IP address returned."
                }

                $resolvedIP = ($addresses | Where-Object {
                    $_.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork
                } | Select-Object -First 1) ?? $addresses[0]

                $targetIPString = $resolvedIP.IPAddressToString
                $targetFamily   = $resolvedIP.AddressFamily

                $resolvedTargetMap[$target] = $targetIPString
                $resolvedIpObjMap[$target]  = $resolvedIP
            }
            catch {
                Write-Warning "Failed to find IP for host: $target. Skipping this target..."
                continue
            }

            if ($totalPorts -gt 0) {
                $isInternalTarget = Test-IsInternalIPAddress -Address $resolvedIP
                $timeoutMs        = if ($isInternalTarget) { 100 } else { 500 }
                $progressStep     = [Math]::Max(1, [int]($totalPorts / 100))
                $doneCount        = 0

                try {
                    $portsToScan | ForEach-Object -Parallel {
                        $portInt        = [int]$_
                        $Target         = $using:target
                        $ipAddr         = $using:resolvedIP
                        $TargetFamily   = $using:targetFamily
                        $portsHashTable = $using:portsHashTable
                        $localResult    = $using:result
                        $timeoutMs      = $using:timeoutMs

                        $obj        = $null
                        $connect    = $null
                        $waitHandle = $null

                        try {
                            $obj = [System.Net.Sockets.Socket]::new(
                                $TargetFamily,
                                [System.Net.Sockets.SocketType]::Stream,
                                [System.Net.Sockets.ProtocolType]::Tcp
                            )
                            $obj.NoDelay = $true

                            $endpoint   = [System.Net.IPEndPoint]::new($ipAddr, $portInt)
                            $connect    = $obj.BeginConnect($endpoint, $null, $null)
                            $waitHandle = $connect.AsyncWaitHandle

                            if (-not $waitHandle.WaitOne($timeoutMs)) {
                                Write-Verbose -Message "$Target port $portInt Closed - Timeout"
                            }
                            elseif ($obj.Connected) {
                                $obj.EndConnect($connect)
                                Write-Verbose -Message "$Target port $portInt Open"

                                $svcParts = if ($portsHashTable.ContainsKey($portInt)) {
                                    $portsHashTable[$portInt]
                                }
                                else {
                                    @("Unknown", "Unknown")
                                }
                                $svcName = if ($svcParts.Count -ge 1 -and -not [string]::IsNullOrWhiteSpace($svcParts[0])) { $svcParts[0] } else { "Unknown" }
                                $svcDesc = if ($svcParts.Count -ge 2 -and -not [string]::IsNullOrWhiteSpace($svcParts[1])) { $svcParts[1] } else { "Unknown" }

                                $r = [PSCustomObject]@{
                                    Host                        = $Target
                                    Port                        = $portInt
                                    State                       = "Open"
                                    L4_Service                  = $svcName
                                    "IANA Standard Description" = $svcDesc
                                }

                                $localResult["${Target}:${portInt}"] = $r
                            }
                            else {
                                Write-Verbose -Message "$Target port $portInt Closed - Refused"
                            }
                        }
                        catch [System.Net.Sockets.SocketException] {
                            Write-Verbose -Message "$Target port $portInt Closed - $($_.Exception.Message)"
                        }
                        catch {
                            Write-Verbose -Message "$Target port $portInt Error: $($_.Exception.Message)"
                        }
                        finally {
                            if ($null -ne $obj)        { $obj.Dispose() }
                            if ($null -ne $waitHandle) { $waitHandle.Dispose() }
                        }

                        $true
                    } @ThrottleCreat | ForEach-Object {
                        $doneCount++
                        if (($doneCount % $progressStep -eq 0) -or $doneCount -eq $totalPorts) {
                            $pct = [int](($doneCount / $totalPorts) * 100)
                            Write-Progress -Activity "Scanning $target ($targetIPString)" -Status "$doneCount / $totalPorts ports checked" -PercentComplete $pct
                        }
                    }
                }
                finally {
                    Write-Progress -Activity "Scanning $target ($targetIPString)" -Completed
                }
            }
        }

        Write-Host "`n[+] Layer 4 Scan Results:" @App

        $phase1Data = @(
            $result.Values |
            Sort-Object -Property { & $getIpSortKey $(if ($resolvedTargetMap.ContainsKey($_.Host)) { $resolvedTargetMap[$_.Host] } else { $_.Host }) }, Host, { [int]$_.Port }
        )

        $phase1Data | ForEach-Object {
            $dto = [HostResult]::new($_.Host)
            $dto.Port = [int]$_.Port
            $dto.State = $_.State
            $dto.Service = $_.L4_Service
            $dto.IANADescription = $_."IANA Standard Description"
            $dto
        } | Select-Object IPAddress, Port, State, Service, IANADescription | Format-Table -AutoSize

        $openPorts      = @($phase1Data | Where-Object { $_.State -eq "Open" })
        $layer7Executed = $false

        if ($openPorts.Count -gt 0) {
            Write-Host ""
            $answer = Read-Host "There are $($openPorts.Count) open ports. Proceed with Layer 7 validation? (y/n)"
            if ($answer -match "^y") {
                $layer7Executed = $true
                scannerApplication -OpenPorts $openPorts
            }
            else {
                Write-Host "Scanning stopped at Layer 4."
            }
        }
        else {
            Write-Host "`nNo open ports were found for Layer 7 validation." @Cha
            Write-Host "[*] Possible reasons for empty results:" @Dim
            Write-Host " 1. Target Firewall/WAF/IPS packet drop." @Dim
            Write-Host " 2. Network latency exceeded timeout limit." @Dim
            Write-Host " 3. Local gateway NAT buffer overflow." @Dim
            Write-Host " 4. Outbound traffic rate-limited by ISP." @Dim
            Write-Host " 5. Local socket or thread exhaustion." @Dim
        }

        $internalCount = 0
        $publicCount   = 0
        foreach ($t in $cleanTargets) {
            $parsedAddr = $null
            if ($resolvedIpObjMap.ContainsKey($t)) {
                $parsedAddr = $resolvedIpObjMap[$t]
            }
            else {
                [void][System.Net.IPAddress]::TryParse($t, [ref]$parsedAddr)
            }

            if (Test-IsInternalIPAddress -Address $parsedAddr) { $internalCount++ } else { $publicCount++ }
        }

        $scopeSegmentText = if ($internalCount -gt 0 -and $publicCount -eq 0) {
            "internal"
        }
        elseif ($publicCount -gt 0 -and $internalCount -eq 0) {
            "publik"
        }
        else {
            "campuran (internal dan publik)"
        }

        $singleResolvedIP = if ($cleanTargets.Count -eq 1 -and $resolvedTargetMap.ContainsKey($cleanTargets[0])) {
            $resolvedTargetMap[$cleanTargets[0]]
        }
        else {
            ""
        }

        $summaryParams = @{
            Targets                = @($cleanTargets)
            OpenPorts              = $openPorts
            SingleTargetResolvedIP = $singleResolvedIP
            ScopeSegment           = $scopeSegmentText
            SpecificPorts          = $specificPorts
            QuickScan              = [bool]$quickScan
            HasRange               = ($hasPMin -or $hasPMax)
            PMin                   = $pMin
            PMax                   = $pMax
            TotalPorts             = $totalPorts
            Layer7Executed         = $layer7Executed
        }
        $conclusionParagraph = Get-ScannerSummary @summaryParams

        Write-Host "`n[*] Conclusion: $conclusionParagraph" @Cha
    }

    scannerTransport
}