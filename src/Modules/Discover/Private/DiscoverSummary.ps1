function Get-DiscoverSummary {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [string[]]$Targets,

        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [object[]]$HostResults,

        [Parameter(Mandatory = $true)]
        [int]$TotalScannedCount,

        [ValidateSet('internal', 'publik', 'campuran (internal dan publik)')]
        [string]$ScopeSegment = 'publik',

        [string[]]$LocalIPs = @(),

        [bool]$ShowMac = $false,

        [bool]$RunClassification = $false
    )

    if ($Targets.Count -eq 0) {
        return "Tidak ada target valid yang diberikan untuk pemindaian."
    }

    $getClassValue = {
        param($obj)
        foreach ($propName in @('InferredClassification', 'Classification', 'DeviceType', 'OS', 'Category', 'Role')) {
            $prop = $obj.PSObject.Properties[$propName]
            if ($null -ne $prop -and -not [string]::IsNullOrWhiteSpace([string]$prop.Value)) {
                return ([string]$prop.Value).Trim()
            }
        }
        return $null
    }

    $results             = @($HostResults)
    $totalReachableCount = $results.Count
    $hasSubnetTarget     = (@($Targets | Where-Object { $_ -match '/' })).Count -gt 0
    $isSingleTargetScan  = ($Targets.Count -eq 1) -and (-not $hasSubnetTarget)

    $targetDescriptor = if ($Targets.Count -eq 1) {
        if ($hasSubnetTarget) {
            "subnet $ScopeSegment $($Targets[0])"
        }
        else {
            "target $ScopeSegment $($Targets[0])"
        }
    }
    else {
        "$($Targets.Count) cakupan target $ScopeSegment ($($Targets -join ', '))"
    }

    if ($totalReachableCount -eq 0) {
        $mitigationUnreachable = if ($ScopeSegment -eq "internal") {
            "sehingga kemungkinan segmen jaringan atau host tersebut dalam kondisi tidak aktif, terisolasi oleh aturan VLAN/firewall lokal, atau tidak memiliki rute balik ke mesin pemindai."
        }
        else {
            "sehingga kemungkinan host sedang tidak aktif, dilindungi kebijakan firewall perimeter yang memblokir ICMP serta port web standar, atau tidak dapat dijangkau dari jalur jaringan saat ini."
        }

        return "Pemindaian terhadap $targetDescriptor tidak menemukan satu pun host yang merespons baik melalui pemeriksaan Layer 3 ICMP maupun fallback Layer 4 TCP (port 80/443) dari total $TotalScannedCount alamat yang diperiksa, $mitigationUnreachable"
    }

    $broadcastHosts = @($results | Where-Object {
        (($_.MACAddress -replace ':', '-') -eq 'FF-FF-FF-FF-FF-FF') -or ((& $getClassValue $_) -eq 'Broadcast')
    })
    $activeDevices = @($results | Where-Object {
        (($_.MACAddress -replace ':', '-') -ne 'FF-FF-FF-FF-FF-FF') -and ((& $getClassValue $_) -ne 'Broadcast')
    })

    $discoveredCountPhrase = if ($broadcastHosts.Count -gt 0) {
        if ($activeDevices.Count -gt 0) {
            "$($activeDevices.Count) perangkat aktif (serta $($broadcastHosts.Count) alamat Broadcast)"
        }
        else {
            "$($broadcastHosts.Count) alamat Broadcast tanpa respons perangkat unicast"
        }
    }
    else {
        "$($activeDevices.Count) host aktif"
    }

    $icmpHosts = @($results | Where-Object { $_.Protocol -eq 'ICMP' })
    $tcpHosts  = @($results | Where-Object { $_.Protocol -like 'TCP*' })

    $tcpPortSummary = if ($tcpHosts.Count -gt 0) {
        $groupedPorts = $tcpHosts | Group-Object -Property Protocol | Sort-Object Count -Descending | ForEach-Object {
            if ($tcpHosts.Count -gt 1) { "$($_.Name) ($($_.Count))" } else { $_.Name }
        }
        $groupedPorts -join ", "
    }
    else {
        ""
    }

    $protocolDetailText = if ($isSingleTargetScan) {
        $singleItem = $results[0]
        if ($singleItem.Protocol -eq 'ICMP') {
            $ttlNote = if ($singleItem.TTL) { " (TTL: $($singleItem.TTL))" } else { "" }
            "merespons melalui pemeriksaan Layer 3 ICMP$ttlNote"
        }
        else {
            "merespons melalui jalur fallback Layer 4 $($singleItem.Protocol) setelah pemeriksaan ICMP tidak mendapatkan balasan (mengindikasikan adanya penyaringan trafik ping oleh firewall host)"
        }
    }
    else {
        if ($icmpHosts.Count -gt 0 -and $tcpHosts.Count -gt 0) {
            "terdiri atas $($icmpHosts.Count) host yang merespons melalui ICMP dan $($tcpHosts.Count) host melalui fallback $tcpPortSummary (mengindikasikan adanya penyaringan ICMP oleh firewall lokal)"
        }
        elseif ($icmpHosts.Count -gt 0) {
            "seluruhnya merespons normal melalui pemeriksaan Layer 3 ICMP"
        }
        else {
            "seluruhnya terdeteksi melalui jalur fallback Layer 4 $tcpPortSummary karena pemeriksaan Layer 3 ICMP tidak mendapatkan respons"
        }
    }

    $macContextText = ""
    if ($ShowMac -and $activeDevices.Count -gt 0) {
        $isLocalSelfClosure = {
            param($h)
            $cls = & $getClassValue $h
            $ipVal = if ($h.PSObject.Properties['IPAddress']) { $h.IPAddress } elseif ($h.PSObject.Properties['IP']) { $h.IP } else { $null }
            return ($cls -like 'Local Host*') -or ($null -ne $ipVal -and ($LocalIPs -contains [string]$ipVal))
        }

        $unicastMacHosts = @($activeDevices | Where-Object {
            $normalizedMac = ($_.MACAddress -replace ':', '-').ToUpperInvariant()
            -not [string]::IsNullOrWhiteSpace($_.MACAddress) -and
            $_.MACAddress -ne 'N/A' -and
            $normalizedMac -notin @('FF-FF-FF-FF-FF-FF', '00-00-00-00-00-00')
        })
        $localSelfHosts = @($activeDevices | Where-Object {
            (& $isLocalSelfClosure $_) -and
            ([string]::IsNullOrWhiteSpace($_.MACAddress) -or $_.MACAddress -eq 'N/A')
        })

        if ($isSingleTargetScan) {
            $singleItem = $activeDevices[0]
            $singleMac  = $singleItem.MACAddress
            if (& $isLocalSelfClosure $singleItem) {
                $macContextText = ", yang merupakan perangkat lokal ini sendiri (Local Host) pada segmen Layer 2"
            }
            elseif (-not [string]::IsNullOrWhiteSpace($singleMac) -and $singleMac -ne 'N/A') {
                $macContextText = ", dengan alamat MAC $singleMac terdeteksi yang mengonfirmasi host berada dalam segmen Layer 2 lokal yang sama"
            }
            else {
                $macContextText = ", dengan alamat MAC tidak tercatat di tabel ARP lokal (menandakan akses melewati router/hop Layer 3)"
            }
        }
        else {
            $totalLayer2Local = $unicastMacHosts.Count + $localSelfHosts.Count
            if ($localSelfHosts.Count -gt 0) {
                if ($totalLayer2Local -eq $activeDevices.Count) {
                    $macContextText = ", dengan seluruh perangkat (termasuk Local Host) terkonfirmasi berada dalam segmen Layer 2 lokal yang sama"
                }
                else {
                    $macContextText = ", dengan $totalLayer2Local perangkat (termasuk Local Host) terkonfirmasi berada dalam segmen Layer 2 lokal yang sama"
                }
            }
            elseif ($unicastMacHosts.Count -eq $activeDevices.Count) {
                $macContextText = ", dengan seluruh alamat MAC berhasil dipetakan pada segmen broadcast Layer 2 lokal"
            }
            elseif ($unicastMacHosts.Count -gt 0) {
                $macContextText = ", dengan $($unicastMacHosts.Count) dari $($activeDevices.Count) perangkat terdeteksi alamat MAC-nya dalam segmen Layer 2 lokal"
            }
            else {
                $macContextText = ", tanpa resolusi alamat MAC lokal karena seluruh target berada di balik rute Layer 3"
            }
        }
    }

    $classificationContextText = ""
    if ($RunClassification -and $activeDevices.Count -gt 0) {
        $classCounts = @{}
        foreach ($item in $activeDevices) {
            $classVal = & $getClassValue $item
            if (-not [string]::IsNullOrWhiteSpace($classVal) -and $classVal -notin @('Unknown', 'N/A', '-', 'Broadcast')) {
                if (-not $classCounts.ContainsKey($classVal)) { $classCounts[$classVal] = 0 }
                $classCounts[$classVal]++
            }
        }

        if ($classCounts.Count -gt 0) {
            if ($isSingleTargetScan) {
                $singleClass = ($classCounts.Keys | Select-Object -First 1)
                $classificationContextText = ", dan terklasifikasi sebagai $singleClass"
            }
            else {
                $classItems = @($classCounts.GetEnumerator() | Sort-Object Value -Descending | ForEach-Object {
                    "$($_.Value) $($_.Key)"
                })
                $classJoined = if ($classItems.Count -eq 1) {
                    $classItems[0]
                }
                elseif ($classItems.Count -eq 2) {
                    "$($classItems[0]) dan $($classItems[1])"
                }
                else {
                    "$($classItems[0..($classItems.Count - 2)] -join ', '), dan $($classItems[-1])"
                }
                $classificationContextText = ", serta komposisi perangkat mencakup $classJoined"
            }
        }
    }

    $mitigationActionText = if ($ScopeSegment -eq "internal") {
        if ($isSingleTargetScan) {
            "sehingga konektivitas dasar menuju host tersebut dinyatakan aktif dan pemeriksaan lanjutan dapat difokuskan pada verifikasi layanan spesifik atau kesesuaian aset internal."
        }
        elseif ($tcpHosts.Count -gt 0) {
            "sehingga disarankan untuk mencocokkan seluruh perangkat aktif dengan inventaris aset resmi (asset baseline) serta memverifikasi kebijakan firewall pada host yang memblokir ICMP."
        }
        else {
            "sehingga disarankan untuk mencocokkan daftar perangkat aktif tersebut dengan inventaris aset resmi guna memastikan tidak terdapat perangkat tidak dikenal pada segmen jaringan."
        }
    }
    elseif ($ScopeSegment -eq "publik") {
        "sehingga disarankan untuk memverifikasi kelayakan eksposur layanan pada perimeter serta meninjau reputasi alamat IP apabila tidak termasuk dalam daftar aset resmi."
    }
    else {
        "sehingga disarankan untuk memverifikasi daftar host internal terhadap inventaris aset resmi sekaligus mengaudit eksposur layanan pada target publik yang terdeteksi aktif."
    }

    if ($isSingleTargetScan) {
        return "Pemindaian terhadap $targetDescriptor mengonfirmasi bahwa host dalam status aktif dan $protocolDetailText$macContextText$classificationContextText, $mitigationActionText"
    }

    return "Pemindaian terhadap $targetDescriptor berhasil menemukan $discoveredCountPhrase dari $TotalScannedCount alamat yang diperiksa, $protocolDetailText$macContextText$classificationContextText, $mitigationActionText"
}