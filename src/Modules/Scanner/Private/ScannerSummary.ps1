function Get-ScannerSummary {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [string[]]$Targets,

        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [object[]]$OpenPorts,

        [string]$SingleTargetResolvedIP = "",

        [ValidateSet('internal', 'publik', 'campuran (internal dan publik)')]
        [string]$ScopeSegment = 'publik',

        [int[]]$SpecificPorts = @(),

        [bool]$QuickScan = $false,

        [bool]$HasRange = $false,

        [int]$PMin = 1,

        [int]$PMax = 65535,

        [int]$TotalPorts = 0,

        [bool]$Layer7Executed = $false
    )

    if ($Targets.Count -eq 0) {
        return "Tidak ada target valid yang diberikan untuk pemindaian."
    }

    $targetDescriptor = if ($Targets.Count -eq 1) {
        $singleT = $Targets[0]
        if (-not [string]::IsNullOrWhiteSpace($SingleTargetResolvedIP) -and $SingleTargetResolvedIP -ne $singleT) {
            "target $ScopeSegment $singleT ($SingleTargetResolvedIP)"
        }
        else {
            "target $ScopeSegment $singleT"
        }
    }
    else {
        "$($Targets.Count) target $ScopeSegment ($($Targets -join ', '))"
    }

    $hasSpecificPorts = ($SpecificPorts.Count -gt 0)
    $scanScopeText = if ($QuickScan) {
        "pada daftar port utama (Quick Scan)"
    }
    elseif ($hasSpecificPorts -and $HasRange) {
        "pada rentang port $PMin-$PMax serta $($SpecificPorts.Count) port spesifik ($($SpecificPorts -join ', '))"
    }
    elseif ($hasSpecificPorts) {
        "pada $($SpecificPorts.Count) port spesifik ($($SpecificPorts -join ', '))"
    }
    elseif ($HasRange) {
        "pada rentang port $PMin-$PMax"
    }
    elseif ($TotalPorts -gt 0) {
        "pada $TotalPorts port terdaftar"
    }
    else {
        "pada cakupan port yang dikonfigurasi"
    }

    $openPortList = @($OpenPorts | Where-Object { $null -ne $_ })
    if ($openPortList.Count -eq 0) {
        $mitigationZeroOpen = if ($ScopeSegment -eq "internal") {
            "sehingga validasi Layer 7 tidak diperlukan dan host kemungkinan dalam kondisi tidak aktif, tidak menjalankan layanan TCP pada port uji, atau terlindungi aturan firewall lokal."
        }
        else {
            "sehingga validasi Layer 7 tidak diperlukan dan host kemungkinan dilindungi kebijakan firewall perimeter yang menyaring koneksi masuk atau sedang tidak aktif pada port yang diuji."
        }

        return "Pemindaian Layer 4 terhadap $targetDescriptor $scanScopeText tidak menemukan satu pun port TCP yang berstatus terbuka (seluruh koneksi timeout atau ditolak), $mitigationZeroOpen"
    }

    $layer7StatusText = if ($Layer7Executed) {
        "dengan validasi lanjutan Layer 7 telah dijalankan untuk memverifikasi respons layanan aplikasi aktif"
    }
    else {
        "sementara validasi lanjutan Layer 7 tidak dijalankan sehingga identifikasi layanan masih berbasis pemetaan port IANA Layer 4"
    }

    $formattedOpenItems = @()
    if ($Targets.Count -eq 1) {
        $sortedSinglePorts = $openPortList | Sort-Object { [int]$_.Port }
        $formattedOpenItems = @($sortedSinglePorts | ForEach-Object {
            $svcName = if (-not [string]::IsNullOrWhiteSpace($_.L4_Service) -and $_.L4_Service -ne 'Unknown') { $_.L4_Service } else { "Unknown" }
            "$($_.Port) ($svcName)"
        })
    }
    else {
        $groupedByHost = $openPortList | Group-Object -Property Host
        $formattedOpenItems = @($groupedByHost | ForEach-Object {
            $hName = $_.Name
            $hPorts = ($_.Group | Sort-Object { [int]$_.Port } | ForEach-Object {
                $svcName = if (-not [string]::IsNullOrWhiteSpace($_.L4_Service) -and $_.L4_Service -ne 'Unknown') { $_.L4_Service } else { "Unknown" }
                "$($_.Port)/$svcName"
            }) -join ", "
            "$hName [$hPorts]"
        })
    }

    $maxDisplayItems = 8
    $portsSummaryText = if ($formattedOpenItems.Count -le $maxDisplayItems) {
        if ($formattedOpenItems.Count -eq 1) {
            $formattedOpenItems[0]
        }
        elseif ($formattedOpenItems.Count -eq 2) {
            "$($formattedOpenItems[0]) dan $($formattedOpenItems[1])"
        }
        else {
            "$($formattedOpenItems[0..($formattedOpenItems.Count - 2)] -join ', '), dan $($formattedOpenItems[-1])"
        }
    }
    else {
        $shownSubset = $formattedOpenItems[0..($maxDisplayItems - 1)] -join ', '
        $remainingCount = $formattedOpenItems.Count - $maxDisplayItems
        $remainingLabel = if ($Targets.Count -eq 1) { "port terbuka lainnya" } else { "host lainnya" }
        "$shownSubset, serta $remainingCount $remainingLabel"
    }

    $sensitivePortNums = @(21, 22, 23, 25, 110, 135, 139, 143, 445, 1433, 1521, 3306, 3389, 5432, 5900, 5985, 5986, 6379, 27017)
    $exposedSensitive  = @($openPortList | Where-Object { [int]$_.Port -in $sensitivePortNums })
    $unknownServices   = @($openPortList | Where-Object { [string]::IsNullOrWhiteSpace($_.L4_Service) -or $_.L4_Service -eq 'Unknown' })

    $mitigationOpenText = if ($exposedSensitive.Count -gt 0) {
        $sensList = (
            $exposedSensitive |
            Sort-Object { [int]$_.Port } |
            ForEach-Object {
                $svcName = if (-not [string]::IsNullOrWhiteSpace($_.L4_Service) -and $_.L4_Service -ne 'Unknown') { $_.L4_Service } else { "Unknown" }
                "$($_.Port) ($svcName)"
            } |
            Select-Object -Unique
        ) -join ", "

        if ($ScopeSegment -eq "internal") {
            "sehingga teridentifikasi eksposur layanan administrasi, berbagi berkas, atau basis data pada segmen internal ($sensList) yang perlu dipastikan pembatasan aksesnya sesuai kebijakan segmentasi jaringan."
        }
        else {
            "sehingga teridentifikasi eksposur layanan sensitif pada perimeter publik ($sensList) yang disarankan untuk segera dibatasi melalui firewall/IP whitelisting apabila tidak ditujukan untuk akses eksternal."
        }
    }
    elseif ($unknownServices.Count -gt 0 -and -not $Layer7Executed) {
        "sehingga disarankan untuk menjalankan pemeriksaan banner atau inspeksi Layer 7 guna memastikan identitas layanan non-standar (Unknown) yang aktif serta kesesuaiannya dengan inventaris aset resmi."
    }
    else {
        if ($ScopeSegment -eq "internal") {
            "sehingga disarankan untuk mencocokkan layanan aktif tersebut dengan daftar layanan yang diizinkan pada host internal guna memastikan tidak ada servis tidak sah yang berjalan."
        }
        else {
            "sehingga disarankan untuk memverifikasi kelayakan eksposur layanan tersebut pada perimeter publik serta memastikan konfigurasi keamanan aplikasinya telah diperkeras."
        }
    }

    return "Pemindaian Layer 4 terhadap $targetDescriptor $scanScopeText menemukan $($openPortList.Count) port terbuka, yaitu $portsSummaryText, $layer7StatusText, $mitigationOpenText"
}