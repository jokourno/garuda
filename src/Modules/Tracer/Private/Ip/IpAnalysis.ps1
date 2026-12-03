function Get-AbuseIpRiskAssessment {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [psobject]$Data,

        [Parameter(Mandatory = $true)]
        [string]$CleanIp,

        [Parameter(Mandatory = $true)]
        [int]$MaxAgeInDays
    )

    $categoryMap = @{
        1  = 'DNS Compromise'; 2 = 'DNS Poisoning'; 3 = 'Fraud Orders'; 4 = 'DDoS Attack'
        5  = 'FTP Brute-Force'; 6 = 'Ping of Death'; 7 = 'Phishing'; 8 = 'Fraud VoIP'
        9  = 'Open Proxy'; 10 = 'Web Spam'; 11 = 'Email Spam'; 12 = 'Blog Spam'
        13 = 'VPN IP'; 14 = 'Port Scan'; 15 = 'Hacking'; 16 = 'SQL Injection'
        17 = 'Spoofing'; 18 = 'SSH Brute-Force'; 19 = 'Web Attack'; 20 = 'Brute-Force'
        21 = 'Bad Web Bot'; 22 = 'Exploited Host'; 23 = 'Web App Attack'; 24 = 'SSH'
        25 = 'IoT Targeted'
    }

    $catCounts     = @{}
    $sortedReports = @()

    if ($Data.reports) {
        $sortedReports = @($Data.reports | Sort-Object {
            $dt = [DateTime]::MinValue
            if ([DateTime]::TryParse([string]$_.reportedAt, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AdjustToUniversal, [ref]$dt)) {
                $dt
            } else {
                [DateTime]::MinValue
            }
        } -Descending)

        foreach ($rep in $sortedReports) {
            if ($rep.categories) {
                foreach ($cId in $rep.categories) {
                    $idInt = [int]$cId
                    if (-not $catCounts.ContainsKey($idInt)) { $catCounts[$idInt] = 0 }
                    $catCounts[$idInt]++
                }
            }
        }
    }

    $scoreVal      = [int]$Data.abuseConfidenceScore
    $totalRepVal   = [int]$Data.totalReports
    $distinctRep   = if ($Data.numDistinctUsers) { [int]$Data.numDistinctUsers } else { 0 }
    $isWhitelisted = [bool]$Data.isWhitelisted
    $ispClean      = ConvertTo-SanitizedText ([string]$Data.isp)
    $usageClean    = ConvertTo-SanitizedText ([string]$Data.usageType)
    $countryClean  = ConvertTo-SanitizedText ([string]$Data.countryCode)
    $lastRepClean  = if ($Data.lastReportedAt) { ConvertTo-SanitizedText ([string]$Data.lastReportedAt) } else { "Never" }

    $topCats = if ($catCounts.Count -gt 0) {
        ($catCounts.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 3 | ForEach-Object {
            $label = if ($categoryMap.ContainsKey($_.Key)) { $categoryMap[$_.Key] } else { "Cat $($_.Key)" }
            "$label ($($_.Value))"
        }) -join ", "
    }
    elseif ($totalRepVal -gt 0) {
        "N/A (detail laporan tidak tersedia)"
    }
    else {
        "None recorded"
    }

    # Bangun baris ringkasan & log detail
    $summaryRows = [System.Collections.Generic.List[PSCustomObject]]::new()
    $summaryRows.Add([PSCustomObject]@{
        Source    = 'AbuseIPDB'
        Detail    = "Confidence $scoreVal%"
        Indicator = "$totalRepVal reports | $topCats"
    })

    $reportLogCount = 0
    if ($sortedReports.Count -gt 0) {
        foreach ($rep in ($sortedReports | Select-Object -First 5)) {
            $repNames = if ($rep.categories) {
                ($rep.categories | ForEach-Object {
                    $k = [int]$_
                    if ($categoryMap.ContainsKey($k)) { $categoryMap[$k] } else { "Cat $k" }
                }) -join ", "
            } else { "Uncategorized" }

            $repTime = ConvertTo-SanitizedText ([string]$rep.reportedAt)
            $summaryRows.Add([PSCustomObject]@{
                Source    = 'ReportLog'
                Detail    = $repTime
                Indicator = ConvertTo-SanitizedText $repNames
            })
            $reportLogCount++
        }
    }

    # Susun paragraf konklusi dinamis (Matriks Risiko 2 Dimensi)
    $affiliationPart = if (-not [string]::IsNullOrWhiteSpace($ispClean) -and -not [string]::IsNullOrWhiteSpace($usageClean)) {
        "yang terafiliasi dengan $ispClean ($usageClean) "
    }
    elseif (-not [string]::IsNullOrWhiteSpace($ispClean)) {
        "yang terafiliasi dengan $ispClean "
    }
    elseif (-not [string]::IsNullOrWhiteSpace($usageClean)) {
        "dengan tipe jaringan $usageClean "
    }
    else {
        ""
    }

    if ($scoreVal -eq 0 -and $totalRepVal -eq 0) {
        $conclusionParagraph = "Alamat IP $CleanIp ${affiliationPart}terpantau bersih dengan skor kepercayaan 0% dan tidak memiliki catatan laporan aktivitas berbahaya dalam $MaxAgeInDays hari terakhir, sehingga saat ini tidak diperlukan tindakan pembatasan akses maupun pemblokiran pada infrastruktur jaringan."
    }
    else {
        $riskLevelText = if ($scoreVal -ge 80) { "tinggi" } elseif ($scoreVal -ge 25) { "sedang" } else { "rendah" }

        $parsedDates = [System.Collections.Generic.List[DateTime]]::new()
        foreach ($logRow in ($summaryRows | Where-Object { $_.Source -eq 'ReportLog' })) {
            $dtOut = [DateTime]::MinValue
            if ([DateTime]::TryParse($logRow.Detail, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AdjustToUniversal, [ref]$dtOut)) {
                $parsedDates.Add($dtOut)
            }
        }
        if ($Data.lastReportedAt) {
            $dtLast = [DateTime]::MinValue
            if ([DateTime]::TryParse([string]$Data.lastReportedAt, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AdjustToUniversal, [ref]$dtLast)) {
                $parsedDates.Add($dtLast)
            }
        }

        $activityWindowText = if ($parsedDates.Count -gt 0) {
            $sortedDates = $parsedDates | Sort-Object
            $earliestStr = $sortedDates[0].ToString('yyyy-MM-dd', [System.Globalization.CultureInfo]::InvariantCulture)
            $latestStr   = $sortedDates[-1].ToString('yyyy-MM-dd', [System.Globalization.CultureInfo]::InvariantCulture)
            if ($earliestStr -eq $latestStr) {
                "yang tercatat aktif pada $latestStr"
            }
            else {
                "yang tercatat aktif sejak $earliestStr hingga $latestStr"
            }
        }
        elseif ($lastRepClean -ne 'Never') {
            "dengan laporan terakhir tercatat pada $lastRepClean"
        }
        else {
            "dalam $MaxAgeInDays hari terakhir"
        }

        $uniqueActivities = [System.Collections.Generic.List[string]]::new()
        foreach ($entry in ($catCounts.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 3)) {
            $catTitle = if ($categoryMap.ContainsKey($entry.Key)) { $categoryMap[$entry.Key] } else { "Cat $($entry.Key)" }
            if (-not $uniqueActivities.Contains($catTitle)) {
                $uniqueActivities.Add($catTitle)
            }
        }

        $activityPrefix = if ($totalRepVal -le 1) { "tercatat aktivitas" } else { "didominasi aktivitas" }
        $activitySummaryText = if ($uniqueActivities.Count -eq 1) {
            "$activityPrefix $($uniqueActivities[0])"
        }
        elseif ($uniqueActivities.Count -eq 2) {
            "$activityPrefix $($uniqueActivities[0]) serta $($uniqueActivities[1])"
        }
        elseif ($uniqueActivities.Count -gt 2) {
            $leadingActivities = ($uniqueActivities[0..($uniqueActivities.Count - 2)] -join ', ')
            "$activityPrefix $leadingActivities, serta $($uniqueActivities[-1])"
        }
        else {
            "dengan catatan laporan aktivitas mencurigakan"
        }

        $isDedicatedInfra = $usageClean -match 'Data Center|Web Hosting|Transit|Commercial'
        $isDynamicIsp     = $usageClean -match 'Fixed Line ISP|Mobile ISP|ISP'
        $isProtectedInfra = $isWhitelisted -or
                            ($usageClean -match 'Content Delivery Network|Search Engine|Reserved') -or
                            (-not $isDedicatedInfra -and $ispClean -match 'Fortinet|Cloudflare|Akamai|Quad9')

        $mitigationText = if ($isProtectedInfra) {
            "sehingga karena teridentifikasi sebagai infrastruktur layanan tepercaya/CDN atau masuk daftar putih (whitelisted), disarankan untuk memverifikasi konteks lalu lintas internal terlebih dahulu dan menghindari pemblokiran otomatis agar tidak mengganggu layanan sah."
        }
        elseif ($scoreVal -lt 25) {
            "sehingga karena tingkat kepercayaan masih rendah (di bawah ambang batas blokir), mitigasi yang disarankan cukup berupa pemantauan log (log & monitor) tanpa perlu menerapkan pemblokiran pada firewall maupun WAF."
        }
        elseif ($scoreVal -lt 80) {
            if ($isDedicatedInfra) {
                "sehingga karena berasal dari infrastruktur server/hosting dengan tingkat risiko sedang, mitigasi yang disarankan adalah menerapkan rate-limiting atau pemblokiran sementara (temporary block) sambil memantau anomali akses lanjutan."
            }
            else {
                "sehingga dengan tingkat risiko sedang pada jaringan dinamis/umum, mitigasi yang disarankan adalah menerapkan rate-limiting atau tantangan verifikasi (WAF challenge) dibandingkan pemblokiran permanen."
            }
        }
        else {
            if ($isDynamicIsp) {
                "sehingga meskipun berskor risiko tinggi, karena berasal dari jaringan ISP yang umumnya berbagi IP dinamis (CGNAT), mitigasi yang disarankan adalah menerapkan pemblokiran sementara (temporary ban) dan rate-limiting ketat pada layanan terdampak."
            }
            elseif ($isDedicatedInfra) {
                "sehingga karena berskor risiko tinggi dan berasal dari infrastruktur server/hosting terdedikasi, mitigasi yang disarankan adalah menerapkan pemblokiran permanen pada firewall atau WAF serta memperketat pemantauan log akses."
            }
            else {
                "sehingga karena berskor risiko tinggi, mitigasi yang disarankan adalah menerapkan pemblokiran akses pada perimeter keamanan serta mengaudit log koneksi terkait."
            }
        }

        $conclusionParagraph = "Alamat IP $CleanIp ${affiliationPart}berada pada tingkat risiko $riskLevelText dengan skor kepercayaan $scoreVal% dari $totalRepVal laporan $activityWindowText, $activitySummaryText, $mitigationText"
    }

    return [PSCustomObject]@{
        Score          = $scoreVal
        TotalReports   = $totalRepVal
        DistinctUsers  = $distinctRep
        IsWhitelisted  = $isWhitelisted
        Isp            = $ispClean
        UsageType      = $usageClean
        CountryCode    = $countryClean
        LastReportedAt = $lastRepClean
        TopCats        = $topCats
        SummaryRows    = $summaryRows
        ReportLogCount = $reportLogCount
        Conclusion     = $conclusionParagraph
    }
}