function Get-AbuseIpStyles {
    [CmdletBinding()]
    param ()

    $chaStyle = if ($script:Cha) { $script:Cha } elseif ($global:Cha) { $global:Cha } else { @{} }
    $penStyle = if ($script:Pen) { $script:Pen } elseif ($global:Pen) { $global:Pen } else { @{} }

    return @{
        Cha = $chaStyle
        Pen = $penStyle
    }
}

function ConvertTo-SanitizedText {
    [CmdletBinding()]
    param (
        [AllowEmptyString()]
        [string]$Text
    )

    if ([string]::IsNullOrEmpty($Text)) { return "" }
    return ($Text -replace '[\x00-\x1F\x7F]', '').Trim()
}

function Write-AbuseIpReport {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [psobject]$Data,

        [Parameter(Mandatory = $true)]
        [psobject]$Analysis,

        [Parameter(Mandatory = $true)]
        [int]$MaxAgeInDays,

        [Parameter(Mandatory = $true)]
        [string]$CacheStatus,

        [Parameter(Mandatory = $true)]
        [hashtable]$Styles
    )

    $chaStyle   = $Styles.Cha
    $penStyle   = $Styles.Pen
    $scoreStyle = if ($Analysis.Score -ge 80 -and -not $Analysis.IsWhitelisted) { $penStyle } else { $chaStyle }

    Write-Host "`n[*] Checking AbuseIPDB Reputation (${MaxAgeInDays}d | Cache: $CacheStatus)..." @chaStyle
    Write-Host "    Confidence Score : $($Analysis.Score)% ($($Analysis.TotalReports) reports | $($Analysis.DistinctUsers) reporters)" @scoreStyle
    Write-Host "    Top Categories   : $(ConvertTo-SanitizedText $Analysis.TopCats)" @chaStyle
    Write-Host "    ISP / Usage      : $($Analysis.Isp) ($($Analysis.UsageType)) [$($Analysis.CountryCode)]" @chaStyle
    Write-Host "    Last Reported    : $($Analysis.LastReportedAt)$(if ($Analysis.IsWhitelisted) { ' [WHITELISTED]' })" @chaStyle

    Write-Host "`n[+] Total Reports Recorded: $($Analysis.TotalReports) (Showing $($Analysis.ReportLogCount) recent logs)" @chaStyle
    $Analysis.SummaryRows | Format-Table -Property Source, Detail, Indicator -AutoSize

    Write-Host "[*] Conclusion: $($Analysis.Conclusion)" @scoreStyle
}