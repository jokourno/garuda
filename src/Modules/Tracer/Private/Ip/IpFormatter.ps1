function Get-AbuseIpStyles {
    [CmdletBinding()]
    param ()

    $chaVar = Get-Variable -Name Cha -Scope Script -ErrorAction SilentlyContinue
    if (-not $chaVar) { $chaVar = Get-Variable -Name Cha -Scope Global -ErrorAction SilentlyContinue }

    $penVar = Get-Variable -Name Pen -Scope Script -ErrorAction SilentlyContinue
    if (-not $penVar) { $penVar = Get-Variable -Name Pen -Scope Global -ErrorAction SilentlyContinue }

    return @{
        Cha = if ($chaVar -and $chaVar.Value -is [hashtable]) { $chaVar.Value } else { @{} }
        Pen = if ($penVar -and $penVar.Value -is [hashtable]) { $penVar.Value } else { @{} }
    }
}

function ConvertTo-SanitizedText {
    [CmdletBinding()]
    param (
        [AllowNull()]
        [AllowEmptyString()]
        [string]$Text
    )

    if ([string]::IsNullOrEmpty($Text)) { return "" }
    $cleaned = [regex]::Replace($Text, '\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)', '')
    $cleaned = [regex]::Replace($cleaned, '\x1b\[[0-?]*[ -/]*[@-~]', '')
    return ([regex]::Replace($cleaned, '[\x00-\x1F\x7F-\x9F]', ' ') -replace '\s+', ' ').Trim()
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