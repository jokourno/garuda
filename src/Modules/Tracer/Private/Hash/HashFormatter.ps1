function Get-HashStyles {
    [CmdletBinding()]
    param ()

    $chaStyle = if ($script:Cha) { $script:Cha } elseif ($global:Cha) { $global:Cha } elseif ($Cha) { $Cha } else { @{} }
    $penStyle = if ($script:Pen) { $script:Pen } elseif ($global:Pen) { $global:Pen } elseif ($Pen) { $Pen } else { @{} }

    return @{
        Cha = $chaStyle
        Pen = $penStyle
    }
}

function ConvertTo-HashSanitizedText {
    [CmdletBinding()]
    param (
        [AllowEmptyString()]
        [string]$Text
    )

    if ([string]::IsNullOrEmpty($Text)) { return "" }
    return ($Text -replace '[\x00-\x1F\x7F]', '').Trim()
}

function Write-VirusTotalNotFound {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$HashType,

        [Parameter(Mandatory = $true)]
        [hashtable]$Styles
    )

    $cha = $Styles.Cha
    Write-Host "`n[*] Checking VirusTotal File Intelligence ($HashType | Cache: MISS)..." @cha
    Write-Host "    Status           : Not Found in VirusTotal database (belum pernah dianalisis)" @cha
}

function Write-VirusTotalHashReport {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [psobject]$Assessment,

        [Parameter(Mandatory = $true)]
        [string]$HashType,

        [Parameter(Mandatory = $true)]
        [string]$CacheStatus,

        [Parameter(Mandatory = $true)]
        [hashtable]$Styles
    )

    $cha = $Styles.Cha
    $pen = $Styles.Pen
    $ratioStyle = if ($Assessment.Malicious -gt 0) { $pen } else { $cha }

    if ($Assessment.HasAttributes) {
        Write-Host "`n[*] Checking VirusTotal File Intelligence ($HashType | Cache: $CacheStatus)..." @cha
        Write-Host "    Detection Ratio  : $($Assessment.Malicious)/$($Assessment.TotalEngines) malicious ($($Assessment.Suspicious) suspicious)" @ratioStyle
        Write-Host "    Threat Label     : $($Assessment.ThreatLabel)" @cha
        Write-Host "    File Info        : $($Assessment.FileName) ($($Assessment.FileType) | $($Assessment.FileSize))" @cha
        Write-Host "    First / Last Seen: $($Assessment.FirstSeen) | $($Assessment.LastAnalysis)" @cha
    }

    Write-Host "`n[+] Total Indicators Recorded: $($Assessment.SummaryRows.Count)" @cha
    if ($Assessment.SummaryRows.Count -gt 0) {
        $Assessment.SummaryRows | Format-Table -Property Source, Detail, Indicator -AutoSize
    }
}