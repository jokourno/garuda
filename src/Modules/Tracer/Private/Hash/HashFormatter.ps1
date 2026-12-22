function Get-HashStyles {
    [CmdletBinding()]
    param ()

    $chaVar = Get-Variable -Name Cha -Scope Script -ErrorAction SilentlyContinue
    if (-not $chaVar) { $chaVar = Get-Variable -Name Cha -Scope Global -ErrorAction SilentlyContinue }
    if (-not $chaVar) { $chaVar = Get-Variable -Name Cha -ErrorAction SilentlyContinue }

    $penVar = Get-Variable -Name Pen -Scope Script -ErrorAction SilentlyContinue
    if (-not $penVar) { $penVar = Get-Variable -Name Pen -Scope Global -ErrorAction SilentlyContinue }
    if (-not $penVar) { $penVar = Get-Variable -Name Pen -ErrorAction SilentlyContinue }

    return @{
        Cha = if ($chaVar -and $chaVar.Value -is [hashtable]) { $chaVar.Value } else { @{} }
        Pen = if ($penVar -and $penVar.Value -is [hashtable]) { $penVar.Value } else { @{} }
    }
}

function ConvertTo-HashSanitizedText {
    [CmdletBinding()]
    param (
        [AllowEmptyString()]
        [string]$Text
    )

    if ([string]::IsNullOrEmpty($Text)) { return "" }
    $cleaned = [regex]::Replace($Text, '\x1b\[[0-?]*[ -/]*[@-~]', '')
    return ([regex]::Replace($cleaned, '[\x00-\x1f\x7f-\x9f]', ' ') -replace '\s+', ' ').Trim()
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
    Write-Host "    Status           : Not Found in VirusTotal database (has not been analyzed)" @cha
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

    if ($Assessment.HasAttributes) {
        $ratioStyle = if ($Assessment.Malicious -gt 0 -or $Assessment.Suspicious -gt 0) { $pen } else { $cha }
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