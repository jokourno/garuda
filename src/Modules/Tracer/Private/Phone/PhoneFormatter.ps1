function Get-PhoneStyles {
    [CmdletBinding()]
    param ()

    $chaVar = Get-Variable -Name 'Cha' -ValueOnly -ErrorAction SilentlyContinue
    $penVar = Get-Variable -Name 'Pen' -ValueOnly -ErrorAction SilentlyContinue

    $chaStyle = if ($script:Cha) { $script:Cha } elseif ($global:Cha) { $global:Cha } elseif ($chaVar) { $chaVar } else { @{} }
    $penStyle = if ($script:Pen) { $script:Pen } elseif ($global:Pen) { $global:Pen } elseif ($penVar) { $penVar } else { @{} }

    return @{
        Cha = $chaStyle
        Pen = $penStyle
    }
}

function Write-PhoneMetadataReport {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [psobject]$Meta,

        [Parameter(Mandatory = $true)]
        [hashtable]$Styles
    )

    $cha = $Styles.Cha
    $pen = $Styles.Pen

    Write-Host "`n[*] Analyzing Phone Metadata..." @cha

    $validLabel = if ($Meta.IsValid) { 'Valid' } else { 'Invalid / Unverified' }
    $validStyle = if ($Meta.IsValid) { $cha } else { $pen }

    Write-Host "    E.164 Format : $($Meta.E164)"
    Write-Host "    Local Format : $($Meta.Local)"
    Write-Host "    Country      : $($Meta.Country)"
    Write-Host "    Carrier/Op   : $($Meta.Operator)"
    Write-Host "    Line Type    : $($Meta.LineType) [$validLabel]" @validStyle

    if ($Meta.Anomalies -and $Meta.Anomalies.Count -gt 0) {
        Write-Host "`n[*] Heuristic & Pattern Observations..." @pen
        foreach ($note in $Meta.Anomalies) {
            Write-Host "    [!] $note" @pen
        }
    }
}

function Write-PhoneOsintReport {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [psobject]$Osint,

        [hashtable]$ChaStyle = @{}
    )

    Write-Host "`n[*] Generating Passive OSINT Pivots..." @ChaStyle
    Write-Host "    WhatsApp     : $($Osint.WhatsAppUrl)"
    Write-Host "    Telegram     : $($Osint.TelegramUrl)"
    Write-Host "    Search Dork  : $($Osint.GoogleDork)"
    Write-Host "    Leak Dork    : $($Osint.LeakDork)"
    Write-Host "    Social Dork  : $($Osint.SocialDork)"
}

function Write-PhoneAnalysisReport {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [psobject]$Assessment,

        [Parameter(Mandatory = $true)]
        [hashtable]$Styles
    )

    $cha = $Styles.Cha
    $pen = $Styles.Pen

    $conclusionStyle = if ($Assessment.RiskLevel -ne 'rendah') { $pen } else { $cha }
    Write-Host "`n[*] Conclusion: $($Assessment.Conclusion)" @conclusionStyle

    if ($Assessment.Recommendations -and $Assessment.Recommendations.Count -gt 0) {
        Write-Host "`n[*] Recommendation:" @pen
        foreach ($rec in $Assessment.Recommendations) {
            Write-Host $rec @pen
        }
    }
}