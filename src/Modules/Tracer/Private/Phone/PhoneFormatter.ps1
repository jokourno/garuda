function ConvertTo-PhoneSanitizedText {
    [CmdletBinding()]
    param (
        [AllowNull()]
        [AllowEmptyString()]
        [string]$Text
    )

    if ([string]::IsNullOrEmpty($Text)) { return '' }
    $cleaned = [regex]::Replace($Text, '\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)', '')
    $cleaned = [regex]::Replace($cleaned, '\x1b\[[0-?]*[ -/]*[@-~]', '')
    return ([regex]::Replace($cleaned, '[\x00-\x1F\x7F-\x9F]', ' ') -replace '\s+', ' ').Trim()
}

function Get-PhoneStyles {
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

    Write-Host "    E.164 Format : $(ConvertTo-PhoneSanitizedText $Meta.E164)"
    Write-Host "    Local Format : $(ConvertTo-PhoneSanitizedText $Meta.Local)"
    Write-Host "    Country      : $(ConvertTo-PhoneSanitizedText $Meta.Country)"
    Write-Host "    Carrier/Op   : $(ConvertTo-PhoneSanitizedText $Meta.Operator)"
    Write-Host "    Line Type    : $(ConvertTo-PhoneSanitizedText $Meta.LineType) [$validLabel]" @validStyle

    if ($Meta.Anomalies -and $Meta.Anomalies.Count -gt 0) {
        Write-Host "`n[*] Heuristic & Pattern Observations..." @pen
        foreach ($note in $Meta.Anomalies) {
            Write-Host "    [!] $(ConvertTo-PhoneSanitizedText $note)" @pen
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
    Write-Host "    WhatsApp     : $(ConvertTo-PhoneSanitizedText $Osint.WhatsAppUrl)"
    Write-Host "    Telegram     : $(ConvertTo-PhoneSanitizedText $Osint.TelegramUrl)"
    Write-Host "    Search Dork  : $(ConvertTo-PhoneSanitizedText $Osint.GoogleDork)"
    Write-Host "    Leak Dork    : $(ConvertTo-PhoneSanitizedText $Osint.LeakDork)"
    Write-Host "    Social Dork  : $(ConvertTo-PhoneSanitizedText $Osint.SocialDork)"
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
    Write-Host "`n[*] Conclusion: $(ConvertTo-PhoneSanitizedText $Assessment.Conclusion)" @conclusionStyle

    if ($Assessment.Recommendations -and $Assessment.Recommendations.Count -gt 0) {
        Write-Host "`n[*] Recommendation:" @pen
        foreach ($rec in $Assessment.Recommendations) {
            Write-Host "$(ConvertTo-PhoneSanitizedText $rec)" @pen
        }
    }
}