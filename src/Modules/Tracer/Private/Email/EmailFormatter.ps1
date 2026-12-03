function Get-EmailStyles {
    [CmdletBinding()]
    param ()

    $chaStyle = if ($script:Cha) { $script:Cha } elseif ($global:Cha) { $global:Cha } elseif ($Cha) { $Cha } else { @{} }
    $penStyle = if ($script:Pen) { $script:Pen } elseif ($global:Pen) { $global:Pen } elseif ($Pen) { $Pen } else { @{} }

    return @{
        Cha = $chaStyle
        Pen = $penStyle
    }
}

function Write-EmailContactSection {
    param ([psobject]$Contact, [string]$RawTarget, [hashtable]$Styles)

    $cha = $Styles.Cha
    $pen = $Styles.Pen

    Write-Host "    Username  : $($Contact.Username)" @pen
    if ($Contact.Canonical -ne $RawTarget) {
        Write-Host "    Canonical : $($Contact.Canonical) (Alias/dot normalized)" @pen
    }
    Write-Host "    Type      : $($Contact.AccountRole) / $($Contact.ProviderType)" @pen

    if ($Contact.Gravatar.Found) {
        $gravDetails = @()
        if ($Contact.Gravatar.DisplayName) { $gravDetails += $Contact.Gravatar.DisplayName }
        if ($Contact.Gravatar.Location) { $gravDetails += $Contact.Gravatar.Location }
        $gravSummary = if ($gravDetails.Count -gt 0) { $gravDetails -join ' | ' } else { $Contact.Gravatar.ProfileUrl }
        Write-Host "    Gravatar  : Found ($gravSummary)" @pen
    }
    else {
        Write-Host "    Gravatar  : Not found" @cha
    }

    if ($Contact.PGP.Found) {
        $pgpUid  = if ($Contact.PGP.UserId) { $Contact.PGP.UserId } else { 'Registered key' }
        $pgpDate = if ($Contact.PGP.Created) { " [Created: $($Contact.PGP.Created)]" } else { '' }
        Write-Host "    PGP Key   : Found ($pgpUid$pgpDate)" @pen
    }
    else {
        Write-Host "    PGP Key   : Not found" @cha
    }
}

function Write-EmailNetworkSection {
    param ([psobject]$Network, [hashtable]$Styles)

    $cha = $Styles.Cha
    $pen = $Styles.Pen

    if (-not $Network.HasMX) {
        Write-Host "    Domain    : $($Network.Domain) (No MX record found)" @pen
        Write-Host "    Status    : Inactive / Cannot receive email" @pen
        return
    }

    Write-Host "    Domain    : $($Network.Domain) (Active MX - $($Network.MXCount) record(s))" @cha
    Write-Host "    Provider  : $($Network.Provider)" @pen
    $ipDisplay = if ($Network.PrimaryMXIP) { " ($($Network.PrimaryMXIP))" } else { "" }
    Write-Host "    Primary MX: $($Network.PrimaryMX)$ipDisplay" @pen
    if ($Network.ReverseDNS -and ($Network.ReverseDNS -ne $Network.PrimaryMX)) {
        Write-Host "    ReverseDNS: $($Network.ReverseDNS)" @pen
    }
    Write-Host "    Security  : SPF ($($Network.SPF)) | DMARC ($($Network.DMARC)) | MTA-STS ($($Network.MTASTS))" @pen
}

function Write-EmailIntelXSection {
    param ([psobject]$Result, [hashtable]$Styles)

    $cha = $Styles.Cha
    $pen = $Styles.Pen

    if ($Result.Status -eq 'Skipped') {
        Write-Host "    Status  : Skipped ($($Result.Error))" @pen
    }
    elseif ($Result.Error) {
        Write-Host "    Status  : Error ($($Result.Error))" @pen
    }
    elseif ($Result.Status -eq 'Exposed') {
        Write-Host "    Status  : Exposed ($($Result.Count) archive(s) found)" @pen
        foreach ($item in $Result.Findings) {
            $dateStr   = if ($item.date) { ($item.date -split 'T')[0] } else { 'Unknown date' }
            $bucketStr = if ($item.bucket) { $item.bucket } else { 'Unknown bucket' }
            $nameStr   = if ($item.name) { $item.name } else { 'Unnamed record' }
            Write-Host "    - [$dateStr] ($bucketStr) $nameStr" @pen
        }
    }
    else {
        Write-Host "    Status  : Clean (0 records found)" @cha
    }
}

function Write-EmailCavalierSection {
    param ([psobject]$Result, [hashtable]$Styles)

    $cha = $Styles.Cha
    $pen = $Styles.Pen

    if ($Result.Error) {
        Write-Host "    Status  : Error ($($Result.Error))" @pen
    }
    elseif ($Result.Status -eq 'Compromised') {
        Write-Host "    Status  : Compromised ($($Result.Count) infostealer log(s) found)" @pen
        foreach ($log in $Result.Findings) {
            $dateInfo    = if ($log.date_compromised) { $log.date_compromised } else { 'Unknown date' }
            $stealerInfo = if ($log.stealer_family) { $log.stealer_family } elseif ($log.malware_path) { $log.malware_path } else { 'Undisclosed stealer' }
            $osInfo      = if ($log.operating_system) { $log.operating_system } else { 'Unknown OS' }
            Write-Host "    - Date: $dateInfo | Stealer: $stealerInfo | OS: $osInfo" @pen
        }
    }
    else {
        Write-Host "    Status  : Clean (0 infostealer logs found)" @cha
    }
}

function Write-EmailXposedSection {
    param ([psobject]$Result, [hashtable]$Styles)

    $cha = $Styles.Cha
    $pen = $Styles.Pen

    if ($Result.Error) {
        Write-Host "    Status  : Error ($($Result.Error))" @pen
    }
    elseif ($Result.Status -eq 'Exposed') {
        Write-Host "    Status  : Exposed ($($Result.Count) breach(es) found)" @pen
        Write-Host "    Sources : $($Result.Findings -join ', ')" @pen
    }
    else {
        Write-Host "    Status  : Clean (0 breaches found)" @cha
    }
}

function Write-EmailConclusionSection {
    param ([psobject]$Assessment, [hashtable]$Styles)

    $pen = $Styles.Pen
    $conclusionStyle = if ($Assessment.RiskLevel -in @('kritis', 'tinggi', 'sedang')) { $pen } else { $Styles.Cha }
    Write-Host "`n[*] Conclusion: $($Assessment.Conclusion)" @conclusionStyle

    if ($Assessment.Recommendations.Count -gt 0) {
        Write-Host "`n[*] Recommendation:" @pen
        foreach ($rec in $Assessment.Recommendations) {
            Write-Host $rec @pen
        }
    }
}