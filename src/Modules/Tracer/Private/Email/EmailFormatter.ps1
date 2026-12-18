function Format-SafeConsoleText {
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return '' }
    $text    = [string]$Value
    $cleaned = [regex]::Replace($text, '\x1b\[[0-?]*[ -/]*[@-~]', '')
    return ([regex]::Replace($cleaned, '[\x00-\x1f\x7f-\x9f]', ' ') -replace '\s+', ' ').Trim()
}

function Get-EmailStyles {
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

function Write-EmailContactSection {
    param ([psobject]$Contact, [string]$RawTarget, [hashtable]$Styles)

    $cha = $Styles.Cha
    $pen = $Styles.Pen

    Write-Host "    Username  : $(Format-SafeConsoleText $Contact.Username)" @pen
    if ($Contact.Canonical -ne $RawTarget) {
        Write-Host "    Canonical : $(Format-SafeConsoleText $Contact.Canonical) (Alias/dot normalized)" @pen
    }
    Write-Host "    Type      : $($Contact.AccountRole) / $($Contact.ProviderType)" @pen

    if ($Contact.Gravatar.Found) {
        $gravDetails = [System.Collections.Generic.List[string]]::new()
        if ($Contact.Gravatar.DisplayName) { $gravDetails.Add((Format-SafeConsoleText $Contact.Gravatar.DisplayName)) }
        if ($Contact.Gravatar.Location)    { $gravDetails.Add((Format-SafeConsoleText $Contact.Gravatar.Location)) }
        $gravSummary = if ($gravDetails.Count -gt 0) { $gravDetails -join ' | ' } else { Format-SafeConsoleText $Contact.Gravatar.ProfileUrl }
        Write-Host "    Gravatar  : Found ($gravSummary)" @pen
    }
    else {
        Write-Host "    Gravatar  : Not found" @cha
    }

    if ($Contact.PGP.Found) {
        $pgpUid  = if ($Contact.PGP.UserId) { Format-SafeConsoleText $Contact.PGP.UserId } else { 'Registered key' }
        $pgpDate = if ($Contact.PGP.Created) { " [Created: $(Format-SafeConsoleText $Contact.PGP.Created)]" } else { '' }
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
        Write-Host "    Domain    : $(Format-SafeConsoleText $Network.Domain) (No MX record found)" @pen
        Write-Host "    Status    : Inactive / Cannot receive email" @pen
        return
    }

    Write-Host "    Domain    : $(Format-SafeConsoleText $Network.Domain) (Active MX - $($Network.MXCount) record(s))" @cha
    Write-Host "    Provider  : $(Format-SafeConsoleText $Network.Provider)" @pen
    $ipDisplay = if ($Network.PrimaryMXIP) { " ($(Format-SafeConsoleText $Network.PrimaryMXIP))" } else { "" }
    Write-Host "    Primary MX: $(Format-SafeConsoleText $Network.PrimaryMX)$ipDisplay" @pen
    if ($Network.ReverseDNS -and ($Network.ReverseDNS -ne $Network.PrimaryMX)) {
        Write-Host "    ReverseDNS: $(Format-SafeConsoleText $Network.ReverseDNS)" @pen
    }
    Write-Host "    Security  : SPF ($(Format-SafeConsoleText $Network.SPF)) | DMARC ($(Format-SafeConsoleText $Network.DMARC)) | MTA-STS ($(Format-SafeConsoleText $Network.MTASTS))" @pen
}

function Write-EmailIntelXSection {
    param ([psobject]$Result, [hashtable]$Styles)

    $cha = $Styles.Cha
    $pen = $Styles.Pen

    if ($Result.Status -eq 'Skipped') {
        Write-Host "    Status  : Skipped ($(Format-SafeConsoleText $Result.Error))" @pen
    }
    elseif ($Result.Error) {
        Write-Host "    Status  : Error ($(Format-SafeConsoleText $Result.Error))" @pen
    }
    elseif ($Result.Status -eq 'Exposed') {
        Write-Host "    Status  : Exposed ($($Result.Count) archive(s) found)" @pen
        foreach ($item in $Result.Findings) {
            if ($null -eq $item) { continue }
            $dateStr   = if ($item.date) { ((Format-SafeConsoleText $item.date) -split 'T')[0] } else { 'Unknown date' }
            $bucketStr = if ($item.bucket) { Format-SafeConsoleText $item.bucket } else { 'Unknown bucket' }
            $nameStr   = if ($item.name) { Format-SafeConsoleText $item.name } else { 'Unnamed record' }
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
        Write-Host "    Status  : Error ($(Format-SafeConsoleText $Result.Error))" @pen
    }
    elseif ($Result.Status -eq 'Compromised') {
        Write-Host "    Status  : Compromised ($($Result.Count) infostealer log(s) found)" @pen
        foreach ($log in $Result.Findings) {
            if ($null -eq $log) { continue }
            $dateInfo    = if ($log.date_compromised) { Format-SafeConsoleText $log.date_compromised } else { 'Unknown date' }
            $stealerInfo = if ($log.stealer_family) { Format-SafeConsoleText $log.stealer_family } elseif ($log.malware_path) { Format-SafeConsoleText $log.malware_path } else { 'Undisclosed stealer' }
            $osInfo      = if ($log.operating_system) { Format-SafeConsoleText $log.operating_system } else { 'Unknown OS' }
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
        Write-Host "    Status  : Error ($(Format-SafeConsoleText $Result.Error))" @pen
    }
    elseif ($Result.Status -eq 'Exposed') {
        Write-Host "    Status  : Exposed ($($Result.Count) breach(es) found)" @pen
        $safeSources = (@($Result.Findings | ForEach-Object { Format-SafeConsoleText $_ }) | Where-Object { $_ }) -join ', '
        Write-Host "    Sources : $safeSources" @pen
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