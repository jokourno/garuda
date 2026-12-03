function Get-VirusTotalHashAssessment {
    [CmdletBinding()]
    param (
        [AllowNull()]
        [psobject]$Data,

        [Parameter(Mandatory = $true)]
        [string]$CleanHash
    )

    $summaryRows = [System.Collections.Generic.List[PSCustomObject]]::new()

    if ($null -eq $Data -or -not $Data.attributes) {
        return [PSCustomObject]@{
            HasAttributes = $false
            SummaryRows   = $summaryRows
        }
    }

    $vtAttrs = $Data.attributes
    $vtStats = $vtAttrs.last_analysis_stats

    $vtMalicious  = if ($vtStats.malicious)  { [int]$vtStats.malicious }  else { 0 }
    $vtSuspicious = if ($vtStats.suspicious) { [int]$vtStats.suspicious } else { 0 }
    $vtHarmless   = if ($vtStats.harmless)   { [int]$vtStats.harmless }   else { 0 }
    $vtUndetected = if ($vtStats.undetected) { [int]$vtStats.undetected } else { 0 }
    $vtTimeout    = if ($vtStats.timeout)    { [int]$vtStats.timeout }    else { 0 }
    $vtTotal      = $vtMalicious + $vtSuspicious + $vtHarmless + $vtUndetected + $vtTimeout

    $threatLabel = if ($vtAttrs.popular_threat_classification -and $vtAttrs.popular_threat_classification.suggested_threat_label) {
        ConvertTo-HashSanitizedText ([string]$vtAttrs.popular_threat_classification.suggested_threat_label)
    }
    elseif ($vtMalicious -eq 0 -and $vtSuspicious -eq 0) {
        "Clean / Undetected"
    }
    else {
        "Unclassified Threat"
    }

    $fileName = if ($vtAttrs.meaningful_name) {
        ConvertTo-HashSanitizedText ([string]$vtAttrs.meaningful_name)
    }
    elseif ($vtAttrs.names -and $vtAttrs.names.Count -gt 0) {
        ConvertTo-HashSanitizedText ([string]$vtAttrs.names[0])
    }
    else {
        "Unknown filename"
    }

    $fileType = if ($vtAttrs.type_description) { ConvertTo-HashSanitizedText ([string]$vtAttrs.type_description) } else { "Unknown type" }
    $fileSize = if ($null -ne $vtAttrs.size) {
        $bytesVal = [long]$vtAttrs.size
        if ($bytesVal -ge 1MB) { "{0:N2} MB" -f ($bytesVal / 1MB) }
        elseif ($bytesVal -ge 1KB) { "{0:N2} KB" -f ($bytesVal / 1KB) }
        else { "$bytesVal B" }
    }
    else {
        "Unknown size"
    }

    $firstSeen = if ($vtAttrs.first_submission_date) {
        [DateTimeOffset]::FromUnixTimeSeconds([long]$vtAttrs.first_submission_date).ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss")
    }
    else {
        "Unknown"
    }

    $lastAnalysis = if ($vtAttrs.last_analysis_date) {
        [DateTimeOffset]::FromUnixTimeSeconds([long]$vtAttrs.last_analysis_date).ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss")
    }
    else {
        "Unknown"
    }

    $flaggedVendors = [System.Collections.Generic.List[PSCustomObject]]::new()
    if ($vtAttrs.last_analysis_results) {
        foreach ($prop in $vtAttrs.last_analysis_results.PSObject.Properties) {
            $vRes = $prop.Value
            if ($vRes.category -in @('malicious', 'suspicious')) {
                $vName     = ConvertTo-HashSanitizedText $prop.Name
                $vResult   = if ($vRes.result) { ConvertTo-HashSanitizedText ([string]$vRes.result) } else { ConvertTo-HashSanitizedText ([string]$vRes.category) }
                $sortOrder = if ($vRes.category -eq 'malicious') { 1 } else { 2 }
                $flaggedVendors.Add([PSCustomObject]@{
                    Priority = $sortOrder
                    Vendor   = $vName
                    Category = [string]$vRes.category
                    Result   = $vResult
                })
            }
        }
    }

    $sortedVendors = $flaggedVendors | Sort-Object Priority, Vendor

    $summaryRows.Add([PSCustomObject]@{
        Source    = 'VirusTotal'
        Detail    = "Malicious $vtMalicious/$vtTotal"
        Indicator = "$threatLabel | $fileName"
    })

    if ($vtAttrs.sha256 -and ($CleanHash.Length -ne 64)) {
        $summaryRows.Add([PSCustomObject]@{
            Source    = 'FileHash'
            Detail    = 'SHA-256'
            Indicator = ConvertTo-HashSanitizedText ([string]$vtAttrs.sha256)
        })
    }

    foreach ($fv in ($sortedVendors | Select-Object -First 6)) {
        $summaryRows.Add([PSCustomObject]@{
            Source    = 'VTVendor'
            Detail    = $fv.Vendor
            Indicator = "$($fv.Category): $($fv.Result)"
        })
    }

    return [PSCustomObject]@{
        HasAttributes = $true
        Malicious     = $vtMalicious
        Suspicious    = $vtSuspicious
        TotalEngines  = $vtTotal
        ThreatLabel   = $threatLabel
        FileName      = $fileName
        FileType      = $fileType
        FileSize      = $fileSize
        FirstSeen     = $firstSeen
        LastAnalysis  = $lastAnalysis
        SummaryRows   = $summaryRows
    }
}