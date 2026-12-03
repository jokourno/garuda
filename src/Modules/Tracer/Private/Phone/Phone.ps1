$phoneHelperFiles = @(
    'PhoneFormatter.ps1'
    'PhoneMetadata.ps1'
    'PhoneOsint.ps1'
    'PhoneAnalysis.ps1'
)

foreach ($helperFile in $phoneHelperFiles) {
    $helperPath = Join-Path $PSScriptRoot $helperFile
    if (Test-Path $helperPath) {
        . $helperPath
    }
}

function phone {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$target
    )

    $styles = Get-PhoneStyles

    # Tahap 1: Analisis Metadata, Operator/Wilayah, & Heuristik Anomali
    $meta = Resolve-PhoneMetadata -Number $target
    Write-PhoneMetadataReport -Meta $meta -Styles $styles

    # Tahap 2: Generator Passive OSINT Pivots
    $osint = Get-PhoneOsintHints -E164 $meta.E164 -Local $meta.Local
    Write-PhoneOsintReport -Osint $osint -ChaStyle $styles.Cha

    # Tahap 3: Evaluasi Risiko, Narasi Konklusi, & Rekomendasi Mitigasi
    $assessment = Get-PhoneRiskAssessment -Meta $meta
    Write-PhoneAnalysisReport -Assessment $assessment -Styles $styles
}