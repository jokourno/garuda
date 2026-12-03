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

    $meta = Resolve-PhoneMetadata -Number $target
    Write-PhoneMetadataReport -Meta $meta -Styles $styles

    $osint = Get-PhoneOsintHints -E164 $meta.E164 -Local $meta.Local
    Write-PhoneOsintReport -Osint $osint -ChaStyle $styles.Cha

    $assessment = Get-PhoneRiskAssessment -Meta $meta
    Write-PhoneAnalysisReport -Assessment $assessment -Styles $styles
}