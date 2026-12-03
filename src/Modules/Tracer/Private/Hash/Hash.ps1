$hashHelperFiles = @(
    'HashFormatter.ps1'
    'HashValidation.ps1'
    'HashConfig.ps1'
    'HashClient.ps1'
    'HashAnalysis.ps1'
)

foreach ($helperFile in $hashHelperFiles) {
    $helperPath = Join-Path $PSScriptRoot $helperFile
    if (Test-Path $helperPath) {
        . $helperPath
    }
}

function hash {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$target,

        [ValidateRange(1, 168)]
        [int]$CacheHours = 24
    )

    $styles = Get-HashStyles

    $hashInfo = Test-ValidFileHash -Target $target -PenStyle $styles.Pen
    if (-not $hashInfo) { return }

    $config = Get-HashConfig -ScriptRoot $PSScriptRoot -Styles $styles
    if (-not $config) { return }

    $vtResult = Get-VirusTotalFileReport `
        -Hash $hashInfo.Hash `
        -CacheHours $CacheHours `
        -Config $config `
        -Styles $styles

    if (-not $vtResult) { return }

    if ($vtResult.NotFound) {
        Write-VirusTotalNotFound -HashType $hashInfo.Algorithm -Styles $styles
        return
    }

    $assessment = Get-VirusTotalHashAssessment -Data $vtResult.Data -CleanHash $hashInfo.Hash
    Write-VirusTotalHashReport `
        -Assessment $assessment `
        -HashType $hashInfo.Algorithm `
        -CacheStatus $vtResult.CacheStatus `
        -Styles $styles
}