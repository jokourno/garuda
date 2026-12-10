$ipHelperFiles = @(
    'IpFormatter.ps1'
    'IpValidation.ps1'
    'IpConfig.ps1'
    'IpClient.ps1'
    'IpAnalysis.ps1'
)

foreach ($helperFile in $ipHelperFiles) {
    $helperPath = Join-Path $PSScriptRoot $helperFile
    if (Test-Path $helperPath) {
        . $helperPath
    }
}

function ip {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$target,

        [ValidateRange(1, 365)]
        [int]$MaxAgeInDays = 90,

        [ValidateRange(1, 168)]
        [int]$CacheHours = 12
    )

    $styles = Get-AbuseIpStyles

    $cleanIp = Test-PublicIpAddress -Target $target -PenStyle $styles.Pen
    if (-not $cleanIp) { return }

    $config = Get-AbuseIpConfig -ScriptRoot $PSScriptRoot -Styles $styles
    if (-not $config) { return }

    $apiResult = Get-AbuseIpReportData -Ip $cleanIp -MaxAgeInDays $MaxAgeInDays -CacheHours $CacheHours -Config $config -Styles $styles
    if (-not $apiResult) { return }

    $analysis = Get-AbuseIpRiskAssessment -Data $apiResult.Data -CleanIp $cleanIp -MaxAgeInDays $MaxAgeInDays
    Write-AbuseIpReport -Data $apiResult.Data -Analysis $analysis -MaxAgeInDays $MaxAgeInDays -CacheStatus $apiResult.CacheStatus -Styles $styles
}