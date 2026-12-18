$emailHelperFiles = @(
    'EmailFormatter.ps1'
    'EmailContact.ps1'
    'EmailDns.ps1'
    'EmailBreachClient.ps1'
    'EmailAnalysis.ps1'
)

foreach ($helperFile in $emailHelperFiles) {$helperPath = [System.IO.Path]::Combine($PSScriptRoot,$helperFile)
    if (-not (Test-Path -LiteralPath $helperPath -PathType Leaf)) {
        throw "Critical: Required email helper file not found: $helperPath"
    }
    . $helperPath
}

function email {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$target
    )

    $styles     = Get-EmailStyles
    $cha        =$styles.Cha
    $cleanEmail = Test-ValidEmailAddress -Address $target -PenStyle $styles.Pen
    if (-not $cleanEmail) { return }

    Write-Host "[1] Contact info..." @cha
    $contact = Get-ContactInfo -Address $cleanEmail
    Write-EmailContactSection -Contact $contact -RawTarget $cleanEmail -Styles $styles

    Write-Host "[2] Network Connection..." @cha
    $net = Get-NetworkConnection -Address $cleanEmail
    Write-EmailNetworkSection -Network $net -Styles $styles

    Write-Host "[3] Hacker Activity (Intelligence X)..." @cha
    $intelxResult = Get-IntelX -Address $cleanEmail -ScriptRoot $PSScriptRoot -Styles $styles
    Write-EmailIntelXSection -Result $intelxResult -Styles $styles

    Write-Host "[4] Malicious Activity (Hudson Rock Cavalier)..." @cha
    $cavalierResult = Get-CavalierEmail -Address $cleanEmail
    Write-EmailCavalierSection -Result $cavalierResult -Styles $styles

    Write-Host "[5] Platforms (XposedOrNot)..." @cha
    $xposedResult = Get-XposedOrNot -Address $cleanEmail
    Write-EmailXposedSection -Result $xposedResult -Styles $styles

    $assessment = Get-EmailRiskAssessment `
        -CleanEmail $cleanEmail `
        -Contact $contact `
        -Network $net `
        -IntelX $intelxResult `
        -Cavalier $cavalierResult `
        -Xposed $xposedResult

    Write-EmailConclusionSection -Assessment $assessment -Styles $styles
}