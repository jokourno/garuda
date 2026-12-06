function Get-UrlStyles {
    [CmdletBinding()]
    param ()

    $chaStyle = if ($script:Cha) { $script:Cha } elseif ($global:Cha) { $global:Cha } elseif ($Cha) { $Cha } else { @{} }
    $penStyle = if ($script:Pen) { $script:Pen } elseif ($global:Pen) { $global:Pen } elseif ($Pen) { $Pen } else { @{} }

    return @{
        Cha = $chaStyle
        Pen = $penStyle
    }
}

function ConvertTo-UrlSanitizedText {
    [CmdletBinding()]
    param (
        [AllowEmptyString()]
        [string]$Text
    )

    if ([string]::IsNullOrEmpty($Text)) { return "" }
    return ($Text -replace '[\x00-\x1F\x7F]', '').Trim()
}

function Get-UrlRootErrorMessage {
    [CmdletBinding()]
    param (
        [System.Exception]$Exception
    )

    if ($null -eq $Exception) { return "Unknown error" }
    $curr = $Exception
    while ($null -ne $curr.InnerException) {
        $curr = $curr.InnerException
    }
    return $curr.Message
}

function Get-UniqueDetectedUrls {
    [CmdletBinding()]
    [OutputType([string[]])]
    param (
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [System.Collections.Generic.List[PSCustomObject]]$DetectedItems
    )

    $uniqueList = [System.Collections.Generic.List[string]]::new()
    $dedupSet   = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($item in $DetectedItems) {
        if ($null -eq $item -or [string]::IsNullOrWhiteSpace($item.DetectedUrl)) { continue }
        $clean = ConvertTo-UrlSanitizedText $item.DetectedUrl
        if ($clean -match '^https?://' -and $dedupSet.Add($clean)) {
            $uniqueList.Add($clean)
        }
    }

    return ,$uniqueList.ToArray()
}