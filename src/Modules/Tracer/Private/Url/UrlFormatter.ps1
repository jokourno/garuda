function Get-UrlStyles {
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

function ConvertTo-UrlSanitizedText {
    [CmdletBinding()]
    param (
        [AllowNull()]
        [AllowEmptyString()]
        [string]$Text
    )

    if ([string]::IsNullOrEmpty($Text)) { return "" }
    $cleaned = [regex]::Replace($Text, '\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)', '')
    $cleaned = [regex]::Replace($cleaned, '\x1b\[[0-?]*[ -/]*[@-~]', '')
    return ([regex]::Replace($cleaned, '[\x00-\x1F\x7F-\x9F]', ' ') -replace '\s+', ' ').Trim()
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
        if ($null -eq $item) { continue }
        $urlProp = $item.PSObject.Properties['DetectedUrl']
        if ($null -eq $urlProp -or [string]::IsNullOrWhiteSpace([string]$urlProp.Value)) { continue }
        $clean = ConvertTo-UrlSanitizedText ([string]$urlProp.Value)
        if ($clean -match '^https?://' -and $dedupSet.Add($clean)) {
            $uniqueList.Add($clean)
        }
    }

    return ,$uniqueList.ToArray()
}