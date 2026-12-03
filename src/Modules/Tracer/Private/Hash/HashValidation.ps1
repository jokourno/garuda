function Test-ValidFileHash {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$Target,

        [hashtable]$PenStyle = @{}
    )

    $cleanHash = $Target.Trim().ToLowerInvariant()
    if ($cleanHash -notmatch '^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}|[a-f0-9]{128})$') {
        Write-Host "[!] Format hash tidak valid (harus MD5/SHA-1/SHA-256/SHA-512): '$(ConvertTo-HashSanitizedText $Target)'" @PenStyle
        return $null
    }

    $hashType = switch ($cleanHash.Length) {
        32  { 'MD5' }
        40  { 'SHA-1' }
        64  { 'SHA-256' }
        128 { 'SHA-512' }
    }

    return [PSCustomObject]@{
        Hash      = $cleanHash
        Algorithm = $hashType
    }
}