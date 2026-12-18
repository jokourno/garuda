function internetProtocolRange {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string] $Subnet
    )

    $regex = '\A(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)/(?:[0-9]|[12][0-9]|3[0-2])\z'

    if ($Subnet -notmatch $regex) {
        throw "Critical: Input '$Subnet' not a valid IP/CIDR format."
    }

    $ip, $cidr = $Subnet -split '/'
    $maskBits = [int]$cidr

    if ($maskBits -lt 16) {
        throw "Warning: CIDR /$maskBits too big. Garuda's maximum limit is /16 (65,534 hosts) per execution to maintain memory stability."
    }

    $ipBytes = [System.Net.IPAddress]::Parse($ip).GetAddressBytes()
    $ipInt = [uint64](
        ([uint64]$ipBytes[0] -shl 24) -bor
        ([uint64]$ipBytes[1] -shl 16) -bor
        ([uint64]$ipBytes[2] -shl 8) -bor
        [uint64]$ipBytes[3]
    )

    $wildcardInt = [uint64](([uint64]1 -shl (32 - $maskBits)) - [uint64]1)
    $maskInt     = [uint64]([uint64][uint32]::MaxValue - $wildcardInt)
    $startIpInt  = [uint64]($ipInt -band $maskInt)
    $endIpInt    = [uint64]($startIpInt + $wildcardInt)

    if ($maskBits -lt 31) {
        $startIpInt++
        $endIpInt--
    }

    $buffer = [byte[]]::new(4)
    for ([uint64]$i = $startIpInt; $i -le $endIpInt; $i++) {
        $buffer[0] = [byte](($i -shr 24) -band 0xFF)
        $buffer[1] = [byte](($i -shr 16) -band 0xFF)
        $buffer[2] = [byte](($i -shr 8) -band 0xFF)
        $buffer[3] = [byte]($i -band 0xFF)
        [System.Net.IPAddress]::new($buffer).ToString()
    }
}