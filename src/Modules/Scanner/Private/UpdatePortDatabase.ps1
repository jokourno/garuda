function updatePortDatabase {
    $garudaDataDir = [System.IO.Path]::Combine([Environment]::GetFolderPath('LocalApplicationData'), 'Garuda')
    $PortListPath  = [System.IO.Path]::Combine($garudaDataDir, 'ports.txt')

    $needsUpdate    = $true
    $portsHashTable = @{}

    if (Test-Path -LiteralPath $PortListPath -PathType Leaf) {
        $fileInfo = Get-Item -LiteralPath $PortListPath

        if ($fileInfo.Length -le 0) {
            Write-Host "File ports.txt is empty. Updating data..." @Cha
        }
        elseif ($fileInfo.LastWriteTime -gt (Get-Date).AddDays(-28)) {
            Write-Verbose -Message "Read ports.txt and fill hash table..."
            $portsHashTable = populatePortsHash -PortListPath $PortListPath
            if ($portsHashTable.Count -gt 0) {
                $needsUpdate = $false
            }
            else {
                Write-Host "File ports.txt contains no valid entries. Updating data..." @Cha
            }
        }
        else {
            Write-Host "File ports.txt outdated (>28 days). Updating data..." @Cha
        }
    }
    else {
        Write-Host "File ports.txt not found. Starting the creation process..." @Cha
    }

    if ($needsUpdate) {
        $modulePath = [System.IO.Path]::Combine($PSScriptRoot, '..', '..', '..', 'Support', 'PortDatabase.psm1')
        if (-not (Test-Path -LiteralPath $modulePath -PathType Leaf)) {
            throw "Critical: PortDatabase module not found at $modulePath"
        }

        if (-not (Get-Module -Name PortDatabase)) {
            Import-Module $modulePath -Force -ErrorAction Stop
        }

        getWebPorts
        getVersion

        if (-not (Test-Path -LiteralPath $PortListPath -PathType Leaf)) {
            throw "Critical: getWebPorts failed to create or update ports.txt at $PortListPath"
        }

        Write-Host "[+] File ports.txt successfully created or updated." @App
        $portsHashTable = populatePortsHash -PortListPath $PortListPath
    }

    return $portsHashTable
}