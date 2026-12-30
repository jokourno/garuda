#
# Module manifest for module 'garuda'
# Generated on: 15/06/2026
#

@{
    RootModule           = 'garuda.psm1'

    ModuleVersion        = '1.1.1'
    GUID                 = 'd29a73fd-5765-41f7-85b5-293592103012'
    Author               = 'Joko Purnomo'
    Copyright            = '(c) 2026 Joko Purnomo. All rights reserved.'
    Description          = 'PowerShell-based, multithreaded platform for probing remote hosts with tracer capabilities. (Optional: LLRT runtime for high-performance mode).'
    PowerShellVersion    = '7.0'
    CompatiblePSEditions = @('Core')

    FunctionsToExport    = @('Invoke-Garuda')
    AliasesToExport      = @('garuda')
    CmdletsToExport      = @()
    VariablesToExport    = @()

    PrivateData          = @{
        PSData = @{
            Tags         = @('Discovery', 'Scanner', 'Reconnaissance', 'Security', 'Network', 'LLRT')
            LicenseUri   = 'https://github.com/jokourno/garuda/blob/main/LICENSE'
            ProjectUri   = 'https://github.com/jokourno/garuda'
            ReleaseNotes = @'
- Updated Description to reflect LLRT runtime and tracer capabilities.
- Fixed ProjectUri and LicenseUri repository links (jokourno/garuda).
- Added LLRT tag to module metadata.
'@
        }
    }
}