# Execution throttle profiles for ForEach-Object -Parallel splatting.
# Keep each profile hashtable limited to 'ThrottleLimit' so splatting never passes unknown parameters.
# Note: Each PowerShell 7 parallel slot uses a runspace (heavier than lightweight threads/async I/O).
# Lower Dawn/Spite values if you encounter high RAM/CPU usage or ephemeral port exhaustion.
$ThrottleProfiles = @{
    Dawn  = @{ ThrottleLimit = 254 }
    Creat = @{ ThrottleLimit = 64  }
    Night = @{ ThrottleLimit = 3   }
    Woman = @{ ThrottleLimit = 1   }
    Spite = @{ ThrottleLimit = 666 }
}

# Separate metadata for UI labels or scope checks (do NOT splat this into ForEach-Object).
$ThrottleProfileInfo = @{
    Dawn  = @{ Scope = 'LAN/WAN'; Description = 'Subnet sweep / host discovery (/24 range). Prone to ISP rate-limiting on WAN targets.' }
    Creat = @{ Scope = 'LAN/WAN'; Description = 'Default balanced L7 and service mapping. High concurrency on WAN may cause timeouts/jitter.' }
    Night = @{ Scope = 'LAN/WAN'; Description = 'Low-concurrency probing. Reduces burst noise, though evasion still depends on delay/jitter.' }
    Woman = @{ Scope = 'LAN/WAN'; Description = 'Sequential execution for legacy/sensitive targets. Minimizes load, though timeouts/socket reuse still matter.' }
    Spite = @{ Scope = 'LANOnly'; Description = 'Maximum LAN-only concurrency. Calling scripts must enforce private/RFC1918 target validation.' }
}

# Backward-compatible variables for existing callers (keep exact names, including $ThrottleCreat)
$ThrottleDawn  = $ThrottleProfiles.Dawn
$ThrottleCreat = $ThrottleProfiles.Creat
$ThrottleNight = $ThrottleProfiles.Night
$ThrottleWoman = $ThrottleProfiles.Woman
$ThrottleSpite = $ThrottleProfiles.Spite