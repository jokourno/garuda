function helpSupport {
    $helpText = @"

=======================================
           GARUDA HELP MENU
=======================================
Usage: 
garuda -targets <target> <-discover | -quickScan | -fullScan> [options]
garuda -tracer <entity>
garuda -help

[ 1. DISCOVER (Host Discovery) ]
   ├── Local endpoints (interfaces, IP, gateway, DNS, MAC):
   │   garuda -targets "localhost" -discover
   ├── Subnet discovery:
   │   garuda -targets "10.0.0.0/24" -discover
   ├── Single host/domain:
   │   garuda -targets "example.com" -discover
   └── Multiple targets:
       garuda -targets "example.com", "8.8.8.8" -discover

[ 2. SCANNER (Port Scanning) ]
   ├── Quick scan (default ports):
   │   garuda -targets "example.com" -quickScan
   ├── Full scan (ports 1 - 65535):
   │   garuda -targets "example.com" -fullScan
   ├── Custom port range:
   │   garuda -targets "example.com" -fullScan -pMin 100 -pMax 1000
   ├── Specific ports:
   │   garuda -targets "example.com" -fullScan -ports "80", "443", "8080"
   └── Combined (range + specific ports):
       garuda -targets "example.com" -fullScan -pMin 1000 -pMax 2000 -ports "80", "443"

[ 3. TRACER (OSINT / IOC Lookup) ]
   ├── Trace Email:
   │   garuda -tracer "user@example.com"
   ├── Trace Hash (MD5 / SHA-1 / SHA-256 / SHA-512):
   │   garuda -tracer "44d88612fea8a8f36de82e1278abb02f"
   ├── Trace IP Address:
   │   garuda -tracer "45.33.32.156"
   ├── Trace Phone Number:
   │   garuda -tracer "+6281234567890"
   └── Trace URL:
       garuda -tracer "https://example.com/login"

=======================================
"@
    
    Write-Host $helpText @Net
}
