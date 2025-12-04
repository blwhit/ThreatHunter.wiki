### Query VirusTotal and automatically upload unknown files, with zero module dependencies using pure PowerShell REST API calls.
---
![image](https://github.com/user-attachments/assets/60a2015c-3793-436b-88ba-b8dd89e675e3)

## 📋 Parameters

| Parameter | Type | Description |
|-----------|------|-------------|
| **-FilePath** | String | Path to file for analysis (auto-calculates SHA256) |
| **-Hash** | String | File hash to query (MD5/SHA1/SHA256 auto-detected) |
| **-ApiKey** | String | VT API key (prompts if not provided, saved for session) |
| **-Force** | Switch | Force upload even if file exists in VT database |
| **-More** | Switch | Display all available VT fields and raw data |
| **-UploadStatus** | Switch | Check analysis status by ID (use with -AnalysisId) |
| **-AnalysisId** | String | Analysis ID to monitor (from previous upload) |
| **-OutputCSV** | String | Export to CSV (file path or directory for auto-naming) |
| **-PassThru** | Switch | Return PowerShell objects for scripting |
| **-Quiet** | Switch | Suppress console output (use with -PassThru/-OutputCSV) |
| **-ClearSavedKey** | Switch | Remove saved API key from session |

---

## 🚀 Quick Examples
```powershell
# Basic file analysis
Hunt-VirusTotal -FilePath "C:\suspect\malware.exe"

# Query by hash (any type)
Hunt-VirusTotal -Hash "e3c925286ccafd07fb61bd6a12a2ee94"

# Show all VT data fields
Hunt-VirusTotal -Hash "abc123..." -More

# Force reanalysis
Hunt-VirusTotal -FilePath "C:\file.exe" -Force

# Export to CSV
Hunt-VirusTotal -Hash "abc123..." -OutputCSV "C:\Reports\"

# Silent automation
$results = Hunt-VirusTotal -Hash "abc123..." -Quiet -PassThru

# Batch processing
Get-Content hashes.txt | ForEach-Object {
    Hunt-VirusTotal -Hash $_ -Quiet -PassThru
}

# Monitor upload
Hunt-VirusTotal -UploadStatus -AnalysisId "u-abc123xyz..."

# Clear API key
Hunt-VirusTotal -ClearSavedKey
```

---

## ⚡ Key Features

### 🎯 Core Functionality
- **Auto-detection workflow**: Queries hash first, uploads only if not found
- **Hash type identification**: Automatically detects MD5 (32), SHA1 (40), SHA256 (64) by length
- **Smart upload logic**: Calculates SHA256 from file, uploads, monitors analysis until complete
- **Upload monitoring**: Real-time status polling (15s intervals, 5min timeout)
- **Rate limit handling**: Auto-waits 60s on 429 errors and retries

### 📊 Rich Output
- **Color-coded display**: Red (malicious), Yellow (suspicious), Green (clean)
- **Detection breakdown**: Shows all AV engines with specific signatures
- **Threat intelligence**: Names, tags, sandbox verdicts, reputation score
- **Multiple formats**: Console display, CSV export, PowerShell objects

### 🔐 Security & Reliability
- **No module dependencies**: Pure PowerShell with native REST API calls
- **Session API storage**: Key saved in `$Global:HuntVTApiKey` (not persisted to disk)
- **CSV sanitization**: Formula injection protection, Excel cell limit handling
- **Error handling**: Graceful failures for network issues, access denied, timeouts
- **File size validation**: Prevents uploads >32MB (API limit)

### 🛠️ Advanced Analysis
- **Sandbox verdicts extraction**: Parses behavioral analysis from multiple sandboxes
- **Signature verification**: Shows digital signature status and signer info
- **Threat classification**: Popular labels, community tags, reputation scoring
- **Detection engine details**: Individual results from each AV with `-More`
- **Timestamp conversion**: Auto-converts Unix timestamps to readable UTC format
- **Raw data access**: Full VT JSON response available via `.RawResponse` property

### 🔄 Automation Features
- **Batch processing support**: Silent mode with `-Quiet -PassThru` for loops
- **Pipeline compatible**: Works with `Get-ChildItem`, `Get-Content`, etc.
- **Object output**: Structured PSCustomObjects for filtering and analysis
- **Progress tracking**: Visual progress bar for uploads and monitoring
- **CSV auto-naming**: Timestamp-based filenames if directory provided

---

## 📌 Requirements

**Get API Key**: https://www.virustotal.com/gui/join-us  
**Supported Hashes**: MD5, SHA1, SHA256  
**Max File Size**: 32MB  
**Rate Limits**: 4/min (free), 500/day, 1000 uploads/month  
**No Dependencies**: Pure PowerShell REST calls  
**PowerShell Version**: 5.0+  
**Internet Access**: Required for VT API connectivity

---

## 📈 Output Data

### Console Display
```
SHA256 Hash      : e3c925286ccafd07fb61bd6a12a2ee94...
Detections       : 45/73 malicious, 3 suspicious
Filename         : malware.exe
File Type        : Win32 EXE
Size             : 524288 bytes (0.5 MB)
Threat Names     : trojan.agent/gen
Sandbox Verdicts : Zenbox: malicious
Reputation       : -89
First Seen       : 2024-11-15 08:23:45 UTC
Last Analysis    : 2024-12-03 14:32:10 UTC
Report URL       : https://www.virustotal.com/gui/file/...

--- Detection Engines ---
Microsoft        : Trojan:Win32/Wacatac.B!ml
Kaspersky        : HEUR:Trojan.Win32.Generic
```

### PowerShell Object Properties
```powershell
Hash, HashType, FilePath, Malicious, Suspicious, Undetected, Harmless, Total,
Filename, FileType, Size, SizeMB, FirstSeen, LastAnalysis, Reputation, Tags,
ThreatNames, SandboxVerdicts, SignatureInfo, DetectionResults, ReportURL,
MD5, SHA1, SHA256, RawResponse
```

### CSV Export Fields
All properties above exported with Excel-compatible sanitization (formula injection prevention, cell limit truncation, control character removal).

---

## 💡 Use Cases

### Malware Triage
```powershell
# Quick check for known malware
Hunt-VirusTotal -FilePath "C:\Downloads\suspicious.exe"
```

### IOC Validation
```powershell
# Check hash list against VT
$hashes = Get-Content "iocs.txt"
$results = $hashes | ForEach-Object { 
    Hunt-VirusTotal -Hash $_ -Quiet -PassThru
    Start-Sleep 16  # Free tier: 4 req/min
}
$results | Where-Object { $_.Malicious -gt 0 }
```

### Incident Response
```powershell
# Scan suspicious directory
Get-ChildItem "C:\Temp\*.exe" | ForEach-Object {
    $hash = (Get-FileHash $_.FullName).Hash
    Hunt-VirusTotal -Hash $hash -OutputCSV ".\analysis.csv"
}
```

### Threat Hunting
```powershell
# Find files with high detection rates
Hunt-VirusTotal -Hash "abc..." -PassThru | 
    Where-Object { $_.Malicious -ge 5 -or $_.Reputation -lt -50 }
```

---

## 🔧 Special Features

### Upload Hash Warning
For email files (`.eml`) and archives, VT may process contents differently, resulting in hash changes. Function handles this by:
- Showing original hash
- Displaying final processed hash
- Retrieving report for actual analyzed file

### Hash Format Flexibility
Accepts multiple input formats:
```powershell
"e3c925286ccafd07fb61bd6a12a2ee94"           # Clean
"MD5: e3c925286ccafd07fb61bd6a12a2ee94"     # Prefixed
"e3c925286ccafd07fb61bd6a12a2ee94.exe"      # With extension
```
Automatically strips non-hex characters and validates length.

### Smart API Key Management
- First use: Prompts for key
- Saves to: `$Global:HuntVTApiKey` (session only)
- Reuse: Auto-loads saved key
- Clear: `-ClearSavedKey` removes from memory
- Security: Never written to disk

---

## ⚙️ Technical Details

### Rate Limit Handling
- **Free tier**: 4 requests/minute, 500/day, 1000 uploads/month
- **429 response**: Auto-waits 60 seconds and retries
- **Best practice**: Add 16-second delay between bulk queries

### Error Codes
- **401**: Invalid API key
- **403**: Insufficient permissions
- **404**: Hash not found (triggers upload if file provided)
- **429**: Rate limit exceeded (auto-handled)

### Upload Process
1. Validates file size (<32MB)
2. Creates multipart form with boundary
3. Uploads to VT
4. Polls analysis status every 15 seconds
5. Retrieves final report when complete
6. Displays/exports results

### Timeout Values
- **Query**: 30 seconds
- **Upload**: 60 seconds
- **Monitoring**: 5 minutes (300s with 15s intervals)

---

## 🐛 Troubleshooting

| Issue | Solution |
|-------|----------|
| Cannot reach VT | Check internet, firewall, proxy settings |
| Authentication failed | Verify API key at virustotal.com/gui/join-us |
| Rate limit exceeded | Wait 60s (auto-handled) or upgrade to premium |
| File too large | VT limit: 32MB (use web interface for larger files) |
| Upload timeout | Check manually via URL provided in output |