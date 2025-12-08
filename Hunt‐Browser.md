
![image](https://github.com/user-attachments/assets/d16c15d6-18d8-41ae-8023-d4c86ac77594)

Extract and analyze browser history and extensions, with intelligent caching and CSV export across all profiles.

---
## 📋 Parameters

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `-Auto` | Switch | - | Detects suspicious patterns using predefined IOCs and TLDs |
| `-Aggressive` | Switch | - | Broader detection including aggressive string patterns |
| `-All` | Switch | Default | Returns all discovered artifacts without filtering (default mode) |
| `-LoadTool` | Switch | - | Uses BrowsingHistoryView (NirSoft) for comprehensive extraction with caching (RECOMMENDED!)|
| `-Extensions` | Switch | - | Enumerates all installed browser extensions and metadata |
| `-LoadToolPath` | String | "" | Path to local BrowsingHistoryView.exe or CSV output directory for History |
| `-LoadCSVPath` | String | "" | Path to existing Browsing History CSV to load into PS cache for analysis |
| `-NoCache` | Switch | - | Disables caching for single query (LoadTool mode) |
| `-ClearCache` | Switch | - | Clears cached browser history and exits |
| `-StartDate` | Mixed | null | Start date for filtering (LoadTool mode): PS datetime object, 'now', 'alltime', or relative '7d', '24h', '30m' |
| `-EndDate` | Mixed | "Now" | End date for filtering (LoadTool mode): same formats as StartDate |
| `-SortOrder` | String | "NewestFirst" | Sort order for LoadTool results: "NewestFirst" or "OldestFirst" |
| `-Search` | String[] | @() | Array of patterns to search for (wildcards supported) |
| `-Exclude` | String[] | @() | Array of patterns to exclude (wildcards supported) |
| `-Truncate` | Int | 0 | Limits display length of strings to specified characters |
| `-OutputDir` | String | $env:TEMP\ | Directory for temporary files |
| `-OutputCSV` | String | null | Export path (file or directory for auto-named file) |
| `-Quiet` | Switch | - | Suppresses console output except errors |
| `-PassThru` | Switch | - | Returns PowerShell objects for programmatic/pipeline usage of results |
| `-SkipConfirmation` | Switch | - | Skips user prompt when downloading BrowsingHistoryView |

---

## 🚀 Quick Examples

**(RECOMMENDED) First, pull ALL history using BrowsingHistoryView:**
```powershell
Hunt-Browser -LoadTool -SkipConfirmation

# Subsequent searches use cache automatically
Hunt-Browser -Search "www.badguy.xyz"
Hunt-Browser -StartDate "7D" 
```

**List All browsing history entries:**
```powershell
Hunt-Browser 
```

**Enumerate all browser extensions:**
```powershell
Hunt-Browser -Extensions
```

**Search for specific domains:**
```powershell
Hunt-Browser -Search "evil.com","malware.net"
```

**Filter by date range:**
```powershell
Hunt-Browser -StartDate "7d" -SkipConfirmation
Hunt-Browser -StartDate "2025-11-01" -EndDate "2025-11-15"
```

**Load previously exported CSV into cache:**
```powershell
Hunt-Browser -LoadCSVPath "C:\Reports\BrowsingHistory.csv" -Search "phishing.com"
```

**Filtered Auto-Mode scan:**
```powershell
Hunt-Browser -Auto
```

**Silent scan with objects:**
```powershell
$results = Hunt-Browser -All -PassThru -Quiet
$results | Where-Object MatchPattern -like "*SUS_STRING*"
```

**Clear cache:**
```powershell
Hunt-Browser -ClearCache
```

**Export and analyze:**
```powershell
Hunt-Browser -LoadTool -SkipConfirmation -OutputCSV "C:\Reports\"
```

---

## ⚡ Key Features

### Operation Modes
- **Native Mode** - Raw string extraction directly from browser SQLite databases
- **```LoadTool``` Mode** - Uses BrowsingHistoryView for comprehensive history with persistent caching
- **Default Behavior** - Runs in All mode, returning all artifacts without filtering

### Browser Support
**Chromium-based**: Chrome, Edge, Brave, Opera, Opera GX, Vivaldi, Yandex, Maxthon, UC Browser, Comodo Dragon  
**Firefox-based**: Firefox, Tor Browser, Waterfox, Pale Moon, SeaMonkey  

### Intelligent Caching System
- **Automatic caching** - LoadTool results cached in `$global:HuntBrowserCache_LoadTool`
- **Cache persistence** - Lasts for PowerShell session, survives until cleared
- **Smart reuse** - Subsequent searches automatically use cache without re-running tool
- **Manual control** - `-NoCache` for one-time queries, `-ClearCache` to free memory
- **CSV loading** - `-LoadCSVPath` loads existing/previous exports into cache

### Advanced Detection
- **Suspicious String IOCs** - Pre-defined suspicious indicators
- **Suspicious TLDs** - High-risk top-level domains (.tk, .ml, .ga, etc.)
- **Network Indicators** - IPv4/IPv6 addresses, domains, URLs with validation (native mode)
- **Filesystem Paths** - Windows paths, UNC shares, registry keys, executables
- **Pattern Matching** - Custom search with wildcards, exclusion filtering

### Extension Enumeration
- **Metadata extraction** - Name, version, description, permissions, install path
- **Browser coverage** - All Chromium and Firefox variants
- **Localization support** - Resolves i18n extension names from _locales
- **Permission analysis** - Extracts and displays all extension permissions
- **Search/filter** - Apply patterns to extension metadata

---

## 📌 Requirements

**PowerShell Version**: 5.0+  
**Browser State**: Some databases may be locked if browsers are running  
**LoadTool Mode**: Downloads BrowsingHistoryView.exe (140KB) from NirSoft  
**No Dependencies**: Pure PowerShell for Native mode

---

## 📊 Output Data

### Native Mode - Console Display
```
----------------------------------------
User         : john.doe
Source       : Browser (Chrome)
String       : https://malicious-site.tk/payload.exe
Match        : [SUS_TLD] .tk
Length       : 42
Count        : 3
```

### LoadTool Mode - Console Display
```
----------------------------------------
Time     : 1/5/2025 7:14:32 PM
URL      : https://github.com/search?q=malware
Match    : [SUS_STRING] malware
Title    : Search Results - GitHub
Browser  : Chrome
User     : john.doe
Count    : 1
Type     : Link
Duration : 00:00:15
Profile  : Default
```

### Extensions Mode - Console Display
```
----------------------------------------
Name         : uBlock Origin
Extension ID : cjpalhdlnbpafiamejdnhcphjbkeiagm
Version      : 1.54.0
Browser      : Chrome
User         : john.doe
Description  : An efficient blocker. Easy on CPU and memory.
Permissions  : webRequest, webRequestBlocking, storage, tabs
Install Path : C:\Users\john.doe\AppData\Local\Google\Chrome\...
```

### PowerShell Object Properties

**Native Mode:**
- **User** - Username from profile path
- **Browser** - Browser name (Chrome, Firefox, Edge, etc.)
- **String** - Discovered artifact (truncated if -Truncate specified)
- **FullString** - Complete untruncated string
- **MatchPattern** - Detection reason (e.g., "[SUS_STRING] malware", "Network Indicator")
- **Length** - Character count of alphanumeric content
- **Source** - "Browser" or "DNS"
- **Hostname** - System FQDN
- **Count** - Occurrence count (grouped duplicates)

**LoadTool Mode (additional fields):**
- **Title** - Page title from browser history
- **VisitTime** - Timestamp of visit (format: "M/d/yyyy h:mm:ss tt")
- **All BrowsingHistoryView fields** - Web Browser, Visit Type, Visit Duration, Browser Profile, History File, Record ID

**Extensions Mode:**
- **User**, **Browser**, **Hostname** - Standard identification fields
- **ExtensionID** - Unique extension identifier
- **Name** - Extension name (localized if available)
- **Version** - Extension version
- **Description** - Extension description
- **Permissions** - Comma-separated permission list
- **InstallPath** - Full path to extension directory

### CSV Export Format

All properties with Excel-compatible sanitization:
- Formula injection protection (escapes leading `=`, `@`, `+`, `-`)
- Cell limit truncation (32,767 character Excel limit)
- Control character removal
- Proper quote escaping
- UTF-8 encoding with BOM
- Auto-generated filenames: `Hunt-Browser-Results-YYYYMMDD-HHmmss.csv`

---

## 🎯 Detection Modes

### All Mode (Default)

**Command**: `Hunt-Browser` or `Hunt-Browser -All`

**Behavior**:
- Returns ALL discovered strings from browser databases or results from BrowsingHistoryView
- No pattern-based filtering (except Search/Exclude parameters)
- User performs manual triage
- Default mode when no mode is specified

---

### Auto Mode

**Command**: `Hunt-Browser -Auto`

**Triggers**:
- Suspicious string IOCs (pre-defined malware names and campaign indicators)
- Suspicious TLDs (.tk, .ml, .ga, .cf, .gq, etc.)
- Network indicators (IPs, domains, URLs)
- Filesystem paths (executables, UNC shares, registry keys)
- Custom search patterns (bypasses all filtering)

---

### Aggressive Mode

**Command**: `Hunt-Browser -Aggressive`

**Includes**: All Auto mode detection logic PLUS:

**Additional Triggers**:
- Aggressive string patterns (expanded suspicious keyword list)
- All suspicious TLDs from Auto mode
- All network and filesystem detection from Auto mode


---

## 🔄 LoadTool Mode

### Overview

LoadTool mode uses BrowsingHistoryView from NirSoft to extract comprehensive browser history data. Results are **automatically cached** for fast subsequent searches.

### Workflow

1. **First Run**: Downloads tool (if not local), executes, caches results
2. **Subsequent Searches**: Automatically uses cached data without re-running tool
3. **Cache Validation**: Intelligently checks if cache satisfies query parameters
4. **Date Filtering**: Filters cached records by date range without re-extraction

### Date Filtering

**Supported Formats**:
- **Relative**: `"7d"` (7 days), `"24h"` (24 hours), `"30m"` (30 minutes)
- **Absolute**: `"2025-11-02"`, `"2025-11-02 14:30:00"`
- **Special**: `"now"`, `"alltime"` (no filter)

**More Examples**:
```powershell
# Last 7 days
Hunt-Browser -LoadTool -StartDate "7d" -SkipConfirmation

# Last 24 hours
Hunt-Browser -LoadTool -StartDate "24h" -SkipConfirmation

# Specific date range
Hunt-Browser -LoadTool -StartDate "2025-11-01" -EndDate "2025-11-15" -SkipConfirmation
```

### CSV Import

Load existing BrowsingHistoryView CSV exports into cache:

```powershell
# Load CSV and cache
Hunt-Browser -LoadCSVPath "C:\Reports\BrowsingHistory.csv"

# Load CSV with search
Hunt-Browser -LoadCSVPath "C:\Reports\BrowsingHistory.csv" -Search "github"

# Subsequent searches use cached CSV data
Hunt-Browser -Search "google"
```

### LoadToolPath Parameter

**Three Uses**:
1. **Local executable**: `"C:\Tools\BrowsingHistoryView.exe"`
2. **CSV output directory**: `"C:\Reports\"` (auto-generates filename)
3. **CSV output file**: `"C:\Reports\output.csv"` (specific filename)

**Examples**:
```powershell
# Use local copy
Hunt-Browser -LoadTool -LoadToolPath "C:\Tools\BrowsingHistoryView.exe"

# Save results to directory
Hunt-Browser -LoadTool -LoadToolPath "C:\Reports\" -SkipConfirmation

# Save to specific file
Hunt-Browser -LoadTool -LoadToolPath "C:\Reports\history.csv" -SkipConfirmation
```

### Tool Download

**Source**: https://www.nirsoft.net/utils/browsinghistoryview.zip  
**Info**: https://www.nirsoft.net/utils/browsing_history_view.html  
**Size**: ~140KB  
**Extraction**: Automatic to temp directory  
**Cleanup**: Temp files removed automatically (CSV preserved if user-specified path)  
**Confirmation**: Required unless `-SkipConfirmation` specified

---

## 🔍 Extensions Mode

### Overview

Enumerates all installed browser extensions across all browsers and user profiles.

**Command**: `Hunt-Browser -Extensions`

### Supported Browsers

**Chromium-based**: Chrome, Edge, Brave, Opera, Opera GX, Vivaldi, Yandex  
**Firefox-based**: Firefox, Tor Browser, Waterfox, Pale Moon, SeaMonkey

### Features

- **Manifest parsing** - Extracts name, version, description from manifest.json
- **Permission analysis** - Lists all extension permissions and host_permissions
- **Localization support** - Resolves i18n names (e.g., `__MSG_appName__`) from _locales
- **Firefox XPI support** - Reads manifests from .xpi ZIP archives
- **Search/Exclude** - Filter by name, description, ID, or permissions
- **Multi-profile** - Scans all browser profiles (Default, Profile 1, etc.)

### More Examples

```powershell
# Enumerate all extensions
Hunt-Browser -Extensions

# Search for specific extensions
Hunt-Browser -Extensions -Search "ublock","adblock"

# Find extensions with specific permissions
Hunt-Browser -Extensions -PassThru | Where-Object Permissions -like "*webRequest*"

# Export to CSV
Hunt-Browser -Extensions -OutputCSV "extensions.csv"

# Exclude known-good extensions
Hunt-Browser -Extensions -Exclude "google","microsoft" -PassThru
```

---

## 📈 Mode Comparison

| Feature | Auto | Aggressive | All | LoadTool | Extensions |
|---------|:----:|:----------:|:---:|:--------:|:----------:|
| Suspicious strings | ✓ | ✓ | - | ✓ | - |
| Suspicious TLDs | ✓ | ✓ | - | ✓ | - |
| Network indicators | ✓ | ✓ | - | ✓ | - |
| Filesystem paths | ✓ | ✓ | - | ✓ | - |
| Aggressive patterns | - | ✓ | - | ✓ | - |
| All strings | - | - | ✓ | ✓ | - |
| Comprehensive history | - | - | - | ✓ | - |
| Date filtering | - | - | - | ✓ | - |
| Persistent caching | - | - | - | ✓ | - |
| Extension metadata | - | - | - | - | ✓ |
| Search supported | ✓ | ✓ | ✓ | ✓ | ✓ |
| Exclude supported | ✓ | ✓ | ✓ | ✓ | ✓ |

---

## 🛠️ Technical Details

### Native Mode String Extraction

**Process**:
1. Enumerates all user profiles via `C:\Users`, WMI, and environment variables
2. Detects installed browsers via filesystem signatures
3. Creates temporary copy of browser databases (handles locked files)
4. Extracts ASCII printable strings (4-1000 chars) using regex
5. Applies mode-based filtering (Auto/Aggressive/All)
6. Groups duplicates and counts occurrences
7. Cleans up temporary files automatically

**Limitations**:
- String-based extraction (less structured than LoadTool)
- No timestamp information
- May miss some entries
- Performance depends on database size

### Browser Database Locations

**Chrome/Chromium**:
- `%LOCALAPPDATA%\Google\Chrome\User Data\Default\History`
- `%LOCALAPPDATA%\Google\Chrome\User Data\Profile N\History`

**Edge**:
- `%LOCALAPPDATA%\Microsoft\Edge\User Data\Default\History`
- `%LOCALAPPDATA%\Microsoft\Edge\User Data\Profile N\History`

**Firefox**:
- `%APPDATA%\Mozilla\Firefox\Profiles\*.default\places.sqlite`
- `%APPDATA%\Mozilla\Firefox\Profiles\*.default-release\places.sqlite`

**Extensions**:
- Chromium: `%LOCALAPPDATA%\{Browser}\User Data\Default\Extensions`
- Firefox: `%APPDATA%\Mozilla\Firefox\Profiles\*\extensions`

### Network Indicator Detection

**Function**: `Test-NetworkIndicators`

**Detection Priority**:
1. **IPv4** - Full validation with 0-255 range check (excludes 0.0.0.0, 255.255.255.255)
2. **IPv6** - Standard and compressed formats
3. **URLs** - Protocols: http://, https://, ftp://, ftps://
4. **Domains** - Validated against 900+ TLD list with structure checks


### Filesystem Path Detection

**Function**: `Test-FilesystemPaths`

**Detection Types**:
- **Windows paths**: `C:\`, drive letters with validation
- **UNC paths**: `\\server\share` with validation
- **Registry paths**: `HKEY_LOCAL_MACHINE\`, `HKEY_CURRENT_USER\`, etc.
- **Executable patterns**: Paths with .exe, .bat, .cmd, .ps1, .dll, etc.
- **Unix paths**: `/path/to/file` with validation

---

## ⚠️ Troubleshooting

| Issue | Solution |
|-------|----------|
| "Database is locked" | Close browsers before running or use LoadTool mode |
| LoadTool download fails | Check internet connection; use `-LoadToolPath` with local copy |
| Empty results in Native mode | Use `-LoadTool` for comprehensive extraction |
| Cache using old data | Use `-LoadTool` to refresh cache or `-ClearCache` then re-run |
| Extensions not found | Verify browser installation; check user profile paths |
| High memory usage | Use `-ClearCache` to free memory; avoid `-All` mode on large datasets |
| CSV export Access Denied | Check write permissions; close file if open in Excel |
| "Cannot determine mode" | Specify one mode: `-Auto`, `-Aggressive`, or `-All` |
| Date filtering not working | Ensure using LoadTool mode; check date format |

---

## 📚 Tools Used:
**BrowsingHistoryView** by NirSoft - https://www.nirsoft.net/utils/browsing_history_view.html

