![image](https://github.com/user-attachments/assets/544f72ca-cf52-497d-b2f1-f6ed2a64c26d)

Fast, comprehensive Windows log searching with advanced filtering, smart caching, and automatic IOC detection.

---

## 📋 Parameters

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `-StartDate` | Mixed | null | Start date for log search: DateTime objects, relative time ('7D', '24H', '30M'), or 'Now'. Default: retrieves ALL logs |
| `-EndDate` | Mixed | "Now" | End date for log search (same formats as StartDate). Cannot specify without StartDate |
| `-Search` | String[] | @() | Array of IOC strings to search for in event messages (case-insensitive, regex-escaped). Takes precedence over -Exclude |
| `-SearchXML` | Switch | False | Enables searching in formatted XML event data in addition to messages. Requires -Search. Significantly impacts performance |
| `-Exclude` | String[] | @() | Array of strings to exclude from results. Overridden by -Search parameter |
| `-EventId` | Int[] | @() | Array of Event IDs to include. Only events with these IDs returned |
| `-ExcludeEventId` | Int[] | @() | Array of Event IDs to exclude. Takes precedence over ALL other filters including -Search |
| `-ProcessID` | Int[] | @() | Filter for specific Process IDs. Works as additive filter with -Search |
| `-ThreadID` | Int[] | @() | Filter for specific Thread IDs. Works as additive filter with -Search |
| `-LogNames` | String[] | @() | Array of log names to search (supports wildcards). If not specified, searches all available logs |
| `-SortOrder` | String | NewestFirst | Sort order for results: "NewestFirst" or "OldestFirst" |
| `-XML` | Int | 0 | XML display control: 0 (disable), positive number (truncate length), -1 (show full) |
| `-MSG` | Int | 1000 | Message display control: 0 (disable), positive number (truncate length), -1 (show full) |
| `-MaxPrint` | Int | 0 | Maximum characters to print before truncating console output. 0 = no limit |
| `-MaxEvents` | Int | 100000 | Maximum events to retrieve PER LOG before filtering. 0 = unlimited (use with caution). Controls memory usage |
| `-Timezone` | String | "" | Target timezone for time display/input: 'UTC', 'EST', 'EDT', 'CST', etc., or full timezone names |
| `-FolderPath` | String | "" | Path to folder/file containing EVTX files for offline analysis instead of live logs |
| `-Aggressive` | String | "" | Enables filesystem scanning for .log files. Empty/switch = C:\ scan, path = specific directory. Requires -Search |
| `-Auto` | Switch | False | Automated hunting mode using full GlobalLogIOCs list. Applies all predefined IOCs to search |
| `-StopLogging` | Switch | False | Stops Event Log service and configures logs for forensic preservation. Requires Administrator |
| `-Export` | String | "" | Exports all EVTX files to ZIP: switch (temp dir), directory path, or full .zip path. Requires Administrator |
| `-PassThru` | Switch | False | Returns PowerShell objects for programmatic processing instead of console output |
| `-Quiet` | Switch | False | Suppresses all console output. Use with -PassThru or -OutputCSV |
| `-OutputCSV` | String | "" | Exports results to CSV: switch (current dir), directory path, or full .csv path |
| `-ClearCache` | Switch | False | Clears the event log cache and exits |

---

## 🚀 Quick Examples

**Basic IOC search:**
```powershell
Hunt-Logs -StartDate "1D" -Search "mimikatz","sekurlsa"
```

**Return ALL logs based on time:**
```powershell
Hunt-Logs -StartDate "2025-11-01 12:00" -EndDate "2025-11-01 12:45"
```

**Automatic threat hunting:**
```powershell
Hunt-Logs -Auto -StartDate "7D"
```

**Search all log providers with 'defender' in the name:**
```powershell
Hunt-Logs -StartDate "1D" -LogNames "*defender*"
```

**Query export EVTX logs offline:**
```powershell
Hunt-Logs -FolderPath "C:\PathToEVTX\Logs" -Search "malicious.exe"
```

**Search including raw XML data:**
```powershell
Hunt-Logs -StartDate "4H" -Search "suspicious" -SearchXML
```

**Filter by Process ID/Thread ID:**
```powershell
Hunt-Logs -StartDate "48H" -ProcessID 1234 -ThreadID 5678
```

**Aggressive filesystem log searching:**
```powershell
Hunt-Logs -StartDate "24H" -Search "psexec" -Aggressive "C:\"
```

**Export all EVTX logs to ZIP:**
```powershell
Hunt-Logs -Export "C:\Windows"
```

**Use timezone conversion:**
```powershell
Hunt-Logs -StartDate "45M" -Timezone "UTC"
```

**PowerShell pipeline object usage:**
```powershell
$results = Hunt-Logs -StartDate "48H" -Search "ransomware" -PassThru -Quiet
```

**Clear Hunt-Logs cache:**
```powershell
Hunt-Logs -ClearCache
```

---

## ⚡ Key Features

### 🔍 Search & Detection Capabilities
- **IOC-based searching** - Case-insensitive string pattern matching across log messages
- **XML data searching** - Optional raw search in formatted XML event data with `-SearchXML`
- **Search highlighting** - Red highlighting of matched strings in messages and XML output
- **Automated IOC hunting** - Auto mode applies full hardcoded GlobalLogIOCs list automatically

### 🗄️ Intelligent Caching System
- **Session-based caching** - RAW (unfiltered) events cached in `$global:HuntLogsCache`
- **Quicker Searching** - Instant subsequent searches, no need to re-read EVTX logs
- **No Missed Data** - Automatically supplements cache for extended date ranges

### 📅 Easy Date Filtering
- **Relative time** - '7D' (days), '24H' (hours), '30M' (minutes) calculated from current time
- **Absolute dates** - Standard formats: "2025-01-01", "2025-01-01 14:30:00"
- **Special keywords** - 'Now' for current time
- **No date filtering** - Omit parameters to retrieve ALL available logs
- **Timezone conversion** - Input dates interpreted in specified timezone, output displayed accordingly

### 🎯 Advanced Filtering
- **Event ID filtering** - Include specific Event IDs or exclude via `-ExcludeEventId`
- **Process/Thread filtering** - Filter by ProcessID and/or ThreadID (additive with Search)
- **Log name filtering** - Search specific log providers with wildcard search support
- **Exclude patterns** - Remove noise via `-Exclude` (overridden by Search matches)
- **Prioritized match logic** - ExcludeEventId > ProcessID/ThreadID > Search/Exclude

### 📁 Multiple Operating Modes
- **Live log analysis** - Real-time Windows (EVTX) Event Log querying
- **Offline EVTX analysis** - Process exported .evtx log files from a folder or file
- **EVTX export** - Archive all event logs to compressed ZIP with wevtutil/file copy fallback
- **Forensic preservation** - StopLogging mode configures logs for evidence preservation

### 📊 Output Formats
- **Color-coded console** - Green (messages), Red (matches), Yellow (headers), Gray (XML)
- **CSV export** - Excel-compatible with formula injection prevention and sanitization
- **PowerShell objects** - 20+ properties via `-PassThru` for programmatic processing
- **Pipeline Object Usage** - `-Quiet` with `-PassThru`/`-OutputCSV` for native PS usage

---

## 📌 Requirements

**PowerShell Version**: 5.0+  
**Privileges**: Administrator recommended for complete log access  
**No Dependencies**: Uses built-in Get-WinEvent cmdlet  
**Timezone Support**: .NET TimeZoneInfo for conversion  
**Regex Engine**: Native .NET regex with IgnoreCase optimization

---

## 📊 Output Data

### Console Display (Default)
```
----------------------------------------
Time     : 2025-01-15 14:32:10 EST
Log Name : Security
Event ID : 4688
PID      : 1234
TID      : 5678
Match    : mimikatz [MSG]
Message  : A new process has been created. Command: C:\Temp\mimikatz.exe
XML Data : 
  System:
    Provider: Microsoft-Windows-Security-Auditing
    EventID: 4688
    ProcessID: 1234
```

### PowerShell Object Properties (20 fields)
```powershell
Type, TimeCreated, FormattedTime, LogName, EventId, RecordId, LevelDisplayName,
ProcessId, ThreadId, UserId, Message, MatchedStrings, Match, Text, XML,
FilePath, FileName, CreationDate, LastModifiedDate, Hostname
```

**EventLog Type**: TimeCreated, FormattedTime, LogName, EventId, RecordId, Message, MatchedStrings, XML, LevelDisplayName, ProcessId, ThreadId, UserId, Hostname

**FileSystem Type** (Aggressive mode): FilePath, FileName, CreationDate, LastModifiedDate, Match, Text, Hostname

### CSV Export Fields
All 20 properties exported with Excel-compatible sanitization:
- Control character removal (0x00-0x1F range)
- Formula injection prevention (`=`, `@`, `+`, `-` escaped)
- Excel cell limit handling (32,767 character truncation)
- Newline/tab replacement for clean CSV format
- Auto-generated filenames: `HuntLogs_HOSTNAME_YYYY-MM-DD_HH-mm-ss.csv`

---

## 🎯 Search Priority & Logic

### Filter Precedence (Highest to Lowest)
1. **ExcludeEventId** - Highest precedence, skips event immediately
2. **ProcessID/ThreadID** - Additive filters (event must match both)
3. **Search/Exclude** - Search takes precedence over Exclude
4. **EventId** - Include-only filtering (if specified)

### Search vs Exclude Behavior
- **Search specified + Match found**: Event included (even if matches Exclude)
- **Search specified + No match**: Event excluded
- **Exclude specified + Match found**: Event excluded
- **No Search/Exclude**: Event included (unless filtered by other parameters)

### Example Scenarios
```powershell
# Scenario 1: Search overrides Exclude
Hunt-Logs -Search "mimikatz" -Exclude "mimikatz"
# Result: Events with "mimikatz" ARE included

# Scenario 2: ExcludeEventId overrides Search
Hunt-Logs -Search "error" -ExcludeEventId 4634
# Result: Event 4634 excluded even if contains "error"

# Scenario 3: ProcessID additive with Search
Hunt-Logs -Search "powershell" -ProcessID 1234
# Result: Only events with "powershell" AND ProcessID 1234
```

---

## 🗄️ Caching Object Structure

### Cache Structure
```powershell
$global:HuntLogsCache = @{
    Enabled = $true
    Parameters = @{
        StartDate, EndDate, LogNames, EventId, ProcessID, ThreadID
        FolderPath, Mode (Live/EVTX), SystemTZ
    }
    RawEvents = @{}  # Hashtable keyed by event hash
    Statistics = @{
        TotalEvents, CacheHits, CacheMisses, PartialHits, LastOperation
    }
}
```


---

## 📅 Date Handling & Timezone Conversion

### Supported Date Formats
**Relative Time** (from current):
- `"7D"` - 7 days ago
- `"24H"` - 24 hours ago  
- `"30M"` - 30 minutes ago

**Absolute**:
- `"2025-01-01"` - Specific date (midnight)
- `"2025-01-01 14:30:00"` - Date with time

**Special**:
- `"Now"` - Current date/time
- No dates - Retrieves ALL available logs

### Timezone Behavior
**Input Interpretation**: Dates specified with `-Timezone` are converted TO system time for querying

**Output Display**: Timestamps converted FROM system time TO `-Timezone` for display

**Abbreviation Logic**:
- **DST-aware**: EST/EDT, CST/CDT, MST/MDT, PST/PDT automatically selected
- **UTC offset fallback**: Unknown timezones show as "UTC±hours"

**Examples**:
```powershell
# Search using EST, display in EST
Hunt-Logs -StartDate "2025-01-01" -Timezone "EST"

# Input interpreted as UTC, output displayed as UTC
Hunt-Logs -StartDate "2025-01-01 00:00:00" -Timezone "UTC"
```

---

## 🔧 More Details

### MaxEvents Parameter Behavior
**With SortOrder "NewestFirst"** (default):
- Retrieves MOST RECENT events first
- If MaxEvents=1000 on 500k event log → Gets 1000 newest events

**With SortOrder "OldestFirst"**:
- Retrieves OLDEST events first  
- If MaxEvents=1000 on 500k event log → Gets 1000 oldest events


---

## 🔄 Auto Mode

### Workflow
1. **Validation**: Checks `$script:GlobalLogIOCs` exists and has content
2. **Parameter merging**: Combines GlobalLogIOCs + user-specified Search strings
3. **Recursive call**: Calls Hunt-Logs with merged parameters
4. **User control**: User can specify ANY other parameters (dates, logs, filters, etc.)
5. **No restrictions**: Auto mode does NOT enforce date ranges or log providers specified

### Usage Pattern
```powershell
# Auto mode with custom parameters
Hunt-Logs -Auto -StartDate "7D" -LogNames "Security"
```

---

## 🛡️ StopLogging & Export Modes

### StopLogging Mode
**Purpose**: Preserve logs during active incident response

**Actions**:
1. Stops Windows Event Log service
2. Sets logs to archive mode (no overwrite)
3. Increases MaxSize to 512MB per log
4. Configures AutoBackupLogFiles=1

**Requirements**: Administrator privileges

**Restart**: `Start-Service -Name 'EventLog'`

### Export Mode
**Purpose**: Archive all EVTX files for offline analysis

**Features**:
- Uses wevtutil for active logs (more reliable)
- Falls back to file copy for archived logs
- Creates SystemInfo.txt with export metadata
- Compresses to ZIP with progress display
- Handles locked files gracefully

**Output Structure**:
```
EVTX_HOSTNAME_YYYY-MM-DD_HH-mm-ss.zip
├── Application.evtx
├── Security.evtx
├── System.evtx
├── ... (all available logs)
└── SystemInfo.txt
```

---

## 🐛 Troubleshooting

| Issue | Solution |
|-------|----------|
| No results returned | Remove date filters to search ALL logs, verify Search strings are correct |
| MaxEvents warning | Increase `-MaxEvents` or narrow date range |
| XML search too slow | Only use `-SearchXML` when IOCs known to be in XML fields |
| Cache using old data | Use `-ClearCache` then re-run query |
| Access denied on logs | Run as Administrator for complete log access |
| Export fails | Check Administrator privileges, verify write permissions |
| Large memory usage | Use `-MaxEvents` to limit per-log retrieval, clear cache |
| Aggressive mode slow | Narrow path, increase file size limit threshold |
| CSV Access Denied | Close file if open in Excel, check write permissions |
| Search not highlighting | Verify Match field shows [MSG] or [XML] location |

---

## 📚 Notes

- Default behavior without dates: Retrieves ALL available logs (no time filter)
- Cache persists for PowerShell session until cleared or invalidated
- Search/Exclude use regex with automatic special character escaping
- Very short search strings (1-2 chars) may cause false positives - warning displayed
- Aggressive mode results appear AFTER event log results in output
- PassThru objects always include all properties regardless of console display
- CSV export always includes all fields regardless of display settings
- MaxPrint only affects console output, not PassThru or CSV
- SearchXML searches in same formatted view as displayed to user
- Event collections deduplicated by LogName|RecordId hash keys