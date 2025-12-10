![image](https://github.com/user-attachments/assets/870dd39c-4928-4781-876a-8058a7cdef7b)

Master orchestration function for comprehensive Forensic Dump and DFIR data collection, with interactive HTML report and CSV output.

---
## 📋 Parameters

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `-StartDate` | Mixed | 1970-01-01 | Start date for searches: PS datetime, 'now', 'alltime', or relative '7D', '24H', '30M' |
| `-EndDate` | Mixed | "Now" | End date for searches (same formats as StartDate) |
| `-Auto` | Switch | Default | Balanced detection with core logs and standard file extensions |
| `-Aggressive` | Switch | - | Comprehensive detection with all logs and expanded coverage |
| `-ExportLogs` | Switch | - | Export all EVTX files to archive directory |
| `-OutputDir` | String | Auto | Output directory path (auto: C:\ForensicDump_HOSTNAME_timestamp) |
| `-Config` | String[] | @('All') | Modules to include: 'All', 'Persistence', 'Files', 'Registry', 'Browser', 'Logs', 'Services', 'Tasks' |
| `-MaxChars` | Int | 500 | Maximum characters per cell before truncation in HTML report |
| `-MaxRows` | Int | 10000 | Maximum rows to embed per table in HTML report (0 = unlimited) |
| `-AllFields` | Switch | - | Show all fields in HTML report (disable field omission) |
| `-LoadBrowserTool` | Switch | - | Use BrowsingHistoryView for comprehensive browser history extraction |
| `-LoadToolPath` | String | "" | Path to local BrowsingHistoryView.exe or output directory |
| `-LoadFromJson` | String | "" | Load previously exported JSON data and re-generate HTML report |

---

## 🚀 Quick Examples

#### Recommended basic forensic dump:
```powershell
Hunt-ForensicDump -StartDate "3D" -LoadBrowserTool -SkipConfirmation 
```

#### Forensic Dump with ALL EVTX logs:
```powershell
Hunt-ForensicDump -Aggressive 
```

#### Specific modules only:
```powershell
Hunt-ForensicDump -Config @('Persistence','Browser','Logs')
```

#### Forensic dump with EVTX export to ZIP:
```powershell
Hunt-ForensicDump -ExportLogs
```

#### Regenerate HTML with more rows, from previous JSON output:
```powershell
Hunt-ForensicDump -LoadFromJson "C:\ForensicDump_PC01_20250115\JSON_Files" -MaxRows 75000
```

#### Adjust HTML report display limits:
```powershell
Hunt-ForensicDump -MaxRows 5000 -MaxChars 300 -StartDate "7D"
```

#### Silent collection with specific date range:
```powershell
Hunt-ForensicDump -Quiet -StartDate "2025-01-01" -EndDate "2025-01-15" -OutputDir ".\ForensicDump"
```

---

## ⚡ Key Features

### 🎯 Collection Modes

**Auto Mode** (Default):
- Core Windows logs (PowerShell, Security, System, Application)
- Standard file extensions and persistence locations
- System folder exclusion for noise reduction
- Hunt-Persistence always runs in Aggressive mode

**Aggressive Mode**:
- All available Windows event logs
- Expanded file extension coverage
- System folder inclusion (Windows, Program Files)

### 📦 Data Collection Modules

**System Information** (Always Runs):
- OS details, hardware, domain status, installed software
- PowerShell history, Run MRU, DNS cache
- Network connections, adapters, IP configuration
- User accounts (local/domain), logged-in users, administrator enumeration
- Process list, services status, drivers, shadow copies
- Security features (Defender, BitLocker, VBS, Secure Boot, AMSI, WDAC)
- Browser extensions, VM detection, internet connectivity
- Filesystem information (drives, shares, mounted volumes)

**Persistence Mechanisms**:
- Leverages Hunt-Persistence in Aggressive mode
- Flag preservation from original function output

**File System Analysis**:
- Hunt-Files integration with date-based filtering
- Recycled files detection and separate tracking
- Alternate Data Stream (ADS) identification
- System folder inclusion controlled by mode

**Registry Analysis**:
- Hunt-Registry with Run keys and hive loading
- AutoRun locations, startup entries
- Comprehensive registry artifact collection

**Browser History**:
- Hunt-Browser integration with native or LoadTool modes
- Date range filtering, caching support
- CSV import capability for previous exports
- Automatic cache recovery on null returns

**Event Logs**:
- Hunt-Logs with provider-based filtering
- Date range support, MaxEvents limiting
- Defensive field validation (ProcessId/ThreadId)

**Services**:
- Hunt-Services enumeration with status translation
- Service metadata, start type, paths

**Scheduled Tasks**:
- Hunt-Tasks analysis with trigger cleanup
- Duplicate removal, field normalization
- Status and timestamp tracking

### 📊 Interactive HTML Report

**Features**:
- Responsive single-file HTML with embedded data
- Light/Dark theme toggle
- Multi-tab interface (Overview, System Info, Search, Settings, and 7 data categories)
- Sortable tables with sticky headers and column resizing
- Global search across all data types with highlighting
- Real-time display limit adjustments via Settings tab
- VirusTotal/Scamalytics hyperlinks for hashes/IPs
- Log provider filtering, browser extension tracking

**Data Management**:
- MaxRows limiting with embedded data cap
- MaxChars truncation with hover preview
- JSON embedding for client-side rendering
- CSV export generation for full datasets
- Field omission for cleaner display (unless -AllFields)

### 🔄 LoadFromJson Mode

**Purpose**: Regenerate HTML reports from previously collected data without re-running collection.

**Workflow**:
1. Validates JSON_Files directory or parent folder structure
2. Loads all available JSON files (persistence, logs, browser, services, tasks, files, registry, systeminfo)
3. Applies new MaxRows/MaxChars settings
4. Generates fresh HTML report with updated display limits

**Use Cases**:
- Adjust display limits without re-collecting data

---

## 📌 Requirements

**PowerShell Version**: 5.0+  
**Administrator**: Required for complete enumeration   
**Internet**: Optional (LoadBrowserTool download, VirusTotal links)

---

## 📈 Output Structure

### Directory Layout
```
C:\ForensicDump_HOSTNAME_YYYYMMDD_HHmmss\
├── ForensicReport.html                    # Interactive HTML report
├── ForensicData_CSV\                      # Raw data exports
│   ├── Persistence.csv
│   ├── Files_All.csv
│   ├── Files_Recycled.csv
│   ├── Files_ADS.csv
│   ├── Registry_RunKeys.csv
│   ├── Browser.csv
│   ├── Logs.csv
│   ├── Services.csv
│   ├── ScheduledTasks.csv
│   └── SystemInfo_*.csv (multiple files)
├── JSON_Files\                            # JSON data for LoadFromJson
│   ├── persistence.json
│   ├── files.json
│   ├── registry.json
│   ├── browser.json
│   ├── logs.json
│   ├── services.json
│   ├── tasks.json
│   └── systeminfo.json
└── EVTX_Export\                           # Optional (if -ExportLogs)
    └── *.evtx files
```

### HTML Report Tabs

**Overview**: System summary with high-level metrics, OS info, security status  
**System Info**: Detailed sections for processes, DNS, network, shadow copies, users, security software, filesystem  
**Search**: Global search across all data types with regex support  
**Persistence**: AutoRun locations with MITRE ATT&CK mapping  
**Event Logs**: Provider-filtered logs with sortable columns  
**Browser**: History and extensions with LoadTool support  
**Services**: Service enumeration with status translation  
**Tasks**: Scheduled tasks with trigger analysis  
**Files**: File system artifacts with ADS/Recycled filtering  
**Registry**: Run keys and AutoRun registry entries  
**Settings**: Display controls, collection details, output locations, data summary

---

## 🔍 Date Filtering

### Supported Formats

**Relative Time** (from current time):
- `"7D"` - 7 days ago
- `"24H"` - 24 hours ago  
- `"30M"` - 30 minutes ago

**Absolute Date**:
- `"2025-01-01"` - Specific date
- `"2025-01-01 14:30:00"` - Date and time

**Special Values**:
- `"now"` - Current date/time
- `"AllTime"`, `"All"`, or omit `-StartDate` - No date filtering (scans all available data)

### Module Date Support

| Module | Date Filtering |
|--------|:-------------:|
| Files | ✓ |
| Browser | ✓ |
| Logs | ✓ |
| Persistence | ✗ |
| Registry | ✗ |
| Services | ✗ |
| Tasks | ✗ |
| SystemInfo | ✗ |

---

## 📝 Important Notes

### Configuration Module Selection

**'All' (Default)**:
- Runs all 7 collection modules
- Most comprehensive analysis

**Selective Modules**:
- Specify array: `@('Persistence','Files','Logs')`
- Skipped modules display `[SKIP]` message
- SystemInfo always collected regardless of Config

### Mode Differences

**Auto vs Aggressive**:
- Hunt-Persistence ALWAYS runs in Aggressive mode (regardless of ForensicDump mode)
- File collection includes/excludes system folders based on mode
- Log collection focuses on core logs (Auto) or all logs (Aggressive)

### MaxRows Behavior

**Embedding Limit**:
- MaxRows controls data embedded in HTML report
- Cannot increase beyond embedded limit (only reduce)
- Use Settings tab in HTML to adjust display dynamically
- '-MaxRows 0' embeds ALL data (may impact browser performance >50k records)

**Recommendation**:
- Use CSV exports for large datasets or slow HTML reports
- Regenerate with higher MaxRows if initial limit insufficient

### LoadFromJson Restrictions

**Requirements**:
- Valid JSON_Files directory structure
- At least one JSON file present
- JSON files must be valid format (not corrupted)

**Capabilities**:
- Regenerates HTML with new MaxRows/MaxChars
- Does NOT re-collect data (bypasses all Hunt-* modules)
- Preserves original date range from JSON metadata

### Browser Collection

**Modes**:
1. **Native** (Default): String extraction from SQLite databases
2. **LoadTool** (RECOMMENDED): BrowsingHistoryView with caching

**LoadTool Advantages**:
- Complete history with timestamps/user/referrer/etc
- Date filtering support
- CSV import capability

**LoadToolPath Usage**:
- Local executable: `"C:\Tools\BrowsingHistoryView.exe"`
- Output directory: `"C:\Reports\"` (auto-names file)
- Output file: `"C:\Reports\history.csv"` (specific name)

### Administrator Privileges

**Required For**:
- Complete persistence enumeration
- Locked database access (browsers)
- Service/task metadata
- Security policy queries
- Shadow copy information
- Network adapter details

---

## ⚠️ Troubleshooting

| Issue | Solution |
|-------|----------|
| Browser history empty | Close browsers before collection or use `-LoadBrowserTool` |
| Large HTML file slow to load | Reduce `-MaxRows` or use CSV exports for analysis |
| LoadFromJson path not found | Verify path exists, use absolute paths, check JSON_Files folder |
| MaxRows can't increase | Re-run Hunt-ForensicDump with higher MaxRows to embed more data |
| Date filtering not working | Verify module supports date filtering (see table above) |

