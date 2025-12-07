![image](https://github.com/user-attachments/assets/e36912ca-5a68-4b20-b575-358fae5fdc61)

Analyze scheduled tasks, including metadata, execution details, triggers, and privileges.

---

## 📋 Parameters

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `-Search` | String | "" | Wildcard pattern to filter tasks (searches names, paths, descriptions, executables, arguments, triggers) |
| `-Path` | String | "" | Filter tasks by path. Use "\" for root-level only, or wildcards like "*Microsoft*" |
| `-StartDate` | String | "" | Start date for filtering (relative: "7D", absolute: "2024-01-01", special: "now") |
| `-EndDate` | String | "" | End date for filtering (same formats as StartDate, defaults to "now" if StartDate provided) |
| `-IncludeDisabled` | Switch | False | Include disabled tasks in results |
| `-SortOrder` | String | NewestFirst | Sort by task creation date: "NewestFirst" or "OldestFirst" |
| `-More` | Switch | False | Display all fields including timestamps, hashes, triggers, working directory |
| `-PassThru` | Switch | False | Return PowerShell objects instead of console output |
| `-Quiet` | Switch | False | Suppress console output (use with -PassThru or -OutputCSV) |
| `-OutputCSV` | String | "" | Export to CSV (file path or directory for auto-generated filename) |

---

## 🚀 Quick Examples

#### Display all enabled tasks:
```powershell
Hunt-Tasks
```

#### Show all tasks with full details:
```powershell
Hunt-Tasks -More
```

#### Search for suspicious tasks:
```powershell
Hunt-Tasks -Search "*powershell*" -More
```

#### Find recently modified tasks:
```powershell
Hunt-Tasks -StartDate "7D" -More
```

#### Date range filtering:
```powershell
Hunt-Tasks -StartDate "2024-12-01" -EndDate "2024-12-07" -More
```

#### List root-level tasks:
```powershell
Hunt-Tasks -Path "\" -PassThru
```

#### Export to CSV:
```powershell
Hunt-Tasks -OutputCSV "C:\DFIR\Analysis\" -More
```

#### PowerShell pipeline object usage:
```powershell
$tasks = Hunt-Tasks -PassThru -Quiet
```

#### Sort by oldest first:
```powershell
Hunt-Tasks -SortOrder OldestFirst -More
```

---

## ⚡ Key Features

### 🔍 Task Analysis
- **Task Metadata**: Name, path, state, author, description, runtime information
- **Principal Analysis**: Run-as user (UserId/GroupId/Id), logon type, run level with privilege highlighting
- **File Hashing**: SHA256 calculation for task files, executables, and script files
- **Timestamp Tracking**: Task file created/modified dates with flexible filtering
- **Script Detection**: Auto-extracts script files from arguments (.ps1, .vbs, .js, .bat, .cmd, .py, .rb, .pl)
- **Path Resolution**: 5-step executable resolution with environment variable expansion
- **Trigger Analysis**: Full trigger enumeration with detailed property display in -More mode

### 📊 Output Formats
- **Console Display**: Color-coded output with concise (default) or detailed (-More) views
- **PowerShell Objects**: Structured objects via -PassThru for pipeline processing
- **CSV Export**: Excel-compatible CSV with formula injection prevention and sanitization
- **Silent Mode**: Suppress console output for automation with -Quiet

### 🎯 Search & Filter
- **Wildcard Search**: Searches across task names, paths, descriptions, executables, arguments, and trigger types
- **Path Filtering**: Filter by task path with wildcard support, special handling for root-level tasks ("\")
- **Date Range Filtering**: Filter by creation/modification date with flexible formats
- **State Filtering**: Exclude disabled tasks by default (use -IncludeDisabled to show all)
- **Flexible Sorting**: Sort by newest or oldest task creation date

---

## 📌 Requirements

**PowerShell Version**: 5.0+  
**Administrator**: Recommended for complete task enumeration  
**No Dependencies**: Uses built-in ScheduledTasks module

---

## 📊 Output Data

### Default (Concise) Console Display
```
----------------------------------------
Task Name    : Suspicious_Persistence
Task Path    : \Microsoft\Windows\
State        : Ready
Run As       : SYSTEM
Execute      : C:\Temp\malware.exe
Arguments    : -enc <base64>
SHA256       : e3c925286ccafd07fb61bd6a12a2ee94...
Created      : 2024-12-01 14:30:22
```

### Extended (-More) Console Display
Shows organized sections:
- **Core Task Info**: Name, path, state, principal details (RunAs, LogonType, RunLevel)
- **Task Metadata**: Author, description, last run, next run
- **Task File Section**: Path, created, modified, SHA256
- **Executable Section**: Execute path, arguments, SHA256, modified timestamp
- **Script File Section**: Script path and SHA256 (if detected)
- **Working Directory Section**: Path information
- **Triggers Section**: Full trigger details with property-level display

### PowerShell Object Properties (28 fields)
```powershell
TaskName, TaskPath, State, RunAsUser, LogonType, RunLevel, Author, Description,
LastRunTime, NextRunTime, TaskFilePath, TaskFileExists, TaskFileSHA256,
TaskFileCreated, TaskFileModified, ExecutablePath, ExecutableExists,
ExecutableSHA256, ExecutableModified, Arguments, ScriptFilePath, ScriptFileExists,
ScriptFileSHA256, WorkingDirectory, TriggerTypes, Triggers, Hostname
```

### CSV Export Fields
All 28 properties exported with Excel-compatible sanitization:
- Formula injection protection (escapes `=`, `@`, `+`, `-`)
- Cell limit truncation (32,767 character Excel limit)
- Control character removal
- Auto-generated filenames: `Hunt-Tasks_Results_HOSTNAME_YYYYMMDD_HHmmss.csv`

---

## 🔄 Date Filtering

### Supported Formats

**Relative Time** (from current time):
- `"7D"` - 7 days ago
- `"24H"` - 24 hours ago
- `"30M"` - 30 minutes ago

**Absolute Date**:
- `"2024-12-01"` - Specific date
- `"2024-12-01 14:30:00"` - Date and time

**Special Values**:
- `"now"` - Current date/time

### Date Filter Priority

Tasks are filtered based on the first available date:
1. **Task File Modified** (primary)
2. **Task File Created** (secondary)
3. **Last Run Time** (fallback)

### Date Range Behavior
- **StartDate only**: Filters from StartDate to now
- **StartDate + EndDate**: Filters within specified range
- **EndDate only**: Warning displayed, EndDate ignored
- **Display**: Modified date shown in default output when date filtering is active

---

## 🛠️ Technical Details

### Administrator Privileges
- **Recommended**: Administrator rights for complete enumeration
- **Warning**: Displays warning if not running elevated
- **Impact**: Some tasks may be inaccessible without elevation

### Performance Optimizations
- **Generic List**: Uses `[System.Collections.Generic.List[PSObject]]` for 10-240x faster collection building
- **Progress reporting**: Updates every 10 tasks to minimize overhead
- **SHA256 safeguards**: File size limits and error handling prevent performance issues

### Sorting Logic
**NewestFirst** (default):
- Newest tasks first, uses DateTime.MinValue for null handling
- Tasks without creation dates appear last

**OldestFirst**:
- Oldest tasks first, uses DateTime.MaxValue for null handling
- Tasks without creation dates appear first

### Path Filtering
- Use `"\"` for root-level tasks only (no subdirectories)
- Wildcards supported: `"*Microsoft*"` matches any path containing "Microsoft"
- Case-insensitive matching

---

## 📝 Notes

- Disabled tasks excluded by default to focus on active tasks
- Search is case-insensitive and supports wildcards
- All timestamps displayed in `yyyy-MM-dd HH:mm:ss` format
- CSV export always includes all fields regardless of -More switch
- PassThru objects always include all properties regardless of -More switch
- Path filter "\" is special case for root-level tasks only
- Empty trigger types automatically filtered from output
- Internal CIM properties hidden from trigger display
- Modified date only shown in default output when date filtering is active