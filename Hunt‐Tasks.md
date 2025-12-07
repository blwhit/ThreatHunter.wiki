![image](https://github.com/user-attachments/assets/e36912ca-5a68-4b20-b575-358fae5fdc61)

Analyze scheduled tasks, including metadata, execution details, triggers, and privileges.

---

## Parameters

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

## Quick Examples


#### Display all enabled tasks:
```powershell
Hunt-Tasks
```

#### Show all tasks with full details:
```powershell
Hunt-Tasks -More
```

#### Search for IOCs:
```powershell
Hunt-Tasks -Search "*powershell*" -More
```

#### Find tasks created/modified recently:
```powershell
Hunt-Tasks -StartDate "7D" -More
```

#### List root-level tasks:
```powershell
Hunt-Tasks -Path "\" -PassThru
```

#### Export tasks to CSV
```powershell
Hunt-Tasks -OutputCSV "C:\DFIR\Analysis\" -More
```

#### PowerShell pipeline object usage:
```powershell
$tasks = Hunt-Tasks -PassThru -Quiet
```

#### Sort by oldest tasks first
```powershell
Hunt-Tasks -SortOrder OldestFirst -More
```


## Core Capabilities

### Task Analysis
- **Task Information**: Name, path, state, author, description
- **Principal Analysis**: Run-as user (UserId/GroupId/Id), logon type, run level
- **Runtime Information**: Last run time, next run time
- **Task File Analysis**: Full path resolution, timestamps (created/modified), SHA256 hash
- **Executable Analysis**: Path resolution with environment variable expansion, SHA256 hash, modification timestamp
- **Working Directory**: Path expansion and validation
- **Full Trigger Details**: Complete trigger property display in -More mode including Repetition patterns
- **Wildcard Search**: Searches across task names, paths, descriptions, executables, arguments, and trigger types
- **Path Filtering**: Filter by task path with wildcard support, special handling for root-level tasks ("\")
- **Date Range Filtering**: Filter by creation/modification date with flexible formats

### Output Formats
- **Console Display**: Color-coded output with concise (default) or detailed (-More) views
- **PowerShell Objects**: Return structured objects via -PassThru for pipeline processing
- **CSV Export**: Excel-compatible CSV with formula injection prevention and sanitization
- **Silent Mode**: Suppress console output for automation scenarios


## Date Filtering

### Date Filter Formats

**Relative Time** (from current time):
- `"7D"` - 7 days ago
- `"24H"` - 24 hours ago
- `"30M"` - 30 minutes ago

**Absolute Date**:
- `"2024-12-01"` - Specific date
- `"2024-12-01 14:30:00"` - Date and time

**Special Values**:
- `"now"` - Current date/time


## Display Modes

### Default (Concise) Output
Shows essential fields for quick triage:
- Task Name, Task Path, State
- Run As (with privilege highlighting)
- Execute path, Arguments
- Executable SHA256
- Created timestamp
- Modified timestamp (when date filtering active)

### Extended (-More) Output
Shows all available information organized by section:
- **Core Task Info**: Name, path, state, principal details (RunAs, LogonType, RunLevel)
- **Task Metadata**: Author, description, last run, next run
- **Task File Section**: Path, created, modified, SHA256
- **Executable Section**: Execute path, arguments, SHA256, modified timestamp
- **Script File Section**: Script path and SHA256 (if detected)
- **Working Directory Section**: Path information
- **Triggers Section**: Full trigger details with property-level display

## Technical Details

### Administrator Privileges
- **Recommended**: Administrator rights for complete enumeration
- **Warning**: Displays warning if not running elevated
- **Impact**: Some tasks may be inaccessible without elevation

### PowerShell Version
- **Minimum**: PowerShell 5.0

## Notes

- Disabled tasks are excluded by default to focus on active tasks
- Search is case-insensitive and supports wildcards
- All timestamps displayed in yyyy-MM-dd HH:mm:ss format
- CSV export always includes all fields regardless of -More switch
- PassThru objects always include all properties regardless of -More switch
- Path filter "\" is special case for root-level tasks only
- Empty trigger types are automatically filtered from output
- Internal CIM properties are hidden from trigger display
- Modified date only shown in default output when date filtering is active