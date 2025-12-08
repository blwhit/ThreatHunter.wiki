![image](https://github.com/user-attachments/assets/03d6f3bc-3dde-4b62-b28d-b761a46639c2)

Hunt for files and directories based on time accessed/modified/created, file attributes, hashes, names, content, alternate data streams, and more.

---
## 📋 Parameters

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `-StartDate` | Mixed | null | Start date for timestamp filtering (datetime, string, or relative: "3D", "24H", "30M") |
| `-EndDate` | Mixed | "Now" | End date for timestamp filtering (same formats as StartDate) |
| `-Extensions` | String[] | @() | Array of file extensions to search for (e.g., @(".exe", ".dll", ".ps1")) |
| `-Content` | String[] | @() | Array of content strings to search within files and alternate data streams |
| `-Search` | String[] | @() | Array of filename patterns to search for (supports wildcards * and ?) |
| `-Hashes` | String[] | @() | Array of file hashes to search for (MD5/SHA1/SHA256 auto-detected) |
| `-MaxSizeMB` | Int | 30 | Maximum file size in MB to process for content searching |
| `-Timezone` | String | "" | Target timezone for date conversions (UTC, EST, PST, etc.) |
| `-Path` | String | "" | Specific path to search (defaults to current drive) |
| `-AllDrives` | Switch | False | Search all available drives instead of just current drive |
| `-IncludeSystemFolders` | Switch | False | Include Windows system folders (Windows, Program Files) in search |
| `-Hidden` | Switch | False | Search for hidden files and folders |
| `-Recycled` | Switch | False | Search in recycle bin folders exclusively |
| `-Streams` | Switch | False | Search for files with alternate data streams (ADS) |
| `-MaxPrint` | Int | 0 | Maximum characters to output to console (0 = unlimited) |
| `-Auto` | Int | 0 | Predefined search modes: 1=Recent executables (3 days), 2=Suspicious files (7 days), 3=Comprehensive (30 days) |
| `-Type` | String | "" | Filter results by type: FILE/F for files only, DIR/DIRECTORY/D for directories only |
| `-VerboseOutput` | Switch | False | Show detailed error messages during processing |
| `-OutputCSV` | String | "" | Export results to CSV (file path or directory for auto-generated filename) |
| `-PassThru` | Switch | False | Return PowerShell objects instead of displaying results |
| `-Quiet` | Switch | False | Suppress console output (use with -PassThru and -OutputCSV) |

---

## 🚀 Quick Examples

#### Search deleted files in recycle bin:
```powershell
Hunt-Files -Recycled
```

#### Find files with alternate data streams:
```powershell
Hunt-Files -Streams
```

#### Search for recently downloaded executables:
```powershell
Hunt-Files -Extensions @(".exe", ".dll") -StartDate "3D" -Path C:\Users\Username\Downloads\
```

#### Find files containing specific strings:
```powershell
Hunt-Files -Content @("password", "credential")
```

#### Search by filename patterns:
```powershell
Hunt-Files -Search @("*malware*", "*.vbs")
```

#### Hunt for specific file hash:
```powershell
Hunt-Files -Hashes @("e3c925286ccafd07fb61bd6a12a2ee94")
```

#### Comprehensive suspicious file scan:
```powershell
Hunt-Files -Path C:\ -Auto 2 -OutputCSV "C:\DFIR\"
```


#### Silent automation w/ PowerShell pipeline usage:
```powershell
$results = Hunt-Files -Extensions @(".ps1") -Quiet -PassThru
$results | Where-Object {$_.SizeMB -gt 1}
```

#### Export all files from specific path:
```powershell
Hunt-Files -Path "C:\Users\John\Downloads" -OutputCSV "analysis.csv"
```

---

## ⚡ Key Features

### 🔍 Multi-Criteria Search
- **Timestamp Filtering**: Creation, modification, and access times with flexible date formats
- **Content Searching**: Searches file contents and alternate data streams (configurable size limit)
- **Filename Patterns**: Wildcard support with implicit or explicit pattern matching
- **Hash Matching**: MD5, SHA1, SHA256 hash comparison for files and ADS
- **Special Attributes**: Hidden files, recycle bin items, alternate data streams

### 📊 Rich Metadata Collection
- **File Properties**: Name, path, size, timestamps, attributes
- **Digital Signatures**: Signature verification with certificate details and expiration
- **Alternate Data Streams**: Detection, enumeration, size tracking, and content searching
- **LNK Resolution**: Extracts target paths and computes target file hashes

### 📁 Flexible Output
- **Console Display**: Color-coded, organized output with match highlighting
- **CSV Export**: Excel-compatible with formula injection protection and auto-generated filenames
- **PowerShell Objects**: Structured objects for pipeline processing and automation
- **Silent Mode**: Suppress output for scripting scenarios

---

## 📌 Requirements

**PowerShell Version**: 5.0+  
**Administrator**: Recommended for complete filesystem access  


---

## 📊 Output Data

### Console Display
```
----------------------------------------
Type         : [FILE]
Path         : C:\Users\John\AppData\Local\Temp\suspicious.exe
Name         : suspicious.exe
Size         : 2.3456 MB
Created      : 2024-12-01 14:30:22 EST
Modified     : 2024-12-03 08:15:45 EST
Accessed     : 2024-12-08 10:22:33 EST
SHA256       : e3c925286ccafd07fb61bd6a12a2ee94...
Signature    : [NOT_SIGNED]
Match        : Ext:.exe | Date:Modified/Accessed
Streams [2]  : Zone.Identifier(26 bytes);CustomData(1024 bytes)
Attributes   : Hidden
```

### PowerShell Object Properties (18 fields)
```powershell
FullPath, Name, IsDirectory, SizeMB, CreationTime, LastWriteTime, LastAccessTime,
SHA256, Signature, MatchReason, MatchedContent, MatchedNames, IsHidden, IsRecycleBin,
StreamInfo, AlternateStreamCount, LnkTarget, LnkTargetSHA256
```

### CSV Export Fields
All 18 properties exported with Excel-compatible sanitization:
- Formula injection protection (escapes `=`, `@`, `+`, `-`)
- Cell limit truncation (32,767 character Excel limit)
- Control character removal (line breaks, tabs replaced with spaces)
- Proper quote escaping for embedded quotes
- UTF8 encoding with BOM
- Auto-generated filenames: `Hunt-Files_Results_YYYYMMDD_HHmmss.csv`

---

## 🔄 Date Filtering

### Supported Formats

**Relative Time** (from current time):
- `"3D"` - 3 days ago
- `"24H"` - 24 hours ago
- `"30M"` - 30 minutes ago

**Absolute Date**:
- `"2024-12-01"` - Specific date
- `"2024-12-01 14:30:00"` - Date and time

**Special Values**:
- `"now"` - Current date/time (default for EndDate)
- DateTime objects - Native PowerShell datetime

### Timezone Support

**Supported Abbreviations**:
- **UTC/GMT** - Universal Time
- **EST/EDT** - Eastern (Standard/Daylight)
- **CST/CDT** - Central (Standard/Daylight)
- **MST/MDT** - Mountain (Standard/Daylight)
- **PST/PDT** - Pacific (Standard/Daylight)

**Examples**:
```powershell
# Search with EST timezone
Hunt-Files -StartDate "2024-12-01" -Timezone "EST"

# Relative dates in Pacific time
Hunt-Files -StartDate "7D" -Timezone "PST"
```

### Date Matching Logic
Files match if **any** of these timestamps fall within the range:
1. Creation Time
2. Last Write Time (Modified)
3. Last Access Time

Match reasons display which timestamp(s) matched (e.g., "Date:Created/Modified").

---

## 🎯 Search Modes

### Manual Mode (Default)

**Usage**: Specify any combination of parameters

**Behavior**:
- All criteria are additive (OR logic)
- Items matching any criterion are included
- No criteria = returns all files/folders
- Flexible and precise control

**Examples**:
```powershell
# Extensions OR date range
Hunt-Files -Extensions @(".exe") -StartDate "7D"

# Hidden OR in recycle bin
Hunt-Files -Hidden -Recycled

# Name pattern OR content match
Hunt-Files -Search "malware" -Content "password"
```

---

### Auto Mode 1 (Recent Executables)

**Command**: `Hunt-Files -Auto 1`

**Configuration**:
- **Date Range**: Last 3 days
- **Extensions**: .exe, .dll, .ps1, .js, .vbs, .bat, .cmd, .scr
- **System Folders**: Excluded
- **Use Case**: Quick triage of recently executed/modified binaries

---

### Auto Mode 2 (Suspicious Files)

**Command**: `Hunt-Files -Auto 2`

**Configuration**:
- **Date Range**: Last 7 days
- **Extensions**: 90+ suspicious extensions (executables, scripts, documents, archives, configs)
- **System Folders**: Included
- **Use Case**: Standard threat hunting and incident response

**Extension Categories**:
- Executables: .exe, .dll, .sys, .scr, .com, .pif, .cpl
- Scripts: .ps1, .bat, .vbs, .js, .py, .rb, .pl, .php
- Documents: .doc, .xls, .ppt, .pdf, .rtf (macro-enabled variants)
- Archives: .zip, .rar, .7z, .iso, .cab
- Configs: .reg, .ini, .xml, .cfg
- Installers: .msi, .msp, .mst

---

### Auto Mode 3 (Comprehensive)

**Command**: `Hunt-Files -Auto 3`

**Configuration**:
- **Date Range**: Last 30 days
- **Extensions**: Same as Auto Mode 2 (90+ extensions)
- **System Folders**: Included
- **Use Case**: Deep investigation, compliance audits, comprehensive scans

---

## 🔍 Special Features

### Alternate Data Streams (ADS)

**Detection**:
- Automatically detected when `-Streams` specified or `-Content` used
- Filters out main stream (`:$DATA`)
- Tracks stream names and sizes
- Supports content searching within ADS

**Why Important**:
- **Zone.Identifier**: Tracks file download sources (Mark of the Web)
- **Data Hiding**: Malware may hide payloads in ADS
- **Persistence**: Attackers use ADS for hidden executables

**Example**:
```powershell
# Find all files with ADS
Hunt-Files -Path C:\ -Streams 
```

---

### Digital Signature Verification

**Signature Status Types**:
- **[VALID]** - Trusted signature, valid certificate (Green)
- **[VALID_EXPIRED]** - Valid signature, expired certificate (DarkYellow)
- **[NOT_SIGNED]** - No digital signature (DarkYellow)
- **[NOT_TRUSTED]** - Signature present, certificate not trusted (DarkYellow)
- **[INVALID]** - Hash mismatch, tampered file (Red)
- **[INCOMPATIBLE]** - Signature incompatible with system (DarkRed)

**Example Output**:
```
Signature : [VALID] Subject: Microsoft Corporation, Issuer: Microsoft Code Signing PCA, Expires: 12-15-2025
```

---

### LNK Shortcut Resolution

**Features**:
- Resolves `.lnk` target paths automatically
- Computes SHA256 of target file

**Example**:
```powershell
Hunt-Files -Extensions @(".lnk") -Path "C:\Users\*\AppData\Roaming\Microsoft\Windows\Start Menu"
```

---

### Recycle Bin Analysis

**Behavior**:
- **Exclusive Search**: Only searches recycle bins when `-Recycled` specified
- **Overrides Path**: Ignores `-Path` parameter when `-Recycled` used
- **Multi-Drive**: Searches `$Recycle.Bin` and `RECYCLER` on all drives
- **Metadata Filtering**: Automatically excludes `$I*` metadata files, shows only `$R*` actual files


**Example**:
```powershell
# Search all recycle bins for executables
Hunt-Files -Recycled -Extensions @(".exe") -AllDrives

# Find recently deleted files
Hunt-Files -Recycled -StartDate "7D"
```

---

### Hash Matching

**Supported Algorithms**:
- **MD5** (32 characters)
- **SHA1** (40 characters)
- **SHA256** (64 characters)

**Features**:
- Auto-detects hash type by length
- Searches main file stream and all ADS
- Case-insensitive matching
- Strips non-hex characters from input
- Matches against user-provided hashes

**Example**:
```powershell
# Search by hash
Hunt-Files -Hashes @("e3c925286ccafd07fb61bd6a12a2ee94")

# Multiple hashes
Hunt-Files -Hashes @(
    "d41d8cd98f00b204e9800998ecf8427e",  # MD5
    "da39a3ee5e6b4b0d3255bfef95601890afd80709",  # SHA1
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"  # SHA256
)
```

---

## 🛠️ Technical Details

### Filter Logic (Additive/"OR" Behavior)

All filters use **'OR' logic** - items matching **ANY** criterion are included:

**Special Switches** (Independent):
- `-Hidden` - Includes hidden files
- `-Recycled` - Includes recycle bin items
- `-Streams` - Includes files with ADS

**Search Criteria** (Independent):
- `-Extensions` - Matches file extension
- `-Search` - Matches filename pattern
- `-Content` - Matches file/ADS content
- `-Hashes` - Matches file/ADS hash
- `-StartDate/-EndDate` - Matches timestamp range

**Example Behavior**:
```powershell
# This returns files that are:
# - Hidden OR
# - Have ADS OR
# - Match .exe extension OR
# - Modified in last 7 days
Hunt-Files -Hidden -Streams -Extensions @(".exe") -StartDate "7D"
```

---

### Type Filtering

**Supported Values** (Case-insensitive):
- `FILE` or `F` - Files only
- `DIR`, `DIRECTORY`, or `D` - Directories only

**Example**:
```powershell
# Show only files (no directories)
Hunt-Files -Type FILE -AllDrives

# Show only directories
Hunt-Files -Type DIR -Path "C:\Users"
```

---

### System Folder Filtering

**System Folders**:
- `C:\Windows`
- `C:\Program Files`
- `C:\Program Files (x86)`

**Default Behavior**: Excluded (faster scans, reduces noise)

**Override**: Use `-IncludeSystemFolders` or `-Auto 2/3`

**Note**: Recycle bin searches always bypass system folder filtering.

---

## 📝 Notes

- Administrator privileges recommended for complete filesystem access
- Date filtering matches Creation, Modified, OR Accessed timestamps
- All timestamps displayed in `yyyy-MM-dd HH:mm:ss` format with timezone
- SHA256 automatically computed for matched files <100MB
- Signature verification only for executable file types (performance)
- Recycle bin search is exclusive (overrides `-Path` parameter)
- Hidden files excluded by default (use `-Hidden` to include)
- System folders excluded by default (use `-IncludeSystemFolders` to include)
- Console output supports color-coded match highlighting
- CSV export always includes all fields regardless of `-Quiet`
- PassThru objects always include all properties for pipeline processing
- Wildcards in `-Search` patterns: `*` (any characters), `?` (single character)
- Content search respects `-MaxSizeMB` limit (default 30MB per file)
- Extension matching is case-insensitive
- ADS detection happens automatically when needed (no explicit flag required for content search)