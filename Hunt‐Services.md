![image](https://github.com/user-attachments/assets/3dea1850-bc0f-412f-8e45-c3c4fbc74102)

Enumerate and analyze Windows services, including execution details and svchost DLL resolution.

---

## 📋 Parameters

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `-Search` | String[] | @() | Wildcard patterns to filter services (searches names, paths, descriptions, accounts) |
| `-Type` | String | All | Filter by start type: Automatic, Manual, Disabled, Boot, System, or All |
| `-SortOrder` | String | NewestFirst | Sort by executable modified date: "NewestFirst" or "OldestFirst" |
| `-More` | Switch | False | Display all fields including account, description, dependencies |
| `-PassThru` | Switch | False | Return PowerShell objects instead of console output |
| `-Quiet` | Switch | False | Suppress console output (use with -PassThru or -OutputCSV) |
| `-OutputCSV` | String | "" | Export to CSV (file path or directory for auto-generated filename) |

---

## 🚀 Quick Examples

#### Display all services:
```powershell
Hunt-Services
```

#### Show all services with full details:
```powershell
Hunt-Services -More
```

#### Search for specific services and IOCs:
```powershell
Hunt-Services -Search "*malware*","*suspect*" -More
```

#### Sort by oldest executables:
```powershell
Hunt-Services -SortOrder OldestFirst -More
```

#### Export to CSV:
```powershell
Hunt-Services -OutputCSV "C:\DFIR\Analysis\"
```

#### PowerShell pipeline object usage:
```powershell
$services = Hunt-Services -PassThru -Quiet
```

---

## ⚡ Key Features

### 🔍 Service Analysis
- **Service Metadata**: Name, display name, status, start type, account
- **Executable Analysis**: Full path resolution with SHA256 hashing
- **svchost DLL Resolution**: 5-method registry-based DLL discovery for svchost.exe services
- **Timestamp Tracking**: Executable last modified date for temporal analysis
- **Configuration Details**: Service account, dependencies, can-stop status

### 📊 Output Formats
- **Console Display**: Color-coded output with concise (default) or detailed (-More) views
- **PowerShell Objects**: Structured objects via -PassThru for pipeline processing
- **CSV Export**: Excel-compatible CSV with formula injection prevention

### 🎯 Search & Filter
- **Multi-pattern Search**: Search across service names, display names, paths, descriptions, accounts
- **Type Filtering**: Filter by Automatic, Manual, Disabled, Boot, System, or All
- **Flexible Sorting**: Sort by newest or oldest executable modification date

### 🔐 svchost.exe DLL Resolution
- **Method 1**: Check `HKLM:\...\Services\<Name>\Parameters\ServiceDll`
- **Method 2**: Check `HKLM:\...\Services\<Name>\ServiceDll`
- **Method 3**: Extract DLL from Description field (e.g., `@path\file.dll`)
- **Method 4**: Try service name as DLL name (removes suffix after underscore)
- **Method 5**: Try full service name as DLL in System32

---

## 📌 Requirements

**PowerShell Version**: 5.0+  
**Administrator**: Recommended for complete service enumeration  
**No Dependencies**: Uses built-in Get-Service and Get-CimInstance

---

## 📊 Output Data

### Default (Concise) Console Display
```
----------------------------------------
Service Name     : MaliciousService
Display Name     : Malicious Persistence Service
Status           : Running
Executable Path  : C:\Temp\malware.exe
SHA256           : e3c925286ccafd07fb61bd6a12a2ee94...
Last Modified    : 2024-12-01 14:30:22
```

### Extended (-More) Console Display
Shows additional fields:
- **Start Type**: Automatic, Manual, Disabled, etc.
- **Account**: Service logon account (LocalSystem, NetworkService, etc.)
- **Description**: Service description from registry
- **Dependencies**: Dependent services (semicolon-separated)
- **Can Stop**: Whether service can be stopped

### PowerShell Object Properties (13 fields)
```powershell
ServiceName, DisplayName, Status, StartType, Account, Description,
CommandLine, ExecutablePath, SHA256, LastModified, Dependencies,
CanStop, Hostname
```

### CSV Export Fields
All 13 properties exported with Excel-compatible sanitization:
- Formula injection protection (escapes `=`, `@`, `+`, `-`)
- Cell limit truncation (32,767 character Excel limit)
- Control character removal
- Auto-generated filenames: `Hunt-Services_Results_HOSTNAME_YYYYMMDD_HHmmss.csv`

---


## 🔧 Special Features

### svchost.exe DLL Resolution

Hunt-Services automatically resolves the actual DLL for svchost.exe services using a comprehensive 5-method approach:

**Registry Analysis**:
1. Checks `Parameters\ServiceDll` registry value
2. Checks main service key for `ServiceDll`
3. Extracts DLL from Description field (@path pattern)
4. Infers DLL from service name (base name)
5. Infers DLL from full service name

**Example**:
```
Service Name     : DcomLaunch
Command Line     : C:\Windows\system32\svchost.exe -k DcomLaunch
Executable Path  : C:\Windows\System32\rpcss.dll
```

### Smart Search Matching

Search patterns apply across multiple fields:
- Service Name
- Display Name
- Status
- Start Type
- Account (StartName)
- Description
- Command Line (PathName)

Multiple patterns supported: `-Search "*svchost*","*network*"`

---

## 🛠️ Technical Details

### Administrator Privileges
- **Recommended**: Administrator rights for complete enumeration
- **Impact**: Some service details may be inaccessible without elevation
- **CIM Access**: Requires elevated privileges for full Win32_Service data

---

## 📝 Notes

- Search is case-insensitive and supports wildcards
- All timestamps displayed in `yyyy-MM-dd HH:mm:ss` format
- CSV export always includes all fields regardless of -More switch
- PassThru objects always include all properties regardless of -More switch
- Status color coding: Running (Green), Stopped (Red), Paused (Yellow)
- Command Line only shown in default view if different from Executable Path
- SHA256 always displayed in default output when available
- Services sorted by executable modification date by default