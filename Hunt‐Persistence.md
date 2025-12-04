![image](https://github.com/user-attachments/assets/cf3fc5b3-d14b-4d09-a06d-580fce1990e9)
---

Comprehensive Windows persistence detection across 60+ techniques including registry, services, WMI, scheduled tasks, and file system with intelligent auto/aggressive/insane/all filtering modes.

---
## 📋 Parameters

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `-Technique` | String | 'All' | Specific persistence technique to check or 'All' for comprehensive scan |
| `-Search` | String[] | @() | Custom IOC strings to add to suspicious indicator checks (highest priority detection) |
| `-Exclude` | Hashtable | @{} | Filter results by field (Key=string to match, Value=field name) |
| `-OutputCSV` | String | null | Export path (file or directory for auto-named file with timestamp) |
| `-Auto` | Switch | Default | High-fidelity mode - unsigned/non-Microsoft executables in critical locations |
| `-Aggressive` | Switch | - | Broader detection - suspicious extensions, paths, unsigned binaries |
| `-Insane` | Switch | - | Maximum sensitivity when combined with -Aggressive (user directories, PowerShell execution) |
| `-All` | Switch | - | Return everything with populated Flag field for manual analysis |
| `-Quiet` | Switch | - | Suppress console output (requires -OutputCSV or -PassThru) |
| `-More` | Switch | - | Display additional technical details (Classification, Rights, Reference, full signatures) |
| `-LoadHives` | Switch | - | Mount unloaded user registry hives (requires Administrator) |
| `-PassThru` | Switch | - | Return PowerShell objects for pipeline/programmatic use |

### Valid `-Technique` Parameter Values

'All', 'RegistryRunKeys', 'ImageFileExecutionOptions', 'NLDPDllOverridePath', 'AeDebug', 'WerFaultHangs', 'CmdAutoRun', 'ExplorerLoad', 'WinlogonUserinit', 'WinlogonShell', 'TerminalProfileStartOnUserLogin', 'AppCertDlls', 'ServiceDlls', 'GPExtensionDlls', 'WinlogonMPNotify', 'CHMHelperDll', 'HHCtrlHijacking', 'StartupPrograms', 'UserInitMprScript', 'AutodialDLL', 'LsaExtensions', 'ServerLevelPluginDll', 'LsaPasswordFilter', 'LsaAuthenticationPackages', 'LsaSecurityPackages', 'WinlogonNotificationPackages', 'ExplorerTools', 'DotNetDebugger', 'ErrorHandlerCmd', 'WMIEventsSubscrition', 'AppPaths', 'TerminalServicesInitialProgram', 'AccessibilityTools', 'AMSIProviders', 'PowershellProfiles', 'SilentExitMonitor', 'TelemetryController', 'RDPWDSStartupPrograms', 'ScheduledTasks', 'BitsJobsNotify', 'Screensaver', 'PowerAutomate', 'OfficeAddinsAndTemplates', 'Services', 'ExplorerContextMenu', 'ServiceControlManagerSD', 'OfficeAiHijacking', 'DotNetStartupHooks', 'SubornerAttack', 'DSRMBackdoor', 'BootVerificationProgram', 'AppInitDLLs', 'BootExecute', 'NetshHelperDLL', 'SetupExecute', 'PlatformExecute'

---

## 🚀 Quick Examples

**Basic auto mode scan:**
```powershell
Hunt-Persistence
```

**Aggressive scan with details:**
```powershell
Hunt-Persistence -Aggressive -More
```

**Silent scan with PowerShell objects:**
```powershell
$results = Hunt-Persistence -Auto -PassThru -Quiet
$results | Where-Object { $_.Flag -like "*SUS_STRING*" }
```

**Custom IOC hunting:**
```powershell
Hunt-Persistence -Search @("mimikatz", "cobalt", "xmrig") -Aggressive
```

**Comprehensive analysis including offline user profiles:**
```powershell
Hunt-Persistence -All -LoadHives -OutputCSV "full-scan.csv"
```

**Focus on specific technique:**
```powershell
Hunt-Persistence -Technique ScheduledTasks -More
```

**Insane mode (maximum sensitivity):**
```powershell
Hunt-Persistence -Insane -OutputCSV "deep-scan.csv"
```

---

## ⚡ Key Features

### Detection Capabilities
- **60+ Persistence Techniques** - Registry run keys, services, scheduled tasks, WMI subscriptions, startup folders, DLL hijacking, debuggers, LSA packages, accessibility tools, and more
- **Intelligent Filtering** - Four operational modes (Auto, Aggressive, Insane, All) with context-aware false positive reduction
- **MITRE ATT&CK Mapping** - Each technique mapped to corresponding ATT&CK IDs and tactics
- **Custom IOC Search** - Add incident-specific indicators via `-Search` parameter (bypasses all filtering)

### Intelligent Analysis
- **Signature Validation** - Detailed Authenticode analysis with certificate chain inspection
- **LNK Target Resolution** - Automatic shortcut analysis/expansion with target hash calculation
- **Command-Line Parsing** - 20+ patterns to extract executables from complex command lines
- **Network Indicator Detection** - IPv4/IPv6, domains, and URLs embedded in registry values
- **Encoding Detection** - Base64, hex strings, PowerShell encoded commands
- **LOLBin Identification** - Detection of 100+ Living Off the Land binaries

### Suspicious String Detection
- **Built-in IOC List** - Pre-defined malware names (client32.exe, xmrig, onestart, etc.)
- **Obfuscation Patterns** - -ExecutionPolicy Bypass, -WindowStyle Hidden, encoded commands
- **Custom Search** - Add incident-specific IOCs via `-Search` parameter (highest priority)
- **Mode-Specific** - Aggressive/Insane modes add additional suspicious string lists

### Advanced Features
- **Registry Hive Mounting** - Scan inactive user profiles with `-LoadHives`
- **Exclusion Filtering** - Remove known-good entries with `-Exclude` hashtable
- **Multiple Output Formats** - Console (color-coded), CSV (Excel-safe), PowerShell objects

---

## 📦 Requirements

- **PowerShell Version**: 5.0 or higher
- **Privileges**: Some techniques require Administrator rights for full detection
- **Dependencies**: None - pure PowerShell and native Windows commands
- **OS Support**: Windows 7/Server 2008 R2 and later

---

## 📊 Output Data

### Console Display (Default)
```
----------------------------------------
Technique        : Registry Run Key
Source           : HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Updater
Value            : C:\Users\Public\update.exe -silent
Path             : C:\Users\Public\update.exe
SHA256           : e3c925286ccafd07fb61bd6a12a2ee94...
Signature        : [NOT_SIGNED]
Flag             : NOT_SIGNED; SUS_PATH: '%Public%'
```

### PowerShell Object Properties

**Core properties returned with `-PassThru`:**
- **Hostname** - Target system name
- **Technique** - Persistence method name
- **Classification** - MITRE ATT&CK ID or research reference
- **Path** - Registry path or file location
- **Execute Path** - Extracted executable path (from command-line parsing)
- **Value** - Full command line or registry data
- **SHA256** - File hash (with error states like "ERROR - Access Denied")
- **Rights** - Access level gained (System/User)
- **Note** - Detailed technique explanation
- **Reference** - URL to research/documentation
- **Signature** - Certificate information
- **IsBuiltinBinary** - Boolean OS binary status
- **IsLolbin** - Boolean LOLBin status
- **Flag** - Detected suspicious indicators (semicolon-separated)
- **Status** - For services/tasks (Running/Stopped, etc.)

**Optional properties (when applicable):**
- **LnkTargetPath** - Resolved shortcut target
- **LnkTargetHash** - SHA256 of target executable

### CSV Export Format

All properties with Excel-compatible sanitization:
- Formula injection protection (escapes leading `=`, `@`, `+`, `-`)
- Cell limit truncation (32,767 character Excel limit)
- Control character removal
- Proper quote escaping
- UTF-8 encoding with BOM
- Empty CSV with headers if no results

---

## 🎯 Detection Modes

### Auto Mode (Default)

**Philosophy**: High-fidelity, actionable findings only

**Command**: `Hunt-Persistence` or `Hunt-Persistence -Auto`

**Triggers**:
- Unsigned executables in critical locations
- Non-Microsoft signed executables in system paths
- Obvious misconfigurations (Winlogon Shell != explorer.exe)
- Any suspicious string IOC match
- Custom search IOCs (bypasses all technique filtering)
- Technique-specific logic (varies by technique)

**Ignores**:
- Microsoft-signed binaries in standard configurations
- Legitimate system tools in expected locations
- `[FILE_NOT_FOUND]` signatures (avoids false positives)

**Best For**: Initial triage, SOC analyst workflow, automated monitoring

---

### Aggressive Mode

**Philosophy**: Broader detection with acceptable false positives

**Command**: `Hunt-Persistence -Aggressive`

**Includes**: All Auto mode detection logic PLUS:

**Additional Triggers**:
- Unsigned binaries regardless of location
- Suspicious file extensions (`.vbs`, `.js`, `.bat`, `.ps1`, `.hta`, `.jar`, `.py`, `.pl`, `.conf`, `.wsf`)
- Executables in user directories (`%TEMP%`, `%APPDATA%`, `%USERPROFILE%`)
- Suspicious command-line arguments:
  - `-ExecutionPolicy Bypass`, `-ep bypass`, `-ex bypass`
  - `-WindowStyle Hidden`, `-w hidden`
  - `-NoProfile`, `-nop`
  - `-NonInteractive`, `-noni`
  - `-EncodedCommand`, `-enc`
- LOLBins in any persistence location
- More permissive technique-specific rules

**Best For**: Incident response, threat hunting, compromised environment assessment

---

### Insane Mode

**Philosophy**: Maximum sensitivity, many false positives expected

**Command**: `Hunt-Persistence -Insane` (automatically enables Aggressive mode)

**Includes**: All Auto mode + All Aggressive mode + Insane extras

**Additional Triggers** (beyond Auto + Aggressive):
- ANY executable in user directories (`\Users\`, `\AppData\`, `\Temp\`)
- PowerShell/CMD execution patterns
- All non-Microsoft signed executables (even valid ones)
- Ultra-sensitive string matching:
  - `-e ` (PowerShell short encoding flag)
  - `\Temp\`, `\AppData\`, `\Users\` in paths
- User directory executables (`USER_DIR_EXECUTABLE` flag)
- Command-line execution patterns (`CMDLINE_EXECUTION` flag)

**Note**: `-Insane` can be used alone or with `-Aggressive` (same result)

**Best For**: Deep forensic analysis, targeted investigation, malware analysis

---

### All Mode

**Philosophy**: Complete enumeration for manual analysis

**Command**: `Hunt-Persistence -All`

**Behavior**:
- Returns ALL persistence entries found
- Populates Flag field with all detection reasons
- No automatic filtering applied
- User performs manual triage

**Includes**: All detection logic from Auto + Aggressive + Insane

**Best For**: Baseline creation, comprehensive audit, security research, change detection

---

## 📈 Mode Comparison Table

| Feature | Auto | Aggressive | Insane | All |
|---------|:----:|:----------:|:------:|:---:|
| Unsigned in critical locations | ✓ | ✓ | ✓ | ✓ |
| Non-MS signed in system paths | ✓ | ✓ | ✓ | ✓ |
| Custom search IOCs | ✓ | ✓ | ✓ | ✓ |
| Built-in suspicious strings | ✓ | ✓ | ✓ | ✓ |
| Encoding/Base64 detection | ✓ | ✓ | ✓ | ✓ |
| Network indicators | ✓ | ✓ | ✓ | ✓ |
| Unsigned anywhere | - | ✓ | ✓ | ✓ |
| Suspicious extensions | - | ✓ | ✓ | ✓ |
| Executables in user dirs | - | ✓ | ✓ | ✓ |
| Aggressive string IOCs | - | ✓ | ✓ | ✓ |
| Non-MS signed anywhere | - | - | ✓ | ✓ |
| User dir executables flagged | - | - | ✓ | ✓ |
| Ultra-sensitive patterns | - | - | ✓ | ✓ |
| Returns everything | - | - | - | ✓ |
| Automatic filtering | Yes | Yes | Yes | No |

---

## 🔍 Persistence Techniques Detected

### Registry Run Keys (11 locations)

**Detection Function**: `Get-RunKeys`

**Locations Monitored**:
1. **Standard Run/RunOnce keys** (HKLM/HKCU)
   - `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`
   - `SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`
2. **Legacy RunServices/RunServicesOnce** (Windows 9x legacy, still functional)
   - `SOFTWARE\Microsoft\Windows\CurrentVersion\RunServices`
   - `SOFTWARE\Microsoft\Windows\CurrentVersion\RunServicesOnce`
3. **Policies Run keys** (harder to detect)
   - `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run`
4. **Extended Run keys**
   - `SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx`
   - `SOFTWARE\Microsoft\Windows\CurrentVersion\RunEx`
5. **WOW64 Run keys** (32-bit on 64-bit systems)
   - `SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run`
   - `SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce`
6. **Terminal Services Run keys**
   - `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\Run`
   - `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunOnce`
7. **Winlogon System**
   - `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\System` (direct value)

**Behavior**: Executables in properties execute when user logs in or machine boots up  
**MITRE**: T1547.001 | **Access**: System/User  
**Auto Mode**: Flags if unsigned OR non-Microsoft signed  
**Aggressive Mode**: Flags if unsigned OR suspicious extension/path

---

### Image File Execution Options (IFEO)

**Detection Function**: `Get-ImageFileExecutionOptions`

**Location**: `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\{executable}\Debugger`

**Behavior**: Executables in the Debugger property are run instead of the target program. Access level depends on context of debugged process.

**MITRE**: T1546.012 | **Access**: System/User (context-dependent)  
**Auto Mode**: Always flags all entries  
**Aggressive Mode**: Always flags all entries

---

### Natural Language Development Platform (NLDP) DLL Override

**Detection Function**: `Get-NLDPDllOverridePath`

**Location**: `HKLM\SYSTEM\CurrentControlSet\Control\ContentIndex\Language\{language}\*DLLPathOverride`

**Behavior**: DLLs listed in DLLPathOverride properties are loaded by SearchIndexer.exe for language processing.

**Classification**: Hexacorn Technique N.98 | **Access**: System/User  
**Auto Mode**: Flags if non-Microsoft signed  
**Aggressive Mode**: Flags all entries

---

### AeDebug Custom Debugger

**Detection Function**: `Get-AeDebug`

**Locations**:
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\AeDebug\Debugger`
- `SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\AeDebug\Debugger` (32-bit on 64-bit)

**Behavior**: The executable in the Debugger property is run when a process crashes. Visual Studio debugger may be legitimate.

**Classification**: Hexacorn Technique N.4 | **Access**: System/User (depends on crashed process context)  
**Auto Mode**: Flags if not signed OR suspicious path (%TEMP%, %APPDATA%, etc.)  
**Aggressive Mode**: Flags if not signed OR not in Windows path

---

### Windows Error Reporting (WER) Debugger

**Detection Function**: `Get-WerFaultHangs`

**Locations**:
- `SOFTWARE\Microsoft\Windows\Windows Error Reporting\Hangs\Debugger`
- `SOFTWARE\Microsoft\Windows\Windows Error Reporting\Hangs\ReflectDebugger`

**Behavior**:
- **Debugger**: Spawned by WerFault.exe when a process crashes
- **ReflectDebugger**: Spawned when WerFault.exe called with -pr argument

**Classification**: Hexacorn Technique N.116 (Debugger), N.85 (ReflectDebugger) | **Access**: System  
**Auto Mode**: Flags if non-Microsoft signed  
**Aggressive Mode**: Flags all entries

---

### Command Processor AutoRun

**Detection Function**: `Get-CmdAutoRun`

**Location**: `Software\Microsoft\Command Processor\AutoRun`

**Behavior**: The executable in the AutoRun property is run when cmd.exe is spawned without the /D argument.

**Classification**: Uncatalogued Technique N.1 | **Access**: User  
**Auto Mode**: Flags if non-Microsoft signed  
**Aggressive Mode**: Flags all entries

---

### Explorer Load Property

**Detection Function**: `Get-ExplorerLoad`

**Location**: `Software\Microsoft\Windows NT\CurrentVersion\Windows\Load`

**Behavior**: The executable in the Load property is run by explorer.exe at login time.

**Classification**: Uncatalogued Technique N.2 | **Access**: System/User  
**Auto Mode**: Flags if not signed  
**Aggressive Mode**: Flags all entries

---

### Winlogon Userinit Property

**Detection Function**: `Get-WinlogonUserinit`

**Location**: `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Userinit`

**Behavior**: The executables in the Userinit property are run at login time. Normal value is `C:\Windows\system32\userinit.exe,` without additional executables.

**MITRE**: T1547.004 | **Access**: System  
**Detection Logic**: Only flags if value is NOT `C:\Windows\system32\userinit.exe,`  
**Auto Mode**: Flags all non-default values  
**Aggressive Mode**: Flags all non-default values

---

### Winlogon Shell Property

**Detection Function**: `Get-WinlogonShell`

**Location**: `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell`

**Behavior**: The executables in the Shell property are run as the default shell. Normal value is `explorer.exe` without additional executables.

**MITRE**: T1547.004 | **Access**: User  
**Detection Logic**: Only flags if value is NOT `explorer.exe`  
**Auto Mode**: Flags all non-default values  
**Aggressive Mode**: Flags all non-default values

---

### Windows Terminal startOnUserLogin

**Detection Function**: `Get-TerminalProfileStartOnUserLogin`

**Location**: `C:\Users\{user}\Appdata\Local\Packages\Microsoft.WindowsTerminal_*\LocalState\settings.json`

**Behavior**: The executable specified in a Terminal profile with startOnUserLogin=true runs every time the user logs in.

**Detection Method**:
- Parses JSON settings file
- Checks for startOnUserLogin = true
- Extracts commandline or name from default profile
- Handles both old profile structure and new profiles.list structure

**Classification**: Uncatalogued Technique N.3 | **Access**: User  
**Auto Mode**: Flags all entries  
**Aggressive Mode**: Flags all entries

---

### AppCertDlls

**Detection Function**: `Get-AppCertDlls`

**Location**: `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls\{property}`

**Behavior**: DLLs in AppCertDlls registry key are loaded by every process that loads Win32 API at process creation.

**MITRE**: T1546.009 | **Access**: System  
**Auto Mode**: Flags if non-Microsoft signed  
**Aggressive Mode**: Flags all entries

---

### App Paths Hijacking

**Detection Function**: `Get-AppPaths`

**Location**: `SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\{executable}\(Default)`

**Behavior**: App Path redirects application launches. This mechanism can be used to hijack application launches.

**Detection Method**:
- Extracts executable name from registry key
- Compares with target executable name
- Checks whitelist for known legitimate redirections:
  - iediag → iediagcmd
  - mplayer2 → wmplayer, mplayer
  - wmplayer2 → wmplayer
  - iexplore → iexplore

**Classification**: Hexacorn Technique N.3 | **Access**: System/User  
**Auto Mode**: Flags only if name mismatch detected  
**Aggressive Mode**: Flags if name mismatch OR (unsigned with -Insane) OR has arguments

---

### ServiceDll Hijacking

**Detection Function**: `Get-ServiceDlls`

**Location**:
- `HKLM\SYSTEM\CurrentControlSet\Services\{service}\Parameters\ServiceDll`
- `HKLM\SYSTEM\CurrentControlSet\Services\{service}\ServiceDll` (fallback)

**Behavior**: ServiceDll property specifies DLL loaded by svchost.exe for this service. Only checks services with ImagePath containing `\svchost.exe`.

**MITRE**: T1543.003 | **Access**: System  
**Auto Mode**: Flags if unsigned AND not builtin binary  
**Aggressive Mode**: Flags if unsigned

---

### Group Policy Extension DLLs

**Detection Function**: `Get-GPExtensionDlls`

**Location**: `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\GPExtensions\{GUID}\DllName`

**Behavior**: DLLs in GPExtensions DllName property are loaded by Group Policy service (gpsvc) during policy processing.

**Classification**: Uncatalogued Technique N.4 | **Access**: System  
**Auto Mode**: Not flagged  
**Aggressive Mode**: Flags if not signed

---

### Winlogon MPNotify Executable

**Detection Function**: `Get-WinlogonMPNotify`

**Location**: `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\mpnotify`

**Behavior**: Executable specified in mpnotify property is run by Winlogon during user logon with 30-second timeout.

**Classification**: Uncatalogued Technique N.5 | **Access**: System  
**Auto Mode**: Flags if not signed  
**Aggressive Mode**: Flags all entries

---

### CHM Helper DLL

**Detection Function**: `Get-CHMHelperDll`

**Location**: `Software\Microsoft\HtmlHelp Author\Location`

**Behavior**: DLLs in HtmlHelp Author Location property are loaded when CHM help files are parsed.

**Classification**: Hexacorn Technique N.76 | **Access**: User  
**Auto Mode**: Flags if not signed  
**Aggressive Mode**: Flags if not signed OR not builtin OR not Microsoft signed

---

### hhctrl.ocx Hijacking

**Detection Function**: `Get-HHCtrlHijacking`

**Locations**:
- `HKEY_CLASSES_ROOT\CLSID\{52A2AAAE-085D-4187-97EA-8C30DB990436}\InprocServer32\(Default)`
- Fallback: `C:\Windows\System32\hhctrl.ocx` (checks if OS binary)

**Behavior**: hhctrl.ocx DLL is loaded when CHM help files are parsed or hh.exe starts. Registry entry can be modified to load malicious DLL.

**Classification**: Hexacorn Technique N.77 | **Access**: User  
**Auto Mode**: Flags if not signed  
**Aggressive Mode**: Flags if not signed OR not builtin OR not Microsoft signed

---

### Startup Folder

**Detection Function**: `Get-StartupPrograms`

**Location**: `C:\Users\{user}\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\`

**Behavior**: Files in the Startup folder are executed when the user logs in.

**MITRE**: T1547.001 | **Access**: User  
**Auto Mode**: Flags if not signed  
**Aggressive Mode**: Flags all entries

---

### User Init Mpr Logon Script

**Detection Function**: `Get-UserInitMprScript`

**Location**: `{HKLM/HKCU}\Environment\UserInitMprLogonScript`

**Behavior**: The executable specified in UserInitMprLogonScript property is run when the user logs on.

**MITRE**: T1037.001 | **Access**: System/User  
**Auto Mode**: Flags if not signed  
**Aggressive Mode**: Flags all entries

---

### AutodialDLL Winsock Injection

**Detection Function**: `Get-AutodialDLL`

**Location**: `HKLM\SYSTEM\CurrentControlSet\Services\WinSock2\Parameters\AutodialDLL`

**Behavior**: DLL specified in AutodialDLL property is loaded by Winsock library on internet connections.

**Classification**: Hexacorn Technique N.24 | **Access**: System  
**Auto Mode**: Flags if not signed  
**Aggressive Mode**: Flags all entries

---

### LSA Extensions DLL

**Detection Function**: `Get-LsaExtensions`

**Location**: `HKLM\SYSTEM\CurrentControlSet\Control\LsaExtensionConfig\LsaSrv\Extensions`

**Behavior**: DLLs specified in LSA Extensions property are loaded by LSASS at machine boot. Multi-string value split by whitespace.

**Classification**: Uncatalogued Technique N.6 | **Access**: System  
**Auto Mode**: Flags if non-Microsoft signed  
**Aggressive Mode**: Flags all entries

---

### ServerLevelPluginDll DNS Hijacking

**Detection Function**: `Get-ServerLevelPluginDll`

**Location**: `HKLM\SYSTEM\CurrentControlSet\Services\DNS\Parameters\ServerLevelPluginDll`

**Behavior**: DLL specified in ServerLevelPluginDll property is loaded by DNS service on systems with DNS Server role.

**Classification**: Uncatalogued Technique N.7 | **Access**: System  
**Auto Mode**: Flags if non-Microsoft signed  
**Aggressive Mode**: Flags all entries

---

### LSA Password Filter DLL

**Detection Function**: `Get-LsaPasswordFilter`

**Location**: `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Notification Packages`

**Behavior**: DLLs specified in Notification Packages are loaded by LSASS and can intercept password changes. Multi-string value split by whitespace. Appends .dll extension if not present. Assumes `C:\Windows\System32\` if not rooted path.

**MITRE**: T1556.002 | **Access**: System  
**Auto Mode**: Flags if non-Microsoft signed  
**Aggressive Mode**: Flags all entries

---

### LSA Authentication Package DLL

**Detection Function**: `Get-LsaAuthenticationPackages`

**Location**: `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Authentication Packages`

**Behavior**: DLLs specified in Authentication Packages are loaded by LSASS at machine boot for custom authentication. Multi-string array value (not split by spaces). Appends .dll extension if not present. Assumes `C:\Windows\System32\` if not rooted path.

**MITRE**: T1547.002 | **Access**: System  
**Auto Mode**: Flags if non-Microsoft signed  
**Aggressive Mode**: Flags all entries

---

### LSA Security Package DLL

**Detection Function**: `Get-LsaSecurityPackages`

**Location**: `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Security Packages`

**Behavior**: DLLs specified in Security Packages are loaded by LSASS at machine boot for security protocols. Value processed: removes quotes, splits by whitespace. Appends .dll if not rooted path. Assumes `C:\Windows\System32\` if not rooted.

**MITRE**: T1547.005 | **Access**: System  
**Auto Mode**: Flags if non-Microsoft signed  
**Aggressive Mode**: Flags all entries

---

### Winlogon Notification Package

**Detection Function**: `Get-WinlogonNotificationPackages`

**Location**: `Software\Microsoft\Windows NT\CurrentVersion\Winlogon\Notify\{property}`

**Behavior**: DLLs in Winlogon Notify properties are loaded by the system at boot for logon notifications.

**MITRE**: T1547.004 | **Access**: System  
**Auto Mode**: Flags if non-Microsoft signed  
**Aggressive Mode**: Flags all entries

---

### Explorer Tools Hijacking

**Detection Function**: `Get-ExplorerTools`

**Location**: `SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\MyComputer\{key}\(Default)`

**Behavior**: Executables in Explorer MyComputer subkeys run when corresponding events trigger.

**Classification**: Hexacorn Technique N.55 | **Access**: System/User  
**Auto Mode**: Flags if non-Microsoft signed  
**Aggressive Mode**: Flags all entries

---

### .NET DbgManagedDebugger Custom Debugger

**Detection Function**: `Get-DotNetDebugger`

**Locations**:
- `SOFTWARE\Microsoft\.NETFramework\DbgManagedDebugger`
- `SOFTWARE\Wow6432Node\Microsoft\.NETFramework\DbgManagedDebugger`

**Behavior**: Executable in DbgManagedDebugger property runs when a .NET process crashes. Wow6432Node variant runs when 32-bit .NET process crashes on 64-bit system.

**Classification**: Hexacorn Technique N.4 | **Access**: System/User (depends on crashed process context)  
**Auto Mode**: Flags if not signed  
**Aggressive Mode**: Flags all entries

---

### ErrorHandler.cmd Hijacking

**Detection Function**: `Get-ErrorHandlerCmd`

**Location**: `C:\WINDOWS\Setup\Scripts\ErrorHandler.cmd`

**Behavior**: ErrorHandler.cmd is executed when Windows Setup tools fail. This file should not exist by default.

**Classification**: Hexacorn Technique N.135 | **Access**: User  
**Auto Mode**: Flags all entries (always suspicious)  
**Aggressive Mode**: Flags all entries

---

### WMI Event Subscriptions

**Detection Function**: `Get-WMIEventsSubscrition`

**WMI Classes**:
- **CommandLineEventConsumer** - WMI namespace: root\Subscription
  - Properties checked: CommandLineTemplate, ExecutablePath, Name
- **ActiveScriptEventConsumer** - WMI namespace: root\Subscription
  - Properties checked: ScriptText, ScriptFileName, Name

**Behavior**: WMI Event subscriptions can execute commands or scripts when specific events occur.

**MITRE**: T1546.003 | **Access**: System  
**Auto Mode**: Flags if not signed  
**Aggressive Mode**: Flags all entries

---

### Windows Services

**Detection Function**: `Get-WindowsServices`

**Source**: `Get-CimInstance -ClassName win32_service`

**Properties Retrieved**: Name, DisplayName, State, PathName, StartMode

**Behavior**: Windows services run automatically at boot and can be used for persistence.

**Status Format**: `{State}/{StartMode}` (e.g., "Running/Auto", "Stopped/Manual")

**MITRE**: T1543.003 | **Access**: System  
**Auto Mode**: Flags if not signed  
**Aggressive Mode**: Flags if not signed

---

### Terminal Services InitialProgram

**Detection Function**: `Get-TSInitialProgram`

**Locations**:
- `SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services\InitialProgram`
- `HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp\InitialProgram`

**Behavior**: Executable in InitialProgram property runs when RDP connection is made. Only flags if value is not empty.

**Classification**: Uncatalogued Technique N.8 | **Access**: System/User  
**Auto Mode**: Flags if non-Microsoft signed  
**Aggressive Mode**: Flags all entries

---

### Accessibility Tools Backdoor

**Detection Function**: `Get-AccessibilityTools`

**Tools Monitored**:
- `C:\Windows\System32\sethc.exe` (Sticky Keys)
- `C:\Windows\System32\osk.exe` (On-Screen Keyboard)
- `C:\Windows\System32\Narrator.exe`
- `C:\Windows\System32\Magnify.exe`
- `C:\Windows\System32\DisplaySwitch.exe`
- `C:\Windows\System32\Utilman.exe` (Utility Manager)
- `C:\Windows\System32\AtBroker.exe` (Assistive Technology Manager)

**Detection Method**:
- Calculates SHA256 hash of accessibility tool
- Compares against reference hashes of common utilities:
  - cmd.exe, powershell.exe, explorer.exe, notepad.exe, rundll32.exe, mshta.exe, net.exe, regsvr32.exe
- Checks digital signature (Microsoft signed status)
- Flags if replaced OR non-Microsoft signed OR invalid signature

**Behavior**: Accessibility tools can be executed from lock screen with SYSTEM privileges. Tool may have been replaced or modified.

**MITRE**: T1546.008 | **Access**: System  
**Auto Mode**: Flags if replaced OR non-OS binary OR non-Microsoft signed OR invalid signature  
**Aggressive Mode**: Flags if replaced OR non-OS binary OR non-Microsoft signed OR invalid signature

---

### Custom AMSI Provider

**Detection Function**: `Get-AMSIProviders`

**Location**:
- `HKLM:\SOFTWARE\Microsoft\AMSI\Providers\{GUID}`
- Cross-references: `HKLM:\SOFTWARE\Classes\CLSID\{GUID}\InprocServer32\(Default)`

**Legitimate GUID Whitelisted**: `{2781761E-28E0-4109-99FE-B9D127C57AFE}`

**Behavior**: Custom AMSI providers are loaded by .NET processes and can be used for persistence or evasion. Resolves GUID to DLL path via CLSID. Expands environment variables and appends .dll if needed. Assumes `C:\Windows\System32\` if not rooted path.

**Classification**: Uncatalogued Technique N.9 | **Access**: System/User  
**Auto Mode**: Flags if not signed  
**Aggressive Mode**: Flags all entries

---

### PowerShell Profiles

**Detection Function**: `Get-PowershellProfiles`

**System Profiles**:
- Windows PowerShell 5.1:
  - `C:\Windows\System32\WindowsPowerShell\v1.0\Profile.ps1`
  - `C:\Windows\System32\WindowsPowerShell\v1.0\Microsoft.PowerShell_profile.ps1`
- PowerShell Core 7:
  - `C:\Program Files\PowerShell\7\Profile.ps1`
  - `C:\Program Files\PowerShell\7\Microsoft.PowerShell_profile.ps1`

**User Profiles** (checked for all users):
- `{UserHome}\Documents\WindowsPowerShell\Profile.ps1`
- `{UserHome}\Documents\WindowsPowerShell\Microsoft.PowerShell_profile.ps1`
- `{UserHome}\Documents\PowerShell\Profile.ps1`
- `{UserHome}\Documents\PowerShell\Microsoft.PowerShell_profile.ps1`

**Behavior**: PowerShell profiles are loaded whenever PowerShell starts.

**MITRE**: T1546.013 | **Access**: System (system profiles) / User (user profiles)  
**Auto Mode**: Flags all entries  
**Aggressive Mode**: Flags all entries

---

### Silent Process Exit Monitor

**Detection Function**: `Get-SilentExitMonitor`

**Location**: `HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\{process}\MonitorProcess`

**Behavior**: Executables specified in MonitorProcess are run when the associated process is terminated.

**MITRE**: T1546.012 | **Access**: System/User  
**Auto Mode**: Flags if non-Microsoft signed  
**Aggressive Mode**: Flags all entries

---

### Telemetry Controller Command

**Detection Function**: `Get-TelemetryController`

**Location**: `HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\TelemetryController\Command`

**Behavior**: Executable specified in TelemetryController Command is run by CompatTelRunner.exe during telemetry collection cycles.

**Classification**: Uncatalogued Technique N.10 | **Access**: System  
**Auto Mode**: Flags if non-Microsoft signed  
**Aggressive Mode**: Flags all entries

---

### RDP WDS Startup Programs

**Detection Function**: `Get-RDPWDSStartupPrograms`

**Location**: `HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\Wds\rdpwd\StartupPrograms`

**Behavior**: Executables in StartupPrograms are run when users log on through remote desktop. Comma-separated list. Skips 'rdpclip' as legitimate default.

**Classification**: Uncatalogued Technique N.11 | **Access**: System  
**Auto Mode**: Flags if non-Microsoft signed  
**Aggressive Mode**: Flags all entries

---

### Scheduled Tasks

**Detection Function**: `Get-ScheduledTasks`

**Primary Method**: Get-ScheduledTask cmdlet  
**Fallback Method**: schtasks.exe /query /fo csv /v (if Get-ScheduledTask fails)

**Information Retrieved**:
- Task actions (Execute, Arguments)
- Task state (Ready, Running, Disabled)
- Principal/User ID (determines access level)
- Run level (Highest = Admin)
- Author information
- Last task result (from Get-ScheduledTaskInfo)

**Access Level Determination**:
- SYSTEM, S-1-5-18, S-1-5-19, S-1-5-20 → System
- RunLevel = Highest → User/Admin
- Other → User

**Status Format**: `{State}/{LastTaskResult}` or "Disabled"

**Disabled Task Handling**: Appends [DISABLED] to path, sets status to "Disabled"

**Note Enhancement**: If author is not "Microsoft Corporation" and not empty, adds "Author: {name}" to note

**Behavior**: Scheduled tasks execute actions and run files when triggered.

**MITRE**: T1053.005 | **Access**: User/System (context-dependent)  
**Auto Mode**: Flags if not signed  
**Aggressive Mode**: Flags if not signed

---

### BITS Job NotifyCmdLine

**Detection Function**: `Get-BitsJobsNotifyCmdLine`

**Source**: `Get-BitsTransfer -AllUsers`

**Filter**: Only processes jobs where:
- JobState = "Error"
- NotifyCmdLine exists and is not empty

**Access Determination**:
- OwnerAccount = 'NT AUTHORITY\SYSTEM' → System
- Other → User

**Behavior**: BITS jobs with NotifyCmdLine execute commands when job fails or completes.

**MITRE**: T1197 | **Access**: System/User (determined by OwnerAccount)  
**Auto Mode**: Flags all entries (always suspicious)  
**Aggressive Mode**: Flags all entries

---

### Screensaver Program

**Detection Function**: `Get-Screensaver`

**Location**: `{HKLM/HKCU}\Control Panel\Desktop\SCRNSAVE.EXE`

**Behavior**: Custom screensaver executables run when screensaver activates, providing user-level persistence. Only flags if value exists and is not empty.

**MITRE**: T1546.002 | **Access**: User  
**Auto Mode**: Flags if not signed  
**Aggressive Mode**: Flags all entries

---

### Power Automate (RPA)

**Detection Function**: `Get-PowerAutomate`

**Location**: `%ProgramData%\Microsoft\Power Automate\Logs\`

**Detection Method**: Checks if folder exists, returns most recent log file

**Behavior**: Power Automate RPA platform is present and active. While legitimate, it can be abused for malicious automation.

**Classification**: Uncatalogued Technique N.12 | **Access**: System/User  
**Auto Mode**: Not flagged  
**Aggressive Mode**: Flags if logs present

---

### Office Application Startup

**Detection Function**: `Get-OfficeTemplates`

**Locations Checked** (per user):
1. **Word STARTUP folder**: `{UserHome}\AppData\Roaming\Microsoft\Word\STARTUP\`
2. **Excel XLSTART folder**: `{UserHome}\AppData\Roaming\Microsoft\Excel\XLSTART\`
3. **Office AddIns folder**: `{UserHome}\AppData\Roaming\Microsoft\AddIns\`
4. **Macro-enabled Word templates**: `{UserHome}\AppData\Roaming\Microsoft\Templates\*.dotm`
5. **Outlook VBA projects**: `{UserHome}\AppData\Roaming\Microsoft\Outlook\*.OTM`

**Behavior**:
- Files in startup folders execute when Office application starts
- Macro-enabled templates execute when documents are opened
- Outlook templates execute when Outlook starts

**MITRE**: T1137.001 | **Access**: User  
**Auto Mode**: Not flagged  
**Aggressive Mode**: Flags all entries found

---

### Explorer Context Menu Hijacking

**Detection Function**: `Get-ExplorerContextMenu`

**Location**: `HKEY_CLASSES_ROOT\AllFilesystemObjects\shellex\ContextMenuHandlers\{B7CDF620-DB73-44C0-8611-832B261A0107}\(Default)`

**Behavior**: DLL in context menu handler is loaded when user right-clicks in Explorer. Assumes `C:\Windows\System32\` if not rooted path.

**Classification**: Uncatalogued Technique N.13 | **Access**: User  
**Auto Mode**: Flags if non-Microsoft signed  
**Aggressive Mode**: Flags all entries

---

### Service Control Manager Security Descriptor

**Detection Function**: `Get-ServiceControlManagerSecurityDescriptor`

**Source**: `sc.exe sdshow scmanager`

**Detection Method**:
- Extracts DACL portion (everything before 'S:')
- Compares against default DACL
- Checks for dangerous patterns:
  - Everyone (WD) has full control (KA)
  - Built-in Users (BU) or Authenticated Users (AU) have service creation rights

**Default DACL**:
```
D:(A;;CC;;;AU)(A;;CCLCRPRC;;;IU)(A;;CCLCRPRC;;;SU)(A;;CCLCRPWPRC;;;SY)(A;;KA;;;BA)(A;;CC;;;AC)(A;;CC;;;S-1-15-3-1024-528118966-3876874398-709513571-1907873084-3598227634-3698730060-278077788-3990600205)
```

**Note Enhancement**: If dangerous patterns detected, appends details to note

**Behavior**: Modified SCM security descriptor can allow non-admin processes to create privileged services.

**Classification**: Uncatalogued Technique N.14 | **Access**: System  
**Auto Mode**: Flags if DACL modified  
**Aggressive Mode**: Flags if DACL modified

---

### Microsoft Office AI.exe Hijacking

**Detection Function**: `Get-MicrosoftOfficeAIHijacking`

**Locations Checked**:
- `%ProgramFiles%\Microsoft Office\root\{subdirs}\ai.exe`
- `%ProgramFiles(x86)%\Microsoft Office\root\{subdirs}\ai.exe`

**Behavior**: AI.exe in Office directories is loaded by Office applications for persistence.

**Classification**: Uncatalogued Technique N.15 | **Access**: User  
**Auto Mode**: Not flagged  
**Aggressive Mode**: Flags if ai.exe found

---

### .NET Startup Hooks DLL

**Detection Function**: `Get-DotNetStartupHooks`

**Locations**:
- User environment: `{HKLM/HKCU}\Environment\DOTNET_STARTUP_HOOKS`
- System environment: `HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment\DOTNET_STARTUP_HOOKS`

**Behavior**: .NET DLLs in DOTNET_STARTUP_HOOKS environment variable are loaded into .NET processes at runtime. Semicolon-separated list.

**MITRE**: T1574.002 | **Access**: User/System (depends on registry hive)  
**Auto Mode**: Flags if non-Microsoft signed  
**Aggressive Mode**: Flags all entries

---

### Suborner Attack (Hidden Users)

**Detection Function**: `Get-SubornerAttack`

**Detection Method**:
- Runs: `net.exe users` (pipes to Parse-NetUser custom function)
- Runs: `Get-LocalUser`
- Compares: Flags users visible in PowerShell but NOT visible in net user output
- SideIndicator: '<=' means user in PowerShell only (hidden)

**Behavior**: Hidden user account not visible via net user command but detectable with Get-LocalUser. Often paired with RID hijacking for stealthy persistence.

**Classification**: Uncatalogued Technique N.16 | **Access**: User/System  
**Auto Mode**: Not flagged  
**Aggressive Mode**: Flags if hidden users found

---

### DSRM Backdoor (Domain Controllers)

**Detection Function**: `Get-DSRMBackdoor`

**Location**: `HKLM:\System\CurrentControlSet\Control\Lsa\DsrmAdminLogonBehavior`

**Detection**: Only flags if value = 2

**Normal Values**:
- 0 = DSRM mode only (default)
- 1 = When DC service stopped
- 2 = Always (backdoor - allows DSRM password for normal logon)

**Behavior**: DSRM backdoor allows using DSRM password for normal logon. DSRM password set during DCPROMO and rarely changed.

**MITRE**: T1003.003 | **Access**: System  
**Auto Mode**: Not flagged  
**Aggressive Mode**: Flags if value = 2

---

### Boot Verification Program Hijacking

**Detection Function**: `Get-BootVerificationProgram`

**Location**: `HKLM:\SYSTEM\CurrentControlSet\Control\BootVerificationProgram\ImagePath`

**Behavior**: Boot Verification Program runs at boot time in place of legitimate Bootvrfy.exe.

**Classification**: Uncatalogued Technique N.19 | **Access**: System  
**Auto Mode**: Flags if non-Microsoft signed  
**Aggressive Mode**: Flags all entries

---

### AppInit DLLs Injection

**Detection Function**: `Get-AppInitDLLs`

**Locations**:
- `HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Windows\AppInit_DLLs`
- `HKLM:\Software\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Windows\AppInit_DLLs` (32-bit on 64-bit)

**Behavior**: AppInit DLLs are loaded by user32.dll in every process that loads the Win32 subsystem (native) or by 32-bit processes on 64-bit systems (WOW64).

**MITRE**: T1546.010 | **Access**: System/User  
**Auto Mode**: Flags all entries  
**Aggressive Mode**: Flags all entries

---

### BootExecute / BootExecuteNoPnpSync

**Detection Function**: `Get-BootExecute`

**Locations**:
- `HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\BootExecute`
- `HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\BootExecuteNoPnpSync`

**Detection Method**:
- Multi-string or single string value
- Skips default legitimate entry: "autocheck autochk *"
- Skips standalone "autocheck" or "autochk" entries
- Extracts executable from command line (first word)
- Assumes `C:\Windows\System32\` if not rooted path

**Behavior**:
- **BootExecute**: Programs run before any other process during system startup
- **BootExecuteNoPnpSync**: Programs run before other processes during startup without PnP synchronization

**MITRE**: T1547.001 | **Access**: System  
**Auto Mode**: Flags all entries (except default)  
**Aggressive Mode**: Flags all entries (except default)

---

### Netsh Helper DLL

**Detection Function**: `Get-NetshHelperDLL`

**Location**: `HKLM:\SOFTWARE\Microsoft\NetSh\{property}`

**Detection Method**: Enumerates all properties in NetSh key, treats each property value as DLL path

**Behavior**: Netsh Helper DLLs are loaded whenever netsh.exe runs, which may occur during system operations. Appends .dll if not present, assumes `C:\Windows\System32\` if not rooted.

**MITRE**: T1546.007 | **Access**: System/User  
**Auto Mode**: Flags if not signed  
**Aggressive Mode**: Flags if not signed OR not builtin OR not Microsoft signed

---

### SetupExecute / SetupExecuteNoPnpSync

**Detection Function**: `Get-SetupExecute`

**Locations**:
- `HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\SetupExecute`
- `HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\SetupExecuteNoPnpSync`

**Detection Method**: Split by whitespace, assumes `C:\Windows\System32\` if not rooted path

**Behavior**:
- **SetupExecute**: Programs run during system startup before other processes
- **SetupExecuteNoPnpSync**: Programs run during startup without PnP synchronization

**Classification**: Uncatalogued Technique N.20 | **Access**: System  
**Auto Mode**: Flags if non-Microsoft signed  
**Aggressive Mode**: Flags all entries

---

### PlatformExecute

**Detection Function**: `Get-PlatformExecute`

**Location**: `HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\PlatformExecute`

**Detection Method**: Split by whitespace, assumes `C:\Windows\System32\` if not rooted path

**Behavior**: PlatformExecute programs run during platform-specific startup operations.

**Classification**: Uncatalogued Technique N.21 | **Access**: System  
**Auto Mode**: Flags if non-Microsoft signed  
**Aggressive Mode**: Flags all entries

---

## 📊 Summary

**Total Techniques**: 60+ unique persistence mechanisms  
**Total Detection Locations**: 85+ registry keys, file paths, and WMI classes  
**Coverage**: Registry (35+), Services (1), Tasks (1), WMI (2), File System (6+), LSA (5), Winlogon (4), DLL Hijacking (9), Boot (6), Office (5), PowerShell (4+), Network (3), Accessibility (7), Advanced/Stealthy (7)

---

## 🔧 Special Features

### LNK File Analysis

When .lnk shortcut files are detected:
1. Resolves target path via WScript.Shell COM automation
2. Calculates SHA256 hash of target executable
3. Validates target existence
4. Expands environment variables in target paths
5. Applies all IOC checks to both LNK file and target
6. Flags suspicious targets with `LNK_SUS_STRING` or `LNK_SUS_PATH`

**Additional Fields**: LnkTargetPath, LnkTargetHash

**COM Object Cleanup**: Proper cleanup with Marshal.ReleaseComObject and garbage collection to prevent handle leaks

---

### Command-Line Parsing

**Function**: `Get-FileFromCommandLine`

Extracts executables from complex command lines with 20+ patterns:

**Handled Scenarios**:
- CMD.exe executing files (`/c`, `/d` with quoted and unquoted paths)
- PowerShell.exe executing files (`-File` parameter, `&` and `.` invocation operators)
- Scripting engines (Node.exe, Python.exe, wscript.exe, cscript.exe, mshta.exe)
- DLL execution (rundll32.exe with function calls, regsvr32.exe registration)
- MSI execution (msiexec.exe with `/i` parameter)
- Scheduled task parsing (schtasks.exe `/TR` parameter)
- Service control utilities (net.exe, sc.exe service operations)
- Quoted path extraction (handles quotes, parentheses, brackets, removes trailing punctuation)
- Environment variable expansion (all paths processed through `[System.Environment]::ExpandEnvironmentVariables()`)
- Fallback mechanism (returns trimmed input if sophisticated parsing fails)

---

### Signature Analysis

**Function**: `Get-CombinedSignatureInfo`

Provides detailed certificate information:

**Output Formats**:
- `[VALID]` - Valid certificate
- `[VALID_EXPIRED]` - Expired but otherwise valid certificate
- `[VALID_SELF_SIGNED]` - Self-signed certificate
- `[NOT_TRUSTED]` - Certificate not trusted by system
- `[NOT_SIGNED]` - No digital signature present
- `[INVALID]` - Hash Mismatch - File Modified After Signing
- `[ACCESS_DENIED]` - Permission error accessing file
- `[FILE_NOT_FOUND]` - File doesn't exist
- `[FILE_IN_USE]` - File locked by another process

**Format**: `[STATUS] Subject: Common Name, Issuer: Common Name, Thumbprint: Hash, Expires: MM-DD-YYYY`

**Enhanced Features**:
- OS Binary detection via IsBuiltinBinary field
- LOLBin identification via IsLolbin field
- Graceful error handling for locked/inaccessible files
- SHA256 hash calculation with error states

**Display Modes**:
- **Without `-More`**: Displays subject, issuer, expiration (thumbprint removed from valid signatures)
- **With `-More`**: Displays full certificate details including thumbprint

---

### Encoding Detection

**Function**: `Test-EncodedContent`

Identifies obfuscated content:

**Detection Types**:
- `PS_ENC_CMD` → PowerShell -EncodedCommand with Base64
- `PS_ENC` → PowerShell -enc with Base64
- `PS_ENC_SHORT` → PowerShell -e with Base64
- `HEX_STRING` → 40+ character even-length hex strings
- `B64_STRING` → Valid Base64 strings (20+ chars with proper padding)
- `SUSPECTED_B64` → Base64-like patterns that don't decode cleanly

**Output Format**: Detection type followed by last 10 characters
- Example: `PS_ENC_CMD -> 'dGVzdDEyMzQ='`
- Example: `HEX_STRING -> 'Ab123Cd456'`

**False Positive Filtering**:
- Skips Windows paths (C:\, Program Files, System32, WindowsApps)
- Excludes file extensions (.exe, .dll, .sys, .bat, .json, etc.)
- Validates Base64 padding before flagging (adds padding if needed, tries decode)
- Filters strings that are just letters (likely filename parts)

---

### Network Indicator Detection

**Function**: `Test-NetworkIndicators`

Extracts embedded network destinations:

**Detection Priority Order**:
1. **IPv4 addresses** - Full validation with regex (0-255.0-255.0-255.0-255)
2. **IPv6 addresses** - Standard and compressed formats
3. **Domain names** - With comprehensive validation (min 2 parts, valid TLD, proper structure)
4. **URLs with protocols** - http://, https://, ftp://

**False Positive Prevention**:
- Skips file extensions (.exe, .dll, .sys, .msi, .bat, .cmd, .ps1, .vbs, .reg, .json, .xml, etc.)
  - Special handling: .js files detected, .json files excluded
- Filters filesystem paths (backslashes, forward slashes, drive letters)
- Excludes Windows app IDs (e.g., Microsoft.WindowsStore, OneNote.Application)
- Validates domain structure
- Skips strings that are all numbers (likely missed IPs)

**Output**: `NTWRK_STRING: 'detected-indicator'`

**Multi-Word Handling**:
- Splits input by spaces
- Processes each word separately
- Returns first valid indicator found

---

### Registry Hive Mounting

**Parameter**: `-LoadHives` (requires Administrator)

**Process**:
1. Enumerates `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList`
2. Identifies SIDs not currently loaded in HKEY_USERS
3. Mounts NTUSER.DAT from ProfileImagePath using `reg.exe load`
4. Creates temporary path: `HKLM\TEMP_DFIR_{SID}`
5. Scans mounted hive for persistence
6. Automatically dismounts hives at completion

**Cleanup**:
- Dismount-TemporaryHives function with retry logic
- Garbage collection to release registry handles
- Graceful degradation if dismount fails

**Use Cases**:
- Analyze inactive user accounts
- Forensic investigation of dormant accounts
- Comprehensive domain user profiling
- Offline user profile analysis

---

## 🎛️ Filtering Logic

### Universal Detection Overrides (ALL MODES)

These ALWAYS trigger detection regardless of technique-specific logic or mode:

1. **Custom Search IOCs** (`-Search` parameter)
   - Bypasses all filtering
   - Immediate flagging on match
   - Highest priority
   - Checks Value, Execute Path, and Path fields
   - Flag: `SUS_STRING: 'custom-ioc'`

2. **Suspicious String IOCs** (Built-in database)
   - Known malware names: "client32.exe", "client32.ini", "xmrig", "onestart", "update.js"
   - Bypasses technique filtering
   - Flag: `SUS_STRING: 'matched-ioc'`

3. **Base64/Encoded Content**
   - PowerShell encoded commands (-EncodedCommand, -enc, -e)
   - Hex strings (40+ chars, even length)
   - Base64 patterns (20+ chars)
   - Flag: `PS_ENC_CMD`, `PS_ENC`, `PS_ENC_SHORT`, `HEX_STRING`, `B64_STRING`, `SUSPECTED_B64`

4. **Network Indicators**
   - IP addresses (IPv4/IPv6)
   - Domain names
   - URLs
   - Flag: `NTWRK_STRING: 'indicator'`

5. **Execution Binaries in Suspicious Locations**
   - PowerShell.exe in %APPDATA%, %TEMP%, or \Users\ paths
   - CMD.exe in user directories
   - Other execution binaries: Node.exe, wscript.exe
   - Flag: `SUS_PATH_EXE: binary-name`

6. **LNK Suspicious Targets**
   - Target contains suspicious IOCs
   - Target in suspicious paths
   - Flag: `LNK_SUS_STRING` or `LNK_SUS_PATH`

---

### Aggressive Mode Additional Checks

**Suspicious File Extensions** (Aggressive mode only):
```
'.vbs', '.js', '.bat', '.cmd', '.ps1', '.wsf', '.hta', '.jar', '.py', '.pl', '.conf'
```
- Special handling for .js to exclude .json
- Flag: `SUS_EXT: 'extension'`

**Suspicious Paths** (Aggressive mode only):
```
'%TEMP%', '%APPDATA%', '%USERPROFILE%'
```
- Flag: `SUS_PATH: 'path'`

**Aggressive String IOCs**:
```
"-ExecutionPolicy Bypass", "-ep bypass", "-ex bypass",
"-WindowStyle Hidden", "-w hidden", "-NoProfile", "-nop",
"-NonInteractive", "-noni", "-EncodedCommand", "-enc"
```
- Flag: `SUS_STRING: 'ioc'`

---

### Insane Mode Additional Checks

**Insane String IOCs** (requires -Aggressive):
```
"-e ", '\Temp\', '\AppData\', '\Users\'
```
- Ultra-sensitive patterns
- Flag: `SUS_STRING: 'ioc'`

**All/Aggressive Mode Common Checks**:
- Unsigned executables: `NOT_SIGNED`
- Non-Microsoft signed (Insane only): `NOT_MS_SIGNED`
- User directory executables (Insane only): `USER_DIR_EXECUTABLE`
- Command line execution patterns (Insane only): `CMDLINE_EXECUTION`

---

### Technique-Specific Filtering Matrix

| Technique | Auto Mode Triggers | Aggressive Mode Triggers |
|-----------|-------------------|-------------------------|
| Run Keys | Unsigned OR Non-MS | Unsigned OR Suspicious Ext/Path |
| IFEO | Always flags all entries | Always flags all entries |
| ServiceDll | Unsigned AND Not Builtin | Unsigned |
| App Paths | Name mismatch only | Name mismatch OR Unsigned (with Insane) |
| Accessibility Tools | Replaced OR Non-OS | Replaced OR Non-OS |
| AMSI Providers | Non-MS GUID | Non-MS GUID |
| PowerShell Profiles | Always flags | Always flags |
| LSA Extensions | Non-MS signed | Any entry |
| WER Debugger | Non-MS signed | Any entry |
| Winlogon Userinit | Not default value | Not default value |
| Winlogon Shell | Not explorer.exe | Not explorer.exe |
| Terminal Startup | startOnUserLogin=true | startOnUserLogin=true |
| BITS Jobs | Error state + NotifyCmdLine | Error state + NotifyCmdLine |
| Screensaver | Unsigned | Any entry |
| Office Startup | N/A (not in Auto) | Any files found |
| Power Automate | N/A (not in Auto) | Logs present |
| Suborner Attack | N/A (not in Auto) | Hidden users found |
| DSRM Backdoor | N/A (not in Auto) | Value = 2 |
| Boot Execute | Always (skips default) | Always flags |
| AppInit DLLs | Always flags | Always flags |
| Error Handler | Always flags | Always flags |

---

### Helper Function Logic

**Test-AppPathsNameMatch**:
- Extracts executable name from registry key and target path
- Exact match: Returns true (legitimate)
- Mismatch with Microsoft signature: Checks whitelist
- Whitelisted redirections: iediag→iediagcmd, mplayer2→wmplayer, wmplayer2→wmplayer, iexplore→iexplore
- Non-Microsoft mismatch: Returns false (suspicious)

**Test-ValidSignature**:
- Checks for `[VALID]` or `[VALID_EXPIRED]` patterns
- Special handling: `[FILE_NOT_FOUND]` treated as valid in Auto mode
- Special handling: Expired Microsoft signatures treated as valid in Auto mode

**Test-MicrosoftSignature**:
- Checks if signature is valid AND contains "*Microsoft*"

**Test-WindowsSystemPath**:
- Expands environment variables
- Checks if path starts with "C:\Windows"

---

## 💾 Output Options

### Console Output (Default)

**Color-coded display**:
- **Yellow** - Field labels
- **Cyan** - Technique names
- **Red** - Executable paths and values
- **Dark Red** - Flag field
- **Dark Yellow** - Source paths
- **White** - Standard text and signatures
- **Green** - Running/Ready status
- **Dark Gray** - Hashes, disabled status, additional info

**Conditional Display**:
- Shows Execute Path separately only if different from Value
- Status field shown only for services/tasks with color coding
- LNK properties (LnkTargetPath, LnkTargetHash) shown only when applicable
- Signature details:
  - Without `-More`: Abbreviated (thumbprint removed from valid signatures)
  - With `-More`: Full details including thumbprint
- Additional fields with `-More`: Classification, Rights, Hostname, IsBuiltinBinary, IsLolbin, Note, Reference

**Summary Display**:
- Header: "---- X potential persistence mechanisms (mode) ----"
- Footer: "---- X potential persistence mechanisms (mode) ----"
- Empty results: "[X] No persistence mechanisms found"

---

### CSV Export

**Usage**:
```powershell
Hunt-Persistence -OutputCSV "C:\Reports\persistence.csv"
Hunt-Persistence -OutputCSV "C:\Reports\"  # Auto-generates: Persistence-Report_YYYY-MM-DD_HH-mm-ss.csv
```

**Features**:
- **Auto-generates filename** with timestamp if directory provided
  - Format: Persistence-Report_YYYY-MM-DD_HH-mm-ss.csv
- **Creates output directory** if missing
- **Excel-safe sanitization**:
  - Formula injection protection (escapes leading =, @, +, -)
  - Cell limit truncation (32,767 character Excel limit with "..." suffix)
  - Control character removal (0x00-0x1F, 0x7F-0x9F)
  - Line break replacement (converts to spaces)
  - Proper quote escaping for CSV format
- **UTF-8 encoding with BOM**
- **Empty CSV with headers** if no results
- **All properties exported**:
  - Core: Hostname, Technique, Classification, Path, Execute Path, Value, SHA256, Rights, Note, Reference, Signature, IsBuiltinBinary, IsLolbin, Flag, Status
  - Optional: LnkTargetPath, LnkTargetHash (empty if not applicable)

---

### PowerShell Objects

**Usage**:
```powershell
$results = Hunt-Persistence -Auto -PassThru -Quiet
$results | Where-Object Technique -eq "Registry Run Key"
$results | Where-Object { $_.Flag -like "*SUS_STRING*" }
$results | Export-Clixml "analysis.xml"
$results | ConvertTo-Json | Out-File "results.json"
$results | Group-Object Technique | Sort-Object Count -Descending
```

**Benefits**:
- **Pipeline-compatible** - Use with Where-Object, Select-Object, Group-Object, Sort-Object
- **Programmatic filtering/sorting/grouping** - Full PowerShell object manipulation
- **Export to multiple formats** - XML (Export-Clixml), JSON (ConvertTo-Json), CSV (Export-Csv)
- **Integration with other tools** - Send to SIEM, ticketing systems, databases

**Object Type**: PSCustomObject with all properties listed in Output Data section

---

### Quiet Mode

**Usage**:
```powershell
Hunt-Persistence -Quiet -OutputCSV "output.csv"
Hunt-Persistence -Quiet -PassThru
```

**Requirements**: Must use with `-OutputCSV` OR `-PassThru`

**Suppresses**: All console output, progress indicators, Write-Host messages

**Use Cases**:
- Automated scanning in scheduled tasks
- Silent monitoring scripts
- Log-only operation
- Background processes

**Validation**: Function returns error if `-Quiet` used without `-OutputCSV` or `-PassThru`

---

## 🔨 Advanced Usage

### Custom IOC Search
```powershell
Hunt-Persistence -Search @("malware.exe", "badactor.dll", "evil.vbs")

# Organization-specific threats
Hunt-Persistence -Search @("internal-tool.exe", "custom-backdoor", "apt-group-tool") -Aggressive

# Campaign-specific artifacts
Hunt-Persistence -Search @("cobalt", "beacon", "mimikatz", "xmrig") -More
```

**Behavior**:
- Adds custom strings to `$script:SuspiciousStringIOCs` array
- Searches across Value, Execute Path, and Path fields
- Case-insensitive matching using `-like` comparison
- **Bypasses technique-specific filtering** - immediate flagging on match (highest priority)
- Duplicate prevention (doesn't add strings already in array)
- Verbose logging shows search terms and current IOC array

**Flag Output**: `SUS_STRING: 'matched-ioc'`

**Priority**: Custom search IOCs have highest detection priority - they trigger flags regardless of mode or technique-specific logic

---

### Exclusion Filtering
```powershell
$exclude = @{
    "Microsoft Corporation" = "Signature"
    "C:\Program Files\MyApp"  = "Path"
    "Visual Studio"           = "Note"
    "vsjitdebugger.exe"       = "Value"
}
Hunt-Persistence -Exclude $exclude

# Wildcards supported in match strings
$exclude = @{
    "*Microsoft*" = "Signature"
    "*Program Files\TrustedApp*" = "Path"
}
Hunt-Persistence -Aggressive -Exclude $exclude -OutputCSV "filtered.csv"
```

**Behavior**:
- Filters results AFTER detection (post-processing)
- Hashtable format: Key = string to match, Value = field name to match against
- Supports wildcards in match strings (using `-like` comparison)
- Multiple criteria supported (all are applied)
- Field names match PowerShell object properties

**Available Fields**:
- Signature, Path, Value, Note, Technique, Classification, Execute Path (as 'Execute Path'), Hostname, Rights, Flag, Status

---

## ⚠️ Troubleshooting

| Issue | Solution |
|-------|----------|
| "Insufficient privileges" warnings | Run as Administrator for full detection (LSA packages, LoadHives, Service Control Manager, etc.) |
| Registry hive mount failures | Ensure no other process has NTUSER.DAT open; check disk space; verify Administrator privileges |
| Scheduled task enumeration errors | Function automatically falls back to schtasks.exe; check Task Scheduler service status |
| False positives in Aggressive mode | Use `-Exclude` to filter known-good; switch to Auto mode; create baseline for comparison |
| Missing results in Auto mode | Try Aggressive mode for broader detection; verify technique name; check if `-Search` IOCs are correct |
| CSV export Access Denied | Check write permissions; close file if open in Excel; verify path is valid |
| Objects not returned with `-PassThru` | Ensure `-PassThru` specified; check `-Quiet` used with `-PassThru` or `-OutputCSV`; verify no errors |
| "Cannot specify multiple modes" error | Use only one mode switch: `-Auto` OR `-Aggressive` OR `-All` |
| Empty CSV or no output | Verify detection mode appropriate; check `-Exclude` not filtering too aggressively; try `-All` mode |
| High memory usage | Use `-Technique` to focus scans; avoid `-LoadHives` on systems with many user profiles |

---

## 📚 References & Credits

### Original Research
**PersistenceSniper** by Federico @last0x00 Lagrasta - https://github.com/last-byte/PersistenceSniper

### Detection Sources
- **MITRE ATT&CK Framework** - https://attack.mitre.org
- **Hexacorn Blog** (Beyond Good Ol' Run Key series) - https://www.hexacorn.com/blog
- **Persistence Info Database** - https://persistence-info.github.io
- **LOLBAs Project** - https://lolbas-project.github.io

### Technique-Specific Research
- Windows Terminal Persistence - https://twitter.com/nas_bench/status/1550836225652686848
- No Code Malware (Power Automate) - https://github.com/mbrg/defcon30/tree/main/No_Code_Malware
- Suborner Attack - https://r4wsec.com/notes/the_suborner_attack/
- DSRM Backdoor - https://adsecurity.org/?p=1785
- Boot Execute EDR Bypass - https://github.com/rad9800/BootExecuteEDR
- Context Menu Hijacking - https://ristbs.github.io/2023/02/15/hijack-explorer-context-menu-for-persistence-and-fun.html
- Office AI.exe Hijacking - https://twitter.com/laughing_mantis/status/1645268114966470662
- Abusing Windows Telemetry - https://www.trustedsec.com/blog/abusing-windows-telemetry-for-persistence/
- Service Control Manager Persistence - https://pentestlab.blog/2023/03/20/persistence-service-control-manager/
- AMSI Provider Persistence - https://b4rtik.github.io/posts/antimalware-scan-interface-provider-for-persistence/

### Hunt-Persistence Enhancements
Extended detection logic with 60+ techniques | Advanced filtering algorithms (Auto/Aggressive/Insane/All modes) | Enhanced output capabilities (CSV, objects, console) | Improved error handling and performance | LNK analysis with target resolution and hash calculation | Command-line parsing with 20+ patterns | Encoding detection (Base64, hex, PowerShell encoded commands) | Network indicator extraction (IPs, domains, URLs) | Registry hive mounting for offline profile analysis | Custom IOC search with `-Search` (bypasses all filtering) | Exclusion filtering with `-Exclude`

### License
Hunt-Persistence maintains the original Commons Clause license from PersistenceSniper.

### Credits
**Original Work**: PersistenceSniper by Federico @last0x00 Lagrasta  
**Extended Capabilities**: Hunt-Persistence enhancements for enterprise DFIR workflows  
**Maintainer**: John (ThreatHunter module)