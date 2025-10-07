# Hunt-Persistence 

### `Hunt-Persistence` is an advanced PowerShell DFIR (Digital Forensics and Incident Response) cmdlet designed for automated detection of 60 different Windows persistence techniques and over 85 detection rules. 
---
This cmdlet is a fork of the PersistenceSniper `Find-AllPersistence` cmdlet, with substantial improvements in automatic detection logic, filtering capabilities, output flexibility, and more.

**Key Improvements of Fork:**
- **Network and encoding detection** automatically detect Base64, IPs, Domains, etc.
- **Three distinct operational modes** (Auto, Aggressive, All) for fine-tuned detection
- **Advanced automatic filtering** with multi-layered suspicious indicator detection
- **Enhanced file handling** including LNK target resolution and command-line parsing
- **Flexible output** with CSV export or PowerShell object return
- **Improved signature validation** with detailed certificate information
- **Custom search capability** for incident specific IOCs
- **Exclusion filtering** for baseline comparison or trusted files
- **Registry hive mounting** for comprehensive user profile analysis

---

## Detection Modes

### Auto Mode 
- Focuses on unsigned binaries or non-Microsoft signed executables in critical locations
- Detects obvious misconfigurations (e.g., Winlogon Shell not set to `explorer.exe`)
- Flags any suspicious string IOCs (malware names, obfuscation indicators)
- Ignores legitimate Microsoft-signed binaries in standard configurations
- Prioritizes actionable findings over comprehensive enumeration


### Aggressive Mode 

- Flags unsigned binaries regardless of location
- Detects suspicious file extensions in registry values (`.vbs`, `.js`, `.bat`, etc.)
- Identifies executables in user directories (`%TEMP%`, `%APPDATA%`)
- Detects suspicious command-line arguments (`-ExecutionPolicy Bypass`, `-WindowStyle Hidden`)
- Catches LOLBins (Living Off the Land Binaries) in persistence locations

## Insane Mode
- Includes ANY executable in user directories
- Detects PowerShell/CMD execution patterns
- Flags suspicious paths like `\Temp\`, `\AppData\`
- Maximum detection sensitivity (high false positive rate)


### All Mode 

- Return ALL autoruns
- No automatic filtering applied
- All persistence entries returned with populated Flag field
- Enables manual analysis of all persistence points

---

## Core Detection Capabilities


#### 1. **Suspicious String IOCs**
Automatically detects known malware indicators and suspicious patterns:

```powershell
$script:SuspiciousStringIOCs = @(
    "client32.exe", "client32.ini", "xmrig", "onestart", "update.js"
)
```

**Detection Logic:**
- Searches across Value, Execute Path, and Path fields
- Case-insensitive matching
- Custom IOCs can be added via `-Search` parameter


#### 2. **Aggressive String IOCs** (Aggressive Mode Only)
Detects additional indicators and string patterns:

```powershell
$script:AggressiveStringIOCs = @(
    "-ExecutionPolicy Bypass", "-ep bypass", "-ex bypass",
    "-WindowStyle Hidden", "-w hidden", "-NoProfile", "-nop",
    "-NonInteractive", "-noni", "-EncodedCommand", "-enc"
)
```

#### 3. **Insane Mode IOCs** (Aggressive + Insane)
Highly sensitive detection for potential attack indicators:

```powershell
$script:InsaneStringIOCs = @("-e ", '\Temp\', '\AppData\', '\Users\')
```


#### 4. **Base64 & Encoded Content Detection**
**Detects:**
- PowerShell encoded commands (`-EncodedCommand`, `-enc`, `-e`)
- Hex-encoded strings (40+ character hex patterns)
- Base64 strings (20+ characters with proper padding validation)
- Excludes false positives (Windows paths, legitimate file names)

**Output Examples:**
- `PS_ENC_CMD -> 'PowerShell.exe -enc dGVzdCBjb21tYW5k'`
- `HEX_STRING -> '...hextrail'`
- `B64_STRING -> '...b64trail'`

**Special Handling:**
- Validates Base64 padding before flagging
- Excludes strings within file paths
- Filters out strings matching Windows executable patterns

#### 5. **Network Indicator Detection**
The `Test-NetworkIndicators` function identifies embedded network destinations:

**Detects (Priority Order):**
1. IPv4 addresses (full validation)
2. IPv6 addresses
3. Domain names (with validation against false positives)
4. URLs with protocols (`http://`, `https://`, `ftp://`)

**False Positive Filtering:**
- Excludes file paths and executable names
- Skips Windows app ID patterns (e.g., `Microsoft.WindowsStore`)
- Validates domain structure (minimum 2 parts, valid TLD)
- Filters filesystem paths containing slashes

**Special Cases:**
- Detects domains from snippet text without quotes
- Handles comma/semicolon-separated lists
- Properly extracts from command-line arguments

#### 6. **Suspicious File Extensions** (Aggressive Mode)
```powershell
$script:suspiciousFileExt = @(
    '.vbs', '.js', '.bat', '.cmd', '.ps1', '.wsf', '.hta', 
    '.jar', '.py', '.pl', '.conf'
)
```

#### 7. **Suspicious Paths** (Aggressive Mode)
```powershell
$script:suspiciousPaths = @('%TEMP%', '%APPDATA%', '%USERPROFILE%')
```

#### 8. **Execution Binaries in Suspicious Locations**
Detects scripting engines and interpreters in user-writable directories:

```powershell
$script:executionBinaries = @(
    'PowerShell.exe', 'CMD.exe', 'Node.exe', 'wscript.exe'
)
```

**Triggers:** When these binaries are found in `C:\Users\`, `C:\AppData\`, or `C:\Temp\`.

#### 9. **LNK File Analysis**
Enhanced shortcut file inspection:

**Capabilities:**
- Resolves `.lnk` target paths via COM automation
- Calculates SHA256 hash of target executable
- Validates target existence
- Expands environment variables in target paths
- Populates additional `LnkTargetPath` and `LnkTargetHash` fields

**Detection:**
- Applies all IOC checks to both LNK file and target
- Flags suspicious LNK targets with `LNK_SUS_STRING` or `LNK_SUS_PATH`

---

## Command-Line Parsing

### Enhanced Executable Extraction

The `Get-FileFromCommandLine` function implements sophisticated parsing with 20+ detection patterns:

**Handled Scenarios:**

1. **CompatTelRunner with -m: parameter**
   - Extracts the runner, not the DLL
   - Example: `compattelrunner.exe -m:malicious.dll` → Returns `compattelrunner.exe`

2. **CMD.exe executing files**
   - Patterns: `/c`, `/d` with quoted and unquoted paths
   - Extracts target script/executable
   - Example: `cmd.exe /c malware.bat` → Returns `malware.bat`

3. **PowerShell.exe executing files**
   - `-File` parameter parsing
   - Embedded script paths in quotes
   - `& ` and `. ` invocation operators
   - Example: `powershell.exe -File C:\malware.ps1` → Returns `C:\malware.ps1`

4. **Scripting Engine Detection**
   - Node.exe, Python.exe, wscript.exe, cscript.exe, mshta.exe
   - Extracts target script files
   - Example: `node.exe malware.js` → Returns `malware.js`

5. **DLL Execution**
   - rundll32.exe with function calls
   - regsvr32.exe registration
   - Extracts DLL path and resolves relative paths

6. **MSI Execution**
   - msiexec.exe with `/i` parameter
   - Extracts installer package path

7. **Scheduled Task Parsing**
   - schtasks.exe `/TR` parameter
   - Extracts task action executable

8. **Service Control Utilities**
   - net.exe, sc.exe service operations
   - Returns utility path from System32

9. **Quoted Path Extraction**
   - Handles quotes, parentheses, brackets
   - Removes trailing punctuation
   - Filters out PowerShell script content

10. **Environment Variable Expansion**
    - All paths processed through `[System.Environment]::ExpandEnvironmentVariables()`
    - Resolves `%ProgramFiles%`, `%SystemRoot%`, etc.

**Fallback Mechanism:**
- If sophisticated parsing fails, returns trimmed input
- Ensures some analysis occurs even for unknown patterns

---

## Advanced Signature Analysis

### Certificate Information Extraction

The `Get-CombinedSignatureInfo` function provides detailed signing information:

**Output Formats:**

1. **Valid Signatures:**
   ```
   [VALID] Subject: Microsoft Corporation, Issuer: Microsoft Code Signing PCA, 
   Thumbprint: ABC123..., Expires: 12-31-2025
   ```

2. **Valid but Expired:**
   ```
   [VALID_EXPIRED] Subject: Example Corp, Issuer: DigiCert, 
   Thumbprint: DEF456..., Expires: 01-15-2023
   ```

3. **Self-Signed Certificates:**
   ```
   [VALID_SELF_SIGNED] Subject: Test Certificate, Issuer: Test Certificate, 
   Thumbprint: GHI789...
   ```

4. **Not Trusted:**
   ```
   [NOT_TRUSTED] Subject: Suspicious Corp, Thumbprint: JKL012..., 
   Reason: Certificate not trusted by system
   ```

5. **Not Signed:**
   ```
   [NOT_SIGNED]
   ```

6. **Hash Mismatch:**
   ```
   [INVALID] Hash Mismatch - File Modified After Signing
   ```

7. **Access Errors:**
   ```
   [ACCESS_DENIED]
   [FILE_NOT_FOUND]
   [FILE_IN_USE]
   ```

**Enhanced Features:**
- OS Binary detection via `IsBuiltinBinary` field
- LOLBin identification via `IsLolbin` field
- Graceful error handling for locked/inaccessible files
- SHA256 hash calculation with error states

---

## Persistence Technique Detections

### Registry Run Keys

**Techniques Detected:**
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`
- `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`
- `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunServices` (Legacy)
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunServicesOnce` (Legacy)
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run`
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx`
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunEx`
- WOW64 variants for 32-bit applications
- Terminal Services Install paths
- `Winlogon\System` process registry value

**Auto Mode Detection:**
- Flags any unsigned executable
- Flags any non-Microsoft signed executable
- Flags any suspicious string IOC match
- **Skips** Microsoft-signed builtin binaries in standard locations

**Aggressive Mode Detection:**
- Flags all unsigned executables
- Flags suspicious file extensions
- Flags suspicious paths
- Flags any LOLBin reference

**MITRE ATT&CK:** T1547.001 - Boot or Logon Autostart Execution: Registry Run Keys

**Access Gained:** System (HKLM), User (HKCU)

---

### Image File Execution Options (IFEO)

**Registry Location:**
`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\*\Debugger`

**Detection Logic:**
- **Always flags ALL entries** regardless of mode
- Used to hijack process execution by specifying a debugger
- Common technique: Set notepad.exe debugger to cmd.exe for UAC bypass

**Filtering:**
- Checks Value field against safe executable list
- Flags unsigned debuggers
- Flags any suspicious IOC match

**Special Considerations:**
- `vsjitdebugger.exe` may be legitimate if Visual Studio is installed
- Access gained depends on context of hijacked process

**MITRE ATT&CK:** T1546.012 - Event Triggered Execution: Image File Execution Options Injection

**Access Gained:** System/User (context-dependent)

---

### Natural Language Development Platform DLL Override

**Registry Location:**
`HKLM\SYSTEM\CurrentControlSet\Control\ContentIndex\Language\*\*DLLPathOverride`

**Detection Logic:**

**Auto Mode:**
- Flags DLLs without valid Microsoft signature
- Checks if DLL is a builtin binary

**Aggressive Mode:**
- Flags any non-Microsoft signed DLL
- Flags unsigned DLLs
- Flags suspicious paths

**Mechanism:**
- DLLs loaded via `LoadLibrary` by `SearchIndexer.exe`
- Runs with SYSTEM privileges
- Often overlooked persistence location

**Hexacorn Reference:** Technique N.98

**Access Gained:** System

---

### AeDebug Custom Debugger

**Registry Locations:**
- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AeDebug\Debugger`
- `HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\AeDebug\Debugger`

**Detection Logic:**

**Auto Mode:**
- Flags unsigned debuggers
- Flags non-Microsoft signed executables
- **Special handling:** Checks for suspicious paths in Auto mode
- Validates against safe executable list

**Aggressive Mode:**
- Flags unsigned debuggers
- Flags non-standard paths
- Checks for suspicious file extensions

**Mechanism:**
- Debugger runs when a process crashes
- If `Auto` property = 1, runs without user interaction
- Context-dependent privilege escalation

**Note:** `vsjitdebugger.exe` is legitimate for Visual Studio installations.

**Hexacorn Reference:** Technique N.4

**MITRE ATT&CK:** Related to T1546.012

**Access Gained:** System/User (context-dependent)

---

### Windows Error Reporting (WER) Debugger

**Registry Locations:**
- `HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\Hangs\Debugger`
- `HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\Hangs\ReflectDebugger`

**Detection Logic:**

**Auto Mode:**
- Flags non-Microsoft signed executables
- Validates debugger signature

**Aggressive Mode:**
- Flags any entry present
- Less restrictive filtering

**Mechanism:**
- `Debugger` property: Spawned by `WerFault.exe` when process crashes
- `ReflectDebugger` property: Spawned when `WerFault.exe -pr` is called
- Runs with crashed process privileges

**Hexacorn References:** Technique N.85, N.116

**Access Gained:** System (typically)

---

### Command Processor AutoRun

**Registry Location:**
`HKCU\Software\Microsoft\Command Processor\AutoRun`

**Detection Logic:**

**Auto Mode:**
- Flags non-Microsoft signed executables
- Checks for valid signature

**Aggressive Mode:**
- Flags any entry
- Lower detection threshold

**Mechanism:**
- Runs when `cmd.exe` is spawned **without** `/D` argument
- User-level persistence
- Often overlooked by defenders

**Reference:** Uncatalogued Technique N.1

**Access Gained:** User

---

### Explorer Load Property

**Registry Location:**
`HKCU\Software\Microsoft\Windows NT\CurrentVersion\Windows\Load`

**Detection Logic:**

**Auto Mode:**
- Flags unsigned executables
- Flags non-Microsoft signed binaries

**Aggressive Mode:**
- Flags any present entry

**Mechanism:**
- Executable loaded by `explorer.exe` at user login
- User-level persistence
- Rarely used legitimately

**Reference:** Uncatalogued Technique N.2

**Access Gained:** System (HKLM) or User (HKCU)

---

### Winlogon Userinit Property

**Registry Location:**
`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Userinit`

**Detection Logic:**
- **Flags ONLY if value differs from default:** `C:\Windows\system32\userinit.exe,`
- Any additional executables appended to this value are flagged
- **All modes:** Trigger on non-standard value

**Mechanism:**
- Runs at login for all users
- Default value should only contain `userinit.exe` with trailing comma
- Appended executables run with SYSTEM privileges

**MITRE ATT&CK:** T1547.004 - Winlogon Helper DLL

**Access Gained:** System

---

### Winlogon Shell Property

**Registry Location:**
`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell`

**Detection Logic:**
- **Flags ONLY if value differs from default:** `explorer.exe`
- Any additional executables or replacements are flagged
- **All modes:** Trigger on non-standard value

**Mechanism:**
- Defines default shell for user sessions
- Standard value is `explorer.exe` only
- Modified value runs as default user shell

**MITRE ATT&CK:** T1547.004 - Winlogon Helper DLL

**Access Gained:** User

---

### Windows Terminal startOnUserLogin

**File Location:**
`C:\Users\*\AppData\Local\Packages\Microsoft.WindowsTerminal_*\LocalState\settings.json`

**Detection Logic:**
- **Flags ALL instances** where `startOnUserLogin` = true
- Parses JSON to find default profile GUID
- Extracts `commandline` or `name` from matching profile
- **All modes:** Always flags when setting is enabled

**Mechanism:**
- Windows Terminal profile configuration
- Executes specified command on user login
- Often overlooked persistence vector

**Reference:** https://twitter.com/nas_bench/status/1550836225652686848

**Access Gained:** User

---

### AppCertDlls

**Registry Location:**
`HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls\*`

**Detection Logic:**

**Auto Mode:**
- Flags unsigned DLLs
- Flags non-Microsoft signed DLLs

**Aggressive Mode:**
- Flags any non-standard entry

**Mechanism:**
- DLLs loaded by every process that loads Win32 API
- Runs at process creation
- SYSTEM-level code injection

**MITRE ATT&CK:** T1546.009 - AppCert DLLs

**Access Gained:** System

---

### App Paths Hijacking

**Registry Location:**
`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\*\(Default)`

**Detection Logic:**

**Auto Mode:**
- **Only flags if executable name doesn't match registry key name**
- Uses `Test-AppPathsNameMatch` function for validation
- Example: Key = `iexplore.exe`, Value = `chrome.exe` → **FLAGGED**
- Example: Key = `iexplore.exe`, Value = `iexplore.exe` → **NOT FLAGGED**
- **Special handling:** Known legitimate redirections are whitelisted (e.g., `mplayer2` → `wmplayer`)
- Microsoft-signed mismatches are more lenient

**Aggressive Mode:**
- Flags name mismatches
- **With `-Insane`:** Also flags unsigned or non-Microsoft signed executables
- Flags entries with command-line arguments (indicates potential abuse)
- Uses `HAS_ARGUMENTS` flag when Value ≠ Path

**Aggressive + Insane Mode:**
- Additionally flags unsigned executables
- Flags non-Microsoft signed binaries
- Maximum sensitivity for this technique

**Mechanism:**
- Redirects application launches via App Paths registry
- Can hijack common program names (e.g., `python.exe`, `notepad.exe`)
- Context-dependent privilege escalation

**Hexacorn Reference:** Technique N.3

**Access Gained:** System/User (context-dependent)

**False Positive Note:** This technique generates many false positives due to legitimate software redirections, hence the specialized name-matching logic.

---

### ServiceDll Hijacking

**Registry Location:**
`HKLM\SYSTEM\CurrentControlSet\Services\*\Parameters\ServiceDll`

**Detection Logic:**

**Auto Mode:**
- **Only flags if DLL is unsigned AND not a builtin binary**
- Dual validation prevents false positives
- Checks both signature and OS binary status

**Aggressive Mode:**
- Flags any unsigned DLL
- Lower threshold for detection

**Mechanism:**
- Services hosted by `svchost.exe` load DLLs from `ServiceDll` property
- ImagePath must contain `\svchost.exe` to trigger check
- Also checks main key if `Parameters` subkey doesn't exist
- DLL runs with service privileges (usually SYSTEM)

**MITRE ATT&CK:** T1543.003 - Windows Service

**Access Gained:** System

---

### Group Policy Extension DLLs

**Registry Location:**
`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\GPExtensions\*\DllName`

**Detection Logic:**

**Auto Mode:**
- Generally safe - not flagged without suspicious IOCs

**Aggressive Mode:**
- Flags unsigned DLLs
- Flags non-Microsoft signed DLLs

**Mechanism:**
- DLLs loaded by Group Policy service (`gpsvc`)
- Runs during policy processing
- SYSTEM-level execution

**Reference:** Uncatalogued Technique N.4

**Access Gained:** System

---

### Winlogon MPNotify Executable

**Registry Location:**
`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\mpnotify`

**Detection Logic:**

**Auto Mode:**
- Flags unsigned executables

**Aggressive Mode:**
- Flags any entry present

**Mechanism:**
- Executable runs during user logon
- 30-second timeout, then process and children are terminated
- Runs with SYSTEM privileges

**Reference:** Uncatalogued Technique N.5

**Access Gained:** System

---

### CHM Helper DLL

**Registry Location:**
`HKLM\Software\Microsoft\HtmlHelp Author\Location`

**Detection Logic:**

**Auto Mode:**
- Flags unsigned DLLs

**Aggressive Mode:**
- Flags non-Microsoft signed DLLs
- Flags unsigned DLLs
- Flags non-builtin binaries

**Mechanism:**
- DLL loaded when CHM (Compiled HTML Help) files are parsed
- Can be triggered by opening help documentation
- User-level code execution

**Hexacorn Reference:** Technique N.76

**Access Gained:** User

---

### hhctrl.ocx Hijacking

**Registry Location:**
`HKCR\CLSID\{52A2AAAE-085D-4187-97EA-8C30DB990436}\InprocServer32\(Default)`

**Fallback Location:**
`C:\Windows\System32\hhctrl.ocx`

**Detection Logic:**

**Auto Mode:**
- Flags unsigned DLL in registry location

**Aggressive Mode:**
- Flags non-Microsoft signed DLLs
- Flags unsigned DLLs
- Flags non-builtin binaries

**Fallback Detection:**
- If registry key is missing, checks if `C:\Windows\System32\hhctrl.ocx` is an OS binary
- Flags if not an OS binary

**Mechanism:**
- DLL loaded when CHM files are parsed or `hh.exe` starts
- If registry loading fails, falls back to System32 location
- User-level execution

**Hexacorn Reference:** Technique N.77

**Access Gained:** User

---

### Startup Folder

**File Locations:**
`C:\Users\*\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\*`

**Detection Logic:**

**Auto Mode:**
- Flags unsigned executables
- Validates each file against safe executable list

**Aggressive Mode:**
- Flags any present file
- Less restrictive filtering

**Mechanism:**
- Files in Startup folder execute at user login
- Standard Windows persistence location
- User-level execution

**MITRE ATT&CK:** T1547.001 - Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder

**Access Gained:** User

---

### User Init Mpr Logon Script

**Registry Location:**
`HKCU\Environment\UserInitMprLogonScript`

**Detection Logic:**

**Auto Mode:**
- Flags unsigned scripts/executables

**Aggressive Mode:**
- Flags any entry

**Mechanism:**
- Executes when user logs on
- Runs in user context
- Rarely used legitimately

**MITRE ATT&CK:** T1037.001 - Boot or Logon Initialization Scripts: Logon Script (Windows)

**Access Gained:** System (HKLM) or User (HKCU)

---

### AutodialDLL Winsock Injection

**Registry Location:**
`HKLM\SYSTEM\CurrentControlSet\Services\WinSock2\Parameters\AutodialDLL`

**Detection Logic:**

**Auto Mode:**
- Flags unsigned DLLs

**Aggressive Mode:**
- Flags any entry

**Mechanism:**
- DLL loaded by Winsock library on internet connections
- Affects all network-connected processes
- SYSTEM-level code injection

**Hexacorn Reference:** Technique N.24

**Access Gained:** System

---

### LSA Extensions DLL

**Registry Location:**
`HKLM\SYSTEM\CurrentControlSet\Control\LsaExtensionConfig\LsaSrv\Extensions`

**Detection Logic:**

**Auto Mode:**
- Flags non-Microsoft signed DLLs

**Aggressive Mode:**
- Flags any entry

**Mechanism:**
- DLLs loaded by LSASS at machine boot
- Space-separated list
- SYSTEM-level execution in security-critical process

**Reference:** Uncatalogued Technique N.6

**Access Gained:** System

---

### ServerLevelPluginDll DNS Server DLL Hijacking

**Registry Location:**
`HKLM\SYSTEM\CurrentControlSet\Services\DNS\Parameters\ServerLevelPluginDll`

**Detection Logic:**

**Auto Mode:**
- Flags non-Microsoft signed DLLs

**Aggressive Mode:**
- Flags any entry

**Mechanism:**
- DLL loaded by DNS service
- **Only on systems with DNS Server role**
- SYSTEM-level execution

**Reference:** Uncatalogued Technique N.7

**Access Gained:** System

---

### LSA Password Filter DLL

**Registry Location:**
`HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Notification Packages`

**Detection Logic:**

**Auto Mode:**
- Flags non-Microsoft signed DLLs

**Aggressive Mode:**
- Flags any entry

**Mechanism:**
- DLLs loaded by LSASS at boot
- Can intercept password changes
- Credential harvesting vector
- Runs with SYSTEM privileges

**MITRE ATT&CK:** T1556.002 - Modify Authentication Process: Password Filter DLL

**Access Gained:** System

---

### LSA Authentication Packages

**Registry Location:**
`HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Authentication Packages`

**Detection Logic:**

**Auto Mode:**
- Flags non-Microsoft signed DLLs

**Aggressive Mode:**
- Flags any entry

**Mechanism:**
- DLLs loaded by LSASS for custom authentication
- Loaded at machine boot
- SYSTEM-level execution in LSASS

**MITRE ATT&CK:** T1547.002 - LSA Authentication Package

**Access Gained:** System

---

### LSA Security Packages

**Registry Location:**
`HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Security Packages`

**Detection Logic:**

**Auto Mode:**
- Flags non-Microsoft signed DLLs

**Aggressive Mode:**
- Flags any entry

**Mechanism:**
- DLLs loaded by LSASS for security protocols
- Space-separated list (with quote handling)
- Supports rooted and relative paths
- SYSTEM-level execution

**MITRE ATT&CK:** T1547.005 - Security Support Provider

**Access Gained:** System

---

### Winlogon Notification Packages

**Registry Location:**
`HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon\Notify\*`

**Detection Logic:**

**Auto Mode:**
- Flags non-Microsoft signed DLLs

**Aggressive Mode:**
- Flags any entry

**Mechanism:**
- DLLs loaded at system boot for logon notifications
- Legacy mechanism (deprecated but still functional)
- SYSTEM-level execution

**MITRE ATT&CK:** T1547.004 - Winlogon Helper DLL

**Access Gained:** System

---

### Explorer Tools Hijacking

**Registry Location:**
`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\MyComputer\*\(Default)`

**Detection Logic:**

**Auto Mode:**
- Flags non-Microsoft signed executables

**Aggressive Mode:**
- Flags any entry

**Mechanism:**
- Executables run when corresponding Explorer events trigger
- Various subkeys for different Explorer components
- SYSTEM-level execution potential

**Hexacorn Reference:** Technique N.55

**Access Gained:** System

---

### .NET DbgManagedDebugger

**Registry Locations:**
- `HKLM\SOFTWARE\Microsoft\.NETFramework\DbgManagedDebugger`
- `HKLM\SOFTWARE\Wow6432Node\Microsoft\.NETFramework\DbgManagedDebugger`

**Detection Logic:**

**Auto Mode:**
- Flags unsigned debuggers
- Validates against safe executable list

**Aggressive Mode:**
- Flags any entry

**Mechanism:**
- Runs when .NET process crashes
- WOW64 version handles 32-bit processes on 64-bit systems
- Context-dependent privilege escalation

**Hexacorn Reference:** Technique N.4

**Access Gained:** System/User (context-dependent)

---

### ErrorHandler.cmd Hijacking

**File Location:**
`C:\WINDOWS\Setup\Scripts\ErrorHandler.cmd`

**Detection Logic:**
- **Flags if file exists** (should not exist by default)
- **All modes:** Trigger on file presence

**Mechanism:**
- Contents executed when Windows Setup tools fail
- Triggered by tools in `C:\WINDOWS\System32\oobe\` (e.g., `Setup.exe`)
- User-level execution

**Hexacorn Reference:** Technique N.135

**Access Gained:** User

---

### WMI Event Subscription

**WMI Locations:**
- `root\Subscription` namespace
- `CommandLineEventConsumer` class
- `ActiveScriptEventConsumer` class

**Detection Logic:**

**Auto Mode:**
- Flags unsigned executables in `CommandLineTemplate`

**Aggressive Mode:**
- Flags any active consumer event

**Mechanism:**
- Links script/command execution to specific events
- Can trigger on system events, process creation, file modifications, etc.
- SYSTEM-level execution
- Often overlooked by traditional AV

**Additional Components:**
- `__EventFilter`: Defines trigger conditions
- `__FilterToConsumerBinding`: Links filters to consumers
- Function suggests reviewing these separately with Get-WMIObject

**Output Fields:**
- **CommandLineEventConsumer:** `CommandLineTemplate` and `ExecutablePath`
- **ActiveScriptEventConsumer:** `ScriptingEngine`, `ScriptFileName`, `ScriptText`

**MITRE ATT&CK:** T1546.003 - Windows Management Instrumentation Event Subscription

**Access Gained:** System

---

### Windows Services

**Source:** `win32_service` CIM class

**Detection Logic:**

**Auto Mode:**
- Flags services with unsigned executables
- Validates PathName against safe executable list

**Aggressive Mode:**
- Same as Auto (lower threshold already applied)

**Mechanism:**
- Services run automatically at boot or on-demand
- Typically run as SYSTEM or designated service account
- Standard persistence mechanism

**Status Field:**
- Reports service state: `Running`, `Stopped`, `Disabled`
- Includes StartMode: `Auto`, `Manual`, `Disabled`

**MITRE ATT&CK:** T1543.003 - Create or Modify System Process: Windows Service

**Access Gained:** System

**Note:** High false positive potential - often requires baseline comparison.

---

### Power Automate (RPA)

**File Location:**
`%ProgramData%\Microsoft\Power Automate\Logs\*`

**Detection Logic:**

**Aggressive Mode Only:**
- Flags presence of Power Automate logs
- Returns most recent log file

**Mechanism:**
- Robotic Process Automation platform by Microsoft
- Can execute complex automation workflows
- Legitimate software with malicious abuse potential
- Runs as System or User depending on configuration

**Reference:** https://github.com/mbrg/defcon30/tree/main/No_Code_Malware

**Access Gained:** System/User

**Note:** Presence indicates RPA is active - requires manual review to determine legitimacy.

---

### Terminal Services InitialProgram

**Registry Locations:**
- `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services\InitialProgram`
- `HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp\InitialProgram`

**Detection Logic:**

**Auto Mode:**
- Flags non-Microsoft signed executables
- Checks for valid signature

**Aggressive Mode:**
- Flags any non-empty value

**Required Condition:**
- `fInheritInitialProgram` property must equal 1 for technique to work
- Both properties checked before flagging

**Mechanism:**
- Runs when Remote Desktop Connection is made
- Executes in context of connecting user
- Can be set system-wide or per-user

**Reference:** Uncatalogued Technique N.8

**Access Gained:** System/User (hive-dependent)

---

### Accessibility Tools Backdoor

**File Locations:**
- `C:\Windows\System32\sethc.exe` (Sticky Keys)
- `C:\Windows\System32\osk.exe` (On-Screen Keyboard)
- `C:\Windows\System32\Narrator.exe`
- `C:\Windows\System32\Magnify.exe`
- `C:\Windows\System32\DisplaySwitch.exe`
- `C:\Windows\System32\Utilman.exe` (Utility Manager)
- `C:\Windows\System32\AtBroker.exe` (Assistive Technology Manager)

**Detection Logic:**

**Sophisticated Hash Comparison:**
1. Calculates reference hashes for known attack vectors:
   - `cmd.exe`
   - `powershell.exe`
   - `explorer.exe`
   - `notepad.exe`
   - `rundll32.exe`
   - `mshta.exe`
   - `net.exe`
   - `regsvr32.exe`

2. **Flags if:**
   - Accessibility tool hash matches any reference hash (replaced)
   - Accessibility tool is not OS-signed
   - Accessibility tool has invalid signature

3. **Does NOT flag if:**
   - Tool is validly Microsoft-signed
   - Tool signature is expired but otherwise valid Microsoft cert

**Mechanism:**
- Accessibility tools can be launched from Windows lock screen (Pre-authentication)
- Run with SYSTEM privileges
- Common technique: Replace `sethc.exe` with `cmd.exe` for lock screen command prompt

**Classic Attack:**
```cmd
takeown /f C:\Windows\System32\sethc.exe
icacls C:\Windows\System32\sethc.exe /grant administrators:F
copy /y C:\Windows\System32\cmd.exe C:\Windows\System32\sethc.exe
```

**MITRE ATT&CK:** T1546.008 - Accessibility Features

**Access Gained:** System (from lock screen)

---

### AMSI Providers

**Registry Location:**
`HKLM\SOFTWARE\Microsoft\AMSI\Providers\*`

**Cross-Reference Location:**
`HKLM\SOFTWARE\Classes\CLSID\{GUID}\InprocServer32\(Default)`

**Detection Logic:**

**Legitimate AMSI Provider (Whitelisted):**
- GUID: `{2781761E-28E0-4109-99FE-B9D127C57AFE}` (Microsoft Windows AMSI Provider)

**Auto Mode:**
- Flags any GUID that is NOT the legitimate Microsoft provider
- Validates DLL signature from CLSID registry path

**Aggressive Mode:**
- Same as Auto

**Mechanism:**
- AMSI providers loaded by processes that load .NET CLR
- DLL runs in-process with elevated privileges
- Can be used for evasion or credential harvesting
- Affects PowerShell, JScript, VBScript, .NET assemblies

**Path Construction:**
- If DLL path lacks extension, appends `.dll`
- If DLL path is relative, prepends `C:\Windows\System32\`

**Reference:** Uncatalogued Technique N.9

**MITRE ATT&CK:** Related to T1562.001 - Impair Defenses: Disable or Modify Tools

**Access Gained:** System/User (context-dependent)

---

### PowerShell Profiles

**File Locations Checked:**

**System-wide Profiles:**
- `C:\Windows\System32\WindowsPowerShell\v1.0\Profile.ps1`
- `C:\Windows\System32\WindowsPowerShell\v1.0\Microsoft.PowerShell_profile.ps1`

**PowerShell Core (if installed):**
- `C:\Program Files\PowerShell\7\Profile.ps1`
- `C:\Program Files\PowerShell\7\Microsoft.PowerShell_profile.ps1`

**Per-User Profiles:**
- `C:\Users\*\Documents\WindowsPowerShell\Profile.ps1`
- `C:\Users\*\Documents\WindowsPowerShell\Microsoft.PowerShell_profile.ps1`
- `C:\Users\*\Documents\PowerShell\Profile.ps1` (Core)
- `C:\Users\*\Documents\PowerShell\Microsoft.PowerShell_profile.ps1` (Core)

**Detection Logic:**
- **Flags ALL profile files found** regardless of mode
- Distinguishes between system-level (System) and user-level (User) access

**Mechanism:**
- Loaded automatically whenever PowerShell starts
- Can contain arbitrary PowerShell code
- System profiles affect all users
- User profiles affect specific user

**MITRE ATT&CK:** T1546.013 - PowerShell Profile

**Access Gained:** System (system profiles) or User (user profiles)

---

### Silent Process Exit Monitor

**Registry Location:**
`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\*\MonitorProcess`

**Detection Logic:**

**Auto Mode:**
- Flags non-Microsoft signed executables

**Aggressive Mode:**
- Flags any entry

**Mechanism:**
- Executable runs when monitored process (subkey name) is terminated by another process
- Can trigger on process crash or manual termination
- Useful for monitoring critical processes

**Path Resolution:**
- If executable specified without path, uses `Get-Command` to resolve
- Expands environment variables

**MITRE ATT&CK:** T1546.012 - Image File Execution Options

**Access Gained:** System/User (context-dependent)

---

### Telemetry Controller Command

**Registry Location:**
`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\TelemetryController\Command`

**Detection Logic:**

**Auto Mode:**
- Flags non-Microsoft signed executables

**Aggressive Mode:**
- Flags any entry

**Mechanism:**
- Executable run by Windows Compatibility Telemetry (`CompatTelRunner.exe`)
- Runs during telemetry collection cycles
- SYSTEM-level execution

**Reference:** Uncatalogued Technique N.10

**Reference URL:** https://www.trustedsec.com/blog/abusing-windows-telemetry-for-persistence/

**Access Gained:** System

---

### RDP WDS Startup Programs

**Registry Location:**
`HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\Wds\rdpwd\StartupPrograms`

**Detection Logic:**

**Auto Mode:**
- Flags non-Microsoft signed executables

**Aggressive Mode:**
- Flags any entry

**Legitimate Entry (Whitelisted):**
- `rdpclip` (standard RDP clipboard integration)

**Mechanism:**
- Comma-separated list of executables
- Runs when user logs on via Remote Desktop
- Each executable resolved via `Get-Command` if path not specified
- SYSTEM-level execution

**Reference:** Uncatalogued Technique N.11

**Access Gained:** System

---

### Scheduled Tasks

**Source:** `Get-ScheduledTask` cmdlet with fallback to `schtasks.exe`

**Detection Logic:**

**Auto Mode:**
- Flags tasks with unsigned executables
- Validates each action's Execute property

**Aggressive Mode:**
- Same as Auto (already comprehensive)

**Fallback Mechanism:**
- If `Get-ScheduledTask` fails, parses CSV output from `schtasks.exe /query /fo csv /v`
- Ensures detection even in restricted environments

**Enhanced Output Fields:**
- **Status:** Combines task state and last result code
- **Author:** Task creator (if not Microsoft Corporation)
- **Access Gained:** Based on principal (SYSTEM vs User)

**Task States:**
- `Running`, `Ready`, `Disabled`, `Queued`, `Unknown`
- Disabled tasks marked in Path field: `[DISABLED]`

**Mechanism:**
- Scheduled tasks execute on triggers (time, event, logon, etc.)
- Can run with SYSTEM or user privileges based on configuration
- Standard Windows automation mechanism

**MITRE ATT&CK:** T1053.005 - Scheduled Task/Job: Scheduled Task

**Access Gained:** System or User (depends on task principal)

**Note:** Very high false positive rate - baseline comparison strongly recommended.

---

### BITS Job NotifyCmdLine

**Source:** `Get-BitsTransfer -AllUsers` filtered for Error state

**Detection Logic:**

**All Modes:**
- **Flags ALL BITS jobs** where:
  - `JobState` = "Error"
  - `NotifyCmdLine` is not empty

**Mechanism:**
- Background Intelligent Transfer Service (BITS) for file transfers
- `NotifyCmdLine` property executes command on job failure
- Attacker creates long-standing job that intentionally errors
- Command executes repeatedly on each error

**Access Determination:**
- SYSTEM: `OwnerAccount` = 'NT AUTHORITY\SYSTEM'
- User: Any other owner

**MITRE ATT&CK:** T1197 - BITS Jobs

**Access Gained:** System or User (owner-dependent)

---

### Screensaver Program

**Registry Location:**
`HKCU\Control Panel\Desktop\SCRNSAVE.EXE`

**Detection Logic:**

**Legitimate Screensavers (Whitelisted):**
- `C:\Windows\system32\Mystify.scr`
- `C:\Windows\system32\Ribbons.scr`
- `C:\Windows\system32\Bubbles.scr`
- `C:\Windows\system32\ssText3d.scr`
- `C:\Windows\system32\scrnsave.scr`
- `C:\Windows\system32\PhotoScreensaver.scr`

**Auto Mode:**
- Flags unsigned screensavers
- Flags any non-whitelisted screensaver

**Aggressive Mode:**
- Flags any non-whitelisted entry

**Mechanism:**
- Runs when screensaver activates (inactivity timeout)
- User-level execution
- Can be triggered automatically without user interaction

**MITRE ATT&CK:** T1546.002 - Screensaver

**Access Gained:** User

---

### Office Application Startup

**File Locations Checked:**

**Word:**
- `C:\Users\*\AppData\Roaming\Microsoft\Word\STARTUP\*`

**Excel:**
- `C:\Users\*\AppData\Roaming\Microsoft\Excel\XLSTART\*`

**Office Add-ins:**
- `C:\Users\*\AppData\Roaming\Microsoft\AddIns\*`

**Macro Templates:**
- `C:\Users\*\AppData\Roaming\Microsoft\Templates\*.dotm` (Word)

**Outlook:**
- `C:\Users\*\AppData\Roaming\Microsoft\Outlook\*.OTM` (Outlook VBA Project)

**Detection Logic:**

**Aggressive Mode Only:**
- Flags all files found in these locations

**Mechanism:**
- Files executed when respective Office application starts
- Macro-enabled templates (`.dotm`) run when documents opened
- Outlook `.OTM` files contain VBA macros that run at Outlook startup
- User-level execution

**MITRE ATT&CK:** T1137.001 - Office Application Startup: Office Template Macros

**Access Gained:** User

---

### Explorer Context Menu Hijacking

**Registry Location:**
`HKCR\AllFilesystemObjects\shellex\ContextMenuHandlers\{B7CDF620-DB73-44C0-8611-832B261A0107}\(Default)`

**Detection Logic:**

**Auto Mode:**
- Flags non-Microsoft signed DLLs

**Aggressive Mode:**
- Flags any entry

**Path Construction:**
- If DLL lacks path, prepends `C:\Windows\System32\`

**Mechanism:**
- DLL loaded when user right-clicks in Windows Explorer
- Runs in Explorer process context (user privileges)
- Triggered frequently during normal usage

**Reference:** Uncatalogued Technique N.13

**Reference URL:** https://ristbs.github.io/2023/02/15/hijack-explorer-context-menu-for-persistence-and-fun.html

**Access Gained:** User

---

### Service Control Manager Security Descriptor

**Component:** `scmanager` Security Descriptor (SDDL)

**Detection Logic:**

**Critical Pattern Detection:**
1. **Everyone (WD) has Full Control (KA):** `(A;;KA;;;WD)`
   - Most dangerous - allows any user to create/modify services
   
2. **Built-in Users (BU) or Authenticated Users (AU) have Create Service rights:**
   - Pattern: `(A;;[^;]*C[^;]*;;;(BU|AU))` excluding legitimate `(A;;CC;;;AU)`

**Default SDDL (Expected Value):**
```
D:(A;;CC;;;AU)(A;;CCLCRPRC;;;IU)(A;;CCLCRPRC;;;SU)(A;;CCLCRPWPRC;;;SY)(A;;KA;;;BA)(A;;CC;;;AC)(A;;CC;;;S-1-15-3-1024-528118966-3876874398-709513571-1907873084-3598227634-3698730060-278077788-3990600205)
S:(AU;FA;KA;;;WD)(AU;OIIOFA;GA;;;WD)
```

**Detection:**
- **Flags if DACL differs from default**
- Checks only DACL (Discretionary Access Control List)
- SACL (System Access Control List) ignored as it varies legitimately

**Mechanism:**
- Service Control Manager controls service creation/management
- If ACL loosely set, non-admin processes can create SYSTEM services
- Enables privilege escalation from any user account

**Reference:** Uncatalogued Technique N.14

**Reference URL:** https://pentestlab.blog/2023/03/20/persistence-service-control-manager/

**Access Gained:** System (via escalation)

**Note:** Only flags actual security weaknesses in DACL, not benign SACL variations.

---

### Microsoft Office AI.exe Hijacking

**Search Locations:**
- `%ProgramFiles%\Microsoft Office\root\*\ai.exe`
- `%ProgramFiles(x86)%\Microsoft Office\root\*\ai.exe`

**Detection Logic:**

**Aggressive Mode Only:**
- Flags if `ai.exe` exists in any Office version directory

**Mechanism:**
- Office executables (WINWORD.EXE, EXCEL.EXE, POWERPNT.EXE) search for `ai.exe`
- Searches in Office root directory structure
- DLL planting/binary hijacking opportunity
- Runs when Office application launches

**Reference:** Uncatalogued Technique N.15

**Reference URL:** https://twitter.com/laughing_mantis/status/1645268114966470662

**Access Gained:** User

---

### .NET Startup Hooks DLL Sideloading

**Environment Variable:** `DOTNET_STARTUP_HOOKS`

**Registry Locations Checked:**
- `HKCU\Environment\DOTNET_STARTUP_HOOKS`
- `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment\DOTNET_STARTUP_HOOKS`

**Detection Logic:**

**Auto Mode:**
- Flags non-Microsoft signed DLLs

**Aggressive Mode:**
- Flags any entry

**Mechanism:**
- Semicolon-separated list of DLL paths
- DLLs loaded into .NET Core processes at startup
- Affects all .NET Core applications
- Can hook into application execution flow

**MITRE ATT&CK:** T1574.002 - Hijack Execution Flow: DLL Side-Loading

**Access Gained:** User/System (depends on hive)

**Reference:** https://persistence-info.github.io/Data/dotnetstartuphooks.html

---

### Suborner Attack (Hidden Users)

**Detection Method:** Compares `net user` output with `Get-LocalUser` output

**Detection Logic:**

**Aggressive Mode Only:**
- Uses custom `Parse-NetUser` function to parse `net.exe users` output
- Compares with PowerShell `Get-LocalUser` cmdlet results
- **Flags users visible in Get-LocalUser but NOT in net user output**

**Mechanism:**
- Hidden user accounts not shown by `net user` command
- Do not appear in login screen or `lusrmgr.msc`
- Often paired with RID hijacking for admin privileges
- Stealthy persistence technique

**Command Comparison:**
```powershell
# Visible via PowerShell:
Get-LocalUser | Select Name

# Hidden from net.exe:
net user
```

**Reference:** Uncatalogued Technique N.16

**Reference URL:** https://r4wsec.com/notes/the_suborner_attack/

**Access Gained:** User/System (depending on privileges assigned)

**Note:** Requires combining with RID hijacking for maximum effectiveness.

---

### RID Hijacking

**Registry Location:**
`HKLM\SAM\SAM\Domains\Account\Users\{RID}`

**Detection Logic:**

**Aggressive Mode Only:**

**Privilege Elevation:**
- **Requires SYSTEM privileges** to access SAM hive
- Uses `ElevateTo-System` function to impersonate SYSTEM token
- Reverts to administrator token after check

**RID Validation:**
1. Gets user SID from `Get-LocalUser`
2. Extracts RID (last segment of SID)
3. Reads `F` property at offset `0x30` (byte 1) and `0x31` (byte 2)
4. Constructs actual RID from registry bytes
5. **Flags if registry RID ≠ user SID RID**

**Example:**
- User SID: `S-1-5-21-...-1001` (RID 1001 = standard user)
- Registry bytes at 0x30-0x31: `F4 01` (RID 500 = Administrator)
- **Result:** User has admin rights with non-admin account

**Mechanism:**
- Allows covert privilege assignment
- User maintains appearance of low-privilege account
- Gains all rights of hijacked RID (typically Administrator = 500)
- Bypasses UAC and appears as standard user

**Reference:** Uncatalogued Technique N.17

**Reference URL:** https://pentestlab.blog/2020/02/12/persistence-rid-hijacking/

**Access Gained:** User/System (privilege escalation)

**Note:** Often paired with Suborner Attack for complete stealth.

---

### DSRM Backdoor

**Registry Location:**
`HKLM\System\CurrentControlSet\Control\Lsa\DsrmAdminLogonBehavior`

**Detection Logic:**

**Aggressive Mode Only:**
- **Flags if value = 2**

**Valid Values:**
- `0` (default): DSRM account only usable in DSRM mode
- `1`: DSRM account usable when DC service stopped
- `2`: DSRM account always usable for normal logon

**Mechanism:**
- Directory Services Restore Mode (DSRM) password set during DCPROMO
- Normally only usable in safe mode
- Setting `DsrmAdminLogonBehavior` to 2 allows normal login
- Provides backdoor admin access to Domain Controller
- Password rarely changed after DC promotion

**Attack Flow:**
1. Attacker gains admin on DC
2. Extracts DSRM password hash from registry
3. Sets `DsrmAdminLogonBehavior` to 2
4. Can log in as local admin even if domain admin password changed

**MITRE ATT&CK:** T1003.003 - OS Credential Dumping: NTDS

**Access Gained:** System (Domain Controller)

**Reference:** https://adsecurity.org/?p=1785

---

### GhostTask

**Registry Location:**
`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\*`

**Detection Logic:**

**Aggressive Mode Only:**

**Privilege Elevation:**
- **Requires SYSTEM privileges** to fully access task registry
- Uses `ElevateTo-System` function

**Detection Criteria:**
1. **Missing SD Property:**
   - Tasks without Security Descriptor property are flagged
   
2. **Malicious SD Property:**
   - Compares SD bytes against known GhostTask signature
   - Encoded malicious SDDL pattern detection

**Binary Action Parsing:**
- Reads `Actions` property from `TaskCache\Tasks\{GUID}`
- Parses binary structure using offset arithmetic:
  - `SizeOfAuthor` at offset 2
  - `SizeOfCmd` calculated from structure
  - `SizeOfArgument` follows command
- Extracts command and arguments from binary blob
- UTF-8 decoding of command line

**Mechanism:**
- Tasks created by directly manipulating registry (not via Task Scheduler API)
- Do not appear in Task Scheduler UI (`taskschd.msc`)
- Do not generate Event Log entries
- Bypass standard task detection mechanisms
- Run with SYSTEM privileges

**Reference:** Uncatalogued Technique N.18

**Reference URL:** https://github.com/netero1010/GhostTask

**Access Gained:** System

**Note:** Very stealthy - undetectable by standard task enumeration.

---

### Boot Verification Program Hijacking

**Registry Location:**
`HKLM\SYSTEM\CurrentControlSet\Control\BootVerificationProgram\ImagePath`

**Detection Logic:**

**Aggressive Mode Only:**
- Flags any entry present

**Mechanism:**
- Executable run by Windows Service Manager at boot
- Runs in place of legitimate `Bootvrfy.exe`
- Very early execution (before most security software)
- SYSTEM-level execution

**Reference:** Uncatalogued Technique N.19

**Reference URL:** https://persistence-info.github.io/Data/bootverificationprogram.html

**Access Gained:** System

---

### AppInit DLLs Injection

**Registry Locations:**
- `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Windows\AppInit_DLLs`
- `HKLM\Software\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Windows\AppInit_DLLs`

**Detection Logic:**

**All Modes:**
- **Flags if property is populated**

**Mechanism:**
- DLLs loaded by `user32.dll` when processes start
- Affects all GUI applications
- Native and WOW64 (32-bit on 64-bit) variants
- SYSTEM/User level depending on process

**MITRE ATT&CK:** T1546.010 - AppInit DLLs

**Access Gained:** System/User (context-dependent)

**Note:** Deprecated mechanism but still functional on many systems.

---

### BootExecute / BootExecuteNoPnpSync

**Registry Location:**
`HKLM\SYSTEM\CurrentControlSet\Control\Session Manager`

**Properties:**
- `BootExecute`
- `BootExecuteNoPnpSync`

**Detection Logic:**

**Legitimate Entries (Whitelisted):**
- `autocheck`
- `autochk`
- `*` (wildcard for autochk)

**All Modes:**
- Flags any entry not in whitelist
- Validates executable safety
- Space-separated list parsing

**Path Resolution:**
- Relative paths prepended with `C:\Windows\System32\`
- Environment variable expansion

**Mechanism:**
- Executables run **before any other process** including EDRs
- Native applications only (not Win32)
- SYSTEM-level execution
- Runs during boot sequence before Session Manager

**MITRE ATT&CK:** T1547.001 - Boot or Logon Autostart Execution

**Access Gained:** System

**Reference:** https://github.com/rad9800/BootExecuteEDR

**Note:** Extremely powerful persistence - runs before security software.

---

### Netsh Helper DLL

**Registry Location:**
`HKLM\SOFTWARE\Microsoft\NetSh\*` (property names are GUIDs)

**Detection Logic:**

**Auto Mode:**
- Flags unsigned DLLs

**Aggressive Mode:**
- Flags non-Microsoft signed DLLs
- Flags unsigned DLLs
- Flags non-builtin binaries

**Path Construction:**
- DLL paths prepended with `C:\Windows\System32\` if relative

**Mechanism:**
- DLLs loaded whenever `netsh.exe` starts
- Runs during network configuration operations
- Can be triggered by system or user actions
- SYSTEM/User depending on context

**MITRE ATT&CK:** T1546.007 - Netsh Helper DLL

**Access Gained:** System/User (context-dependent)

---

### SetupExecute / SetupExecuteNoPnpSync

**Registry Location:**
`HKLM\SYSTEM\CurrentControlSet\Control\Session Manager`

**Properties:**
- `SetupExecute`
- `SetupExecuteNoPnpSync`

**Detection Logic:**

**All Modes:**
- Flags unsafe executables
- Space-separated list parsing
- Validates each entry

**Path Resolution:**
- Relative paths prepended with `C:\Windows\System32\`
- Environment variable expansion

**Mechanism:**
- Similar to BootExecute but for setup/upgrade scenarios
- Runs **before EDRs and security software**
- SYSTEM-level execution
- Native or Win32 applications

**Reference:** Uncatalogued Technique N.20

**Reference URL:** https://github.com/rad9800/BootExecuteEDR

**Access Gained:** System

**Note:** Less commonly used than BootExecute but equally powerful.

---

### PlatformExecute

**Registry Location:**
`HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\PlatformExecute`

**Detection Logic:**

**All Modes:**
- Flags unsafe executables
- Space-separated list parsing

**Path Resolution:**
- Relative paths prepended with `C:\Windows\System32\`
- Environment variable expansion

**Mechanism:**
- Platform-specific startup operations
- Runs **before security software**
- SYSTEM-level execution
- Rarely used legitimate mechanism

**Reference:** Uncatalogued Technique N.21

**Reference URL:** https://github.com/rad9800/BootExecuteEDR

**Access Gained:** System

---

## Advanced Features

### Registry Hive Mounting (`-LoadHives`)

**Capability:**
- Mounts unloaded user profile hives (NTUSER.DAT)
- Requires Administrator privileges
- Enables detection of persistence in inactive user accounts

**Process:**
1. Enumerates `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList`
2. Identifies SIDs not currently loaded in `HKEY_USERS`
3. Mounts NTUSER.DAT from `ProfileImagePath` using `reg.exe load`
4. Creates temporary registry path: `HKLM\TEMP_DFIR_{SID}`
5. Scans mounted hive for persistence
6. Automatically dismounts hives at completion

**Cleanup:**
- `Dismount-TemporaryHives` function with retry logic
- Garbage collection to release registry handles
- Graceful degradation if dismount fails

**Use Cases:**
- Analyzing persistence for users not currently logged on
- Forensic investigation of dormant accounts
- Comprehensive domain user profiling

---

### Custom IOC Search (`-Search`)

**Usage:**
```powershell
Hunt-Persistence -Search @("malware.exe", "badactor.dll", "evil.vbs")
```

**Functionality:**
- Adds custom strings to `$script:SuspiciousStringIOCs` array
- Searches across Value, Execute Path, and Path fields
- **Bypasses technique-specific filtering** - immediate flagging on match
- Case-insensitive matching
- Duplicate prevention

**Use Cases:**
- Organization-specific threat intelligence
- Known malware family indicators
- Campaign-specific artifacts
- Custom tooling detection

---

### Exclusion Filtering (`-Exclude`)

**Usage:**
```powershell
$exclude = @{
    "Microsoft Corporation" = "Signature"
    "C:\Program Files\MyApp"  = "Path"
}
Hunt-Persistence -Exclude $exclude
```

**Functionality:**
- Hashtable: Key = string to match, Value = field name
- Filters results after detection
- Supports wildcards in match strings
- Multiple exclusion criteria supported

**Use Cases:**
- Filtering known-good software
- Baseline-based detection
- Reducing false positives for specific environments

---

### CSV Baseline Comparison (`-DiffCSV`)

**Usage:**
```powershell
# Create baseline
Hunt-Persistence -All -OutputCSV baseline.csv

# Detect new persistence
Hunt-Persistence -DiffCSV baseline.csv
```

**Functionality:**
- Imports baseline CSV
- Compares against current findings
- Matches on: Technique, Path, and Value
- **Only outputs NEW persistence mechanisms**
- Perfect for change detection

**Use Cases:**
- Incident response (what changed since last scan?)
- Scheduled monitoring
- Golden image validation
- Drift detection

---

### Output Options

#### Console Output (Default)
- Color-coded display:
  - **Yellow:** Labels
  - **Cyan:** Technique names
  - **Red:** Executable paths and suspicious values
  - **Dark Red:** Flag field
  - **White/Green/Dark Gray:** Status and other fields
- Conditional field display based on `-More` switch
- Summary counts at start and end

#### CSV Export (`-OutputCSV`)
```powershell
Hunt-Persistence -OutputCSV "C:\Reports\persistence.csv"
Hunt-Persistence -OutputCSV "C:\Reports\"  # Auto-generates filename with timestamp
```

**Features:**
- Auto-generates filename if directory provided: `Persistence-Report_YYYY-MM-DD_HH-mm-ss.csv`
- Creates output directory if missing
- Sanitizes fields for Excel safety:
- Removes control characters
- Escapes formula injection (leading `=`, `@`, `+`, `-`)
- Limits cell length to 32,767 characters (Excel limit)
- Handles line breaks and special characters
- Proper quote escaping for CSV format
- UTF-8 encoding with BOM
- Empty CSV with headers if no results

#### PowerShell Object Return (`-PassThru`)
```powershell
$results = Hunt-Persistence -Auto -PassThru -Quiet
$results | Where-Object Technique -eq "Registry Run Key"
$results | Export-Clixml analysis.xml
```

**Features:**
- Returns array of PSCustomObject
- Enables PowerShell pipeline operations
- Supports filtering, sorting, grouping
- Can be exported to multiple formats (XML, JSON, CSV)
- Programmatic processing in scripts

#### Quiet Mode (`-Quiet`)
```powershell
Hunt-Persistence -Quiet -OutputCSV output.csv
Hunt-Persistence -Quiet -PassThru
```

**Requirements:**
- Must be used with `-OutputCSV` OR `-PassThru`
- Suppresses all console output
- Suppresses progress indicators

**Use Cases:**
- Automated scanning
- Silent monitoring scripts
- Log-only operation

---

### Enhanced Display Options

#### Standard Output
- **Technique:** Persistence method name
- **Source:** Registry path or file location
- **Value:** Full command line or data
- **Path:** Extracted executable path (if different from Value)
- **SHA256:** File hash (with error states)
- **Signature:** Certificate information (abbreviated without `-More`)
- **Flag:** Detected suspicious indicators
- **Status:** For services/tasks (Running/Stopped, etc.)

#### Enhanced Output (`-More`)
Additional fields displayed:
- **Classification:** MITRE ATT&CK or research reference
- **Rights:** Access level gained (System/User)
- **Hostname:** Target system
- **IsBuiltinBinary:** Boolean OS binary status
- **IsLolbin:** Boolean LOLBin status
- **Note:** Detailed technique explanation
- **Reference:** URL to research/documentation
- **Signature:** Full certificate details with thumbprint

#### LNK File Enhanced Fields
When `.lnk` files detected:
- **LnkTargetPath:** Resolved shortcut target
- **LnkTargetHash:** SHA256 of target executable

---

### Remote Execution (`-ComputerName`)

**Usage:**
```powershell
# Single computer
Hunt-Persistence -ComputerName "DC01"

# Multiple computers
Hunt-Persistence -ComputerName @("DC01", "DC02", "WEB01")

# From file
Hunt-Persistence -ComputerName (Get-Content computers.txt)

# With credentials
$cred = Get-Credential
Hunt-Persistence -ComputerName "DC01" -Credential $cred
```

**Features:**
- Uses PowerShell remoting (`Invoke-Command`)
- Aggregates results from all targets
- Continues on individual computer failures
- Hostname field distinguishes results

**Requirements:**
- PowerShell remoting enabled on targets
- Appropriate credentials/permissions
- Network connectivity

**Use Cases:**
- Enterprise-wide hunting
- Domain Controller analysis
- Multi-server investigations

---

## Technical Implementation Details

### Helper Functions

#### `Get-FileFromCommandLine`
**Purpose:** Extract executable paths from complex command lines

**Capabilities:**
- 20+ regex patterns for different execution contexts
- Environment variable expansion
- Relative path resolution via `Find-ExecutableInSystemPaths`
- Handles quoted and unquoted paths
- Extracts from complex PowerShell/CMD syntax
- Falls back to original string if all patterns fail

#### `Get-LnkTarget`
**Purpose:** Resolve .lnk shortcut targets

**Process:**
1. Creates WScript.Shell COM object
2. Loads shortcut file
3. Extracts TargetPath property
4. Expands environment variables
5. Validates target existence
6. Releases COM objects (prevents handle leaks)

**Error Handling:**
- Returns null on failure
- Prevents COM object leaks via Marshal.ReleaseComObject

#### `Get-FileHashSafe`
**Purpose:** Calculate SHA256 with comprehensive error handling

**Error States:**
- `ERROR - Access Denied` (UnauthorizedAccessException)
- `ERROR - File In Use` (IOException)
- `Error: {Exception Message}` (Other errors)
- Returns null if file doesn't exist

#### `Get-CombinedSignatureInfo`
**Purpose:** Extract detailed certificate information

**Components:**
1. **Status Determination:** Valid, NotSigned, HashMismatch, NotTrusted, etc.
2. **Subject/Issuer Parsing:** Extracts Common Name from X.509 fields
3. **Expiration Check:** Identifies expired certificates
4. **Self-Signed Detection:** Subject equals Issuer
5. **Formatted Output:** Structured string with key details

**Special Handling:**
- `[FILE_NOT_FOUND]` for missing files
- `[ACCESS_DENIED]` for permission errors
- `[FILE_IN_USE]` for locked files

#### `Get-IfBuiltinBinary`
**Purpose:** Determine if executable is OS-signed

**Method:**
```powershell
(Get-AuthenticodeSignature $executable).IsOsBinary
```

**Returns:**
- `$true` if Microsoft OS binary
- `$false` otherwise or on error

#### `Get-IfLolBin`
**Purpose:** Identify Living Off the Land Binaries

**Database:** 100+ known LOLBins including:
- `POWERSHELL.EXE`, `CMD.EXE`, `MSHTA.EXE`, `RUNDLL32.EXE`
- `REGSVR32.EXE`, `WMIC.EXE`, `CERTUTIL.EXE`, `BITSADMIN.EXE`
- Office executables: `WINWORD.EXE`, `EXCEL.EXE`, `POWERPNT.EXE`
- And many more...

**Source:** https://lolbas-project.github.io/

#### `Test-EncodedContent`
**Purpose:** Detect obfuscated/encoded commands

**Detection Patterns:**
1. **PowerShell Encoded:** `-EncodedCommand`, `-enc`, `-e` with Base64
2. **Hex Strings:** 40+ character hex patterns with even length
3. **Base64 Strings:** 20+ characters with validation
4. **False Positive Filtering:** Excludes Windows paths, executable names

**Output Format:**
- `PS_ENC_CMD -> 'trail...'`
- `HEX_STRING -> 'trail...'`
- `B64_STRING -> 'trail...'`
- `SUSPECTED_B64 -> 'trail...'`

#### `Test-NetworkIndicators`
**Purpose:** Detect embedded network destinations

**Priority Order:**
1. IPv4 addresses (full validation)
2. IPv6 addresses
3. Domain names (with comprehensive validation)
4. URLs with protocols

**False Positive Prevention:**
- Skips file extensions (`.exe`, `.dll`, `.lnk`, etc.)
- Skips filesystem paths
- Validates domain structure
- Filters Windows app IDs (e.g., `OneNote.Application`)
- Excludes obvious filenames

#### `Test-AppPathsNameMatch`
**Purpose:** Validate App Paths registry entry legitimacy

**Logic:**
1. Extracts executable name from registry key
2. Extracts executable name from target path
3. Compares names (case-insensitive)
4. **Exact match:** Returns true (legitimate)
5. **Microsoft-signed mismatch:** Checks whitelist of known redirections
6. **Non-Microsoft mismatch:** Returns false (suspicious)

**Whitelisted Redirections:**
```powershell
@{
    'iediag'    = @('iediagcmd')
    'mplayer2'  = @('wmplayer', 'mplayer')
    'wmplayer2' = @('wmplayer')
    'iexplore'  = @('iexplore')
}
```

#### `Find-ExecutableInSystemPaths`
**Purpose:** Resolve relative executable names to full paths

**Search Paths (in order):**
1. `C:\Windows\System32`
2. `C:\Windows\SysWOW64`
3. `C:\Windows`
4. `C:\Program Files\Windows NT\Accessories`
5. `C:\Program Files\Common Files\Microsoft Shared`
6. PowerShell directories (v1.0 and v7)

**Returns:** First matching path or original filename

---

### Filtering Logic Deep Dive

#### Mode-Based Filtering Matrix

| Technique | Auto Mode Triggers | Aggressive Mode Triggers | All Mode |
|-----------|-------------------|-------------------------|----------|
| Run Keys | Unsigned OR Non-MS | Unsigned OR Suspicious Ext/Path | All entries |
| IFEO | Always flags all entries | Always flags all entries | All entries |
| ServiceDll | Unsigned AND Not Builtin | Unsigned | All entries |
| App Paths | Name mismatch only | Name mismatch OR Unsigned (Insane) | All entries |
| Accessibility Tools | Replaced OR Non-OS | Replaced OR Non-OS | All entries |
| AMSI Providers | Non-MS GUID | Non-MS GUID | All entries |
| PowerShell Profiles | Always flags | Always flags | All entries |
| LSA Extensions | Non-MS signed | Any entry | All entries |
| WER Debugger | Non-MS signed | Any entry | All entries |

#### Universal Detection Overrides

**These ALWAYS trigger detection regardless of technique-specific logic:**

1. **Custom Search IOCs** (`-Search` parameter)
   - Bypasses all filtering
   - Immediate flagging on match
   - Highest priority

2. **Suspicious String IOCs**
   - Known malware names
   - Obfuscation indicators
   - Bypasses technique filtering

3. **Base64/Encoded Content**
   - PowerShell encoded commands
   - Hex strings
   - Base64 patterns

4. **Network Indicators**
   - IP addresses
   - Domain names
   - URLs

5. **Execution Binaries in Suspicious Locations**
   - PowerShell.exe in %APPDATA%
   - CMD.exe in %TEMP%
   - Scripting engines in user directories

6. **LNK Suspicious Targets**
   - Target contains suspicious IOCs
   - Target in suspicious paths

---

### Performance Optimizations

#### Efficient Registry Enumeration
- Single pass through `HKEY_USERS` for all user hives
- Caching of system hive reference
- Reusable `$systemAndUsersHives` array

#### Smart File Hash Calculation
- Only calculates hash if file accessible
- Graceful error handling prevents scan interruption
- Returns error states instead of exceptions

#### Registry Hive Mounting Optimization
- Tracks mounted hives in `$script:mountedHives`
- Garbage collection before dismount
- Retry logic with progressive delays
- Graceful degradation on dismount failure

#### Command-Line Parsing Efficiency
- Regex compiled patterns for speed
- Early exit on match (short-circuit evaluation)
- Environment variable expansion cached

---

## Usage Examples

### Basic Usage

```powershell
# Simple scan with default auto mode
Hunt-Persistence

# Verbose output for debugging
Hunt-Persistence -Verbose

# Show additional technical details
Hunt-Persistence -More
```

### Mode Selection

```powershell
# High-fidelity detection (default)
Hunt-Persistence -Auto

# Broader detection
Hunt-Persistence -Aggressive

# Maximum sensitivity (many false positives)
Hunt-Persistence -Aggressive -Insane

# Complete enumeration
Hunt-Persistence -All
```

### Custom IOC Hunting

```powershell
# Search for specific malware indicators
Hunt-Persistence -Search @("mimikatz", "cobalt", "beacon")

# Organization-specific threats
Hunt-Persistence -Search @("internal-tool.exe", "custom-backdoor")

# Combine with aggressive mode
Hunt-Persistence -Aggressive -Search @("xmrig", "cryptominer")
```

### Output and Reporting

```powershell
# Export to CSV
Hunt-Persistence -OutputCSV "C:\Reports\persistence.csv"

# Auto-generated filename with timestamp
Hunt-Persistence -OutputCSV "C:\Reports\"

# Silent operation with CSV output
Hunt-Persistence -Quiet -OutputCSV "daily-scan.csv"

# Capture as PowerShell objects
$results = Hunt-Persistence -PassThru -Quiet

# Programmatic filtering
$results | Where-Object { $_.Flag -like "*SUS_STRING*" } | 
    Export-Csv suspicious-only.csv
```

### Baseline and Diff Operations

```powershell
# Create baseline of clean system
Hunt-Persistence -All -OutputCSV baseline.csv

# Daily scan for changes
Hunt-Persistence -DiffCSV baseline.csv -OutputCSV changes.csv

# Alert on new persistence
$new = Hunt-Persistence -DiffCSV baseline.csv -PassThru
if ($new) { Send-AlertEmail $new }
```

### Advanced Filtering

```powershell
# Exclude known-good software
$exclude = @{
    "Microsoft Corporation" = "Signature"
    "C:\Program Files\MyApp" = "Path"
}
Hunt-Persistence -Exclude $exclude

# Combine with baseline comparison
Hunt-Persistence -DiffCSV baseline.csv -Exclude $exclude
```

### Comprehensive Analysis

```powershell
# Load inactive user hives (requires Admin)
Hunt-Persistence -All -LoadHives -OutputCSV full-scan.csv

# With custom IOCs and exclusions
Hunt-Persistence -Aggressive -LoadHives `
    -Search @("malware.exe") `
    -Exclude @{"Visual Studio" = "Note"} `
    -OutputCSV report.csv
```

### Remote Hunting

```powershell
# Single remote computer
Hunt-Persistence -ComputerName "DC01" -OutputCSV dc01-scan.csv

# Multiple computers
$computers = @("DC01", "DC02", "WEB01", "SQL01")
Hunt-Persistence -ComputerName $computers -OutputCSV domain-scan.csv

# From Active Directory
$dcs = Get-ADComputer -Filter {OperatingSystem -like "*Server*"} | 
    Select-Object -ExpandProperty Name
Hunt-Persistence -ComputerName $dcs -All -OutputCSV server-audit.csv

# Parallel execution with batching (custom wrapper)
$computers | ForEach-Object -Parallel {
    Hunt-Persistence -ComputerName $_ -OutputCSV "scan-$_.csv"
} -ThrottleLimit 10
```

### Focused Technique Hunting

```powershell
# Check only registry run keys
Hunt-Persistence -PersistenceMethod RegistryRunKeys

# Check scheduled tasks
Hunt-Persistence -PersistenceMethod ScheduledTasks -More

# Check WMI subscriptions
Hunt-Persistence -PersistenceMethod WMIEventsSubscription
```

### Integration Examples

```powershell
# Daily scheduled task
$trigger = New-ScheduledTaskTrigger -Daily -At 2am
$action = New-ScheduledTaskAction -Execute "PowerShell.exe" `
    -Argument "-File C:\Scripts\Hunt-Persistence.ps1"
Register-ScheduledTask -TaskName "Daily Persistence Scan" `
    -Trigger $trigger -Action $action

# Script content (Hunt-Persistence.ps1)
Import-Module PersistenceSniper
$results = Hunt-Persistence -DiffCSV C:\Baseline\baseline.csv -PassThru
if ($results) {
    $results | Export-Csv "C:\Reports\$(Get-Date -f yyyy-MM-dd).csv"
    Send-MailMessage -To "security@company.com" `
        -Subject "New Persistence Detected" `
        -Body "See attachment" `
        -Attachments "C:\Reports\$(Get-Date -f yyyy-MM-dd).csv"
}
```

---

## Comparison with Original PersistenceSniper

### Major Enhancements

| Feature | Original PersistenceSniper | Hunt-Persistence |
|---------|---------------------------|------------------|
| **Codebase Size** | ~3,500 lines | ~7,000+ lines |
| **Detection Modes** | Single mode | 3 modes (Auto/Aggressive/All) |
| **Custom IOCs** | Not available | `-Search` parameter |
| **Baseline Comparison** | Not available | `-DiffCSV` parameter |
| **Exclusion Filtering** | Not available | `-Exclude` parameter |
| **Output Options** | Console + CSV | Console + CSV + PassThru + Quiet |
| **LNK Analysis** | Not available | Full target resolution & hashing |
| **Command Parsing** | Basic | 20+ patterns with fallback |
| **Signature Details** | Basic status | Full certificate chain with expiration |
| **Network Detection** | Not available | Built-in URL/IP/domain detection |
| **Encoding Detection** | Not available | Base64/Hex/PowerShell encoding detection |
| **Hive Mounting** | Not available | `-LoadHives` for inactive profiles |
| **Status Information** | Not available | Service/task state tracking |
| **Advanced App Paths** | Basic filtering | Name-matching with whitelist |
| **GhostTask Detection** | Basic | Advanced binary parsing |
| **RID Hijacking** | Basic | Byte-level registry validation |
| **Error Handling** | Basic | Comprehensive with retry logic |

### New Techniques Detected

**Hunt-Persistence Exclusive:**
1. RunEx and RunOnceEx keys
2. Terminal Services Run paths
3. Winlogon\System registry value
4. LNK target analysis
5. Enhanced GhostTask binary parsing
6. Service/Task status tracking
7. Advanced App Paths name validation

### Improved Detection Logic

**Registry Run Keys:**
- **Original:** Flags all unsigned
- **Hunt-Persistence:** Contextual filtering based on mode, skips safe executables in Auto mode

**App Paths:**
- **Original:** Basic signature check
- **Hunt-Persistence:** Name-matching algorithm, known-good redirections whitelist

**Accessibility Tools:**
- **Original:** Basic signature check
- **Hunt-Persistence:** Hash comparison with known LOLBins, expired certificate handling

**Scheduled Tasks:**
- **Original:** Basic enumeration
- **Hunt-Persistence:** Enhanced with status, author, fallback to schtasks.exe, detailed filtering

**ServiceDll:**
- **Original:** Basic check
- **Hunt-Persistence:** Dual validation (unsigned AND not builtin) in Auto mode

---

## Best Practices

### Baseline Creation

```powershell
# On clean, fully patched system
Hunt-Persistence -All -LoadHives -OutputCSV baseline-gold.csv

# Regular updates after approved changes
Hunt-Persistence -All -OutputCSV baseline-$(Get-Date -f yyyy-MM-dd).csv
```

### Incident Response

```powershell
# Quick triage
Hunt-Persistence -Auto -More

# Deep investigation
Hunt-Persistence -Aggressive -Insane -LoadHives -More -OutputCSV incident-$(Get-Date -f yyyyMMdd-HHmmss).csv

# Focused hunting with IOCs
Hunt-Persistence -Aggressive -Search @("apt29-tool", "cobalt-beacon") -More
```

### Continuous Monitoring

```powershell
# Scheduled task (daily)
Hunt-Persistence -DiffCSV C:\Baseline\baseline.csv -Quiet -OutputCSV C:\Logs\daily-$(Get-Date -f yyyy-MM-dd).csv

# Alert on changes
$new = Hunt-Persistence -DiffCSV baseline.csv -PassThru -Quiet
if ($new.Count -gt 0) { 
    # Trigger alert
}
```

### Enterprise Deployment

```powershell
# Central collection
$allComputers = Get-ADComputer -Filter * | Select -ExpandProperty Name
$allResults = Hunt-Persistence -ComputerName $allComputers -All -PassThru

# Analyze centrally
$allResults | Group-Object Technique | Sort Count -Descending
$allResults | Where Flag -ne "" | Export-Csv enterprise-findings.csv
```

---

## Limitations and Considerations

### Performance

- **Scheduled Tasks:** Very slow on systems with 1000+ tasks
- **Registry Enumeration:** Can take 2-5 minutes with `-LoadHives`
- **Remote Execution:** Network latency multiplies scan time
- **GhostTask Detection:** Requires SYSTEM elevation (slower)

**Mitigation:** Use `-PersistenceMethod` for targeted scans

### False Positives

| Technique | False Positive Risk | Mitigation |
|-----------|---------------------|------------|
| Scheduled Tasks | Very High | Use baseline comparison |
| Windows Services | High | Use baseline comparison |
| App Paths | Medium | Use Auto mode (name matching) |
| Office Addins | Medium | Exclude known add-ins |
| PowerShell Profiles | Low | Manual review recommended |
| LSA Packages | Low | Generally accurate |

### Permissions

**Standard User:**
- Most techniques detectable
- Some registry keys inaccessible
- Cannot mount hives

**Administrator:**
- Full detection capability
- All registry keys accessible
- Can mount hives with `-LoadHives`

**SYSTEM:**
- Required for: GhostTask, RID Hijacking
- Automatic elevation attempted for these techniques
- May fail in restricted environments

### Platform Support

**Supported:**
- Windows 10 / 11
- Windows Server 2016 / 2019 / 2022
- PowerShell 5.1+

**Partial Support:**
- Windows 7 / 8.1 (most techniques work)
- Windows Server 2012 R2 (scheduled task fallback may be needed)

**Not Supported:**
- PowerShell Core on Linux/Mac (Windows-specific techniques)
- Windows XP / 2003 (untested, likely incompatible)

---

## Troubleshooting

### Common Issues

**Issue:** "Cannot bind parameter 'ComputerName'"
**Cause:** PowerShell remoting not enabled
**Solution:** 
```powershell
Enable-PSRemoting -Force
```

**Issue:** No RID Hijacking or GhostTask results
**Cause:** Requires SYSTEM privileges, elevation may have failed
**Solution:** Run PowerShell as Administrator, check UAC settings

**Issue:** Scheduled tasks not detected
**Cause:** Get-ScheduledTask failed, fallback to schtasks.exe
**Solution:** Check Windows Task Scheduler service status

**Issue:** Registry access denied errors
**Cause:** Insufficient permissions
**Solution:** Run as Administrator

**Issue:** Hive mounting fails
**Cause:** User profile in use or file locked
**Solution:** Ensure users logged off, reboot if necessary

### Verbose Debugging

```powershell
# Enable verbose output
Hunt-Persistence -Verbose

# Check what's being searched
Hunt-Persistence -Verbose -Search @("test") | Out-Null

# Validate command-line parsing
Hunt-Persistence -Verbose -PersistenceMethod RunAndRunOnce
```

---

## Future Enhancements (Roadmap)

- [ ] WMI Filter and Binding enumeration
- [ ] COM object hijacking detection
- [ ] Print processor DLL detection
- [ ] Kernel driver persistence
- [ ] Browser extension persistence
- [ ] VSS shadow copy analysis
- [ ] Event log parser integration
- [ ] SIEM export formats (Splunk, ELK)
- [ ] Machine learning scoring
- [ ] Threat intelligence integration
- [ ] Real-time monitoring mode
- [ ] GUI dashboard

---

## Credits and References

**Original PersistenceSniper:**
- Author: Federico @last0x00 Lagrasta
- Repository: https://github.com/last-byte/PersistenceSniper

**Hunt-Persistence Enhancements:**
- Extended detection logic
- Advanced filtering algorithms
- Enhanced output capabilities
- Improved error handling

**Research References:**
- MITRE ATT&CK Framework: https://attack.mitre.org
- Hexacorn Blog: https://www.hexacorn.com/blog
- Persistence Info: https://persistence-info.github.io
- LOLBAs Project: https://lolbas-project.github.io

---

## License

Hunt-Persistence maintains the original Commons Clause license from PersistenceSniper.

---

## Contributing

Contributions welcome! Areas of interest:
- New persistence technique detection
- False positive reduction
- Performance optimization
- Cross-platform support
- Documentation improvements

