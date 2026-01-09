
# 🛡️ ThreatHunter PowerShell DFIR Module

![ThreatHunter Banner](https://github.com/user-attachments/assets/3af47e17-aad3-4c6d-b89d-c3ac3a4d543d)


A comprehensive PowerShell toolkit for Digital Forensics and Incident Response (DFIR) on Windows systems. Hunt for persistence mechanisms, analyze browser history, search event logs, enumerate files, investigate registry artifacts, and generate interactive HTML reports - from the command line.

---

## 🎯 Core Functions

### Forensic Analysis Dumps
```Hunt-ForensicDump``` : Master orchestration function for comprehensive forensic data collection with interactive HTML reporting and CSV output.  
##### **[Documentation →](https://github.com/blwhit/ThreatHunter/wiki/Hunt%E2%80%90ForensicDump)**

***

### Hunt Persistence
```Hunt-Persistence``` : Detect 60+ Windows persistence techniques across registry, services, WMI, scheduled tasks, and file system.  
##### **[Documentation →](https://github.com/blwhit/ThreatHunter/wiki/Hunt%E2%80%90Persistence)**

***

### Parse Logs
```Hunt-Logs``` : Fast event log searching with intelligent caching, IOC detection, and offline EVTX analysis.  
##### **[Documentation →](https://github.com/blwhit/ThreatHunter/wiki/Hunt%E2%80%90Logs)**

***

### Search Browsing History
```Hunt-Browser``` : Extract and analyze browser history/extensions with BrowsingHistoryView integration and caching.  
##### **[Documentation →](https://github.com/blwhit/ThreatHunter/wiki/Hunt%E2%80%90Browser)**

***

### Hunt with VirusTotal
```Hunt-VirusTotal``` : Query VirusTotal API, auto-upload unknown files, and monitor analysis status.  
##### **[Documentation →](https://github.com/blwhit/ThreatHunter/wiki/Hunt%E2%80%90VirusTotal)**

***

### Search the Registry
```Hunt-Registry``` : Search registry for strings, enumerate autoruns, and detect Run MRU entries (ClickFix detection).  
##### **[Documentation →](https://github.com/blwhit/ThreatHunter/wiki/Hunt%E2%80%90Registry)**

***

### Hunt through Files
```Hunt-Files``` : Hunt for files by time, content, hashes, alternate data streams, and signatures.  
##### **[Documentation →](https://github.com/blwhit/ThreatHunter/wiki/Hunt%E2%80%90Files)**

***

### Enumerate Services
```Hunt-Services``` : Enumerate Windows services with svchost DLL resolution and execution analysis.  
##### **[Documentation →](https://github.com/blwhit/ThreatHunter/wiki/Hunt%E2%80%90Services)**

***

### Analyze Tasks
```Hunt-Tasks``` : Analyze scheduled tasks with metadata, triggers, and privilege escalation detection.  
##### **[Documentation →](https://github.com/blwhit/ThreatHunter/wiki/Hunt%E2%80%90Tasks)**

---

## 🚀 Quick Start
```powershell
# Install the module
Install-Module ThreatHunter

# Or Import the Module
Import-Module .\ThreatHunter.psm1

# Run a quick forensic dump (recommended)
Hunt-ForensicDump -StartDate "3D" -LoadBrowserTool -SkipConfirmation

# Hunt for persistence mechanisms
Hunt-Persistence -Aggressive -More

# Search event logs for IOCs
Hunt-Logs -StartDate "7D" -Search "mimikatz","powershell.exe"

# Analyze browser history
Hunt-Browser -LoadTool -SkipConfirmation

# Detect ClickFix attacks via Run MRU
Hunt-Registry -RunMRU

# Enumerate Scheduled Tasks
Hunt-Tasks -More
```

---

## 📋 Requirements

- **PowerShell Version**: 5.0+
- **OS**: Windows 7/Server 2008 R2 and later
- **Privileges**: Administrator recommended for complete enumeration
- **Dependencies**: None - pure PowerShell

---

## ⚡ Key Features

- **Pure PowerShell** - No external dependencies for core functionality
- **Interactive HTML Reports** - Single-file reports with embedded data, dark/light themes, sortable tables
- **Intelligent Caching** - Browser history and event log caching for fast repeated searches
- **Flexible Output** - Console display, CSV export, PowerShell objects for pipeline processing
- **Date Filtering** - Relative ("7D", "24H") and absolute date formats across multiple functions
- **MITRE ATT&CK Mapping** - Persistence techniques mapped to ATT&CK framework

**And More!**

---
## 📋 Available via PowerShell Gallery:

<img width="764" height="474" alt="image" src="https://github.com/user-attachments/assets/fb2de766-9eab-4521-9a4c-bf5aa375c308" />



https://www.powershellgallery.com/packages/ThreatHunter/1.0

---

## 🔗 Related Resources

- **MITRE ATT&CK**: https://attack.mitre.org
- **NirSoft BrowsingHistoryView**: https://www.nirsoft.net/utils/browsing_history_view.html
- **VirusTotal API**: https://www.virustotal.com/gui/join-us

---

**Version**: 1.0  
**Last Updated**: December 2025