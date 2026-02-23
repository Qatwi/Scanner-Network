#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Configuración global, constantes y gestor de configuración.
"""

import os
import json
import logging
import shutil
import ipaddress
from typing import Dict, Any
from enum import Enum

# =============================================================================
# WORKSPACE HANDLING – use ~/.ghostnet
# =============================================================================
def get_workspace_dir() -> str:
    """Return user's ghostnet workspace directory (create if missing)."""
    home = os.path.expanduser("~")
    base = os.path.join(home, ".ghostnet")
    os.makedirs(base, exist_ok=True)
    return base

WORKSPACE_DIR = get_workspace_dir()
MODELS_DIR = os.path.join(WORKSPACE_DIR, "models")
LOGS_DIR = os.path.join(WORKSPACE_DIR, "logs")
REPORTS_DIR = os.path.join(WORKSPACE_DIR, "reports")
EVIDENCE_DIR = os.path.join(WORKSPACE_DIR, "evidence")
HOST_HISTORY_DB = os.path.join(WORKSPACE_DIR, "host_history.db")
LOCK_FILE = os.path.join(WORKSPACE_DIR, ".lock")

for d in [MODELS_DIR, LOGS_DIR, REPORTS_DIR, EVIDENCE_DIR]:
    os.makedirs(d, exist_ok=True)

CONFIG_FILE = os.path.join(WORKSPACE_DIR, "ghostnet_config.json")
LOG_FILE = os.path.join(LOGS_DIR, "ghostnet_log.txt")

# =============================================================================
# CONSTANTS
# =============================================================================
VERSION = "22.2.1"
APP_NAME = "GhostNet Pro"
WINDOW_SIZE = "1600x1000"
DEFAULT_THREADS = 50
AGGRESSIVE_THREADS = 150
DEFAULT_TIMEOUT = 2
AGGRESSIVE_TIMEOUT = 1
TOR_PORTS = [9050, 9150, 9051]
TOR_CONTROL_PORT = 9051

MAX_NMAP_WORKERS = 3
MAX_MSF_WORKERS = 2
PROCESS_TIMEOUT = 120
MAX_CONCURRENT_HOSTS = 50
BATCH_SIZE = 20
GUI_UPDATE_INTERVAL = 200
QUEUE_CHECK_INTERVAL = 100
SOCKET_PIPE_READ_TIMEOUT = 0.5
SOCKET_POOL_SIZE = 100

DEEP_SCAN_BATCH_SIZE = 5
DEEP_SCAN_BATCH_TIMEOUT = 3
MAX_PORTS_PER_HOST = 1000
FALLBACK_PORTS = [22, 80, 443, 445, 3389]

# Top ports (most common)
TOP_PORTS = [
    1, 3, 4, 6, 7, 9, 13, 17, 19, 20, 21, 22, 23, 24, 25, 26, 30, 32, 33, 37,
    42, 43, 49, 53, 70, 79, 80, 81, 82, 83, 84, 85, 88, 89, 90, 99, 100, 106,
    109, 110, 111, 113, 119, 125, 135, 139, 143, 144, 146, 161, 163, 179, 199,
    211, 212, 222, 254, 255, 256, 259, 264, 280, 301, 306, 311, 340, 366, 389,
    406, 407, 416, 417, 425, 427, 443, 444, 445, 458, 464, 465, 481, 497, 500,
    502, 503, 512, 513, 514, 515, 523, 524, 541, 543, 544, 545, 548, 554, 555,
    563, 587, 593, 616, 617, 625, 631, 636, 646, 648, 666, 667, 668, 683, 687,
    691, 700, 705, 711, 714, 720, 722, 726, 749, 765, 777, 783, 787, 800, 801,
    808, 843, 873, 880, 888, 898, 900, 901, 902, 903, 911, 912, 981, 987, 990,
    992, 993, 995, 999, 1000, 1001, 1002, 1007, 1009, 1010, 1011, 1021, 1022,
    1023, 1024, 1025, 1026, 1027, 1028, 1029, 1030, 1031, 1032, 1033, 1034,
    1035, 1036, 1037, 1038, 1039, 1040
]

# OS signatures
OS_SIGNATURES = {
    'windows_7': {'ttl': (128,128), 'window': (8192,16384), 'tcp_options': r'MSS\|NOP\|WScale\|SACK\|EOL', 'icmp_type': 0},
    'windows_10': {'ttl': (128,128), 'window': (65535,65535), 'tcp_options': r'MSS\|NOP\|WScale\|SACK\|TS', 'icmp_type': 0},
    'windows_11': {'ttl': (128,128), 'window': (65535,65535), 'tcp_options': r'MSS\|NOP\|WScale\|SACK\|TS', 'icmp_type': 0},
    'linux_ubuntu': {'ttl': (64,64), 'window': (5840,5840), 'tcp_options': r'MSS\|NOP\|SACK\|TS', 'icmp_type': 3},
    'linux_centos': {'ttl': (64,64), 'window': (29200,29200), 'tcp_options': r'MSS\|NOP\|WScale\|SACK\|TS', 'icmp_type': 3},
    'linux_debian': {'ttl': (64,64), 'window': (5840,5840), 'tcp_options': r'MSS\|NOP\|SACK\|TS', 'icmp_type': 3},
    'unix_bsd': {'ttl': (255,255), 'window': (1024,4096), 'tcp_options': r'MSS\|NOP\|TS', 'icmp_type': 3},
    'cisco_ios': {'ttl': (255,255), 'window': (4128,4128), 'tcp_options': r'None', 'icmp_type': 11},
    'solaris': {'ttl': (255,255), 'window': (8192,8192), 'tcp_options': r'MSS\|NOP\|WScale', 'icmp_type': 3},
    'macos': {'ttl': (64,64), 'window': (65535,65535), 'tcp_options': r'MSS\|NOP\|WScale\|SACK\|TS', 'icmp_type': 3},
    'android': {'ttl': (64,64), 'window': (5840,5840), 'tcp_options': r'MSS\|NOP\|SACK\|TS', 'icmp_type': 3}
}

# Vulnerability hints
VULN_HINTS = {
    r'SSH-1\.99-OpenSSH_([3-4]\.\d+)': ('Weak SSH (pre-5.0)', 'HIGH', 'CVE-2004-2069'),
    r'SSH-2\.0-OpenSSH_([5-6]\.\d+)': ('Moderate SSH', 'MEDIUM', 'CVE-2016-0777'),
    r'SSH-2\.0-OpenSSH_7\.\d+': ('Recent SSH', 'MEDIUM', 'Check CVE-2024-6387'),
    r'Apache/1\.3\.\d+': ('Outdated Apache', 'HIGH', 'CVE-2004-2093'),
    r'Apache/2\.2\.\d+': ('Legacy Apache', 'MEDIUM', 'CVE-2011-3192'),
    r'Apache/2\.4\.([1-3]\d)': ('Apache 2.4.x', 'MEDIUM', 'CVE-2021-41773'),
    r'nginx/0\.([6-8]\.\d+)': ('Old NGINX', 'HIGH', 'CVE-2009-3898'),
    r'nginx/1\.([0-8]\.\d+)': ('NGINX 1.x', 'MEDIUM', 'CVE-2019-9516'),
    r'MySQL 5\.0\.\d+': ('Legacy MySQL', 'HIGH', 'CVE-2004-0835'),
    r'MySQL 5\.5\.\d+': ('MySQL 5.5', 'MEDIUM', 'CVE-2012-2122'),
    r'MySQL 5\.7\.\d+': ('MySQL 5.7', 'MEDIUM', 'CVE-2016-6662'),
    r'PostgreSQL 9\.([1-3]\.\d+)': ('Old Postgres', 'HIGH', 'CVE-2013-1899'),
    r'PostgreSQL 9\.4\.\d+': ('Postgres 9.4', 'MEDIUM', 'CVE-2018-1058'),
    r'OpenSSL 0\.9\.8': ('OpenSSL (Heartbleed)', 'CRITICAL', 'CVE-2014-0160'),
    r'OpenSSL 1\.0\.1': ('OpenSSL (POODLE)', 'HIGH', 'CVE-2014-3566'),
    r'phpMyAdmin 4\.([0-5]\.\d+)': ('phpMyAdmin', 'MEDIUM', 'CVE-2018-19970')
}

# Service detection database
SERVICE_DB = {
    21: {'name': 'ftp', 'probe': b'USER anonymous\r\n', 'pattern': r'([0-9]+) (.*)'},
    22: {'name': 'ssh', 'probe': b'SSH-2.0-GhostProbe\r\n', 'pattern': r'SSH-([0-9.]+)-([^\r\n]+)'},
    23: {'name': 'telnet', 'probe': b'\r\n', 'pattern': r'([^\r\n]+)'},
    25: {'name': 'smtp', 'probe': b'EHLO ghost.local\r\n', 'pattern': r'([0-9]+) (.*)'},
    53: {'name': 'dns', 'probe': b'\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x06google\x03com\x00\x00\x01\x00\x01', 'pattern': r''},
    80: {'name': 'http', 'probe': b'HEAD / HTTP/1.1\r\nHost: \r\n\r\n', 'pattern': r'Server: (.*)'},
    110: {'name': 'pop3', 'probe': b'USER test\r\n', 'pattern': r'\+OK (.*)'},
    111: {'name': 'rpcbind', 'probe': b'', 'pattern': r''},
    135: {'name': 'msrpc', 'probe': b'', 'pattern': r''},
    139: {'name': 'netbios-ssn', 'probe': b'', 'pattern': r''},
    143: {'name': 'imap', 'probe': b'A001 LOGIN test pass\r\n', 'pattern': r'\* OK (.*)'},
    443: {'name': 'https', 'probe': b'HEAD / HTTP/1.1\r\nHost: \r\n\r\n', 'pattern': r'Server: (.*)'},
    445: {'name': 'microsoft-ds', 'probe': b'', 'pattern': r''},
    993: {'name': 'imaps', 'probe': b'', 'pattern': r''},
    995: {'name': 'pop3s', 'probe': b'', 'pattern': r''},
    1080: {'name': 'socks', 'probe': b'', 'pattern': r''},
    1433: {'name': 'ms-sql-s', 'probe': b'\x12\x01\x00\x25\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00', 'pattern': r''},
    1521: {'name': 'oracle', 'probe': b'(CONNECT_DATA=(COMMAND=version))\r\n', 'pattern': r'Oracle (.*)'},
    3306: {'name': 'mysql', 'probe': b'\x0f\x01\x00\x00\x00\x01\x21\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00', 'pattern': r'([0-9.]+)-([^\0]+)'},
    3389: {'name': 'ms-wbt-server', 'probe': b'', 'pattern': r''},
    5432: {'name': 'postgresql', 'probe': b'\x00\x00\x00\x08\x00\x08\x00\x00\x00\x00', 'pattern': r'PostgreSQL ([0-9.]+)'},
    5900: {'name': 'vnc', 'probe': b'', 'pattern': r'RFB ([0-9.]+)'},
    6379: {'name': 'redis', 'probe': b'INFO\r\n', 'pattern': r'redis_version:([0-9.]+)'},
    8080: {'name': 'http-proxy', 'probe': b'HEAD / HTTP/1.1\r\nHost: \r\n\r\n', 'pattern': r'Server: (.*)'},
    8443: {'name': 'https-alt', 'probe': b'HEAD / HTTP/1.1\r\nHost: \r\n\r\n', 'pattern': r'Server: (.*)'},
    27017: {'name': 'mongod', 'probe': b'', 'pattern': r''}
}

# Port colours
PORT_COLORS = {
    'http': '#00aaff',
    'https': '#00aaff',
    'ssh': '#00ff88',
    'ftp': '#ffaa00',
    'smb': '#ff5500',
    'mysql': '#ffaa00',
    'postgresql': '#ffaa00',
    'default': '#aaaaaa'
}

# Critical ports for Metasploit
CRITICAL_PORTS = {
    445: 'auxiliary/scanner/smb/smb_ms17_010',
    3306: 'auxiliary/scanner/mysql/mysql_version',
    5432: 'auxiliary/scanner/postgres/postgres_version',
    1433: 'auxiliary/scanner/mssql/mssql_ping',
    22: 'auxiliary/scanner/ssh/ssh_version',
    80: 'auxiliary/scanner/http/http_version',
    443: 'auxiliary/scanner/http/http_version',
    3389: 'auxiliary/scanner/rdp/rdp_scanner'
}

# NSE script mapping
BASE_NSE_SCRIPTS = {
    21: ['ftp-anon'],
    22: ['ssh2-enum-algos', 'ssh-hostkey'],
    23: ['telnet-encryption', 'telnet-ntlm-info'],
    25: ['smtp-commands', 'smtp-enum-users'],
    53: ['dns-recursion', 'dns-zone-transfer'],
    80: ['http-title', 'http-methods', 'http-server-header'],
    110: ['pop3-capabilities'],
    111: ['rpc-grind'],
    135: ['msrpc-enum'],
    139: ['smb-os-discovery', 'smb-enum-shares'],
    143: ['imap-capabilities'],
    443: ['http-title', 'http-methods', 'http-server-header'],
    445: ['smb-os-discovery', 'smb-enum-shares', 'smb-protocols'],
    993: ['imap-capabilities'],
    995: ['pop3-capabilities'],
    1433: ['ms-sql-info'],
    1521: ['oracle-tns-version'],
    3306: ['mysql-info'],
    3389: ['rdp-enum-encryption'],
    5432: [],
    5900: ['vnc-info'],
    6379: ['redis-info'],
    8080: ['http-title', 'http-methods', 'http-server-header'],
    8443: ['http-title', 'http-methods', 'http-server-header'],
    27017: ['mongodb-info'],
}

BRUTEFORCE_SCRIPTS = {
    22: ['ssh-brute'],
    445: ['smb-brute'],
}

# Scan state enum
class ScanState(Enum):
    IDLE = "IDLE"
    DISCOVERING = "DISCOVERING"
    SCANNING = "SCANNING"
    DEEP_DIVE = "DEEP_DIVE"
    FINISHED = "FINISHED"

# Default configuration
DEFAULT_CONFIG = {
    "scanning": {
        "default_threads": 50,
        "default_timeout": 2,
        "stealth_delays": {"min": 0.05, "max": 0.5},
        "ports_top1000": list(range(1, 1001)),
        "udp_scan": False,
        "aggressive": False,
        "phantom_mode": False,
        "jitter": 0.1,
        "evasion": {
            "decoy": False,
            "decoy_count": 10,
            "idle_scan": False,
            "idle_zombie": "",
            "fragment": False,
            "mtu": 8,
            "source_port": None,
            "timing": "T3",
            "ack_fallback": False
        }
    },
    "tor": {
        "enabled": True,
        "ports": [9050, 9150],
        "control_port": 9051,
        "password": "",
        "rotation_threshold": 30
    },
    "spoofing": {
        "enabled": False,
        "decoys_default": 5,
        "fragment_size": 8,
        "iface": None
    },
    "detection": {
        "os_signatures": OS_SIGNATURES,
        "vuln_hints": VULN_HINTS,
        "os_enabled": True,
        "banner_grab_timeout": 5,
        "heuristic_os": True
    },
    "audit": {
        "bruteforce": False,
        "bruteforce_creds": ["admin:admin", "root:root", "user:password"]
    },
    "ai": {
        "impact_score_model": "rule_based",
        "use_ml": False
    },
    "logging": {
        "level": "INFO",
        "file": LOG_FILE,
        "console": True,
        "format": "%(asctime)s [%(levelname)s] %(message)s"
    },
    "gui": {
        "theme": "Dark Stealth",
        "window_size": WINDOW_SIZE,
        "auto_save_results": True,
        "refresh_rate": 100
    },
    "exports": {
        "formats": ["csv", "json", "html", "pdf"],
        "default_dir": REPORTS_DIR
    },
    "workspace": {
        "dir": WORKSPACE_DIR,
        "models": MODELS_DIR,
        "logs": LOGS_DIR,
        "reports": REPORTS_DIR,
        "evidence": EVIDENCE_DIR
    },
    "ghost": {
        "enabled": False,
        "fragmentation": 8,
        "timing_profile": "polite",
        "decoys": 5,
        "theme": "blue"
    }
}

# =============================================================================
# ENHANCED CONFIGURATION MANAGER
# =============================================================================
class ConfigManager:
    """Enhanced configuration manager with validation, backup, and recovery."""
    def __init__(self, config_path: str = CONFIG_FILE):
        self.config_path = config_path
        self.backup_path = f"{config_path}.backup"
        self.config = self._load_or_create()
        self._validate()
        self._ensure_directories()
        self._create_backup()

    def _ensure_directories(self):
        """Ensure all required directories exist."""
        for key, path in self.config.get('workspace', {}).items():
            if isinstance(path, str) and key.endswith('_dir'):
                try:
                    os.makedirs(path, exist_ok=True)
                except Exception as e:
                    logging.error(f"Failed to create directory {path}: {e}")
                    self.config['workspace'][key] = getattr(self, key.upper(), path)

    def _create_backup(self):
        """Create a backup of the current configuration."""
        try:
            if os.path.exists(self.config_path):
                shutil.copy2(self.config_path, self.backup_path)
        except Exception as e:
            logging.warning(f"Failed to create config backup: {e}")

    def _load_or_create(self) -> Dict:
        """Load existing configuration or create new one with defaults."""
        if os.path.exists(self.config_path):
            try:
                with open(self.config_path, 'r', encoding='utf-8') as f:
                    loaded = json.load(f)
                logging.info(f"Configuration loaded from {self.config_path}")
                return self._merge_defaults(loaded)
            except json.JSONDecodeError as e:
                logging.error(f"Invalid JSON in config file: {e}")
                return self._load_backup_or_defaults()
            except Exception as e:
                logging.error(f"Error loading config: {e}. Using backup or defaults.")
                return self._load_backup_or_defaults()
        else:
            logging.info(f"Config file {self.config_path} not found. Creating with defaults.")
            return DEFAULT_CONFIG.copy()

    def _load_backup_or_defaults(self) -> Dict:
        """Try to load backup configuration or use defaults."""
        if os.path.exists(self.backup_path):
            try:
                with open(self.backup_path, 'r', encoding='utf-8') as f:
                    backup = json.load(f)
                logging.info("Loaded configuration from backup")
                return self._merge_defaults(backup)
            except Exception as e:
                logging.error(f"Failed to load backup: {e}")
        return DEFAULT_CONFIG.copy()

    def _merge_defaults(self, loaded: Dict) -> Dict:
        """Recursively merge loaded config with defaults."""
        def merge(d1, d2):
            for k, v in d2.items():
                if isinstance(v, dict) and k in d1 and isinstance(d1[k], dict):
                    d1[k] = merge(d1[k], v)
                else:
                    d1[k] = v
            return d1
        return merge(loaded.copy(), DEFAULT_CONFIG)

    def _validate(self):
        """Validate configuration structure and values."""
        required_sections = ["scanning", "tor", "detection", "logging", "gui", "audit"]
        for section in required_sections:
            if section not in self.config:
                raise ValueError(f"Missing required config section: {section}")

        # Validate numeric values
        numeric_configs = {
            'scanning.default_threads': (1, 500),
            'scanning.default_timeout': (1, 30),
            'gui.refresh_rate': (50, 1000),
            'tor.rotation_threshold': (10, 100)
        }
        
        for key, (min_val, max_val) in numeric_configs.items():
            value = self.get(key)
            if not isinstance(value, (int, float)) or not (min_val <= value <= max_val):
                logging.warning(f"Invalid value for {key}: {value}. Using default.")
                keys = key.split('.')
                default_val = DEFAULT_CONFIG
                for k in keys:
                    default_val = default_val.get(k, {})
                if isinstance(default_val, (int, float)):
                    self.set(key, default_val)

        logging.info("Configuration validation passed.")

    def get(self, key: str, default: Any = None) -> Any:
        """Get configuration value with dot notation."""
        keys = key.split('.')
        value = self.config
        for k in keys:
            if isinstance(value, dict) and k in value:
                value = value[k]
            else:
                return default
        return value

    def set(self, key: str, value: Any):
        """Set configuration value with dot notation."""
        keys = key.split('.')
        current = self.config
        for k in keys[:-1]:
            if k not in current:
                current[k] = {}
            current = current[k]
        current[keys[-1]] = value

    def save(self, parent_widget=None) -> bool:
        """Save configuration with error handling and backup."""
        try:
            self._create_backup()
            temp_path = f"{self.config_path}.tmp"
            with open(temp_path, 'w', encoding='utf-8') as f:
                json.dump(self.config, f, indent=4, sort_keys=True)
            if os.name == 'nt':
                if os.path.exists(self.config_path):
                    os.remove(self.config_path)
            os.rename(temp_path, self.config_path)
            logging.info(f"Configuration saved to {self.config_path}")
            return True
        except Exception as e:
            msg = f"Failed to save config: {e}"
            logging.error(msg)
            if parent_widget:
                from tkinter import messagebox
                messagebox.showerror("Permission Error", 
                                     f"Cannot write to {self.config_path}\nPlease check permissions.", 
                                     parent=parent_widget)
            else:
                print(msg)
            return False

    def reset_to_defaults(self) -> bool:
        """Reset configuration to defaults."""
        try:
            self._create_backup()
            self.config = DEFAULT_CONFIG.copy()
            return self.save()
        except Exception as e:
            logging.error(f"Failed to reset configuration: {e}")
            return False
