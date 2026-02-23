#!/usr/bin/python3


#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Sistema de logging global y watchdog de componentes.
(Archivo renombrado para evitar conflicto con el módulo estándar logging)
"""

import logging
import sys
import threading
import queue
import time
from typing import Dict, Set, List, Tuple, Optional
from enum import Enum
from dataclasses import dataclass

LOG_FILE = None  # Se definirá después de cargar config, pero se usa más adelante

class ErrorSeverity(Enum):
    """Error severity levels for better categorization."""
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

class ErrorCategory(Enum):
    """Error categories for better classification."""
    DATABASE = "DATABASE"
    NETWORK = "NETWORK"
    GUI = "GUI"
    SCANNING = "SCANNING"
    CONFIGURATION = "CONFIGURATION"
    SYSTEM = "SYSTEM"
    THREADING = "THREADING"
    IMPORT = "IMPORT"
    PERMISSION = "PERMISSION"
    TIMEOUT = "TIMEOUT"

@dataclass
class ErrorReport:
    """Structured error report for better analysis."""
    timestamp: float
    category: ErrorCategory
    severity: ErrorSeverity
    component: str
    message: str
    exception_type: Optional[str] = None
    traceback: Optional[str] = None
    resolution_hint: Optional[str] = None

class WatchdogLogger:
    """Singleton that captures logs and makes them available to GUI."""
    _instance = None
    _lock = threading.Lock()
    
    def __new__(cls):
        with cls._lock:
            if cls._instance is None:
                cls._instance = super().__new__(cls)
                cls._instance._initialized = False
            return cls._instance
    
    def __init__(self):
        if self._initialized:
            return
        self._initialized = True
        self.log_queue = queue.Queue()
        self.debug_mode = False
        self._setup_logging()
    
    def _setup_logging(self):
        class QueueHandler(logging.Handler):
            def __init__(self, log_queue):
                super().__init__()
                self.log_queue = log_queue
            def emit(self, record):
                self.log_queue.put(record)
        
        root_logger = logging.getLogger()
        root_logger.setLevel(logging.DEBUG if self.debug_mode else logging.WARNING)
        
        for handler in root_logger.handlers[:]:
            root_logger.removeHandler(handler)
        
        queue_handler = QueueHandler(self.log_queue)
        queue_handler.setLevel(logging.DEBUG)
        root_logger.addHandler(queue_handler)
        
        # File handler (si LOG_FILE está definido)
        if LOG_FILE:
            file_handler = logging.FileHandler(LOG_FILE, encoding='utf-8')
            file_handler.setFormatter(logging.Formatter('%(asctime)s [%(levelname)s] %(message)s'))
            file_handler.setLevel(logging.DEBUG)
            root_logger.addHandler(file_handler)
        
        console_handler = logging.StreamHandler(sys.stdout)
        console_handler.setFormatter(logging.Formatter('%(asctime)s [%(levelname)s] %(message)s'))
        console_handler.setLevel(logging.INFO)
        root_logger.addHandler(console_handler)
        
        # Silenciar librerías ruidosas
        logging.getLogger("socks").setLevel(logging.ERROR)
        logging.getLogger("urllib3").setLevel(logging.ERROR)
        logging.getLogger("requests").setLevel(logging.ERROR)
        logging.getLogger("matplotlib").setLevel(logging.ERROR)
    
    def set_debug_mode(self, enabled: bool):
        self.debug_mode = enabled
        root_logger = logging.getLogger()
        root_logger.setLevel(logging.DEBUG if enabled else logging.WARNING)
        for handler in root_logger.handlers:
            if isinstance(handler, logging.StreamHandler) and handler is not sys.stderr:
                handler.setLevel(logging.DEBUG if enabled else logging.WARNING)
        logging.info(f"Debug mode {'enabled' if enabled else 'disabled'}")
    
    def get_queue(self):
        return self.log_queue

def global_exception_handler(exc_type, exc_value, exc_traceback):
    logging.critical("Uncaught exception", exc_info=(exc_type, exc_value, exc_traceback))

# =============================================================================
# WATCHDOG INTEGRAL – GHOST WATCHDOG (singleton)
# =============================================================================
class GhostWatchdog:
    """Monitors heartbeats of all critical components."""
    _instance = None
    _lock = threading.Lock()

    def __new__(cls):
        with cls._lock:
            if cls._instance is None:
                cls._instance = super().__new__(cls)
                cls._instance._initialized = False
            return cls._instance

    def __init__(self):
        if self._initialized:
            return
        self._initialized = True
        self._heartbeats = {}
        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._error_history: List[ErrorReport] = []
        self._max_error_history = 100
        self._scan_processes: Dict[str, Dict] = {}  # Track active scan processes
        self._thread = threading.Thread(target=self._monitor_loop, daemon=True)
        self._thread.name = "GhostWatchdog.monitor"
        self._thread.start()
        logging.warning("GhostWatchdog started (heartbeat timeout 60s)")

    def heartbeat(self, component: str, description: str = ""):
        """Record a heartbeat for a component."""
        with self._lock:
            self._heartbeats[component] = (time.time(), description)
            logging.warning(f"Heartbeat: {component} - {description}")

    def start_scan_process(self, scan_id: str, target: str, scan_type: str = "network"):
        """Start tracking a scan process."""
        with self._lock:
            self._scan_processes[scan_id] = {
                "target": target,
                "scan_type": scan_type,
                "start_time": time.time(),
                "current_phase": "initializing",
                "phase_start_time": time.time(),
                "progress": 0,
                "status": "running",
                "hosts_discovered": 0,
                "ports_found": 0,
                "services_detected": 0,
                "vulnerabilities_found": 0,
                "last_update": time.time(),
                "phases_completed": [],
                "errors": []
            }
        logging.info(f"🔍 Started {scan_type} scan of {target} (ID: {scan_id})")

    def update_scan_phase(self, scan_id: str, phase: str, progress: int = 0, details: str = ""):
        """Update the current phase of a scan process."""
        with self._lock:
            if scan_id in self._scan_processes:
                process = self._scan_processes[scan_id]
                
                # Record previous phase completion
                if process["current_phase"] != phase:
                    prev_phase = process["current_phase"]
                    if prev_phase not in process["phases_completed"]:
                        process["phases_completed"].append(prev_phase)
                    process["phase_start_time"] = time.time()
                
                # Update current phase
                process["current_phase"] = phase
                process["progress"] = progress
                process["last_update"] = time.time()
                
        phase_emoji = {
            "initializing": "🚀",
            "network_discovery": "🔍", 
            "service_detection": "🔧",
            "os_detection": "💻",
            "vulnerability_scan": "🛡️",
            "ai_analysis": "🤖",
            "completed": "✅",
            "failed": "❌",
            "aborted": "⏹️"
        }.get(phase, "📊")
        
        logging.info(f"{phase_emoji} Scan {scan_id}: {phase} ({progress}%) - {details}")

    def update_scan_stats(self, scan_id: str, hosts: int = None, ports: int = None, 
                         services: int = None, vulnerabilities: int = None):
        """Update scan statistics."""
        with self._lock:
            if scan_id in self._scan_processes:
                process = self._scan_processes[scan_id]
                if hosts is not None:
                    process["hosts_discovered"] = hosts
                if ports is not None:
                    process["ports_found"] = ports
                if services is not None:
                    process["services_detected"] = services
                if vulnerabilities is not None:
                    process["vulnerabilities_found"] = vulnerabilities
                process["last_update"] = time.time()

    def complete_scan_process(self, scan_id: str, status: str = "completed", reason: str = ""):
        """Mark a scan process as completed."""
        with self._lock:
            if scan_id in self._scan_processes:
                process = self._scan_processes[scan_id]
                process["status"] = status
                process["end_time"] = time.time()
                process["duration"] = process["end_time"] - process["start_time"]
                process["completion_reason"] = reason
                
                # Add final phase if not already completed
                if process["current_phase"] not in process["phases_completed"]:
                    process["phases_completed"].append(process["current_phase"])
        
        duration = f"{process['duration']:.1f}s" if 'process' in locals() and 'duration' in process else "unknown"
        status_emoji = "✅" if status == "completed" else "❌" if status == "failed" else "⏹️"
        
        logging.info(f"{status_emoji} Scan {scan_id} {status} in {duration} - {reason}")
        logging.info(f"📊 Final stats: {process['hosts_discovered']} hosts, {process['ports_found']} ports, {process['services_detected']} services")

    def get_scan_process_info(self, scan_id: str) -> Optional[Dict]:
        """Get detailed information about a scan process."""
        with self._lock:
            return self._scan_processes.get(scan_id)

    def get_active_scans(self) -> List[Dict]:
        """Get information about all active scan processes."""
        with self._lock:
            return [
                {
                    "scan_id": scan_id,
                    "target": info["target"],
                    "scan_type": info["scan_type"],
                    "current_phase": info["current_phase"],
                    "progress": info["progress"],
                    "duration": time.time() - info["start_time"],
                    "hosts_discovered": info["hosts_discovered"],
                    "ports_found": info["ports_found"]
                }
                for scan_id, info in self._scan_processes.items()
                if info["status"] == "running"
            ]

    def get_scan_summary(self) -> Dict:
        """Get a summary of all scan processes."""
        with self._lock:
            active_scans = len([s for s in self._scan_processes.values() if s["status"] == "running"])
            completed_scans = len([s for s in self._scan_processes.values() if s["status"] == "completed"])
            failed_scans = len([s for s in self._scan_processes.values() if s["status"] in ["failed", "aborted"]])
            
            total_hosts = sum(s["hosts_discovered"] for s in self._scan_processes.values())
            total_ports = sum(s["ports_found"] for s in self._scan_processes.values())
            
            return {
                "active_scans": active_scans,
                "completed_scans": completed_scans,
                "failed_scans": failed_scans,
                "total_hosts_discovered": total_hosts,
                "total_ports_found": total_ports,
                "recent_scans": [
                    {
                        "scan_id": scan_id,
                        "target": info["target"],
                        "status": info["status"],
                        "current_phase": info["current_phase"],
                        "duration": time.time() - info["start_time"] if info["status"] == "running" else info.get("duration", 0)
                    }
                    for scan_id, info in list(self._scan_processes.items())[-5:]  # Last 5 scans
                ]
            }

    def report_error(self, category: ErrorCategory, severity: ErrorSeverity,
                    component: str, message: str, exception: Optional[Exception] = None,
                    resolution_hint: Optional[str] = None):
        """Report a categorized error for better diagnosis."""
        import traceback

        error_report = ErrorReport(
            timestamp=time.time(),
            category=category,
            severity=severity,
            component=component,
            message=message,
            exception_type=type(exception).__name__ if exception else None,
            traceback=traceback.format_exc() if exception else None,
            resolution_hint=resolution_hint or self._generate_resolution_hint(category, message)
        )

        with self._lock:
            self._error_history.append(error_report)
            # Keep only recent errors
            if len(self._error_history) > self._max_error_history:
                self._error_history.pop(0)

        # Log the error with appropriate level
        log_method = {
            ErrorSeverity.LOW: logging.info,
            ErrorSeverity.MEDIUM: logging.warning,
            ErrorSeverity.HIGH: logging.error,
            ErrorSeverity.CRITICAL: logging.critical
        }.get(severity, logging.error)

        log_method(f"[{category.value}] {component}: {message}")
        if resolution_hint:
            logging.info(f"💡 Resolution hint: {resolution_hint}")

    def _generate_resolution_hint(self, category: ErrorCategory, message: str) -> str:
        """Generate automatic resolution hints based on error category and message."""
        hints = {
            ErrorCategory.DATABASE: {
                "SQLite objects created in a thread": "Database operations must be done in the same thread",
                "no such table": "Database schema not initialized properly",
                "database is locked": "Close other database connections"
            },
            ErrorCategory.GUI: {
                "name 'ConfigManager' is not defined": "Import ConfigManager at the top of the file",
                "display": "Run with 'xvfb-run -a python3 war_room_gui.py' for headless environments"
            },
            ErrorCategory.SCANNING: {
                "reconnaissance_core": "Module was removed - check imports",
                "Nmap not found": "Install nmap: sudo apt install nmap"
            },
            ErrorCategory.IMPORT: {
                "No module named": "Install missing package or check Python path",
                "ImportError": "Check module dependencies and installation"
            },
            ErrorCategory.PERMISSION: {
                "Permission denied": "Run with sudo or check file permissions",
                "access denied": "Check user permissions for the operation"
            },
            ErrorCategory.THREADING: {
                "cannot join current thread": "Threading issue - check thread lifecycle",
                "thread": "Review threading implementation"
            }
        }

        category_hints = hints.get(category, {})
        for key, hint in category_hints.items():
            if key.lower() in message.lower():
                return hint

        # Generic hints by category
        generic_hints = {
            ErrorCategory.DATABASE: "Check database connection and schema",
            ErrorCategory.NETWORK: "Verify network connectivity and target accessibility",
            ErrorCategory.GUI: "Check GUI dependencies and display configuration",
            ErrorCategory.SCANNING: "Verify scanning tools are installed and accessible",
            ErrorCategory.CONFIGURATION: "Check configuration files and parameters",
            ErrorCategory.SYSTEM: "Check system resources and permissions",
            ErrorCategory.THREADING: "Review thread synchronization and lifecycle",
            ErrorCategory.IMPORT: "Check Python packages and import paths",
            ErrorCategory.PERMISSION: "Verify user permissions and access rights",
            ErrorCategory.TIMEOUT: "Increase timeout values or check system performance"
        }

        return generic_hints.get(category, "Check logs for more details")

    def get_error_history(self, category: Optional[ErrorCategory] = None,
                         severity: Optional[ErrorSeverity] = None,
                         limit: int = 10) -> List[ErrorReport]:
        """Get filtered error history."""
        with self._lock:
            errors = self._error_history.copy()

        if category:
            errors = [e for e in errors if e.category == category]
        if severity:
            errors = [e for e in errors if e.severity == severity]

        return errors[-limit:] if limit > 0 else errors

    def get_error_summary(self) -> Dict:
        """Get summary of errors by category and severity."""
        with self._lock:
            summary = {
                "total_errors": len(self._error_history),
                "by_category": {},
                "by_severity": {},
                "recent_errors": [e.message for e in self._error_history[-5:]]
            }

            for error in self._error_history:
                cat = error.category.value
                sev = error.severity.value

                summary["by_category"][cat] = summary["by_category"].get(cat, 0) + 1
                summary["by_severity"][sev] = summary["by_severity"].get(sev, 0) + 1

            return summary

    def remove_component(self, component: str):
        """Remove a component from heartbeat tracking."""
        with self._lock:
            if component in self._heartbeats:
                del self._heartbeats[component]

    def _monitor_loop(self):
        """Periodically check heartbeats for timeouts."""
        while not self._stop_event.is_set():
            time.sleep(60)
            now = time.time()
            with self._lock:
                to_remove = []
                for comp, (last, desc) in self._heartbeats.items():
                    if now - last > 60:
                        if "finished" in desc.lower():
                            to_remove.append(comp)
                        else:
                            logging.critical(f"Watchdog: Component '{comp}' stuck at: {desc} (last heartbeat >60s ago)")
                for comp in to_remove:
                    del self._heartbeats[comp]

    def stop(self):
        self._stop_event.set()
        self._thread.join(timeout=1)
