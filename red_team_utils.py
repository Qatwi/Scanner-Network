#!/usr/bin/python3

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Utilidades generales: instalación de herramientas, locks, pre‑flight check.
"""

import os
import sys
import subprocess
import logging
import threading
import time
import fcntl
import signal
from typing import Set

# Para los mensajes de Tkinter en pre_flight_check (sin customtkinter)
import tkinter as tk
from tkinter import messagebox

# Flags de disponibilidad de herramientas (se actualizan desde main)
NMAP_AVAILABLE = subprocess.run(["nmap", "-V"], capture_output=True).returncode == 0
MSF_AVAILABLE = subprocess.run(["msfconsole", "-V"], capture_output=True).returncode == 0
TOR_AVAILABLE = subprocess.run(["tor", "--version"], capture_output=True).returncode == 0
PROXYCHAINS_AVAILABLE = subprocess.run(["proxychains4", "-h"], capture_output=True).returncode == 0

# Initial package availability checks
try:
    import scapy.all
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
try:
    import socks
    SOCKS_AVAILABLE = True
except ImportError:
    SOCKS_AVAILABLE = False
try:
    from stem import Signal
    STEM_AVAILABLE = True
except ImportError:
    STEM_AVAILABLE = False
try:
    from pymetasploit3.msfrpc import MsfRpcClient
    MSFRPC_AVAILABLE = True
except ImportError:
    MSFRPC_AVAILABLE = False
try:
    import psutil
    PSUTIL_AVAILABLE = True
except ImportError:
    PSUTIL_AVAILABLE = False

logging.info(f"Initial tool availability: Nmap={NMAP_AVAILABLE}, Metasploit={MSF_AVAILABLE}, Tor={TOR_AVAILABLE}, Proxychains={PROXYCHAINS_AVAILABLE}")
logging.info(f"Python packages: Scapy={SCAPY_AVAILABLE}, PySocks={SOCKS_AVAILABLE}, Stem={STEM_AVAILABLE}, pymetasploit3={MSFRPC_AVAILABLE}")

# =============================================================================
# TOOL INSTALLER
# =============================================================================
class ToolInstaller:
    @staticmethod
    def check_and_install(parent, tool_name: str) -> bool:
        """Check if tool is installed, if not, ask user and attempt to install."""
        global NMAP_AVAILABLE, MSF_AVAILABLE, TOR_AVAILABLE, PROXYCHAINS_AVAILABLE

        if tool_name == "nmap" and NMAP_AVAILABLE:
            return True
        if tool_name == "msfconsole" and MSF_AVAILABLE:
            return True
        if tool_name == "tor" and ToolInstaller._is_tor_installed():
            return True
        if tool_name == "proxychains4" and PROXYCHAINS_AVAILABLE:
            return True

        msg = f"{tool_name} is not installed. Do you want to attempt installation? (requires root privileges)"
        if not messagebox.askyesno("Missing Tool", msg, parent=parent):
            return False

        if os.geteuid() != 0:
            sudo_available = ToolInstaller._check_sudo()
            if not sudo_available:
                messagebox.showerror("Error", "Root or sudo required for installation.", parent=parent)
                return False

        pkg_map = {
            "nmap": "nmap",
            "msfconsole": "metasploit-framework",
            "tor": "tor",
            "proxychains4": "proxychains4"
        }
        pkg = pkg_map.get(tool_name, tool_name)

        if os.path.exists("/usr/bin/apt"):
            install_cmd = ["apt", "install", "-y", pkg]
        elif os.path.exists("/usr/bin/yum"):
            install_cmd = ["yum", "install", "-y", pkg]
        elif os.path.exists("/usr/bin/dnf"):
            install_cmd = ["dnf", "install", "-y", pkg]
        elif os.path.exists("/usr/bin/pacman"):
            pkg = pkg if tool_name != "msfconsole" else "metasploit"
            install_cmd = ["pacman", "-S", "--noconfirm", pkg]
        elif os.path.exists("/usr/bin/zypper"):
            install_cmd = ["zypper", "install", "-y", pkg]
        else:
            messagebox.showerror("Error", "Unsupported package manager. Please install manually.", parent=parent)
            return False

        if os.geteuid() != 0:
            install_cmd = ["sudo"] + install_cmd

        try:
            logging.info(f"Attempting to install {tool_name} with command: {' '.join(install_cmd)}")
            proc = subprocess.run(install_cmd, capture_output=True, text=True)
            if proc.returncode == 0:
                messagebox.showinfo("Success", f"{tool_name} installed successfully.", parent=parent)
                return True
            else:
                messagebox.showerror("Error", f"Installation failed: {proc.stderr}", parent=parent)
                return False
        except Exception as e:
            messagebox.showerror("Error", f"Installation error: {e}", parent=parent)
            return False

    @staticmethod
    def _is_tor_installed() -> bool:
        try:
            subprocess.run(["tor", "--version"], capture_output=True, check=True)
            return True
        except:
            return False

    @staticmethod
    def _check_sudo() -> bool:
        try:
            subprocess.run(["sudo", "-v"], capture_output=True, check=True)
            return True
        except:
            return False

# =============================================================================
# PYTHON PACKAGE INSTALLER
# =============================================================================
def install_python_packages():
    """
    Check for missing Python packages (scapy, pysocks, stem, pymetasploit3, psutil)
    and offer to install them via pip.
    """
    global SCAPY_AVAILABLE, SOCKS_AVAILABLE, STEM_AVAILABLE, MSFRPC_AVAILABLE, PSUTIL_AVAILABLE

    missing_pkgs = []
    if not SCAPY_AVAILABLE:
        missing_pkgs.append("scapy")
    if not SOCKS_AVAILABLE:
        missing_pkgs.append("pysocks")
    if not STEM_AVAILABLE:
        missing_pkgs.append("stem")
    if not MSFRPC_AVAILABLE:
        missing_pkgs.append("pymetasploit3")
    if not PSUTIL_AVAILABLE:
        missing_pkgs.append("psutil")

    if not missing_pkgs:
        return True

    root = tk.Tk()
    root.withdraw()

    msg = f"Missing Python packages: {', '.join(missing_pkgs)}.\n\nDo you want to install them now using pip? (recommended)"
    if not messagebox.askyesno("Missing Python Packages", msg, parent=root):
        root.destroy()
        return False

    root.destroy()

    in_venv = (hasattr(sys, 'real_prefix') or 
               (hasattr(sys, 'base_prefix') and sys.base_prefix != sys.prefix))

    install_success = True
    for pkg in missing_pkgs:
        try:
            logging.info(f"Installing {pkg} via pip...")
            subprocess.run([sys.executable, "-m", "pip", "install", "--upgrade", "pip"], 
                           check=True, capture_output=True)
            cmd = [sys.executable, "-m", "pip", "install"]
            if not in_venv and os.geteuid() != 0:
                cmd.append("--user")
            cmd.append(pkg)
            result = subprocess.run(cmd, check=True, capture_output=True, text=True)
            logging.info(f"{pkg} installed successfully.")
        except subprocess.CalledProcessError as e:
            logging.error(f"Failed to install {pkg}: {e}")
            install_success = False

    if install_success:
        # Re‑import to update availability flags (simplified)
        try:
            import scapy.all
            SCAPY_AVAILABLE = True
        except:
            pass
        try:
            import socks
            SOCKS_AVAILABLE = True
        except:
            pass
        try:
            from stem import Signal
            STEM_AVAILABLE = True
        except:
            pass
        try:
            from pymetasploit3.msfrpc import MsfRpcClient
            MSFRPC_AVAILABLE = True
        except:
            pass
        try:
            import psutil
            PSUTIL_AVAILABLE = True
        except:
            pass
        return True
    else:
        messagebox.showerror("Error", "Some Python packages could not be installed. Some features may be limited.")
        return False

# =============================================================================
# PRE‑FLIGHT CHECK
# =============================================================================
def pre_flight_check():
    """
    Check for required external tools and Python packages before starting the GUI.
    """
    global NMAP_AVAILABLE, MSF_AVAILABLE, TOR_AVAILABLE, PROXYCHAINS_AVAILABLE

    missing_tools = []
    if not NMAP_AVAILABLE:
        missing_tools.append("nmap")
    if not MSF_AVAILABLE:
        missing_tools.append("metasploit-framework")
    if not TOR_AVAILABLE:
        missing_tools.append("tor")
    if not PROXYCHAINS_AVAILABLE:
        missing_tools.append("proxychains4")

    if missing_tools:
        root = tk.Tk()
        root.withdraw()

        msg = f"Missing essential tools: {', '.join(missing_tools)}.\n\nDo you want to attempt automatic installation now? (requires sudo privileges)"
        if not messagebox.askyesno("Missing Tools", msg, parent=root):
            root.destroy()
            return False

        root.destroy()

        if os.geteuid() != 0:
            try:
                subprocess.run(["sudo", "-v"], check=True, capture_output=True)
            except (subprocess.SubprocessError, FileNotFoundError):
                messagebox.showerror("Error", "Sudo is required for installation. Please install manually.")
                return False

        install_success = True
        for tool in missing_tools:
            pkg_map = {
                "nmap": "nmap",
                "metasploit-framework": "metasploit-framework",
                "tor": "tor",
                "proxychains4": "proxychains4"
            }
            pkg = pkg_map.get(tool, tool)
            try:
                logging.info(f"Attempting to install {tool}...")
                subprocess.run(["sudo", "apt", "update"], check=True, capture_output=True)
                subprocess.run(["sudo", "apt", "install", "-y", pkg], check=True, capture_output=True)
                logging.info(f"{tool} installed successfully.")
            except subprocess.SubprocessError as e:
                logging.error(f"Failed to install {tool}: {e}")
                install_success = False

        if install_success:
            # Update availability flags after installation
            NMAP_AVAILABLE = subprocess.run(["nmap", "-V"], capture_output=True).returncode == 0
            MSF_AVAILABLE = subprocess.run(["msfconsole", "-V"], capture_output=True).returncode == 0
            TOR_AVAILABLE = subprocess.run(["tor", "--version"], capture_output=True).returncode == 0
            PROXYCHAINS_AVAILABLE = subprocess.run(["proxychains4", "-h"], capture_output=True).returncode == 0
            
            logging.info(f"Tool availability updated: Nmap={NMAP_AVAILABLE}, Metasploit={MSF_AVAILABLE}, Tor={TOR_AVAILABLE}, Proxychains={PROXYCHAINS_AVAILABLE}")
        else:
            messagebox.showerror("Error", "Some tools could not be installed. Please install them manually.")
            return False

    return install_python_packages()

# =============================================================================
# INSTANCE LOCK
# =============================================================================
lock_fd = None

def acquire_lock(lock_file: str) -> bool:
    global lock_fd
    try:
        lock_fd = open(lock_file, 'w')
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except (IOError, OSError):
        return False

def release_lock(lock_file: str):
    global lock_fd
    if lock_fd is not None:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
            lock_fd.close()
        except ValueError:
            pass
        finally:
            lock_fd = None
            try:
                os.unlink(lock_file)
            except FileNotFoundError:
                pass

# =============================================================================
# THREAD MONITOR
# =============================================================================
class ThreadMonitor:
    """Monitors the number of active threads and reports if any disappear unexpectedly."""
    def __init__(self, expected_threads_func):
        self.expected_func = expected_threads_func
        self._stop_event = threading.Event()
        self._thread = threading.Thread(target=self._monitor_loop, daemon=True)
        self._thread.name = "ThreadMonitor"
        self._thread.start()
        logging.info("ThreadMonitor started")

    def _monitor_loop(self):
        while not self._stop_event.is_set():
            time.sleep(5)
            try:
                alive_threads = {t.name for t in threading.enumerate()}
                expected = self.expected_func()
                expected.discard("ThreadMonitor")
                missing = expected - alive_threads
                if missing:
                    logging.critical(f"ThreadMonitor: Missing expected threads: {missing}")
            except Exception as e:
                logging.error(f"ThreadMonitor error: {e}")

    def stop(self):
        self._stop_event.set()
        self._thread.join(timeout=1)

# =============================================================================
# SIGNAL HANDLER (se usará en main)
# =============================================================================
_shutdown_in_progress = False

def global_shutdown_handler(signum, frame, app=None):
    global _shutdown_in_progress
    if _shutdown_in_progress:
        print("\nForced exit.")
        os._exit(1)
    _shutdown_in_progress = True
    print("\nShutdown signal received, stopping scan and exiting...")
    if app and app.scanning:
        app.stop_scan()
    time.sleep(0.5)
    os._exit(0)
