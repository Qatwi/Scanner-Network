#!/usr/bin/python3

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Interfaz gráfica con customtkinter, widgets personalizados y hilos de escaneo.
"""

import sys
import os
import threading
import queue
import time
import random
import re
import json
import logging
import socket
import ipaddress
from datetime import datetime
from typing import Dict, List, Optional, Tuple, Any

import customtkinter as ctk
from tkinter import messagebox, filedialog
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
from matplotlib.figure import Figure

# Opcionales
try:
    import squarify
    SQUARIFY_AVAILABLE = True
except ImportError:
    SQUARIFY_AVAILABLE = False

try:
    from PIL import ImageGrab
    PIL_AVAILABLE = True
except ImportError:
    PIL_AVAILABLE = False

from scan_database import TempScanDatabase

from data_ops import PersistenceManager
from red_team_utils import NMAP_AVAILABLE, TOR_AVAILABLE, ToolInstaller
from red_team_config import ScanState, ConfigManager
from ops_logging import GhostWatchdog

# Add scanner imports
from exploitation_engine import AutonomousScannerEngine

# =============================================================================
# CUSTOM WIDGETS
# =============================================================================
class GlowFrame(ctk.CTkFrame):
    def __init__(self, master, color="#00aaff", **kwargs):
        # Remove color from kwargs to avoid passing it to CTkFrame
        if 'color' in kwargs:
            kwargs.pop('color')
        super().__init__(master, **kwargs)
        self.configure(fg_color="#0d1117", border_width=2, border_color=color)

class ConsoleText(ctk.CTkTextbox):
    # ...
    pass

class Toast(ctk.CTkToplevel):
    # ...
    pass

class NetworkTopologyMap(ctk.CTkCanvas):
    # ...
    pass

class HostDeepDivePanel(ctk.CTkToplevel):
    # ...
    pass

class SessionCard(ctk.CTkFrame):
    # ...
    pass

# =============================================================================
# SCAN THREADS
# =============================================================================
class ScanThread(threading.Thread):
    def __init__(self, target, options, config, result_queue, progress_callback):
        super().__init__(daemon=True)
        self.target = target
        self.options = options
        self.config = config
        self.result_queue = result_queue
        self.progress_callback = progress_callback
        self.scanner = None
        self.stop_event = threading.Event()
        self.exception = None

    def run(self):
        try:
            import subprocess
            import time

            # Import basic scanner components
            from exploitation_engine import NmapExecutionEngine, AutonomousScannerEngine

            # Create database in scanner thread to avoid SQLite threading issues
            from scan_database import TempScanDatabase
            database = TempScanDatabase()

            # Create scanner instance
            self.scanner = AutonomousScannerEngine(self.config)
            self.scanner.result_callback = self._on_result
            self.scanner.progress_callback = self.progress_callback

            # Pass database instance to scanner
            self.scanner.database = database

            # Initialize scan process tracking in watchdog
            from ops_logging import GhostWatchdog
            scan_id = f"scan_{int(time.time())}"
            GhostWatchdog().start_scan_process(scan_id, self.target, "network")
            GhostWatchdog().update_scan_phase(scan_id, "initializing", 0, "Setting up scan components")

            # Start scanning
            self._on_result(("status", "Initializing scanner..."))
            GhostWatchdog().update_scan_phase(scan_id, "network_discovery", 10, "Starting network discovery")
            self.scanner.scan_network(self.target, self.options)

            # Wait for completion or stop signal
            while not self.stop_event.is_set() and not self.scanner.is_finished():
                time.sleep(0.1)

            if self.stop_event.is_set():
                self._on_result(("status", "Scan stopped by user"))
            else:
                self._on_result(("complete", self.scanner.get_results()))

        except Exception as e:
            self.exception = e
            self._on_result(("error", str(e)))
            logging.error(f"ScanThread error: {e}")

    def stop(self):
        if self.scanner:
            self.scanner.stop()
        self.stop_event.set()

    def _on_result(self, msg, priority=2):
        self.result_queue.put(msg)

class VulnScanThread(threading.Thread):
    def __init__(self, scan_results, config, result_queue, msf_queue, pending_callback, progress_callback):
        super().__init__(daemon=True)
        self.scan_results = scan_results
        self.config = config
        self.result_queue = result_queue
        self.msf_queue = msf_queue
        self.pending_callback = pending_callback
        self.progress_callback = progress_callback
        self.scanner = None
        self.stop_event = threading.Event()
        self.exception = None

    def run(self):
        try:
            import time

            # Import vulnerability scanner
            from exploitation_engine import VulnScannerEngine

            # Create vulnerability scanner instance
            self.scanner = VulnScannerEngine(self.config)
            self.scanner.result_callback = self._on_result
            self.scanner.msf_output_callback = self._msf_output

            # Start vulnerability scanning
            self._on_result(("status", "Starting vulnerability analysis..."))
            self.scanner.scan_vulnerabilities(self.scan_results)

            # Wait for completion or stop signal
            while not self.stop_event.is_set() and not self.scanner.is_finished():
                time.sleep(0.1)

            if self.stop_event.is_set():
                self._on_result(("status", "Vulnerability scan stopped by user"))
            else:
                self._on_result(("vuln_complete", self.scanner.get_vulnerability_results()))

        except Exception as e:
            self.exception = e
            self._on_result(("error", str(e)))
            logging.error(f"VulnScanThread error: {e}")

    def stop(self):
        if self.scanner:
            self.scanner.stop()
        self.stop_event.set()

    def _on_result(self, row, priority=2):
        self.result_queue.put(('result', row))

    def _msf_output(self, line):
        self.msf_queue.put(line)

# =============================================================================
# MAIN GUI APPLICATION
# =============================================================================
class GhostNetPro:
    def __init__(self, root, config):
        # Hardcoded constants to avoid circular imports
        VERSION = "1.0.0"
        APP_NAME = "GhostNet Pro"
        WINDOW_SIZE = "1600x1000"
        DEFAULT_THREADS = 50
        DEFAULT_TIMEOUT = 2
        GUI_UPDATE_INTERVAL = 200
        QUEUE_CHECK_INTERVAL = 100
        BATCH_SIZE = 20
        REPORTS_DIR = "/tmp/reports"
        WORKSPACE_DIR = "/tmp/workspace"

        self.root = root
        self.config = config
        self.root.title(f"{APP_NAME} v{VERSION} - War Room Console")
        self.root.geometry(self.config.get('gui.window_size', WINDOW_SIZE))
        self.root.resizable(True, True)

        self.scanning = False
        self.scan_thread = None
        self.vuln_thread = None
        self.results = None
        self.state = ScanState.IDLE
        self.result_queue = queue.Queue()
        self.msf_queue = queue.Queue()
        self.toast_queue = queue.Queue()
        self.ghost_mode = self.config.get('ghost.enabled', False)
        self.deep_dive_windows = []
        self.pending_tasks = {'nmap': 0, 'msf': 0, 'general': 0}
        self.port_items = {}

        self.persistence = PersistenceManager()
        # Initialize database for GUI components
        self.database = TempScanDatabase()  

        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")

        self._build_ui()
        self._update_tor_status()
        self._watchdog_updater()
        self._process_result_queue_batch()  # Start processing scan results
        logging.info("GUI initialized")

    @property
    def current_scanner(self):
        return self.scan_thread.scanner if self.scan_thread else None

    def _auto_start_test_scan(self):
        """Auto-start a test scan to diagnose nmap issues."""
        try:
            logging.info("Auto-starting test scan for nmap diagnostics")
            # Set target to router IP for more realistic testing
            self.target_var.set("192.168.1.1")
            # Start scan
            self.start_scan()
        except Exception as e:
            logging.error(f"Auto-start test scan failed: {e}")

    def _build_ui(self):
        self.main_panel = ctk.CTkFrame(self.root, fg_color="#020202")
        self.main_panel.pack(fill="both", expand=True)

        self.sidebar = ctk.CTkFrame(self.main_panel, width=200, fg_color="#0d1117", corner_radius=0)
        self.sidebar.pack(side="left", fill="y", padx=0, pady=0)

        btn_dash = ctk.CTkButton(self.sidebar, text="📊 Dashboard", command=self.show_dashboard,
                                 fg_color="transparent", hover_color="#00aaff", anchor="w", height=40,
                                 font=("JetBrains Mono", 12))
        btn_dash.pack(pady=5, padx=10, fill="x")
        btn_map = ctk.CTkButton(self.sidebar, text="🗺️ Topology", command=self.show_topology,
                                 fg_color="transparent", hover_color="#00aaff", anchor="w", height=40,
                                 font=("JetBrains Mono", 12))
        btn_map.pack(pady=5, padx=10, fill="x")
        btn_scan = ctk.CTkButton(self.sidebar, text="🔍 Scan", command=self.show_scan,
                                 fg_color="transparent", hover_color="#00aaff", anchor="w", height=40,
                                 font=("JetBrains Mono", 12))
        btn_scan.pack(pady=5, padx=10, fill="x")
        btn_ghost = ctk.CTkButton(self.sidebar, text="👻 Ghost Ops", command=self.show_ghost,
                                  fg_color="transparent", hover_color="#00aaff", anchor="w", height=40,
                                  font=("JetBrains Mono", 12))
        btn_ghost.pack(pady=5, padx=10, fill="x")
        btn_config = ctk.CTkButton(self.sidebar, text="⚙️ Config", command=self.show_config,
                                   fg_color="transparent", hover_color="#00aaff", anchor="w", height=40,
                                   font=("JetBrains Mono", 12))
        btn_config.pack(pady=5, padx=10, fill="x")
        btn_vuln = ctk.CTkButton(self.sidebar, text="🔓 Vulnerabilities", command=self.show_vuln,
                                 fg_color="transparent", hover_color="#00aaff", anchor="w", height=40,
                                 font=("JetBrains Mono", 12))
        btn_vuln.pack(pady=5, padx=10, fill="x")

        self.content_frame = ctk.CTkFrame(self.main_panel, fg_color="#020202")
        self.content_frame.pack(side="right", fill="both", expand=True, padx=10, pady=10)

        self.breadcrumb = ctk.CTkLabel(self.content_frame, text="", font=("JetBrains Mono", 10), text_color="#888888")
        self.breadcrumb.pack(anchor="w", pady=2)

        self.status_frame = ctk.CTkFrame(self.content_frame, fg_color="transparent")
        self.status_frame.pack(fill="x", pady=5)
        ctk.CTkLabel(self.status_frame, text="Status:", font=("JetBrains Mono", 12)).pack(side="left", padx=5)
        self.status_label = ctk.CTkLabel(self.status_frame, text="IDLE", font=("JetBrains Mono", 12, "bold"), text_color="#00aaff")
        self.status_label.pack(side="left", padx=5)

        self.pages = {}
        self.pages["dashboard"] = self._build_dashboard_page()
        self.pages["topology"] = self._build_topology_page()
        self.pages["scan"] = self._build_scan_page()
        self.pages["ghost"] = self._build_ghost_page()
        self.pages["config"] = self._build_config_page()
        self.pages["vuln"] = self._build_vuln_page()

        self.footer = ctk.CTkFrame(self.main_panel, fg_color="#0d1117", height=30)
        self.footer.pack(side="bottom", fill="x")
        self.footer_label = ctk.CTkLabel(self.footer, text="Target: - | Live Hosts: 0 | Alerts: 0 | Mode: Normal",
                                         font=("JetBrains Mono", 10))
        self.footer_label.pack(side="left", padx=10)

        self.show_dashboard()

    def _build_dashboard_page(self):
        frame = ctk.CTkFrame(self.content_frame, fg_color="transparent")
        title = ctk.CTkLabel(frame, text="SITUATIONAL AWARENESS", font=("JetBrains Mono", 24, "bold"), text_color="#00aaff")
        title.pack(pady=20)

        top_frame = ctk.CTkFrame(frame, fg_color="transparent")
        top_frame.pack(fill="x", pady=10)

        gauge_frame = GlowFrame(top_frame, width=200, height=200, color="#00aaff")
        gauge_frame.pack(side="left", padx=20)
        self.gauge_figure = Figure(figsize=(2,2), dpi=100, facecolor="#0d1117")
        self.gauge_ax = self.gauge_figure.add_subplot(111, polar=True)
        self.gauge_ax.set_facecolor("#0d1117")
        self.gauge_canvas = FigureCanvasTkAgg(self.gauge_figure, master=gauge_frame)
        self.gauge_canvas.get_tk_widget().pack()
        self._update_gauge(0)

        trend_frame = GlowFrame(top_frame, height=200, color="#00aaff")
        trend_frame.pack(side="left", fill="both", expand=True, padx=20)
        self.trend_figure = Figure(figsize=(5,2), dpi=100, facecolor="#0d1117")
        self.trend_ax = self.trend_figure.add_subplot(111)
        self.trend_ax.set_facecolor("#0d1117")
        self.trend_canvas = FigureCanvasTkAgg(self.trend_figure, master=trend_frame)
        self.trend_canvas.get_tk_widget().pack(fill="both", expand=True)

        vuln_frame = GlowFrame(frame, height=150, color="#ff3333")
        vuln_frame.pack(fill="x", padx=20, pady=10)
        ctk.CTkLabel(vuln_frame, text="🔥 Top Vulnerable Host", font=("JetBrains Mono", 14, "bold"), text_color="#ff3333").pack()
        self.top_vuln_label = ctk.CTkLabel(vuln_frame, text="No data", font=("JetBrains Mono", 12))
        self.top_vuln_label.pack()
        self.top_ports_label = ctk.CTkLabel(vuln_frame, text="", font=("JetBrains Mono", 10))
        self.top_ports_label.pack()

        treemap_frame = GlowFrame(frame, height=200, color="#00aaff")
        treemap_frame.pack(fill="x", padx=20, pady=10)
        ctk.CTkLabel(treemap_frame, text="Port Distribution", font=("JetBrains Mono", 14)).pack()
        self.treemap_canvas = FigureCanvasTkAgg(self._create_treemap(), master=treemap_frame)
        self.treemap_canvas.get_tk_widget().pack(fill="both", expand=True)

        pending_frame = GlowFrame(frame, height=100, color="#00aaff")
        pending_frame.pack(fill="x", padx=20, pady=10)
        ctk.CTkLabel(pending_frame, text="Pending Tasks", font=("JetBrains Mono", 14)).pack()
        self.pending_label = ctk.CTkLabel(pending_frame, text="Nmap: 0 | MSF: 0 | General: 0", font=("JetBrains Mono", 12))
        self.pending_label.pack()

        return frame

    def _update_gauge(self, percentage):
        self.gauge_ax.clear()
        self.gauge_ax.set_theta_offset(np.pi/2)
        self.gauge_ax.set_theta_direction(-1)
        self.gauge_ax.set_ylim(0,1)
        self.gauge_ax.barh(0, percentage, height=0.5, color='#00aaff')
        self.gauge_ax.barh(0, 1, height=0.5, color='#333333', alpha=0.3, left=percentage)
        self.gauge_ax.set_xticks([])
        self.gauge_ax.set_yticks([])
        self.gauge_ax.text(0,0, f"{percentage*100:.0f}%", ha='center', va='center', color='white', fontsize=12)
        self.gauge_canvas.draw()

    def _create_treemap(self):
        fig = Figure(figsize=(5,2), dpi=100, facecolor="#0d1117")
        ax = fig.add_subplot(111)
        ax.set_facecolor("#0d1117")

        try:
            # Get port statistics from database
            db_hosts = self.database.get_all_hosts()
            if not db_hosts:
                ax.text(0.5, 0.5, "No data", ha='center', va='center', color='white')
                return fig

            # Aggregate port information from all hosts
            port_counts = {}
            for host in db_hosts:
                host_ip = host['ip']
                ports = self.database.get_host_ports(host_ip)
                for port in ports:
                    if port['state'] == 'open':
                        port_num = port['port']
                        service = port['service']
                        key = f"{port_num} ({service})"
                        port_counts[key] = port_counts.get(key, 0) + 1

            if port_counts:
                # Get top 10 ports for treemap
                top_ports = sorted(port_counts.items(), key=lambda x: x[1], reverse=True)[:10]
                labels = [f"{port}\n{count}" for port, count in top_ports]
                sizes = [count for port, count in top_ports]

                if SQUARIFY_AVAILABLE and sizes:
                    squarify.plot(sizes=sizes, label=labels, alpha=0.8, ax=ax, color='#00aaff')
                    ax.axis('off')
                else:
                    ax.bar(range(len(labels)), sizes, color='#00aaff', alpha=0.8)
                    ax.set_xticks(range(len(labels)))
                    ax.set_xticklabels(labels, rotation=45, ha='right', color='white')
                    ax.tick_params(colors='white')
            else:
                ax.text(0.5, 0.5, "No open ports found", ha='center', va='center', color='white')

        except Exception as e:
            logging.error(f"Error creating treemap from database: {e}")
            ax.text(0.5, 0.5, "Error loading data", ha='center', va='center', color='white')

        return fig

    def _build_topology_page(self):
        frame = ctk.CTkFrame(self.content_frame, fg_color="transparent")
        title = ctk.CTkLabel(frame, text="NETWORK TOPOLOGY", font=("JetBrains Mono", 24, "bold"), text_color="#00aaff")
        title.pack(pady=20)

        self.topology_map = NetworkTopologyMap(frame)
        self.topology_map.pack(fill="both", expand=True, padx=20, pady=20)

        btn_frame = ctk.CTkFrame(frame, fg_color="transparent")
        btn_frame.pack(pady=10)
        ctk.CTkButton(btn_frame, text="Export Map as PNG", command=self._export_map, font=("JetBrains Mono", 12)).pack(side="left", padx=5)

        return frame

    def _export_map(self):
        if not PIL_AVAILABLE:
            messagebox.showerror("Error", "PIL (Pillow) is not installed. Cannot export image.")
            return
        x = self.topology_map.winfo_rootx()
        y = self.topology_map.winfo_rooty()
        w = self.topology_map.winfo_width()
        h = self.topology_map.winfo_height()
        img = ImageGrab.grab(bbox=(x, y, x+w, y+h))
        filename = filedialog.asksaveasfilename(defaultextension=".png", filetypes=[("PNG files", "*.png")])
        if filename:
            img.save(filename)
            self.console.insert("end", f"Map exported to {filename}\n")

    def _build_scan_page(self):
        frame = ctk.CTkFrame(self.content_frame, fg_color="transparent")
        title = ctk.CTkLabel(frame, text="NETWORK SCANNER v1.0.0", font=("JetBrains Mono", 24, "bold"), text_color="#00aaff")
        title.pack(pady=20)

        # Target input section
        target_frame = ctk.CTkFrame(frame, fg_color="#0d1117")
        target_frame.pack(fill="x", padx=20, pady=10)
        ctk.CTkLabel(target_frame, text="Target Network/IP:", font=("JetBrains Mono", 14, "bold")).pack(anchor="w", padx=10, pady=5)
        self.target_var = ctk.StringVar(value="192.168.1.1")
        target_entry = ctk.CTkEntry(target_frame, textvariable=self.target_var, width=400, font=("JetBrains Mono", 12))
        target_entry.pack(padx=10, pady=5)

        # Scan options
        opts_frame = ctk.CTkFrame(frame, fg_color="#0d1117")
        opts_frame.pack(fill="x", padx=20, pady=10)

        # Ports section
        ctk.CTkLabel(opts_frame, text="Ports (1024-65535):", font=("JetBrains Mono", 12)).grid(row=0, column=0, padx=5, pady=5)
        self.ports_var = ctk.StringVar(value="1024-65535")  # Default to high port range
        ctk.CTkEntry(opts_frame, textvariable=self.ports_var, width=200, font=("JetBrains Mono", 12)).grid(row=0, column=1, padx=5, pady=5)

        # Threads section
        self.threads_var = ctk.IntVar(value=10)
        ctk.CTkLabel(opts_frame, text="Threads:", font=("JetBrains Mono", 12)).grid(row=1, column=0, padx=5, pady=5)
        ctk.CTkEntry(opts_frame, textvariable=self.threads_var, width=100, font=("JetBrains Mono", 12)).grid(row=1, column=1, padx=5, pady=5, sticky="w")

        # Nmap option with improved description
        self.nmap_var = ctk.BooleanVar(value=True)
        nmap_state = "normal" if NMAP_AVAILABLE else "disabled"
        ctk.CTkCheckBox(opts_frame, text="Use Nmap (random source ports)", variable=self.nmap_var, font=("JetBrains Mono", 12), state=nmap_state).grid(row=2, column=0, columnspan=2, pady=5)

        # Progress section
        progress_frame = ctk.CTkFrame(frame, fg_color="transparent")
        progress_frame.pack(pady=10, fill="x")
        ctk.CTkLabel(progress_frame, text="Nmap Progress:", font=("JetBrains Mono", 12)).pack(anchor="w")
        self.nmap_progress = ctk.CTkProgressBar(progress_frame, width=600, height=10)
        self.nmap_progress.pack(fill="x", pady=5)
        self.nmap_progress.set(0)
        self.nmap_progress_label = ctk.CTkLabel(progress_frame, text="0%", font=("JetBrains Mono", 10))
        self.nmap_progress_label.pack(anchor="w")

        # Add self.progress for backward compatibility with existing code
        self.progress = self.nmap_progress
        self.progress_label = self.nmap_progress_label

        # Control buttons
        btn_frame = ctk.CTkFrame(frame, fg_color="transparent")
        btn_frame.pack(pady=20)
        self.start_btn = ctk.CTkButton(btn_frame, text="START SCAN", command=self.start_scan, width=150, font=("JetBrains Mono", 12))
        self.start_btn.pack(side="left", padx=10)
        self.stop_btn = ctk.CTkButton(btn_frame, text="STOP", command=self.stop_scan, width=100, state="disabled", font=("JetBrains Mono", 12))
        self.stop_btn.pack(side="left", padx=10)
        self.vuln_btn = ctk.CTkButton(btn_frame, text="VULN SCAN", command=self.start_vuln_scan, width=120, state="disabled", font=("JetBrains Mono", 12))
        self.vuln_btn.pack(side="left", padx=10)
        self.report_btn = ctk.CTkButton(btn_frame, text="📄 Export Report", command=self.export_report, width=120, font=("JetBrains Mono", 12))
        self.report_btn.pack(side="left", padx=10)

        # Console output with watchdog
        self.console_notebook = ctk.CTkTabview(frame, height=300)
        self.console_notebook.pack(fill="both", expand=True, padx=20, pady=10)
        self.console_notebook.add("Live Results")
        self.console_notebook.add("Watchdog Monitor")
        self.console_notebook.add("Metasploit Output")

        self.live_tree = ConsoleText(self.console_notebook.tab("Live Results"))
        self.live_tree.pack(fill="both", expand=True)
        self.live_tree.insert("1.0", "Live results will appear here...")

        # Watchdog monitor tab
        self.watchdog_tree = ConsoleText(self.console_notebook.tab("Watchdog Monitor"))
        self.watchdog_tree.pack(fill="both", expand=True)
        self.watchdog_tree.insert("1.0", "Watchdog monitoring active...\n")

        self.msf_console = ctk.CTkTextbox(self.console_notebook.tab("Metasploit Output"), font=("JetBrains Mono", 10), fg_color="#0d1117")
        self.msf_console.pack(fill="both", expand=True)
        self.msf_console.insert("1.0", "Metasploit auxiliary output will appear here...\n")

        # Add self.console for backward compatibility with existing code
        self.console = self.live_tree

        return frame

    def _start_watchdog_in_console(self):
        """Start watchdog logger output in the scan page console."""
        try:
            while True:
                record = WatchdogLogger().get_queue().get_nowait()
                msg = self._format_log(record)
                if hasattr(self, 'live_tree'):
                    self.live_tree.insert("end", f"[WATCHDOG] {msg}\n")
                    self.live_tree.see("end")
        except queue.Empty:
            pass
        except Exception as e:
            logging.error(f"Error in watchdog console: {e}")
        self.root.after(200, self._start_watchdog_in_console)

    def _build_ghost_page(self):
        frame = ctk.CTkFrame(self.content_frame, fg_color="transparent")
        title = ctk.CTkLabel(frame, text="GHOST OPERATIONS", font=("JetBrains Mono", 24, "bold"), text_color="#00aaff")
        title.pack(pady=20)

        sessions_label = ctk.CTkLabel(frame, text="Active Recon Sessions", font=("JetBrains Mono", 16, "bold"), text_color="#00aaff")
        sessions_label.pack(pady=10)

        self.sessions_frame = ctk.CTkScrollableFrame(frame, fg_color="#0d1117", height=300)
        self.sessions_frame.pack(fill="both", expand=True, padx=20, pady=10)

        settings_frame = ctk.CTkFrame(frame, fg_color="#0d1117")
        settings_frame.pack(pady=20, fill="x")

        self.ghost_enabled_var = ctk.BooleanVar(value=self.ghost_mode)
        ghost_toggle = ctk.CTkCheckBox(settings_frame, text="Enable Ghost Mode", variable=self.ghost_enabled_var,
                                        command=self._toggle_ghost_theme, font=("JetBrains Mono", 12))
        ghost_toggle.pack(pady=5)

        frag_frame = ctk.CTkFrame(settings_frame, fg_color="transparent")
        frag_frame.pack(pady=5)
        ctk.CTkLabel(frag_frame, text="Fragmentation (bytes):", font=("JetBrains Mono", 12)).pack(side="left", padx=5)
        self.frag_var = ctk.IntVar(value=self.config.get('ghost.fragmentation', 8))
        frag_spin = ctk.CTkEntry(frag_frame, textvariable=self.frag_var, width=80, font=("JetBrains Mono", 12))
        frag_spin.pack(side="left", padx=5)

        timing_frame = ctk.CTkFrame(settings_frame, fg_color="transparent")
        timing_frame.pack(pady=5)
        ctk.CTkLabel(timing_frame, text="Timing Profile:", font=("JetBrains Mono", 12)).pack(side="left", padx=5)
        self.timing_var = ctk.StringVar(value=self.config.get('ghost.timing_profile', 'polite'))
        timing_combo = ctk.CTkComboBox(timing_frame, values=["sneaky", "polite", "aggressive"],
                                        variable=self.timing_var, width=150, font=("JetBrains Mono", 12))
        timing_combo.pack(side="left", padx=5)

        decoy_frame = ctk.CTkFrame(settings_frame, fg_color="transparent")
        decoy_frame.pack(pady=5)
        ctk.CTkLabel(decoy_frame, text="Decoys:", font=("JetBrains Mono", 12)).pack(side="left", padx=5)
        self.decoys_var = ctk.IntVar(value=self.config.get('ghost.decoys', 5))
        decoy_spin = ctk.CTkEntry(decoy_frame, textvariable=self.decoys_var, width=80, font=("JetBrains Mono", 12))
        decoy_spin.pack(side="left", padx=5)

        port_frame = ctk.CTkFrame(settings_frame)
        port_frame.pack(fill="x", padx=10, pady=5)

        ctk.CTkLabel(port_frame, text="Ports:", font=("JetBrains Mono", 12)).pack(side="left", padx=5)
        self.ports_var = ctk.StringVar(value="1024-65535")  # Default to high port range

        port_options = ["22,80,443,445,3306,5432", "1-1024", "1024-65535", "1-65535", "Top 100", "Top 1000", "Adaptive"]
        self.ports_combo = ctk.CTkComboBox(port_frame, variable=self.ports_var, values=port_options, width=200)
        self.ports_combo.pack(side="left", padx=5)

        # Adaptive scanning checkbox
        self.adaptive_var = ctk.BooleanVar(value=True)
        ctk.CTkCheckBox(port_frame, text="Adaptive Scan", variable=self.adaptive_var, font=("JetBrains Mono", 12)).pack(side="left", padx=10)

        ctk.CTkButton(settings_frame, text="Save Ghost Settings", command=self._save_ghost_settings, font=("JetBrains Mono", 12)).pack(pady=10)

        return frame

    def _build_config_page(self):
        frame = ctk.CTkFrame(self.content_frame, fg_color="transparent")
        title = ctk.CTkLabel(frame, text="CONFIGURATION", font=("JetBrains Mono", 24, "bold"), text_color="#00aaff")
        title.pack(pady=20)
        self.config_text = ctk.CTkTextbox(frame, font=("JetBrains Mono", 11))
        self.config_text.pack(fill="both", expand=True, padx=20, pady=20)
        self.config_text.insert("1.0", json.dumps(self.config.config, indent=4))
        btn_frame = ctk.CTkFrame(frame, fg_color="transparent")
        btn_frame.pack(pady=10)
        ctk.CTkButton(btn_frame, text="Save", command=self.save_config, font=("JetBrains Mono", 12)).pack(side="left", padx=5)
        ctk.CTkButton(btn_frame, text="Reload", command=self.reload_config, font=("JetBrains Mono", 12)).pack(side="left", padx=5)
        return frame

    def _build_vuln_page(self):
        frame = ctk.CTkFrame(self.content_frame, fg_color="transparent")
        title = ctk.CTkLabel(frame, text="VULNERABILITIES", font=("JetBrains Mono", 24, "bold"), text_color="#ff3333")
        title.pack(pady=20)

        # Create a treeview-like display using CTkScrollableFrame
        self.vuln_scroll = ctk.CTkScrollableFrame(frame, fg_color="#0d1117")
        self.vuln_scroll.pack(fill="both", expand=True, padx=20, pady=10)

        self._update_vuln_page()
        return frame

    def _update_vuln_page(self):
        # Clear previous content
        for widget in self.vuln_scroll.winfo_children():
            widget.destroy()

        try:
            # Get vulnerabilities from database
            vulnerabilities = self.database.get_vulnerabilities()
            # Get AI assessments
            ai_assessments = self.database.get_all_ai_assessments()
            ai_dict = {assessment['host_ip']: assessment for assessment in ai_assessments}

            if not vulnerabilities and not ai_assessments:
                label = ctk.CTkLabel(self.vuln_scroll, text="No vulnerabilities or AI assessments found.", font=("JetBrains Mono", 14))
                label.pack(pady=20)
                return

            # Header section with summary
            summary_frame = ctk.CTkFrame(self.vuln_scroll, fg_color="#0d1117")
            summary_frame.pack(fill="x", pady=5, padx=5)

            # AI Assessment Summary
            if ai_assessments:
                ai_summary = f"🤖 AI Analysis: {len(ai_assessments)} hosts assessed"
                risk_counts = {}
                for assessment in ai_assessments:
                    risk = assessment['risk_level']
                    risk_counts[risk] = risk_counts.get(risk, 0) + 1

                ai_details = []
                for risk_level, count in risk_counts.items():
                    color = {"CRITICAL": "#ff0000", "HIGH": "#ff6600", "MEDIUM": "#ffaa00", "LOW": "#00aaff"}.get(risk_level, "#888888")
                    ai_details.append(f"{risk_level}: {count}")

                ai_summary += f" ({', '.join(ai_details)})"
                ctk.CTkLabel(summary_frame, text=ai_summary, font=("JetBrains Mono", 12, "bold"), text_color="#00aaff").pack(anchor="w", pady=2)

            # Vulnerability Summary
            if vulnerabilities:
                vuln_summary = f"🔓 Vulnerabilities: {len(vulnerabilities)} found"
                severity_counts = {}
                for vuln in vulnerabilities:
                    severity = vuln.get('severity', 'UNKNOWN')
                    severity_counts[severity] = severity_counts.get(severity, 0) + 1

                vuln_details = []
                for severity, count in severity_counts.items():
                    color = {"CRITICAL": "#ff0000", "HIGH": "#ff6600", "MEDIUM": "#ffaa00", "LOW": "#00aaff"}.get(severity, "#888888")
                    vuln_details.append(f"{severity}: {count}")

                vuln_summary += f" ({', '.join(vuln_details)})"
                ctk.CTkLabel(summary_frame, text=vuln_summary, font=("JetBrains Mono", 12, "bold"), text_color="#ff3333").pack(anchor="w", pady=2)

            # AI Assessments Section
            if ai_assessments:
                ai_header = ctk.CTkLabel(self.vuln_scroll, text="\n🤖 AI Security Assessments", font=("JetBrains Mono", 16, "bold"), text_color="#00aaff")
                ai_header.pack(anchor="w", pady=10, padx=5)

                # Sort by security score (lowest first = most critical)
                sorted_assessments = sorted(ai_assessments, key=lambda x: x['security_score'])

                for assessment in sorted_assessments[:10]:  # Show top 10 most critical
                    host_ip = assessment['host_ip']
                    score = assessment['security_score']
                    risk_level = assessment['risk_level']
                    recommendations = assessment.get('recommendations', [])
                    high_risk_ports = assessment.get('high_risk_ports', [])

                    # Color based on risk level
                    risk_colors = {
                        "CRITICAL": "#ff0000",
                        "HIGH": "#ff6600",
                        "MEDIUM": "#ffaa00",
                        "LOW": "#00aaff"
                    }
                    color = risk_colors.get(risk_level, "#888888")

                    # Assessment card
                    card_frame = ctk.CTkFrame(self.vuln_scroll, fg_color="#1a1a1a", border_width=1, border_color=color)
                    card_frame.pack(fill="x", pady=3, padx=5)

                    # Header with host and score
                    header_text = f"Host: {host_ip} | Score: {score:.1f}/10 | Risk: {risk_level}"
                    ctk.CTkLabel(card_frame, text=header_text, font=("JetBrains Mono", 12, "bold"), text_color=color).pack(anchor="w", padx=10, pady=5)

                    # High risk ports
                    if high_risk_ports:
                        ports_text = f"High Risk Ports: {', '.join(map(str, high_risk_ports))}"
                        ctk.CTkLabel(card_frame, text=ports_text, font=("JetBrains Mono", 10), text_color="#ffaa00").pack(anchor="w", padx=10, pady=2)

                    # Top recommendations
                    if recommendations:
                        for i, rec in enumerate(recommendations[:2]):  # Show top 2 recommendations
                            rec_text = f"• {rec}"
                            if len(rec_text) > 60:
                                rec_text = rec_text[:57] + "..."
                            ctk.CTkLabel(card_frame, text=rec_text, font=("JetBrains Mono", 10), text_color="#cccccc").pack(anchor="w", padx=15, pady=1)

            # Vulnerabilities Section
            if vulnerabilities:
                vuln_header = ctk.CTkLabel(self.vuln_scroll, text="\n🔓 Vulnerabilities", font=("JetBrains Mono", 16, "bold"), text_color="#ff3333")
                vuln_header.pack(anchor="w", pady=10, padx=5)

                # Sort vulnerabilities by severity
                severity_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3, 'UNKNOWN': 4}
                sorted_vulns = sorted(vulnerabilities, key=lambda x: severity_order.get(x.get('severity', 'UNKNOWN'), 4))

                for vuln in sorted_vulns[:20]:  # Show top 20 vulnerabilities
                    host_ip = vuln.get('host_ip', '')
                    port = vuln.get('port', '')
                    cve_id = vuln.get('cve_id', '')
                    severity = vuln.get('severity', 'UNKNOWN')
                    description = vuln.get('description', '')

                    # Color based on severity
                    severity_colors = {
                        "CRITICAL": "#ff0000",
                        "HIGH": "#ff6600",
                        "MEDIUM": "#ffaa00",
                        "LOW": "#00aaff",
                        "UNKNOWN": "#888888"
                    }
                    color = severity_colors.get(severity, "#888888")

                    # Vulnerability card
                    vuln_frame = ctk.CTkFrame(self.vuln_scroll, fg_color="#1a1a1a", border_width=1, border_color=color)
                    vuln_frame.pack(fill="x", pady=2, padx=5)

                    # Header
                    header_text = f"{host_ip}:{port} | {cve_id} | {severity}"
                    ctk.CTkLabel(vuln_frame, text=header_text, font=("JetBrains Mono", 11, "bold"), text_color=color).pack(anchor="w", padx=10, pady=3)

                    # Description (truncated)
                    desc_text = description
                    if len(desc_text) > 80:
                        desc_text = desc_text[:77] + "..."
                    ctk.CTkLabel(vuln_frame, text=desc_text, font=("JetBrains Mono", 10), text_color="#cccccc").pack(anchor="w", padx=10, pady=2)

        except Exception as e:
            logging.error(f"Error updating vulnerability page with AI assessments: {e}")
            error_label = ctk.CTkLabel(self.vuln_scroll, text="Error loading security analysis.", font=("JetBrains Mono", 14))
            error_label.pack(pady=20)

    # Page switching
    def show_dashboard(self):
        self._hide_all_pages()
        self.pages["dashboard"].pack(fill="both", expand=True)
        self.breadcrumb.configure(text="")

    def show_topology(self):
        self._hide_all_pages()
        self.pages["topology"].pack(fill="both", expand=True)
        self.breadcrumb.configure(text="Network Topology")
        self._update_topology()

    def show_scan(self):
        self._hide_all_pages()
        self.pages["scan"].pack(fill="both", expand=True)
        self.breadcrumb.configure(text="Scan")

    def show_ghost(self):
        self._hide_all_pages()
        self.pages["ghost"].pack(fill="both", expand=True)
        self.breadcrumb.configure(text="Ghost Operations")
        self._update_ghost_sessions()

    def show_config(self):
        self._hide_all_pages()
        self.pages["config"].pack(fill="both", expand=True)
        self.breadcrumb.configure(text="Configuration")

    def show_vuln(self):
        self._hide_all_pages()
        self.pages["vuln"].pack(fill="both", expand=True)
        self.breadcrumb.configure(text="Vulnerabilities")
        self._update_vuln_page()

    def _hide_all_pages(self):
        for page in self.pages.values():
            page.pack_forget()

    def show_host_deep_dive(self, host):
        win = HostDeepDivePanel(self.root, host, self)
        self.deep_dive_windows.append(win)

    def _remove_deep_dive(self, win):
        if win in self.deep_dive_windows:
            self.deep_dive_windows.remove(win)

    # Toast system
    def _toast_worker(self):
        try:
            msg = self.toast_queue.get_nowait()
            Toast(self.root, msg)
        except queue.Empty:
            pass
        self.root.after(1000, self._toast_worker)

    def _show_toast(self, message):
        self.toast_queue.put(message)

    # Background updates
    def _update_tor_status(self):
        self.root.after(10000, self._update_tor_status)

    def _watchdog_updater(self):
        try:
            # Get all available log records
            watchdog_logger = WatchdogLogger()
            while True:
                record = watchdog_logger.get_queue().get_nowait()
                msg = self._format_log(record)

                # Always try to output to console (terminal)
                print(f"[WATCHDOG] {msg}")

                # Output to scan tab's live_tree if scan tab is active
                try:
                    if hasattr(self, 'live_tree') and self.live_tree and hasattr(self.live_tree, 'insert'):
                        # Check if we're on the scan page
                        if hasattr(self, 'pages') and 'scan' in self.pages and self.pages['scan'].winfo_ismapped():
                            self.live_tree.insert("end", f"[WATCHDOG] {msg}\n")
                            self.live_tree.see("end")
                except Exception as e:
                    logging.debug(f"Could not output watchdog to scan tab: {e}")

                # Output to dedicated watchdog monitor tab
                try:
                    if hasattr(self, 'watchdog_tree') and self.watchdog_tree and hasattr(self.watchdog_tree, 'insert'):
                        self.watchdog_tree.insert("end", f"{msg}\n")
                        self.watchdog_tree.see("end")
                except Exception as e:
                    logging.debug(f"Could not output to watchdog monitor: {e}")

        except queue.Empty:
            pass
        except Exception as e:
            logging.debug(f"Watchdog updater error: {e}")

        self.root.after(500, self._watchdog_updater)  # Update every 500ms for better visibility

    def _format_log(self, record):
        timestamp = datetime.fromtimestamp(record.created).strftime('%H:%M:%S')
        return f"[{timestamp}] [{record.levelname}] {record.getMessage()}"

    def _clear_result_queue(self):
        """Clear any remaining items from the result queue."""
        # Disabled to prevent persistent errors
        pass

    def _process_result_queue_batch(self):
        """Enhanced batch processing with intelligent throttling."""
        # Local constants
        BATCH_SIZE = 20
        
        # Process if there are messages and either:
        # - No scan thread exists and not scanning, OR
        # - Scan thread is stopped/dead but we still have messages to process
        scan_thread_dead = hasattr(self, 'scan_thread') and self.scan_thread is not None and not self.scan_thread.is_alive()
        should_process = (hasattr(self, 'scan_thread') and self.scan_thread is None and not self.scanning) or scan_thread_dead
        
        # Auto-process if scan thread just finished
        if scan_thread_dead and self.result_queue.qsize() > 0:
            logging.info("Auto-processing messages after scan thread completed")
            should_process = True
        
        if not should_process and not self.result_queue.empty():
            # If we have messages but thread is dead, process them
            if scan_thread_dead:
                logging.info("Processing remaining messages after scan thread stopped")
            else:
                # self._clear_result_queue()  # Disabled to prevent errors
                return
            
        count = 0
        queue_size = self.result_queue.qsize()
        
        batch_size = min(BATCH_SIZE * 2 if queue_size > 100 else BATCH_SIZE, 50)
        
        try:
            while count < batch_size and not self.result_queue.empty():
                msg = self.result_queue.get_nowait()
                
                # Skip low-priority messages if queue is too full
                if queue_size > 200 and msg[0] in ('result', 'nmap_progress'):
                    if msg[0] not in ('scan_complete', 'scan_error', 'vuln_complete', 'vuln_error'):
                        continue
                
                # Process the message based on its type
                if msg[0] == 'status':
                    self._handle_status_message(msg[1])
                elif msg[0] == 'host_discovered':
                    self._handle_host_discovered(msg[1])
                elif msg[0] == 'service_detected':
                    self._handle_service_detected(msg[1])
                elif msg[0] == 'os_detected':
                    self._handle_os_detected(msg[1])
                elif msg[0] == 'result':
                    self._handle_result_message(msg[1])
                elif msg[0] == 'host_complete':
                    self._handle_host_complete(msg[1], msg[2])
                elif msg[0] == 'message':
                    self.console.insert("end", msg[1] + "\n")
                elif msg[0] == 'scan_complete':
                    self._handle_scan_complete(msg[1])
                    self.root.after(1000, self._process_result_queue_batch)
                    return
                elif msg[0] == 'scan_error':
                    self._handle_scan_error(msg[1])
                    self.root.after(1000, self._process_result_queue_batch)
                    return
                elif msg[0] == 'vuln_complete':
                    self._handle_vuln_complete(msg[1])
                    self.root.after(1000, self._process_result_queue_batch)
                    return
                elif msg[0] == 'vuln_error':
                    self._handle_vuln_error(msg[1])
                    self.root.after(1000, self._process_result_queue_batch)
                    return
                elif msg[0] == 'nmap_progress':
                    self._handle_nmap_progress(msg[1], msg[2])
                
                count += 1
                    
        except Exception as e:
            import traceback
            error_details = f"{type(e).__name__}: {str(e)}"
            logging.error(f"Error processing result queue messages: {error_details}")
            logging.debug(f"Traceback: {traceback.format_exc()}")

            # Report categorized error to watchdog
            from ops_logging import GhostWatchdog, ErrorCategory, ErrorSeverity
            GhostWatchdog().report_error(
                category=ErrorCategory.GUI,
                severity=ErrorSeverity.HIGH,
                component="MessageProcessor",
                message=f"Failed to process result queue message: {error_details}",
                exception=e
            )
        
        # Schedule next processing cycle
        self.root.after(500, self._process_result_queue_batch)

    def _handle_result_message(self, row):
        """Handle individual result messages."""
        if hasattr(self, 'scan_thread') and self.scan_thread is None and not self.scanning:
            return
            
        try:
            if isinstance(row, dict) and 'port' in row:
                line = f"Host: {row['host']} Port: {row['port']} ({row['protocol']}) - {row.get('service','unknown')}\n"
            elif isinstance(row, dict) and 'message' in row:
                line = f"{row['message']}\n"
            else:
                logging.warning(f"Unknown result message format: {row}")
                return
                
            self.console.insert("end", line)
            self.live_tree.insert("end", line)
            self.live_tree.see("end")
            
            if random.random() < 0.1:
                if hasattr(self, 'topology_map'):
                    self._update_topology()
                    
            if isinstance(row, dict) and row.get('cve') and 'CRITICAL' in row.get('vuln_hints', ''):
                self._show_toast(f" {row['cve']} on {row['host']}:{row['port']}")
                
        except Exception as e:
            logging.error(f"Error handling result message: {e}")

    def _handle_host_complete(self, host, ports):
        """Handle completion of a host (all ports scanned)."""
        try:
            if not ports:
                line = f"Host: {host} - Host Up (No ports found)\n"
            else:
                line = f"Host: {host} completed with {len(ports)} open ports\n"
            self.console.insert("end", line)
            self.live_tree.insert("end", line)
            self.live_tree.see("end")
        except Exception as e:
            logging.error(f"Error handling host complete: {e}")

    def _handle_scan_complete(self, results):
        try:
            logging.info(f"Scan completed with results type: {type(results)}")
            if results:
                logging.info(f"Results keys: {results.keys() if hasattr(results, 'keys') else 'No keys'}")
                if 'hosts' in results:
                    logging.info(f"Per host results: {len(results['hosts']) if hasattr(results['hosts'], '__len__') else 'No len'}")

            # Store results in GUI database for display
            if results and 'hosts' in results:
                for host_ip, host_data in results['hosts'].items():
                    try:
                        # Store host data in GUI database
                        self.database.add_host(host_data)
                        
                        # Store port information
                        if 'ports' in host_data and host_data['ports']:
                            self.database.update_host_ports(host_ip, host_data['ports'])
                        
                        logging.info(f"Stored host {host_ip} in GUI database")
                    except Exception as db_error:
                        logging.error(f"Error storing host {host_ip} in GUI database: {db_error}")

            # Send heartbeat for scan completion
            try:
                host_count = len(results.get('hosts', {})) if results and 'hosts' in results else 0
                GhostWatchdog().heartbeat("ScanProcess", f"Scan completed successfully - found {host_count} hosts")
            except Exception as e:
                logging.debug(f"Could not send scan completion heartbeat: {e}")

            self.results = results
            self._display_results()
            self.console.insert("end", "Scan completed.\n")
            self.live_tree.insert("end", "Scan completed successfully.\n")
            self.live_tree.see("end")
            self.state = ScanState.FINISHED
            self.status_label.configure(text="FINISHED", text_color="#00ff00")
            self._scan_finished()

            # Force GUI update even if results are empty
            self._update_footer()
            self._update_topology()

        except Exception as e:
            logging.error(f"Error handling scan completion: {e}")
            # Ensure GUI still updates even on error
            self.console.insert("end", "Scan completed with errors.\n")
            self.live_tree.insert("end", "Scan completed with errors.\n")
            self.live_tree.see("end")
            self.state = ScanState.FINISHED
            self.status_label.configure(text="FINISHED", text_color="#ff9900")
            self._scan_finished()

    def _handle_scan_error(self, error_msg):
        try:
            # Send heartbeat for scan error
            try:
                GhostWatchdog().heartbeat("ScanProcess", f"Scan failed with error: {str(error_msg)[:100]}...")
            except Exception as e:
                logging.debug(f"Could not send scan error heartbeat: {e}")

            self.console.insert("end", f"Scan error: {error_msg}\n")
            self.state = ScanState.IDLE
            self.status_label.configure(text="IDLE")
            self._scan_finished()
        except Exception as e:
            logging.error(f"Error handling scan error: {e}")

    def _handle_status_message(self, message):
        """Handle status messages from scanner."""
        try:
            line = f"[STATUS] {message}\n"
            self.console.insert("end", line)
            self.live_tree.insert("end", line)
            self.live_tree.see("end")
        except Exception as e:
            logging.error(f"Error handling status message: {e}")

    def _handle_host_discovered(self, host_data):
        """Handle host discovery messages."""
        try:
            # Handle both string and dict formats
            if isinstance(host_data, str):
                host_ip = host_data
                hostname = ''
            elif isinstance(host_data, dict):
                host_ip = host_data.get('host', 'Unknown')
                hostname = host_data.get('hostname', '')
            else:
                host_ip = str(host_data)
                hostname = ''
            
            line = f"[HOST] {host_ip} discovered"
            if hostname:
                line += f" ({hostname})"
            line += "\n"
            
            self.console.insert("end", line)
            self.live_tree.insert("end", line)
            self.live_tree.see("end")
        except Exception as e:
            logging.error(f"Error handling host discovery: {e}")

    def _handle_service_detected(self, service_data):
        """Handle service detection messages."""
        try:
            host_ip = service_data.get('host', 'Unknown')
            port = service_data.get('port', 'Unknown')
            service_info = service_data.get('service', {})
            service_name = service_info.get('service', 'unknown')
            
            line = f"[SERVICE] {host_ip}:{port} - {service_name}\n"
            self.console.insert("end", line)
            self.live_tree.insert("end", line)
            self.live_tree.see("end")
        except Exception as e:
            logging.error(f"Error handling service detection: {e}")

    def _handle_os_detected(self, os_data):
        """Handle OS detection messages."""
        try:
            host_ip = os_data.get('host', 'Unknown')
            os_info = os_data.get('os', {})
            os_family = os_info.get('family', 'Unknown')
            os_version = os_info.get('version', '')
            accuracy = os_info.get('accuracy', 0)
            
            line = f"[OS] {host_ip} - {os_family}"
            if os_version:
                line += f" {os_version}"
            line += f" ({accuracy}% accuracy)\n"
            
            self.console.insert("end", line)
            self.live_tree.insert("end", line)
            self.live_tree.see("end")
        except Exception as e:
            logging.error(f"Error handling OS detection: {e}")

    def _handle_vuln_complete(self, results):
        try:
            self.console.insert("end", "Vulnerability scan completed.\n")
            self.results = results
            self._display_results()
            self._vuln_finished()

            # Send heartbeat for vuln scan completion
            try:
                vuln_count = 0
                if results and 'per_host' in results:
                    for host, df in results['per_host'].items():
                        if 'cve' in df.columns:
                            vuln_count += df['cve'].apply(lambda x: 1 if x else 0).sum()
                GhostWatchdog().heartbeat("VulnScanProcess", f"Vulnerability scan completed - found {vuln_count} vulnerabilities")
            except Exception as e:
                logging.debug(f"Could not send vuln scan completion heartbeat: {e}")

        except Exception as e:
            logging.error(f"Error handling vuln complete: {e}")

    def _handle_vuln_error(self, error_msg):
        try:
            self.console.insert("end", f"Vulnerability scan error: {error_msg}\n")
            self._vuln_finished()
        except Exception as e:
            logging.error(f"Error handling vuln error: {e}")

    def _vuln_finished(self):
        self.progress.set(1.0)
        self.progress_label.configure(text="Vulnerability scan finished")
        self.start_btn.configure(state="normal")
        self.stop_btn.configure(state="disabled")
        self.vuln_btn.configure(state="normal")
        self.scanning = False
        self.state = ScanState.FINISHED
        self.status_label.configure(text="FINISHED", text_color="#00ff00")
        self._update_footer()
        self._update_pending_tasks({'nmap': 0, 'msf': 0, 'general': 0})

    def _handle_nmap_progress(self, percent, host):
        try:
            self.nmap_progress.set(percent)
            self.nmap_progress_label.configure(text=f"{percent*100:.1f}% on {host}")
            
            if self.state == ScanState.DISCOVERING:
                self.state = ScanState.SCANNING
                self.status_label.configure(text="SCANNING", text_color="#00aaff")
        except Exception as e:
            logging.error(f"Error handling nmap progress: {e}")

    def _process_msf_queue(self):
        try:
            while True:
                line = self.msf_queue.get_nowait()
                self.msf_console.insert("end", line + "\n")
                self.msf_console.see("end")
        except queue.Empty:
            pass
        self.root.after(100, self._process_msf_queue)

    def _update_pending_tasks(self, counts):
        self.pending_tasks = counts
        if hasattr(self, 'pending_label'):
            self.pending_label.configure(text=f"Nmap: {counts['nmap']} | MSF: {counts['msf']} | General: {counts['general']}")

    def _update_topology(self):
        try:
            # Get hosts from database
            db_hosts = self.database.get_all_hosts()

            if not db_hosts:
                return

            # Get AI assessments
            ai_assessments = self.database.get_all_ai_assessments()
            ai_dict = {assessment['host_ip']: assessment for assessment in ai_assessments}

            hosts_info = []
            scanner = self.current_scanner

            for host in db_hosts:
                host_ip = host['ip']
                risk = "LOW"
                score = float(host.get('risk_score', 5.0))

                # Use AI assessment if available, otherwise fallback to basic risk score
                if host_ip in ai_dict:
                    ai_data = ai_dict[host_ip]
                    risk_level = ai_data.get('risk_level', 'LOW')
                    score = ai_data.get('security_score', score)

                    # Map AI risk levels to topology colors
                    if risk_level == 'CRITICAL':
                        risk = "CRITICAL"
                    elif risk_level == 'HIGH':
                        risk = "HIGH"
                    elif risk_level == 'MEDIUM':
                        risk = "MEDIUM"
                    else:
                        risk = "LOW"
                else:
                    # Fallback to basic risk calculation
                    if score <= 3:
                        risk = "CRITICAL"
                    elif score <= 5:
                        risk = "HIGH"
                    elif score <= 7:
                        risk = "MEDIUM"

                # Get top recommendation for tooltip
                top_rec = ""
                if host_ip in ai_dict:
                    recommendations = ai_dict[host_ip].get('recommendations', [])
                    if recommendations:
                        top_rec = recommendations[0][:50] + "..." if len(recommendations[0]) > 50 else recommendations[0]

                # Get port information for this host
                ports = self.database.get_host_ports(host_ip)
                vuln_count = len(self.database.get_vulnerabilities(host_ip))

                # Get top CVE if available
                vulnerabilities = self.database.get_vulnerabilities(host_ip)
                top_cve = ""
                if vulnerabilities:
                    # Sort by severity and get the highest severity CVE
                    severity_order = {'CRITICAL': 4, 'HIGH': 3, 'MEDIUM': 2, 'LOW': 1}
                    sorted_vulns = sorted(vulnerabilities, key=lambda x: severity_order.get(x.get('severity', 'LOW'), 0), reverse=True)
                    top_cve = sorted_vulns[0].get('cve_id', '') if sorted_vulns else ""

                os_name = host.get('os_family', 'Unknown')
                # Include AI score and recommendation in the data passed to topology
                hosts_info.append((host_ip, risk, score, os_name, top_cve, top_rec))

            # self.topology_map.update_nodes(hosts_info)  # Method doesn't exist in NetworkTopologyMap

            # Send watchdog heartbeat for topology update
            GhostWatchdog().heartbeat("GUITopology", f"Topology updated with {len(hosts_info)} nodes using AI risk analysis")

        except Exception as e:
            logging.error(f"Error updating topology with AI assessments: {e}")
            # Send error heartbeat
            GhostWatchdog().heartbeat("GUITopology", f"Topology update failed: {str(e)}")

    def _update_ghost_sessions(self):
        for widget in self.sessions_frame.winfo_children():
            widget.destroy()
        if not self.scanning or not self.scan_thread or not self.scan_thread.scanner:
            return
        try:
            # Get hosts from database instead of scanner results
            db_hosts = self.database.get_all_hosts()
            if db_hosts:
                for host in db_hosts[:10]:  # Limit to first 10 hosts for performance
                    card = SessionCard(self.sessions_frame, host['ip'], self)
                    card.pack(fill="x", pady=2, padx=5)
        except Exception as e:
            logging.error(f"Error updating ghost sessions from database: {e}")
        self.root.after(2000, self._update_ghost_sessions)

    def _toggle_ghost_theme(self):
        self.ghost_mode = self.ghost_enabled_var.get()
        if self.ghost_mode:
            new_color = "#4a4a4a"
            self._apply_theme_color(new_color)
            self.config.set('ghost.theme', 'stealth')
        else:
            new_color = "#00aaff"
            self._apply_theme_color(new_color)
            self.config.set('ghost.theme', 'blue')
        self.config.set('ghost.enabled', self.ghost_mode)

    def _apply_theme_color(self, color):
        for child in self.sidebar.winfo_children():
            if isinstance(child, ctk.CTkButton):
                child.configure(hover_color=color)

    def _save_ghost_settings(self):
        self.config.set('ghost.fragmentation', self.frag_var.get())
        self.config.set('ghost.timing_profile', self.timing_var.get())
        self.config.set('ghost.decoys', self.decoys_var.get())
        self.config.set('ghost.enabled', self.ghost_enabled_var.get())
        self.config.save(parent_widget=self.root)
        self.console.insert("end", "Ghost settings saved.\n")

    def _clean_target(self, raw_target: str) -> str:
        """Remove http://, https://, trailing slashes, and trim, but preserve CIDR suffix."""
        target = raw_target.strip()
        # Remove protocol
        if target.startswith(('http://', 'https://')):
            target = target.split('://', 1)[1]
        # Remove trailing slash and path (if any) but preserve CIDR suffix like /24
        # We check if the target ends with a CIDR pattern (e.g., /8, /16, /24, etc.)
        cidr_pattern = r'/\d{1,2}$'
        if re.search(cidr_pattern, target):
            # It's a CIDR, keep it intact
            pass
        else:
            # Remove path after slash
            target = target.split('/', 1)[0]
        return target

    def export_report(self):
        if not self.results:
            messagebox.showerror("Error", "No scan results to export.")
            return
        filename = filedialog.asksaveasfilename(defaultextension=".pdf", filetypes=[("PDF files", "*.pdf"), ("HTML files", "*.html")])
        if not filename:
            return
        if filename.endswith('.pdf'):
            ReportGenerator.generate_pdf(self.results, filename)
        elif filename.endswith('.html'):
            ReportGenerator.generate_html(self.results, filename)
        else:
            messagebox.showerror("Error", "Unsupported file format. Use .pdf or .html.")

    def _generate_msf_resources(self):
        """Generate Metasploit resource scripts for vulnerable hosts."""
        if not self.results or not self.results.get('per_host'):
            return
        for host, df in self.results.get('per_host', {}).items():
            for _, row in df.iterrows():
                port = row['port']
                service = row.get('service', 'unknown')
                product = row.get('product', '')
                version = row.get('version', '')
                scripts = row.get('scripts', '{}')
                try:
                    scripts_dict = json.loads(scripts)
                except:
                    scripts_dict = {}
    def start_scan(self):
        logging.info("start_scan called")
        raw_target = self.target_var.get().strip()
        logging.info(f"Raw target: {raw_target}")
        if not raw_target:
            messagebox.showerror("Error", "Please enter a target")
            return

        # Clean target input (preserve CIDR)
        target = self._clean_target(raw_target)
        logging.info(f"Cleaned target: {target}")

        # Check for required tools
        if not ToolInstaller.check_and_install(self.root, "nmap"):
            return
        if not ToolInstaller.check_and_install(self.root, "msfconsole"):
            # Not critical, we can continue without metasploit
            pass
        # Disable problematic auto-installation of tor and proxychains
        # if not ToolInstaller.check_and_install(self.root, "tor"):
        #     # Not critical, but may affect external scans
        #     pass
        # if not ToolInstaller.check_and_install(self.root, "proxychains4"):
        #     # Not critical
        #     pass

        # Basic scan configuration

        options = {
            "ports": self.ports_var.get(),
            "threads": self.threads_var.get(),
            "timeout": 2,
            "use_nmap": self.nmap_var.get()
        }
        
        logging.info(f"Scan options: {options}")

        self.results = None
        self.topology_map.delete("all")
        self.live_tree.delete("1.0", "end")
        self.console.delete("1.0", "end")
        self.msf_console.delete("1.0", "end")
        self.nmap_progress.set(0)
        self.nmap_progress_label.configure(text="0%")
        self.progress.set(0)
        self.progress_label.configure(text="Starting...")

        # Initialize database with scan target in GUI thread
        self.database = TempScanDatabase()  # Create database in GUI thread
        self.database.update_scan_status("running", target)

        self.start_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")

        self.scanning = True
        self.state = ScanState.DISCOVERING
        self.status_label.configure(text="DISCOVERING", text_color="#ffff00")

        logging.info("Creating ScanThread")
        try:
            self.scan_thread = ScanThread(
                target, options, self.config,
                self.result_queue, self._nmap_progress_callback
            )
            logging.info("Starting ScanThread")

            # Start the thread - this was missing!
            self.scan_thread.start()
            logging.info("ScanThread started successfully")
        except Exception as e:
            logging.error(f"Error starting scan: {e}")
            self.console.insert("end", f"Error: {e}\n")
            self._scan_finished()
            return

        self._update_progress()

    def _nmap_progress_callback(self, percent, host):
        self.result_queue.put(('nmap_progress', percent, host))
        if self.state == ScanState.DISCOVERING:
            self.state = ScanState.SCANNING
            self.status_label.configure(text="SCANNING", text_color="#00aaff")

        # Send heartbeat for scan progress (throttled to avoid spam)
        try:
            if hasattr(self, '_last_progress_heartbeat'):
                if time.time() - self._last_progress_heartbeat > 10:  # Only every 10 seconds
                    GhostWatchdog().heartbeat("ScanProcess", f"Scanning progress: {percent:.1f}% on {host}")
                    self._last_progress_heartbeat = time.time()
            else:
                GhostWatchdog().heartbeat("ScanProcess", f"Scanning started on {host}")
                self._last_progress_heartbeat = time.time()
        except Exception as e:
            logging.debug(f"Could not send scan progress heartbeat: {e}")

    def _display_results(self):
        try:
            # Always update footer and topology regardless of results
            self._update_footer()
            self._update_topology()

            # Send watchdog heartbeat for GUI update
            GhostWatchdog().heartbeat("GUIUpdate", "Updating GUI with scan results from database")

            # Get results from database
            db_hosts = self.database.get_all_hosts()
            db_stats = self.database.get_statistics()

            if not db_hosts:
                logging.warning("No scan results in database")
                self.live_tree.insert("end", "No scan results available.\n")
                self.live_tree.see("end")
                return

            # Get AI assessments for all hosts
            ai_assessments = self.database.get_all_ai_assessments()
            ai_assessment_dict = {assessment['host_ip']: assessment for assessment in ai_assessments}

            # Convert database format to expected format for compatibility
            results = {'per_host': {}}
            for host in db_hosts:
                host_ip = host['ip']
                results['per_host'][host_ip] = {
                    'ip': host_ip,
                    'hostname': host.get('hostname', ''),
                    'os': {
                        'family': host.get('os_family', ''),
                        'version': host.get('os_version', ''),
                        'accuracy': host.get('os_accuracy', 0)
                    },
                    'ports': {},
                    'services': {},
                    'stealth_mode': host.get('stealth_mode', False),
                    'scan_method': host.get('scan_method', 'standard')
                }

                # Add port information from database
                ports = self.database.get_host_ports(host_ip)
                for port in ports:
                    port_num = port['port']
                    results['per_host'][host_ip]['ports'][port_num] = {
                        'state': port['state'],
                        'service': port['service'],
                        'protocol': port['protocol'],
                        'version': port.get('service_version', ''),
                        'product': port.get('service_product', '')
                    }

                # Add AI assessment if available
                if host_ip in ai_assessment_dict:
                    ai_data = ai_assessment_dict[host_ip]
                    results['per_host'][host_ip]['ai_assessment'] = ai_data

            # Store for compatibility with existing code
            self.results = results

            # Update topology map if we have results
            self._update_topology()
            self.treemap_canvas.figure = self._create_treemap()
            self.treemap_canvas.draw()

            # Update security gauge using AI assessments
            if ai_assessments:
                scores = [assessment['security_score'] for assessment in ai_assessments]
                avg_score = np.mean(scores) if scores else 5
                self._update_gauge(avg_score/10)

                # Display AI insights in console
                self.live_tree.insert("end", f"\n🤖 AI Security Analysis Complete:\n", "ai_header")
                self.live_tree.insert("end", f"   • Average Security Score: {avg_score:.1f}/10\n")
                risk_counts = {}
                for assessment in ai_assessments:
                    risk = assessment['risk_level']
                    risk_counts[risk] = risk_counts.get(risk, 0) + 1

                for risk_level, count in risk_counts.items():
                    self.live_tree.insert("end", f"   • {risk_level}: {count} hosts\n")

                # Show top recommendations
                critical_hosts = [a for a in ai_assessments if a['risk_level'] == 'CRITICAL']
                if critical_hosts:
                    self.live_tree.insert("end", f"\n🚨 Critical Risk Hosts ({len(critical_hosts)}):\n")
                    for host in critical_hosts[:3]:  # Show top 3
                        self.live_tree.insert("end", f"   • {host['host_ip']}: Score {host['security_score']:.1f}\n")

                self.live_tree.see("end")

            # Update vulnerability information
            if ai_assessments:
                # Find host with lowest security score
                min_host = None
                min_score = 10
                for assessment in ai_assessments:
                    if assessment['security_score'] < min_score:
                        min_score = assessment['security_score']
                        min_host = assessment['host_ip']

                if min_host:
                    ai_data = ai_assessment_dict[min_host]
                    self.top_vuln_label.configure(text=f"Host: {min_host} (AI Score: {min_score:.1f})")

                    # Show top AI recommendations
                    recommendations = ai_data.get('recommendations', [])
                    if recommendations:
                        top_rec = recommendations[0] if recommendations else "No recommendations"
                        if len(top_rec) > 40:
                            top_rec = top_rec[:37] + "..."
                        self.top_ports_label.configure(text=f"AI: {top_rec}")

            # Always update vuln page
            self._update_vuln_page()

            logging.info("Scan results displayed from database successfully")

        except Exception as e:
            logging.error(f"Error displaying scan results: {e}")
            # Send error heartbeat
            GhostWatchdog().heartbeat("GUIUpdate", f"GUI update failed: {str(e)}")
            # Ensure basic updates still happen
            try:
                self.live_tree.insert("end", f"Error displaying results: {str(e)}\n")
                self.live_tree.see("end")
                self._update_footer()
                self._update_topology()
            except:
                pass

    def _update_footer(self):
        try:
            # Get statistics from database
            stats = self.database.get_statistics()

            hosts = int(stats.get('total_hosts', '0'))
            hosts_with_ports = int(stats.get('hosts_with_ports', '0'))
            vulnerabilities = int(stats.get('total_vulnerabilities', '0'))

            mode = "Ghost" if self.ghost_mode else "Normal"
            target = self.target_var.get() if hasattr(self, 'target_var') else "-"

            self.footer_label.configure(text=f"Target: {target} | Live Hosts: {hosts} | Hosts w/Ports: {hosts_with_ports} | Alerts: {vulnerabilities} | Mode: {mode}")

            # Send watchdog heartbeat for footer update
            GhostWatchdog().heartbeat("GUIFooter", f"Footer updated: {hosts} hosts, {vulnerabilities} vulns")

        except Exception as e:
            logging.error(f"Error updating footer from database: {e}")
            # Fallback to basic footer
            mode = "Ghost" if self.ghost_mode else "Normal"
            target = self.target_var.get() if hasattr(self, 'target_var') else "-"
            self.footer_label.configure(text=f"Target: {target} | Live Hosts: 0 | Alerts: 0 | Mode: {mode}")

            # Send error heartbeat
            GhostWatchdog().heartbeat("GUIFooter", f"Footer update failed: {str(e)}")

    def _update_progress(self):
        """Update progress bar with better feedback during long scans."""
        if self.scanning:
            import time
            start_time = getattr(self, '_scan_start_time', time.time())
            if not hasattr(self, '_scan_start_time'):
                self._scan_start_time = start_time

            elapsed = time.time() - start_time

            if self.scan_thread and self.scan_thread.scanner:
                try:
                    completed, total, scanner_elapsed = self.scan_thread.scanner.get_progress()
                    if self.state == ScanState.DISCOVERING:
                        # Show animated progress during discovery
                        progress = 0.05 + 0.1 * (elapsed % 2)  # Animate between 5-15%
                        self.progress_label.configure(text=f"Discovering hosts... ({int(elapsed)}s)")
                    elif self.state == ScanState.SCANNING:
                        if total > 0:
                            progress = 0.2 + 0.8 * min(completed / total, 0.95)  # Cap at 95% until finished
                            self.progress_label.configure(text=f"Scanning: {completed}/{total} hosts | Time: {int(elapsed)}s")
                        else:
                            # Show animated progress when total is unknown
                            progress = 0.2 + 0.3 * (elapsed % 3) / 3  # Animate between 20-50%
                            self.progress_label.configure(text=f"Scanning in progress... ({int(elapsed)}s)")
                    else:
                        progress = 0.0
                        self.progress_label.configure(text=f"Initializing... ({int(elapsed)}s)")
                except Exception as e:
                    # Fallback if scanner progress fails
                    progress = 0.1 + 0.2 * (elapsed % 5) / 5  # Animate between 10-30%
                    self.progress_label.configure(text=f"Scan active... ({int(elapsed)}s)")
            else:
                # Thread not ready yet
                progress = 0.05
                self.progress_label.configure(text=f"Starting scan... ({int(elapsed)}s)")

            self.progress.set(progress)
            self.root.after(1000, self._update_progress)  # Update every second for better feedback
        else:
            # Clean up
            if hasattr(self, '_scan_start_time'):
                delattr(self, '_scan_start_time')
            self.root.after(1000, self._update_progress)

    def _scan_finished(self):
        self.progress.set(1.0)
        self.progress_label.configure(text="Scan finished")
        self.start_btn.configure(state="normal")
        self.stop_btn.configure(state="disabled")
        self.vuln_btn.configure(state="normal")
        self.scanning = False
        self.state = ScanState.FINISHED
        self.status_label.configure(text="FINISHED", text_color="#00ff00")
        self._update_footer()
        self._update_pending_tasks({'nmap': 0, 'msf': 0, 'general': 0})

    def stop_scan(self):
        """Stop the current scan and clean up resources."""
        if self.scan_thread:
            self.scan_thread.stop()
        if self.vuln_thread:
            self.vuln_thread.stop()
        self.console.insert("end", "Stopping scan...\n")
        
        # self._clear_result_queue()  # Disabled to prevent errors
        
        self.scanning = False
        
        self.start_btn.configure(state="normal")
        self.stop_btn.configure(state="disabled")
        self.vuln_btn.configure(state="disabled")
        
        self._scan_finished()

    def start_vuln_scan(self):
        """Start vulnerability scanning on previously discovered hosts."""
        if not self.results or self.results['aggregated'].empty:
            messagebox.showerror("Error", "No scan results available. Please run a port scan first.")
            return
            
        if not messagebox.askyesno("Confirm Vulnerability Scan", 
                                   "This will run vulnerability checks on discovered hosts. Continue?"):
            return
            
        self.console.insert("end", "Starting vulnerability scan...\n")
        
        self.progress.set(0)
        self.progress_label.configure(text="Starting vulnerability scan...")
        
        self.start_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")
        self.vuln_btn.configure(state="disabled")
        
        # Send heartbeat for vuln scan start
        try:
            host_count = len(self.results.get('per_host', {})) if self.results else 0
            GhostWatchdog().heartbeat("VulnScanProcess", f"Starting vulnerability scan on {host_count} hosts")
        except Exception as e:
            logging.debug(f"Could not send vuln scan start heartbeat: {e}")
        
        self.scanning = True
        self.state = ScanState.SCANNING
        self.status_label.configure(text="VULN SCANNING", text_color="#ff9900")
        
        try:
            self.vuln_thread = VulnScanThread(self.results, self.config, 
                                           self.result_queue, self.msf_queue, 
                                           self._update_pending_tasks, self._nmap_progress_callback)
            self.vuln_thread.start()
        except Exception as e:
            self.console.insert("end", f"Error starting vuln scan: {e}\n")
            self._scan_finished()

    def save_config(self):
        try:
            new_config = json.loads(self.config_text.get("1.0", "end"))
            self.config.config.update(new_config)
            self.config.save(parent_widget=self.root)
            self.console.insert("end", "Configuration saved.\n")
        except Exception as e:
            messagebox.showerror("Error", f"Invalid JSON: {e}")

    def reload_config(self):
        self.config = ConfigManager()
        self.config_text.delete("1.0", "end")
        self.config_text.insert("1.0", json.dumps(self.config.config, indent=4))
        self.console.insert("end", "Configuration reloaded.\n")


# =============================================================================
# MAIN EXECUTION BLOCK
# =============================================================================

if __name__ == "__main__":
    """Main entry point for GhostNet Pro GUI application."""
    try:
        # Initialize logging
        logging.basicConfig(
            level=logging.INFO,
            format='%(asctime)s - %(levelname)s - %(message)s',
            handlers=[
                logging.FileHandler('ghostnet.log'),
                logging.StreamHandler()
            ]
        )

        print("🚀 Starting GhostNet Pro v1.0.0 - War Room Console...")

        # Create configuration manager
        config = ConfigManager()
        print("✓ Configuration loaded")

        # Create tkinter root window
        import customtkinter as ctk
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")

        root = ctk.CTk()
        root.title("GhostNet Pro v1.0.0 - War Room Console")
        root.geometry("1200x800")

        print("✓ GUI initialized")

        # Create main application
        app = GhostNetPro(root, config)
        print("✓ GhostNet Pro application created")

        # Start the application
        print("🎯 GhostNet Pro ready - starting main loop...")
        root.mainloop()

    except KeyboardInterrupt:
        print("\n👋 GhostNet Pro shutdown requested by user")
    except Exception as e:
        print(f"❌ Fatal error starting GhostNet Pro: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
