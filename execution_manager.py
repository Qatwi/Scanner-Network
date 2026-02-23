"""
Execution Manager for Network Scanner
Manages subprocess execution and real-time synchronization with GUI
"""

import subprocess
import threading
import queue
import os
import logging
import time
from typing import Dict, Any, Callable, Optional
import signal

class ExecutionManager:
    """Manages subprocess execution with real-time output capture and GUI synchronization."""

    def __init__(self, output_callback: Callable[[str], None] = None,
                 error_callback: Callable[[str], None] = None,
                 status_callback: Callable[[str], None] = None):
        self.output_callback = output_callback
        self.error_callback = error_callback
        self.status_callback = status_callback

        self.process = None
        self.running = False
        self.output_thread = None
        self.error_thread = None
        self.scan_thread = None

        # Queues for thread communication
        self.output_queue = queue.Queue()
        self.error_queue = queue.Queue()
        self.status_queue = queue.Queue()

        # Start monitor threads
        self._start_monitor_threads()

    def _start_monitor_threads(self):
        """Start threads to monitor output queues."""
        self.output_thread = threading.Thread(target=self._monitor_output_queue, daemon=True)
        self.output_thread.start()

        self.error_thread = threading.Thread(target=self._monitor_error_queue, daemon=True)
        self.error_thread.start()

        # Status monitor thread
        status_thread = threading.Thread(target=self._monitor_status_queue, daemon=True)
        status_thread.start()

    def _monitor_output_queue(self):
        """Monitor stdout queue and call callback."""
        while True:
            try:
                line = self.output_queue.get(timeout=1)
                if self.output_callback:
                    self.output_callback(line)
            except queue.Empty:
                continue
            except Exception as e:
                logging.error(f"Error in output monitor: {e}")
                break

    def _monitor_error_queue(self):
        """Monitor stderr queue and call callback."""
        while True:
            try:
                line = self.error_queue.get(timeout=1)
                if self.error_callback:
                    self.error_callback(line)
            except queue.Empty:
                continue
            except Exception as e:
                logging.error(f"Error in error monitor: {e}")
                break

    def _monitor_status_queue(self):
        """Monitor status queue and call callback."""
        while True:
            try:
                status = self.status_queue.get(timeout=1)
                if self.status_callback:
                    self.status_callback(status)
            except queue.Empty:
                continue
            except Exception as e:
                logging.error(f"Error in status monitor: {e}")
                break

    def start_scan(self, target: str, options: Dict[str, Any]):
        """Start a scan process."""
        if self.running:
            logging.warning("Scan already running")
            return

        self.running = True
        self.status_queue.put("🚀 Starting scan execution...")

        # Start scan in separate thread
        self.scan_thread = threading.Thread(target=self._execute_scan, args=(target, options))
        self.scan_thread.daemon = True
        self.scan_thread.start()

    def _execute_scan(self, target: str, options: Dict[str, Any]):
        """Execute the actual scan in a thread."""
        try:
            # Build scan command
            cmd = self._build_scan_command(target, options)

            logging.info(f"Executing scan command: {' '.join(cmd)}")

            # Start subprocess
            self.process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
                universal_newlines=True
            )

            self.status_queue.put("📊 Scan process started")

            # Read output in real-time
            while self.running and self.process.poll() is None:
                # Read stdout
                if self.process.stdout:
                    line = self.process.stdout.readline()
                    if line:
                        line = line.strip()
                        if line:
                            self.output_queue.put(line)

                # Read stderr
                if self.process.stderr:
                    error_line = self.process.stderr.readline()
                    if error_line:
                        error_line = error_line.strip()
                        if error_line:
                            self.error_queue.put(error_line)

                time.sleep(0.01)  # Small delay to prevent busy waiting

            # Wait for process to complete
            if self.process:
                return_code = self.process.wait()

                if return_code == 0:
                    self.status_queue.put("✅ Scan completed successfully")
                else:
                    self.status_queue.put(f"❌ Scan failed with return code {return_code}")

        except Exception as e:
            logging.error(f"Error in scan execution: {e}")
            self.error_queue.put(f"Execution error: {str(e)}")
            self.status_queue.put("❌ Scan execution failed")
        finally:
            self.running = False
            self.process = None

    def _build_scan_command(self, target: str, options: Dict[str, Any]) -> list:
        """Build the scan command to execute."""
        # Import here to avoid circular imports
        from exploitation_engine import NmapExecutionEngine
        from scan_database import TempScanDatabase
        import time

        # Build nmap command with enhanced options
        cmd = [
            'python3', '-c', f'''
import sys
sys.path.insert(0, "{os.getcwd()}")

from exploitation_engine import NmapExecutionEngine
from scan_database import TempScanDatabase
import time

# Create custom callbacks for real-time output
def discovery_callback(data):
    if data.get('type') == 'host_discovered':
        host = data.get('host', 'unknown')
        ports = data.get('ports', {{}})
        print(f"🏠 HOST_DISCOVERED: {{host}} - {{len(ports)}} ports")
    elif data.get('type') == 'error':
        print(f"❌ ERROR: {{data.get('message', 'Unknown error')}}")

def progress_callback(percent, message):
    print(f"📊 PROGRESS: {{percent}}% - {{message}}")

def output_callback(line):
    # Enhanced output parsing for GUI
    if "Nmap scan report for" in line:
        # Host discovery
        import re
        ip_match = re.search(r"Nmap scan report for (\d+\.\d+\.\d+\.\d+)", line)
        if ip_match:
            host_ip = ip_match.group(1)
            print(f"🏠 HOST_DISCOVERED: {{host_ip}} - 0 ports")
    elif "/" in line and ("open" in line or "closed" in line or "filtered" in line):
        # Port information
        parts = line.split()
        if len(parts) >= 3:
            port_proto = parts[0]
            state = parts[1]
            service = parts[2] if len(parts) > 2 else "unknown"
            if "open" in state:
                print(f"🔌 PORT: {{port_proto}} - {{service}} - OPEN")
    elif "hosts completed" in line:
        # Progress information
        print(f"📊 PROGRESS: Scan phase completed")
    elif "Starting Nmap" in line or "Nmap done" in line:
        print(f"🚀 {{line}}")

# Execute scan
try:
    from red_team_config import ConfigManager
    config = ConfigManager()
    scanner = NmapExecutionEngine(config)

    # Set callbacks
    scanner.discovery_callback = discovery_callback
    scanner.progress_callback = progress_callback

    options_dict = {options}

    # Execute the scan
    print("🚀 Starting enhanced Nmap scan...")
    scanner.execute_scan(options_dict)
    print("✅ Scan completed successfully")

except Exception as e:
    print(f"❌ Scan error: {{e}}")
    import traceback
    traceback.print_exc()
''',
            target
        ]

        return cmd

    def stop_scan(self):
        """Stop the current scan process."""
        if not self.running:
            return

        logging.info("Stopping scan execution...")
        self.status_queue.put("⏹️ Stopping scan...")

        self.running = False

        # Terminate subprocess if running
        if self.process:
            try:
                self.process.terminate()
                # Wait a bit for graceful termination
                time.sleep(0.5)
                if self.process.poll() is None:
                    # Force kill if still running
                    self.process.kill()
                    logging.info("Scan process force killed")
            except Exception as e:
                logging.error(f"Error terminating scan process: {e}")

        # Wait for scan thread to finish
        if self.scan_thread and self.scan_thread.is_alive():
            self.scan_thread.join(timeout=2.0)

        self.status_queue.put("⏹️ Scan stopped")
        logging.info("Scan execution stopped")

    def is_running(self) -> bool:
        """Check if scan is currently running."""
        return self.running

    def __del__(self):
        """Cleanup on destruction."""
        self.stop_scan()
