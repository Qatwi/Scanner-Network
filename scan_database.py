#!/usr/bin/python3
"""
Temporary SQLite Database Manager for GhostNet Pro Scan Results.
Creates, manages, and auto-deletes temporary scan databases.
"""

import sqlite3
import json
import logging
import atexit
from datetime import datetime
from typing import Dict, List, Any, Optional
from dataclasses import dataclass, asdict

# Import watchdog components
from ops_logging import WatchdogLogger, GhostWatchdog

@dataclass
class HostEntry:
    """Represents a host entry in the database."""
    ip: str
    hostname: str = ""
    mac_address: str = ""
    os_family: str = ""
    os_version: str = ""
    os_accuracy: int = 0
    open_ports: int = 0
    total_ports: int = 0
    services_detected: int = 0
    vulnerabilities_found: int = 0
    risk_score: float = 0.0
    scan_method: str = "standard"
    stealth_mode: bool = False
    last_seen: str = ""
    first_seen: str = ""

@dataclass
class PortEntry:
    """Represents a port entry in the database."""
    host_ip: str
    port: int
    protocol: str
    state: str
    service: str
    service_version: str = ""
    service_product: str = ""
    scripts_output: str = "{}"
    vulnerabilities: str = "[]"
    risk_level: str = "LOW"

@dataclass
class ScanSession:
    """Represents a scan session in the database."""
    session_id: str
    target: str
    start_time: str
    end_time: str = ""
    scan_type: str = "network"
    total_hosts: int = 0
    hosts_discovered: int = 0
    ports_scanned: int = 0
    vulnerabilities_found: int = 0
    stealth_mode: bool = False
    status: str = "running"

class TempScanDatabase:
    """
    Temporary in-memory SQLite database for storing scan results.
    Data is lost when the program closes, ensuring no persistent storage.
    """

    def __init__(self, db_name: str = "ghost_temp_scan.db"):
        self.db_name = db_name
        self.db_path = ":memory:"  # Use in-memory database for truly temporary storage
        self.connection = None
        self.cursor = None
        self.session_id = datetime.now().strftime("%Y%m%d_%H%M%S")
        self._initialized = False

        # Initialize watchdog components
        self.watchdog_logger = WatchdogLogger()
        self.ghost_watchdog = GhostWatchdog()

        # Register cleanup function (no file to clean up for in-memory DB)
        atexit.register(self.cleanup)

        # Initialize database with watchdog monitoring
        self._init_database_with_watchdog()

    def _init_database_with_watchdog(self):
        """Initialize the SQLite database with watchdog monitoring."""
        try:
            # Send watchdog heartbeat for database initialization
            self.ghost_watchdog.heartbeat("DatabaseInit", f"Initializing temporary database: {self.db_name}")

            self.connection = sqlite3.connect(self.db_path)
            self.cursor = self.connection.cursor()

            # Create tables with watchdog monitoring
            self._create_tables_with_watchdog()

            # Watchdog events table for monitoring database operations
            self.cursor.execute('''
                CREATE TABLE IF NOT EXISTS watchdog_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    component TEXT NOT NULL,
                    operation TEXT NOT NULL,
                    details TEXT,
                    timestamp TEXT NOT NULL,
                    session_id TEXT,
                    FOREIGN KEY (session_id) REFERENCES scan_sessions (session_id)
                )
            ''')

            self.connection.commit()

            # Insert initial scan session
            self._create_scan_session()

            self._initialized = True
            logging.info(f"Temporary scan database initialized: {self.db_path}")

            # Log successful initialization
            self.ghost_watchdog.heartbeat("DatabaseInit", f"Database initialized successfully with {len(self._get_table_names())} tables")

        except Exception as e:
            # Log database initialization failure
            self.ghost_watchdog.heartbeat("DatabaseInit", f"Database initialization failed: {str(e)}")
            logging.error(f"Failed to initialize temporary database: {e}")
            raise

    def _get_table_names(self) -> List[str]:
        """Get list of table names in the database."""
        try:
            self.cursor.execute("SELECT name FROM sqlite_master WHERE type='table';")
            return [row[0] for row in self.cursor.fetchall()]
        except Exception:
            return []

    def _watchdog_operation(self, operation: str, details: str, component: str = "DatabaseOps"):
        """Send watchdog heartbeat for database operation and log to database."""
        try:
            # Send global watchdog heartbeat
            self.ghost_watchdog.heartbeat(component, f"{operation}: {details}")

            # Log event to database
            self._log_watchdog_event(component, operation, details)

        except Exception as e:
            logging.debug(f"Could not send watchdog heartbeat for {operation}: {e}")

    def _log_watchdog_event(self, component: str, operation: str, details: str):
        """Log a watchdog event to the database."""
        try:
            self.cursor.execute('''
                INSERT INTO watchdog_events
                (component, operation, details, timestamp, session_id)
                VALUES (?, ?, ?, ?, ?)
            ''', (component, operation, details, datetime.now().isoformat(), self.session_id))
            self.connection.commit()
        except Exception as e:
            logging.debug(f"Could not log watchdog event to database: {e}")

    def _log_database_stats(self):
        """Log current database statistics to watchdog."""
        try:
            stats = self.get_statistics()
            self._watchdog_operation("StatsUpdate",
                f"Hosts: {stats.get('total_hosts', '0')}, "
                f"Ports: {stats.get('hosts_with_ports', '0')}, "
                f"Vulns: {stats.get('total_vulnerabilities', '0')}",
                "DatabaseStats")
        except Exception as e:
            logging.debug(f"Could not log database stats: {e}")

    def _create_tables_with_watchdog(self):
        """Create all required database tables with watchdog monitoring."""

        # Scan sessions table
        self.cursor.execute('''
            CREATE TABLE IF NOT EXISTS scan_sessions (
                session_id TEXT PRIMARY KEY,
                target TEXT NOT NULL,
                start_time TEXT NOT NULL,
                end_time TEXT,
                scan_type TEXT DEFAULT 'network',
                total_hosts INTEGER DEFAULT 0,
                hosts_discovered INTEGER DEFAULT 0,
                ports_scanned INTEGER DEFAULT 0,
                vulnerabilities_found INTEGER DEFAULT 0,
                stealth_mode BOOLEAN DEFAULT 0,
                status TEXT DEFAULT 'running'
            )
        ''')

        # Hosts table
        self.cursor.execute('''
            CREATE TABLE IF NOT EXISTS hosts (
                ip TEXT PRIMARY KEY,
                hostname TEXT,
                mac_address TEXT,
                os_family TEXT,
                os_version TEXT,
                os_accuracy INTEGER DEFAULT 0,
                open_ports INTEGER DEFAULT 0,
                total_ports INTEGER DEFAULT 0,
                services_detected INTEGER DEFAULT 0,
                vulnerabilities_found INTEGER DEFAULT 0,
                risk_score REAL DEFAULT 0.0,
                scan_method TEXT DEFAULT 'standard',
                stealth_mode BOOLEAN DEFAULT 0,
                last_seen TEXT,
                first_seen TEXT,
                session_id TEXT,
                FOREIGN KEY (session_id) REFERENCES scan_sessions (session_id)
            )
        ''')

        # Ports table
        self.cursor.execute('''
            CREATE TABLE IF NOT EXISTS ports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                host_ip TEXT NOT NULL,
                port INTEGER NOT NULL,
                protocol TEXT NOT NULL,
                state TEXT NOT NULL,
                service TEXT,
                service_version TEXT,
                service_product TEXT,
                scripts_output TEXT,
                vulnerabilities TEXT,
                risk_level TEXT DEFAULT 'LOW',
                session_id TEXT,
                FOREIGN KEY (host_ip) REFERENCES hosts (ip),
                FOREIGN KEY (session_id) REFERENCES scan_sessions (session_id),
                UNIQUE(host_ip, port, protocol)
            )
        ''')

        # Vulnerabilities table
        self.cursor.execute('''
            CREATE TABLE IF NOT EXISTS vulnerabilities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                host_ip TEXT NOT NULL,
                port INTEGER,
                cve_id TEXT,
                severity TEXT,
                description TEXT,
                cvss_score REAL,
                service_affected TEXT,
                discovered_at TEXT,
                session_id TEXT,
                FOREIGN KEY (host_ip) REFERENCES hosts (ip),
                FOREIGN KEY (session_id) REFERENCES scan_sessions (session_id)
            )
        ''')

        # Statistics table for real-time GUI updates
        self.cursor.execute('''
            CREATE TABLE IF NOT EXISTS statistics (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                metric_name TEXT UNIQUE,
                metric_value TEXT,
                last_updated TEXT
            )
        ''')

        # AI assessments table
        self.cursor.execute('''
            CREATE TABLE IF NOT EXISTS ai_assessments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                host_ip TEXT NOT NULL,
                security_score REAL NOT NULL,
                risk_level TEXT NOT NULL,
                recommendations TEXT,
                open_ports_count INTEGER DEFAULT 0,
                high_risk_ports TEXT,
                session_id TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (host_ip) REFERENCES hosts (ip),
                FOREIGN KEY (session_id) REFERENCES scan_sessions (session_id),
                UNIQUE(host_ip, session_id)
            )
        ''')

        self.connection.commit()

    def _create_scan_session(self):
        """Create initial scan session entry."""
        session = ScanSession(
            session_id=self.session_id,
            target="",
            start_time=datetime.now().isoformat(),
            status="initialized"
        )

        self.cursor.execute('''
            INSERT INTO scan_sessions
            (session_id, target, start_time, status)
            VALUES (?, ?, ?, ?)
        ''', (session.session_id, session.target, session.start_time, session.status))

        self.connection.commit()

    # Host management methods
    def add_host(self, host_data: Dict[str, Any]):
        """Add or update a host entry."""
        try:
            host = HostEntry(
                ip=host_data.get('ip', ''),
                hostname=host_data.get('hostname', ''),
                mac_address=host_data.get('mac_address', ''),
                os_family=host_data.get('os', {}).get('family', ''),
                os_version=host_data.get('os', {}).get('version', ''),
                os_accuracy=host_data.get('os', {}).get('accuracy', 0),
                stealth_mode=host_data.get('stealth_mode', False),
                scan_method=host_data.get('scan_method', 'standard'),
                last_seen=datetime.now().isoformat(),
                first_seen=datetime.now().isoformat()
            )

            # Insert or replace host
            self.cursor.execute('''
                INSERT OR REPLACE INTO hosts
                (ip, hostname, mac_address, os_family, os_version, os_accuracy,
                 stealth_mode, scan_method, last_seen, first_seen, session_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (host.ip, host.hostname, host.mac_address, host.os_family,
                  host.os_version, host.os_accuracy, host.stealth_mode,
                  host.scan_method, host.last_seen, host.first_seen, self.session_id))

            self.connection.commit()
            self._update_host_statistics()

            # Send watchdog heartbeat
            self._watchdog_operation("HostAdded", f"Host {host.ip} added/updated ({host.scan_method})", "DatabaseHostOps")

        except Exception as e:
            # Log error to watchdog
            self._watchdog_operation("HostAddError", f"Failed to add host {host_data.get('ip')}: {str(e)}", "DatabaseHostOps")
            logging.error(f"Error adding host {host_data.get('ip')}: {e}")

    def update_host_ports(self, host_ip: str, ports_data: Dict[int, Dict]):
        """Update port information for a host."""
        try:
            open_ports = sum(1 for port_data in ports_data.values()
                           if port_data.get('state') == 'open')

            # Update host port counts
            self.cursor.execute('''
                UPDATE hosts
                SET open_ports = ?, total_ports = ?, last_seen = ?
                WHERE ip = ?
            ''', (open_ports, len(ports_data), datetime.now().isoformat(), host_ip))

            # Add/update individual ports
            for port_num, port_info in ports_data.items():
                port_entry = PortEntry(
                    host_ip=host_ip,
                    port=port_num,
                    protocol=port_info.get('protocol', 'tcp'),
                    state=port_info.get('state', 'unknown'),
                    service=port_info.get('service', ''),
                    service_version=port_info.get('version', ''),
                    service_product=port_info.get('product', ''),
                    scripts_output=json.dumps(port_info.get('scripts', {}))
                )

                self.cursor.execute('''
                    INSERT OR REPLACE INTO ports
                    (host_ip, port, protocol, state, service, service_version,
                     service_product, scripts_output, session_id)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ''', (port_entry.host_ip, port_entry.port, port_entry.protocol,
                      port_entry.state, port_entry.service, port_entry.service_version,
                      port_entry.service_product, port_entry.scripts_output, self.session_id))

            self.connection.commit()
            self._update_host_statistics()

            # Send watchdog heartbeat
            self._watchdog_operation("PortsUpdated", f"Host {host_ip}: {len(ports_data)} ports updated ({open_ports} open)", "DatabasePortOps")

        except Exception as e:
            # Log error to watchdog
            self._watchdog_operation("PortUpdateError", f"Failed to update ports for {host_ip}: {str(e)}", "DatabasePortOps")
            logging.error(f"Error updating ports for host {host_ip}: {e}")

    def add_vulnerability(self, vuln_data: Dict[str, Any]):
        """Add a vulnerability entry."""
        try:
            self.cursor.execute('''
                INSERT INTO vulnerabilities
                (host_ip, port, cve_id, severity, description, cvss_score,
                 service_affected, discovered_at, session_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                vuln_data.get('host_ip', ''),
                vuln_data.get('port'),
                vuln_data.get('cve_id', ''),
                vuln_data.get('severity', 'UNKNOWN'),
                vuln_data.get('description', ''),
                vuln_data.get('cvss_score', 0.0),
                vuln_data.get('service', ''),
                datetime.now().isoformat(),
                self.session_id
            ))

            self.connection.commit()
            self._update_vulnerability_statistics()

        except Exception as e:
            logging.error(f"Error adding vulnerability: {e}")

    def _update_host_statistics(self):
        """Update host-related statistics."""
        try:
            # Count total hosts
            self.cursor.execute('SELECT COUNT(*) FROM hosts')
            total_hosts = self.cursor.fetchone()[0]

            # Count hosts with open ports
            self.cursor.execute('SELECT COUNT(*) FROM hosts WHERE open_ports > 0')
            hosts_with_ports = self.cursor.fetchone()[0]

            # Update scan session
            self.cursor.execute('''
                UPDATE scan_sessions
                SET total_hosts = ?, hosts_discovered = ?
                WHERE session_id = ?
            ''', (total_hosts, hosts_with_ports, self.session_id))

            # Update statistics table
            stats = [
                ('total_hosts', str(total_hosts)),
                ('hosts_with_ports', str(hosts_with_ports)),
                ('last_update', datetime.now().isoformat())
            ]

            for metric, value in stats:
                self.cursor.execute('''
                    INSERT OR REPLACE INTO statistics
                    (metric_name, metric_value, last_updated)
                    VALUES (?, ?, ?)
                ''', (metric, value, datetime.now().isoformat()))

            self.connection.commit()

        except Exception as e:
            logging.error(f"Error updating host statistics: {e}")

    def _update_vulnerability_statistics(self):
        """Update vulnerability-related statistics."""
        try:
            self.cursor.execute('SELECT COUNT(*) FROM vulnerabilities')
            vuln_count = self.cursor.fetchone()[0]

            self.cursor.execute('''
                UPDATE scan_sessions
                SET vulnerabilities_found = ?
                WHERE session_id = ?
            ''', (vuln_count, self.session_id))

            self.cursor.execute('''
                INSERT OR REPLACE INTO statistics
                (metric_name, metric_value, last_updated)
                VALUES (?, ?, ?)
            ''', ('total_vulnerabilities', str(vuln_count), datetime.now().isoformat()))

            self.connection.commit()

        except Exception as e:
            logging.error(f"Error updating vulnerability statistics: {e}")

    # Query methods for GUI
    def get_all_hosts(self) -> List[Dict]:
        """Get all hosts with their data."""
        try:
            self.cursor.execute('''
                SELECT h.*, COUNT(p.port) as total_ports_found
                FROM hosts h
                LEFT JOIN ports p ON h.ip = p.host_ip
                GROUP BY h.ip
                ORDER BY h.ip
            ''')

            columns = [desc[0] for desc in self.cursor.description]
            return [dict(zip(columns, row)) for row in self.cursor.fetchall()]

        except Exception as e:
            logging.error(f"Error getting all hosts: {e}")
            return []

    def get_host_ports(self, host_ip: str) -> List[Dict]:
        """Get all ports for a specific host."""
        try:
            self.cursor.execute('''
                SELECT * FROM ports
                WHERE host_ip = ?
                ORDER BY port
            ''', (host_ip,))

            columns = [desc[0] for desc in self.cursor.description]
            return [dict(zip(columns, row)) for row in self.cursor.fetchall()]

        except Exception as e:
            logging.error(f"Error getting ports for host {host_ip}: {e}")
            return []

    def get_vulnerabilities(self, host_ip: str = None) -> List[Dict]:
        """Get vulnerabilities, optionally filtered by host."""
        try:
            if host_ip:
                self.cursor.execute('SELECT * FROM vulnerabilities WHERE host_ip = ?', (host_ip,))
            else:
                self.cursor.execute('SELECT * FROM vulnerabilities ORDER BY severity DESC')

            columns = [desc[0] for desc in self.cursor.description]
            return [dict(zip(columns, row)) for row in self.cursor.fetchall()]

        except Exception as e:
            logging.error(f"Error getting vulnerabilities: {e}")
            return []

    def get_statistics(self) -> Dict[str, Any]:
        """Get current scan statistics."""
        try:
            self.cursor.execute('SELECT metric_name, metric_value FROM statistics')
            stats = {row[0]: row[1] for row in self.cursor.fetchall()}

            # Get session info
            self.cursor.execute('SELECT * FROM scan_sessions WHERE session_id = ?', (self.session_id,))
            session_row = self.cursor.fetchone()
            if session_row:
                session_columns = [desc[0] for desc in self.cursor.description]
                session_data = dict(zip(session_columns, session_row))
                stats.update(session_data)

            return stats

        except Exception as e:
            logging.error(f"Error getting statistics: {e}")
            return {}

    def get_top_vulnerable_hosts(self, limit: int = 5) -> List[Dict]:
        """Get top vulnerable hosts by vulnerability count."""
        try:
            self.cursor.execute('''
                SELECT h.ip, h.hostname, COUNT(v.id) as vuln_count,
                       AVG(v.cvss_score) as avg_cvss, MAX(v.severity) as max_severity
                FROM hosts h
                LEFT JOIN vulnerabilities v ON h.ip = v.host_ip
                GROUP BY h.ip
                HAVING vuln_count > 0
                ORDER BY vuln_count DESC, avg_cvss DESC
                LIMIT ?
            ''', (limit,))

            columns = [desc[0] for desc in self.cursor.description]
            return [dict(zip(columns, row)) for row in self.cursor.fetchall()]

        except Exception as e:
            logging.error(f"Error getting top vulnerable hosts: {e}")
            return []

    def update_scan_status(self, status: str, target: str = None):
        """Update scan session status."""
        try:
            update_data = {'status': status, 'end_time': datetime.now().isoformat()}

            if target:
                update_data['target'] = target

            self.cursor.execute('''
                UPDATE scan_sessions
                SET status = ?, end_time = ?, target = COALESCE(?, target)
                WHERE session_id = ?
            ''', (status, update_data['end_time'], target, self.session_id))

            self.connection.commit()

            # Send watchdog heartbeat
            self._watchdog_operation("ScanStatusUpdate", f"Scan status changed to {status}", "DatabaseSessionOps")

        except Exception as e:
            # Log error to watchdog
            self._watchdog_operation("StatusUpdateError", f"Failed to update scan status: {str(e)}", "DatabaseSessionOps")
            logging.error(f"Error updating scan status: {e}")

    def cleanup(self):
        """Clean up the in-memory database connection."""
        try:
            # Send final watchdog heartbeat before cleanup
            self._watchdog_operation("DatabaseCleanup", "Cleaning up in-memory database", "DatabaseShutdown")

            if self.connection:
                self.connection.close()
                logging.info("In-memory database connection closed")

                # Log successful cleanup
                self._watchdog_operation("DatabaseCleanup", "In-memory database cleanup completed successfully", "DatabaseShutdown")

        except Exception as e:
            logging.error(f"Error during database cleanup: {e}")
            # Try to log cleanup error
            try:
                self._watchdog_operation("CleanupError", f"In-memory database cleanup failed: {str(e)}", "DatabaseShutdown")
            except:
                pass

    def get_watchdog_events(self, component: str = None, limit: int = 50) -> List[Dict]:
        """Get watchdog events from the database."""
        try:
            if component:
                self.cursor.execute('''
                    SELECT * FROM watchdog_events
                    WHERE component = ?
                    ORDER BY timestamp DESC
                    LIMIT ?
                ''', (component, limit))
            else:
                self.cursor.execute('''
                    SELECT * FROM watchdog_events
                    ORDER BY timestamp DESC
                    LIMIT ?
                ''', (limit,))

            columns = [desc[0] for desc in self.cursor.description]
            return [dict(zip(columns, row)) for row in self.cursor.fetchall()]

        except Exception as e:
            logging.error(f"Error getting watchdog events: {e}")
            return []

    def get_recent_activity(self, minutes: int = 5) -> List[Dict]:
        """Get recent database activity within specified minutes."""
        try:
            from datetime import timedelta
            cutoff_time = (datetime.now() - timedelta(minutes=minutes)).isoformat()

            self.cursor.execute('''
                SELECT component, operation, details, timestamp
                FROM watchdog_events
                WHERE timestamp > ?
                ORDER BY timestamp DESC
            ''', (cutoff_time,))

            columns = [desc[0] for desc in self.cursor.description]
            return [dict(zip(columns, row)) for row in self.cursor.fetchall()]

        except Exception as e:
            logging.error(f"Error getting recent activity: {e}")
            return []

    def add_ai_assessment(self, host_ip: str, assessment) -> None:
        """Store AI assessment for a host."""
        try:
            self.cursor.execute('''
                INSERT OR REPLACE INTO ai_assessments
                (host_ip, security_score, risk_level, recommendations, open_ports_count, high_risk_ports, session_id)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            ''', (
                host_ip,
                assessment.security_score,
                assessment.risk_level.value,
                json.dumps(assessment.recommendations),
                assessment.open_ports_count,
                json.dumps(assessment.high_risk_ports),
                self.session_id
            ))

            self.connection.commit()

            # Send watchdog heartbeat
            self._watchdog_operation("AIAssessmentStored", f"AI assessment stored for {host_ip} ({assessment.risk_level.value})", "DatabaseAIOps")

        except Exception as e:
            logging.error(f"Error storing AI assessment for {host_ip}: {e}")
            # Send error heartbeat
            self._watchdog_operation("AIAssessmentError", f"Failed to store AI assessment for {host_ip}: {str(e)}", "DatabaseAIOps")

    def get_ai_assessment(self, host_ip: str) -> Optional[Dict]:
        """Get AI assessment for a host."""
        try:
            self.cursor.execute('''
                SELECT * FROM ai_assessments
                WHERE host_ip = ? AND session_id = ?
                ORDER BY created_at DESC
                LIMIT 1
            ''', (host_ip, self.session_id))

            row = self.cursor.fetchone()
            if row:
                columns = [desc[0] for desc in self.cursor.description]
                assessment = dict(zip(columns, row))
                # Parse JSON fields
                assessment['recommendations'] = json.loads(assessment.get('recommendations', '[]'))
                assessment['high_risk_ports'] = json.loads(assessment.get('high_risk_ports', '[]'))
                return assessment

        except Exception as e:
            logging.error(f"Error getting AI assessment for {host_ip}: {e}")

        return None

    def get_all_ai_assessments(self) -> List[Dict]:
        """Get all AI assessments for current session."""
        try:
            self.cursor.execute('''
                SELECT * FROM ai_assessments
                WHERE session_id = ?
                ORDER BY security_score ASC
            ''', (self.session_id,))

            columns = [desc[0] for desc in self.cursor.description]
            assessments = []
            for row in self.cursor.fetchall():
                assessment = dict(zip(columns, row))
                # Parse JSON fields
                assessment['recommendations'] = json.loads(assessment.get('recommendations', '[]'))
                assessment['high_risk_ports'] = json.loads(assessment.get('high_risk_ports', '[]'))
                assessments.append(assessment)

            return assessments

        except Exception as e:
            logging.error(f"Error getting all AI assessments: {e}")
            return []
