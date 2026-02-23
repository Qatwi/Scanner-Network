#!/usr/bin/python3


#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Persistencia de datos: almacenamiento en SQLite con cola de escritura asíncrona.
"""

import sqlite3
import threading
import queue
import time
import json
import logging
import os
from datetime import datetime
from typing import List, Dict, Optional

from red_team_config import HOST_HISTORY_DB

class PersistenceManager:
    """Thread‑safe SQLite storage for host history with singleton pattern."""
    _instance = None
    _lock = threading.RLock()
    _write_queue = queue.Queue()
    _stop_writer = threading.Event()

    def __new__(cls, *args, **kwargs):
        with cls._lock:
            if cls._instance is None:
                cls._instance = super().__new__(cls)
                cls._instance._initialized = False
                cls._writer_thread = threading.Thread(target=cls._instance._writer_loop, daemon=True)
                cls._writer_thread.name = "PersistenceManager.writer"
                cls._writer_thread.start()
            return cls._instance

    def __init__(self, db_path: str = HOST_HISTORY_DB):
        if self._initialized:
            return
        self._initialized = True
        self.db_path = db_path
        os.makedirs(os.path.dirname(db_path), exist_ok=True)
        self._create_connection()
        self._create_tables()

    def _create_connection(self):
        self.conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self.conn.execute("PRAGMA foreign_keys=ON")

    def _create_tables(self):
        with self._lock:
            cursor = self.conn.cursor()
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS host_history (
                    host TEXT PRIMARY KEY,
                    last_seen TIMESTAMP,
                    open_ports TEXT,
                    os TEXT,
                    services TEXT,
                    vulnerabilities TEXT,
                    role TEXT,
                    security_score REAL,
                    scan_count INTEGER DEFAULT 1,
                    cves TEXT
                )
            ''')
            # Add missing columns if needed (simplified)
            self.conn.commit()

    def _writer_loop(self):
        """Background thread to process write operations in batches."""
        batch = []
        last_commit = time.time()
        while not self._stop_writer.is_set():
            try:
                operation = self._write_queue.get(timeout=1)
                if operation is None:
                    if batch:
                        self._commit_batch(batch)
                    break
                batch.append(operation)
                if len(batch) >= 20 or time.time() - last_commit > 2:
                    self._commit_batch(batch)
                    batch = []
                    last_commit = time.time()
            except queue.Empty:
                if batch:
                    self._commit_batch(batch)
                    batch = []
                    last_commit = time.time()
                continue
            except Exception as e:
                logging.error(f"Persistence writer error: {e}")

    def _commit_batch(self, batch):
        with self._lock:
            cursor = self.conn.cursor()
            for func, args, kwargs in batch:
                try:
                    func(cursor, *args, **kwargs)
                except Exception as e:
                    logging.error(f"Error in batch write: {e}")
            self.conn.commit()

    def _update_host_record(self, cursor, host: str, open_ports: List[int], os: str, services: Dict, 
                            vulnerabilities: List, role: str = "", score: float = 0.0, cves: List[str] = None):
        now = datetime.now().isoformat()
        cves_json = json.dumps(cves) if cves else '[]'
        cursor.execute('''
            INSERT OR REPLACE INTO host_history 
            (host, last_seen, open_ports, os, services, vulnerabilities, role, security_score, scan_count, cves)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, COALESCE((SELECT scan_count FROM host_history WHERE host = ?) + 1, 1), ?)
        ''', (host, now, json.dumps(open_ports), os, json.dumps(services), json.dumps(vulnerabilities),
              role, score, host, cves_json))

    def update_host_record(self, host: str, open_ports: List[int], os: str, services: Dict, 
                          vulnerabilities: List, role: str = "", score: float = 0.0, cves: List[str] = None):
        """Queue a write operation."""
        self._write_queue.put((self._update_host_record, (host, open_ports, os, services, vulnerabilities, role, score, cves), {}))

    def close(self):
        self._stop_writer.set()
        self._write_queue.put(None)
        if self._writer_thread.is_alive():
            self._writer_thread.join(timeout=1)
        with self._lock:
            self.conn.close()
