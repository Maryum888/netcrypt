"""
Local SQLite database for agent-side storage
"""

import sqlite3
import json
from typing import List, Dict, Any, Optional
from datetime import datetime
import os


class LocalDatabase:
    """Local SQLite database for storing scan results"""

    def __init__(self, db_path: str = "./agent_data.db"):
        """
        Initialize local database

        Args:
            db_path: Path to SQLite database file
        """
        self.db_path = db_path
        self._init_db()

    def _init_db(self):
        """Initialize database tables"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # Create scans table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS scans (
                scan_id TEXT PRIMARY KEY,
                agent_id TEXT NOT NULL,
                scan_started_at TEXT NOT NULL,
                scan_completed_at TEXT NOT NULL,
                total_vulnerabilities INTEGER,
                critical_count INTEGER,
                high_count INTEGER,
                medium_count INTEGER,
                low_count INTEGER,
                info_count INTEGER,
                scanned_services TEXT,
                scanned_ports TEXT,
                submitted_to_admin INTEGER DEFAULT 0,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        ''')

        # Create vulnerabilities table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS vulnerabilities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id TEXT NOT NULL,
                title TEXT NOT NULL,
                description TEXT NOT NULL,
                category TEXT NOT NULL,
                type TEXT NOT NULL,
                risk_level TEXT NOT NULL,
                affected_resource TEXT NOT NULL,
                port INTEGER,
                protocol TEXT,
                cve_ids TEXT,
                cwe_ids TEXT,
                nist_references TEXT,
                evidence TEXT,
                remediation TEXT NOT NULL,
                remediation_complexity TEXT,
                discovered_at TEXT NOT NULL,
                scanner_module TEXT NOT NULL,
                confidence REAL,
                FOREIGN KEY (scan_id) REFERENCES scans (scan_id)
            )
        ''')

        # Create indexes
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_scan_completed ON scans(scan_completed_at)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_vuln_scan_id ON vulnerabilities(scan_id)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_vuln_risk_level ON vulnerabilities(risk_level)')

        conn.commit()
        conn.close()

    def save_scan_result(self, scan_data: Dict[str, Any]) -> bool:
        """
        Save scan result to local database

        Args:
            scan_data: Complete scan result dictionary

        Returns:
            True if saved successfully
        """
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()

            # Insert scan record
            cursor.execute('''
                INSERT INTO scans (
                    scan_id, agent_id, scan_started_at, scan_completed_at,
                    total_vulnerabilities, critical_count, high_count,
                    medium_count, low_count, info_count,
                    scanned_services, scanned_ports
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                scan_data['scan_id'],
                scan_data['agent_id'],
                scan_data['scan_started_at'].isoformat(),
                scan_data['scan_completed_at'].isoformat(),
                scan_data['total_vulnerabilities'],
                scan_data['critical_count'],
                scan_data['high_count'],
                scan_data['medium_count'],
                scan_data['low_count'],
                scan_data['info_count'],
                json.dumps(scan_data.get('scanned_services', [])),
                json.dumps(scan_data.get('scanned_ports', []))
            ))

            # Insert vulnerability records
            for vuln in scan_data.get('vulnerabilities', []):
                cursor.execute('''
                    INSERT INTO vulnerabilities (
                        scan_id, title, description, category, type, risk_level,
                        affected_resource, port, protocol, cve_ids, cwe_ids,
                        nist_references, evidence, remediation, remediation_complexity,
                        discovered_at, scanner_module, confidence
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ''', (
                    scan_data['scan_id'],
                    vuln['title'],
                    vuln['description'],
                    vuln['category'],
                    vuln['type'],
                    vuln['risk_level'],
                    vuln['affected_resource'],
                    vuln.get('port'),
                    vuln.get('protocol'),
                    json.dumps(vuln.get('cve_ids', [])),
                    json.dumps(vuln.get('cwe_ids', [])),
                    json.dumps(vuln.get('nist_references', [])),
                    json.dumps(vuln.get('evidence', {})),
                    vuln['remediation'],
                    vuln.get('remediation_complexity', 'medium'),
                    vuln['discovered_at'].isoformat() if isinstance(vuln['discovered_at'], datetime) else vuln['discovered_at'],
                    vuln['scanner_module'],
                    vuln.get('confidence', 1.0)
                ))

            conn.commit()
            conn.close()
            return True

        except Exception as e:
            print(f"Error saving scan result: {e}")
            return False

    def get_scan_result(self, scan_id: str) -> Optional[Dict[str, Any]]:
        """
        Retrieve scan result by ID

        Args:
            scan_id: Scan ID

        Returns:
            Scan result dictionary or None
        """
        try:
            conn = sqlite3.connect(self.db_path)
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()

            # Get scan record
            cursor.execute('SELECT * FROM scans WHERE scan_id = ?', (scan_id,))
            scan_row = cursor.fetchone()

            if not scan_row:
                conn.close()
                return None

            # Get vulnerabilities
            cursor.execute('SELECT * FROM vulnerabilities WHERE scan_id = ?', (scan_id,))
            vuln_rows = cursor.fetchall()

            scan_data = dict(scan_row)
            scan_data['scanned_services'] = json.loads(scan_data.get('scanned_services', '[]'))
            scan_data['scanned_ports'] = json.loads(scan_data.get('scanned_ports', '[]'))

            vulnerabilities = []
            for vuln_row in vuln_rows:
                vuln = dict(vuln_row)
                vuln['cve_ids'] = json.loads(vuln.get('cve_ids', '[]'))
                vuln['cwe_ids'] = json.loads(vuln.get('cwe_ids', '[]'))
                vuln['nist_references'] = json.loads(vuln.get('nist_references', '[]'))
                vuln['evidence'] = json.loads(vuln.get('evidence', '{}'))
                vulnerabilities.append(vuln)

            scan_data['vulnerabilities'] = vulnerabilities

            conn.close()
            return scan_data

        except Exception as e:
            print(f"Error retrieving scan result: {e}")
            return None

    def list_scans(self, limit: int = 100, submitted_only: bool = False) -> List[Dict[str, Any]]:
        """
        List scan results

        Args:
            limit: Maximum number of results
            submitted_only: Only show scans not yet submitted

        Returns:
            List of scan summaries
        """
        try:
            conn = sqlite3.connect(self.db_path)
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()

            query = 'SELECT * FROM scans'
            if submitted_only:
                query += ' WHERE submitted_to_admin = 0'
            query += ' ORDER BY scan_completed_at DESC LIMIT ?'

            cursor.execute(query, (limit,))
            rows = cursor.fetchall()

            scans = []
            for row in rows:
                scan = dict(row)
                scan['scanned_services'] = json.loads(scan.get('scanned_services', '[]'))
                scan['scanned_ports'] = json.loads(scan.get('scanned_ports', '[]'))
                scans.append(scan)

            conn.close()
            return scans

        except Exception as e:
            print(f"Error listing scans: {e}")
            return []

    def mark_scan_submitted(self, scan_id: str) -> bool:
        """
        Mark scan as submitted to admin server

        Args:
            scan_id: Scan ID

        Returns:
            True if marked successfully
        """
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()

            cursor.execute(
                'UPDATE scans SET submitted_to_admin = 1 WHERE scan_id = ?',
                (scan_id,)
            )

            conn.commit()
            conn.close()
            return True

        except Exception as e:
            print(f"Error marking scan as submitted: {e}")
            return False

    def get_statistics(self) -> Dict[str, Any]:
        """
        Get database statistics

        Returns:
            Dictionary with statistics
        """
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()

            # Total scans
            cursor.execute('SELECT COUNT(*) FROM scans')
            total_scans = cursor.fetchone()[0]

            # Total vulnerabilities
            cursor.execute('SELECT COUNT(*) FROM vulnerabilities')
            total_vulns = cursor.fetchone()[0]

            # Vulnerabilities by risk level
            cursor.execute('''
                SELECT risk_level, COUNT(*) as count
                FROM vulnerabilities
                GROUP BY risk_level
            ''')
            risk_counts = {row[0]: row[1] for row in cursor.fetchall()}

            # Submitted scans
            cursor.execute('SELECT COUNT(*) FROM scans WHERE submitted_to_admin = 1')
            submitted_scans = cursor.fetchone()[0]

            conn.close()

            return {
                'total_scans': total_scans,
                'total_vulnerabilities': total_vulns,
                'risk_counts': risk_counts,
                'submitted_scans': submitted_scans,
                'pending_submission': total_scans - submitted_scans
            }

        except Exception as e:
            print(f"Error getting statistics: {e}")
            return {}
