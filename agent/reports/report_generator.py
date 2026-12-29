"""
Report generation module for JSON and PDF reports
"""

import json
import os
from datetime import datetime
from typing import Dict, Any
from reportlab.lib.pagesizes import letter, A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.lib import colors
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer, PageBreak
from reportlab.lib.enums import TA_CENTER, TA_LEFT


class ReportGenerator:
    """Generate vulnerability scan reports in various formats"""

    def __init__(self, output_dir: str = "./reports"):
        """
        Initialize report generator

        Args:
            output_dir: Directory to save reports
        """
        self.output_dir = output_dir
        os.makedirs(output_dir, exist_ok=True)

    def generate_json_report(self, scan_data: Dict[str, Any], filename: str = None) -> str:
        """
        Generate JSON report

        Args:
            scan_data: Complete scan result data
            filename: Custom filename (optional)

        Returns:
            Path to generated JSON file
        """
        if not filename:
            filename = f"scan_{scan_data['scan_id']}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"

        filepath = os.path.join(self.output_dir, filename)

        # Serialize datetime objects
        def serialize_datetime(obj):
            if isinstance(obj, datetime):
                return obj.isoformat()
            raise TypeError(f"Type {type(obj)} not serializable")

        with open(filepath, 'w') as f:
            json.dump(scan_data, f, indent=2, default=serialize_datetime)

        return filepath

    def generate_pdf_report(self, scan_data: Dict[str, Any], filename: str = None) -> str:
        """
        Generate PDF report

        Args:
            scan_data: Complete scan result data
            filename: Custom filename (optional)

        Returns:
            Path to generated PDF file
        """
        if not filename:
            filename = f"scan_{scan_data['scan_id']}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"

        filepath = os.path.join(self.output_dir, filename)

        # Create PDF document
        doc = SimpleDocTemplate(filepath, pagesize=letter)
        story = []
        styles = getSampleStyleSheet()

        # Custom styles
        title_style = ParagraphStyle(
            'CustomTitle',
            parent=styles['Heading1'],
            fontSize=24,
            textColor=colors.HexColor('#1a1a1a'),
            spaceAfter=30,
            alignment=TA_CENTER
        )

        heading_style = ParagraphStyle(
            'CustomHeading',
            parent=styles['Heading2'],
            fontSize=16,
            textColor=colors.HexColor('#2c3e50'),
            spaceAfter=12,
            spaceBefore=12
        )

        # Title
        story.append(Paragraph("NetCrypt Vulnerability Scan Report", title_style))
        story.append(Spacer(1, 0.3 * inch))

        # Executive Summary
        story.append(Paragraph("Executive Summary", heading_style))

        summary_data = [
            ["Scan ID:", scan_data['scan_id']],
            ["Agent:", f"{scan_data['agent_hostname']} ({scan_data['agent_ip']})"],
            ["Scan Started:", self._format_datetime(scan_data['scan_started_at'])],
            ["Scan Completed:", self._format_datetime(scan_data['scan_completed_at'])],
            ["Duration:", self._calculate_duration(scan_data['scan_started_at'], scan_data['scan_completed_at'])],
            ["Total Vulnerabilities:", str(scan_data['total_vulnerabilities'])],
        ]

        summary_table = Table(summary_data, colWidths=[2 * inch, 4 * inch])
        summary_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (0, -1), colors.HexColor('#ecf0f1')),
            ('TEXTCOLOR', (0, 0), (-1, -1), colors.black),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
            ('GRID', (0, 0), (-1, -1), 1, colors.grey)
        ]))
        story.append(summary_table)
        story.append(Spacer(1, 0.3 * inch))

        # Risk Level Summary
        story.append(Paragraph("Vulnerabilities by Risk Level", heading_style))

        risk_data = [
            ["Risk Level", "Count"],
            ["Critical", str(scan_data.get('critical_count', 0))],
            ["High", str(scan_data.get('high_count', 0))],
            ["Medium", str(scan_data.get('medium_count', 0))],
            ["Low", str(scan_data.get('low_count', 0))],
            ["Info", str(scan_data.get('info_count', 0))],
        ]

        risk_table = Table(risk_data, colWidths=[3 * inch, 1.5 * inch])
        risk_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#34495e')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
            ('GRID', (0, 0), (-1, -1), 1, colors.grey),
            ('BACKGROUND', (0, 1), (-1, 1), colors.HexColor('#e74c3c')),  # Critical
            ('BACKGROUND', (0, 2), (-1, 2), colors.HexColor('#e67e22')),  # High
            ('BACKGROUND', (0, 3), (-1, 3), colors.HexColor('#f39c12')),  # Medium
            ('BACKGROUND', (0, 4), (-1, 4), colors.HexColor('#3498db')),  # Low
        ]))
        story.append(risk_table)
        story.append(Spacer(1, 0.5 * inch))

        # Detailed Findings
        story.append(PageBreak())
        story.append(Paragraph("Detailed Vulnerability Findings", heading_style))
        story.append(Spacer(1, 0.2 * inch))

        # Group vulnerabilities by risk level
        vulns_by_risk = {
            'critical': [],
            'high': [],
            'medium': [],
            'low': [],
            'info': []
        }

        for vuln in scan_data.get('vulnerabilities', []):
            risk = vuln.get('risk_level', 'info')
            if risk in vulns_by_risk:
                vulns_by_risk[risk].append(vuln)

        # Add vulnerabilities to report
        for risk_level in ['critical', 'high', 'medium', 'low', 'info']:
            vulns = vulns_by_risk[risk_level]
            if vulns:
                story.append(Paragraph(f"{risk_level.upper()} Risk Vulnerabilities ({len(vulns)})", styles['Heading3']))
                story.append(Spacer(1, 0.1 * inch))

                for i, vuln in enumerate(vulns, 1):
                    self._add_vulnerability_to_story(story, vuln, i, styles)
                    story.append(Spacer(1, 0.2 * inch))

                if risk_level != 'info':  # Page break between risk levels except last
                    story.append(PageBreak())

        # Build PDF
        doc.build(story)
        return filepath

    def _add_vulnerability_to_story(self, story, vuln: Dict[str, Any], index: int, styles):
        """Add a single vulnerability to the PDF story"""

        # Vulnerability title
        title_text = f"{index}. {vuln['title']}"
        story.append(Paragraph(title_text, styles['Heading4']))

        # Vulnerability details
        details = [
            ["Category:", vuln['category'].upper()],
            ["Type:", vuln['type'].replace('_', ' ').title()],
            ["Affected Resource:", vuln['affected_resource']],
        ]

        if vuln.get('port'):
            details.append(["Port:", str(vuln['port'])])
        if vuln.get('protocol'):
            details.append(["Protocol:", vuln['protocol']])

        details.append(["Description:", vuln['description']])
        details.append(["Remediation:", vuln['remediation']])

        if vuln.get('cve_ids'):
            details.append(["CVE References:", ", ".join(vuln['cve_ids'])])
        if vuln.get('cwe_ids'):
            details.append(["CWE References:", ", ".join(vuln['cwe_ids'])])

        details_table = Table(details, colWidths=[1.5 * inch, 5 * inch])
        details_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (0, -1), colors.HexColor('#ecf0f1')),
            ('TEXTCOLOR', (0, 0), (-1, -1), colors.black),
            ('ALIGN', (0, 0), (0, -1), 'RIGHT'),
            ('ALIGN', (1, 0), (1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 9),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
            ('TOPPADDING', (0, 0), (-1, -1), 6),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ]))
        story.append(details_table)

    def _format_datetime(self, dt):
        """Format datetime for display"""
        if isinstance(dt, str):
            try:
                dt = datetime.fromisoformat(dt.replace('Z', '+00:00'))
            except:
                return dt
        if isinstance(dt, datetime):
            return dt.strftime('%Y-%m-%d %H:%M:%S UTC')
        return str(dt)

    def _calculate_duration(self, start, end):
        """Calculate and format duration"""
        try:
            if isinstance(start, str):
                start = datetime.fromisoformat(start.replace('Z', '+00:00'))
            if isinstance(end, str):
                end = datetime.fromisoformat(end.replace('Z', '+00:00'))

            duration = end - start
            seconds = int(duration.total_seconds())

            if seconds < 60:
                return f"{seconds} seconds"
            elif seconds < 3600:
                return f"{seconds // 60} minutes {seconds % 60} seconds"
            else:
                hours = seconds // 3600
                minutes = (seconds % 3600) // 60
                return f"{hours} hours {minutes} minutes"
        except:
            return "Unknown"
