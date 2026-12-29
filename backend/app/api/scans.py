"""
API endpoints for scan management
"""

from fastapi import APIRouter, Depends, HTTPException, Header
from fastapi.responses import Response, JSONResponse
from sqlalchemy.orm import Session
from typing import List, Optional
from datetime import datetime
import json
import io

from ..db.database import get_db
from ..models.models import Agent, ScanResult, Vulnerability, AgentStatusEnum
from ..core.config import settings
import sys
sys.path.append('/Users/apple/Code/mannan_network_vuln_scanner')
from shared.schemas.vulnerability import ScanResult as ScanResultSchema, Vulnerability as VulnerabilitySchema
from ..services.pqc_analyzer import PQCAnalyzer

try:
    from reportlab.lib.pagesizes import letter, A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import inch
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_CENTER, TA_LEFT
    REPORTLAB_AVAILABLE = True
except ImportError:
    REPORTLAB_AVAILABLE = False

router = APIRouter()


def verify_agent_key(x_api_key: str = Header(...)):
    """Verify agent API key"""
    if x_api_key != settings.AGENT_API_KEY:
        raise HTTPException(status_code=403, detail="Invalid API key")
    return x_api_key


@router.post("/submit", response_model=dict)
async def submit_scan_result(
    scan_data: ScanResultSchema,
    db: Session = Depends(get_db),
    api_key: str = Depends(verify_agent_key)
):
    """
    Submit scan results from an agent
    """
    # Verify agent exists
    agent = db.query(Agent).filter(Agent.id == scan_data.agent_id).first()
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found. Please register first.")

    # Check if scan already exists
    existing_scan = db.query(ScanResult).filter(ScanResult.id == scan_data.scan_id).first()
    if existing_scan:
        raise HTTPException(status_code=409, detail="Scan ID already exists")

    # Create scan result
    scan_result = ScanResult(
        id=scan_data.scan_id,
        agent_id=scan_data.agent_id,
        scan_started_at=scan_data.scan_started_at,
        scan_completed_at=scan_data.scan_completed_at,
        total_vulnerabilities=scan_data.total_vulnerabilities,
        critical_count=scan_data.critical_count,
        high_count=scan_data.high_count,
        medium_count=scan_data.medium_count,
        low_count=scan_data.low_count,
        info_count=scan_data.info_count,
        scanned_services=scan_data.scanned_services,
        scanned_ports=scan_data.scanned_ports
    )

    db.add(scan_result)

    # Create vulnerability entries
    for vuln_data in scan_data.vulnerabilities:
        vulnerability = Vulnerability(
            scan_id=scan_data.scan_id,
            title=vuln_data.title,
            description=vuln_data.description,
            category=vuln_data.category,
            type=vuln_data.type,
            risk_level=vuln_data.risk_level,
            affected_resource=vuln_data.affected_resource,
            port=vuln_data.port,
            protocol=vuln_data.protocol,
            cve_ids=vuln_data.cve_ids,
            cwe_ids=vuln_data.cwe_ids,
            nist_references=vuln_data.nist_references,
            evidence=vuln_data.evidence,
            remediation=vuln_data.remediation,
            remediation_complexity=vuln_data.remediation_complexity,
            discovered_at=vuln_data.discovered_at,
            scanner_module=vuln_data.scanner_module,
            confidence=vuln_data.confidence
        )
        
        # Run PQC Analysis if crypto related or generally
        encryption_algo, is_safe, recommendation, explanation = PQCAnalyzer.analyze(vuln_data.title, vuln_data.description)
        if encryption_algo:
            vulnerability.encryption_algorithm = encryption_algo
            vulnerability.is_quantum_safe = is_safe
            vulnerability.pqc_recommendation = recommendation
            vulnerability.pqc_explanation = explanation
            
        db.add(vulnerability)

    # Update agent status
    agent.status = AgentStatusEnum.ONLINE
    agent.current_scan_id = None
    agent.total_scans_completed += 1
    agent.last_seen = datetime.utcnow()

    db.commit()

    return {
        "status": "success",
        "scan_id": scan_data.scan_id,
        "vulnerabilities_count": len(scan_data.vulnerabilities)
    }


@router.get("/", response_model=List[ScanResultSchema])
async def list_scans(
    agent_id: Optional[str] = None,
    limit: int = 100,
    offset: int = 0,
    db: Session = Depends(get_db)
):
    """
    List scan results with optional filtering
    """
    query = db.query(ScanResult)

    if agent_id:
        query = query.filter(ScanResult.agent_id == agent_id)

    query = query.order_by(ScanResult.scan_completed_at.desc())
    scans = query.offset(offset).limit(limit).all()

    result = []
    for scan in scans:
        agent = scan.agent
        vulnerabilities = [
            VulnerabilitySchema(
                id=str(v.id),
                title=v.title,
                description=v.description,
                category=v.category,
                type=v.type,
                risk_level=v.risk_level,
                affected_resource=v.affected_resource,
                port=v.port,
                protocol=v.protocol,
                cve_ids=v.cve_ids or [],
                cwe_ids=v.cwe_ids or [],
                nist_references=v.nist_references or [],
                evidence=v.evidence or {},
                remediation=v.remediation,
                remediation_complexity=v.remediation_complexity,
                discovered_at=v.discovered_at,
                scanner_module=v.scanner_module,
                confidence=v.confidence
            )
            for v in scan.vulnerabilities
        ]

        result.append(ScanResultSchema(
            agent_id=scan.agent_id,
            agent_hostname=agent.hostname,
            agent_ip=agent.ip_address,
            scan_id=scan.id,
            scan_started_at=scan.scan_started_at,
            scan_completed_at=scan.scan_completed_at,
            vulnerabilities=vulnerabilities,
            total_vulnerabilities=scan.total_vulnerabilities,
            critical_count=scan.critical_count,
            high_count=scan.high_count,
            medium_count=scan.medium_count,
            low_count=scan.low_count,
            info_count=scan.info_count,
            scanned_services=scan.scanned_services or [],
            scanned_ports=scan.scanned_ports or [],
            os_info=agent.os_info or {}
        ))

    return result


@router.get("/{scan_id}", response_model=ScanResultSchema)
async def get_scan(
    scan_id: str,
    db: Session = Depends(get_db)
):
    """
    Get detailed scan result by ID
    """
    scan = db.query(ScanResult).filter(ScanResult.id == scan_id).first()

    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    agent = scan.agent
    vulnerabilities = [
        VulnerabilitySchema(
            id=str(v.id),
            title=v.title,
            description=v.description,
            category=v.category,
            type=v.type,
            risk_level=v.risk_level,
            affected_resource=v.affected_resource,
            port=v.port,
            protocol=v.protocol,
            cve_ids=v.cve_ids or [],
            cwe_ids=v.cwe_ids or [],
            nist_references=v.nist_references or [],
            evidence=v.evidence or {},
            remediation=v.remediation,
            remediation_complexity=v.remediation_complexity,
            discovered_at=v.discovered_at,
            scanner_module=v.scanner_module,
            confidence=v.confidence
        )
        for v in scan.vulnerabilities
    ]

    return ScanResultSchema(
        agent_id=scan.agent_id,
        agent_hostname=agent.hostname,
        agent_ip=agent.ip_address,
        scan_id=scan.id,
        scan_started_at=scan.scan_started_at,
        scan_completed_at=scan.scan_completed_at,
        vulnerabilities=vulnerabilities,
        total_vulnerabilities=scan.total_vulnerabilities,
        critical_count=scan.critical_count,
        high_count=scan.high_count,
        medium_count=scan.medium_count,
        low_count=scan.low_count,
        info_count=scan.info_count,
        scanned_services=scan.scanned_services or [],
        scanned_ports=scan.scanned_ports or [],
        os_info=agent.os_info or {}
    )


@router.delete("/{scan_id}")
async def delete_scan(
    scan_id: str,
    db: Session = Depends(get_db)
):
    """
    Delete a scan and all its vulnerabilities
    """
    scan = db.query(ScanResult).filter(ScanResult.id == scan_id).first()

    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    db.delete(scan)
    db.commit()

    return {"status": "deleted", "scan_id": scan_id}


@router.get("/{scan_id}/report")
async def download_scan_report(
    scan_id: str,
    format: str = "json",
    db: Session = Depends(get_db)
):
    """
    Download scan report in JSON or PDF format
    """
    scan = db.query(ScanResult).filter(ScanResult.id == scan_id).first()

    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    agent = scan.agent

    # Build complete scan data
    vulnerabilities = [
        {
            "id": str(v.id),
            "title": v.title,
            "description": v.description,
            "category": v.category,
            "type": v.type,
            "risk_level": v.risk_level,
            "affected_resource": v.affected_resource,
            "port": v.port,
            "protocol": v.protocol,
            "cve_ids": v.cve_ids or [],
            "cwe_ids": v.cwe_ids or [],
            "nist_references": v.nist_references or [],
            "evidence": v.evidence or {},
            "remediation": v.remediation,
            "remediation_complexity": v.remediation_complexity,
            "discovered_at": v.discovered_at.isoformat() if v.discovered_at else None,
            "scanner_module": v.scanner_module,
            "confidence": v.confidence
        }
        for v in scan.vulnerabilities
    ]

    scan_data = {
        "scan_id": scan.id,
        "agent_id": scan.agent_id,
        "agent_hostname": agent.hostname,
        "agent_ip": agent.ip_address,
        "scan_started_at": scan.scan_started_at.isoformat() if scan.scan_started_at else None,
        "scan_completed_at": scan.scan_completed_at.isoformat() if scan.scan_completed_at else None,
        "os_info": agent.os_info or {},
        "total_vulnerabilities": scan.total_vulnerabilities,
        "critical_count": scan.critical_count,
        "high_count": scan.high_count,
        "medium_count": scan.medium_count,
        "low_count": scan.low_count,
        "info_count": scan.info_count,
        "scanned_services": scan.scanned_services or [],
        "scanned_ports": scan.scanned_ports or [],
        "vulnerabilities": vulnerabilities
    }

    if format.lower() == "json":
        # Return JSON file
        json_content = json.dumps(scan_data, indent=2)
        return Response(
            content=json_content,
            media_type="application/json",
            headers={
                "Content-Disposition": f"attachment; filename=scan_report_{scan_id}.json"
            }
        )

    elif format.lower() == "pdf":
        if not REPORTLAB_AVAILABLE:
            raise HTTPException(
                status_code=501,
                detail="PDF generation not available. Please install reportlab: pip install reportlab"
            )

        # Generate PDF
        buffer = io.BytesIO()
        doc = SimpleDocTemplate(buffer, pagesize=letter)
        story = []
        styles = getSampleStyleSheet()

        # Custom styles
        title_style = ParagraphStyle(
            'CustomTitle',
            parent=styles['Heading1'],
            fontSize=24,
            textColor=colors.HexColor('#1e40af'),
            spaceAfter=30,
            alignment=TA_CENTER
        )

        heading_style = ParagraphStyle(
            'CustomHeading',
            parent=styles['Heading2'],
            fontSize=14,
            textColor=colors.HexColor('#1e40af'),
            spaceAfter=12,
            spaceBefore=12
        )

        # Title
        story.append(Paragraph("Vulnerability Scan Report", title_style))
        story.append(Spacer(1, 0.2*inch))

        # Scan Information
        story.append(Paragraph("Scan Information", heading_style))
        scan_info_data = [
            ["Scan ID:", scan.id],
            ["Agent Hostname:", agent.hostname],
            ["Agent IP:", agent.ip_address],
            ["OS:", agent.os_info.get('os', 'Unknown') if agent.os_info else 'Unknown'],
            ["Scan Started:", scan.scan_started_at.strftime("%Y-%m-%d %H:%M:%S") if scan.scan_started_at else "N/A"],
            ["Scan Completed:", scan.scan_completed_at.strftime("%Y-%m-%d %H:%M:%S") if scan.scan_completed_at else "N/A"],
        ]

        scan_info_table = Table(scan_info_data, colWidths=[2*inch, 4*inch])
        scan_info_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (0, -1), colors.HexColor('#f3f4f6')),
            ('TEXTCOLOR', (0, 0), (-1, -1), colors.black),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
            ('FONTNAME', (1, 0), (1, -1), 'Helvetica'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#e5e7eb')),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('LEFTPADDING', (0, 0), (-1, -1), 8),
            ('RIGHTPADDING', (0, 0), (-1, -1), 8),
            ('TOPPADDING', (0, 0), (-1, -1), 6),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
        ]))
        story.append(scan_info_table)
        story.append(Spacer(1, 0.3*inch))

        # Risk Summary
        story.append(Paragraph("Risk Summary", heading_style))
        risk_data = [
            ["Risk Level", "Count"],
            ["Critical", str(scan.critical_count or 0)],
            ["High", str(scan.high_count or 0)],
            ["Medium", str(scan.medium_count or 0)],
            ["Low", str(scan.low_count or 0)],
            ["Info", str(scan.info_count or 0)],
            ["Total", str(scan.total_vulnerabilities or 0)],
        ]

        risk_table = Table(risk_data, colWidths=[3*inch, 3*inch])
        risk_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1e40af')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 11),
            ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#e5e7eb')),
            ('BACKGROUND', (0, 1), (-1, 1), colors.HexColor('#fef2f2')),
            ('BACKGROUND', (0, 2), (-1, 2), colors.HexColor('#fff7ed')),
            ('BACKGROUND', (0, 3), (-1, 3), colors.HexColor('#fefce8')),
            ('BACKGROUND', (0, 4), (-1, 4), colors.HexColor('#eff6ff')),
            ('BACKGROUND', (0, 5), (-1, 5), colors.HexColor('#f9fafb')),
            ('BACKGROUND', (0, 6), (-1, 6), colors.HexColor('#f3f4f6')),
            ('FONTNAME', (0, 6), (-1, 6), 'Helvetica-Bold'),
            ('TOPPADDING', (0, 0), (-1, -1), 8),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
        ]))
        story.append(risk_table)
        story.append(Spacer(1, 0.3*inch))

        # Vulnerabilities Details
        if vulnerabilities:
            story.append(PageBreak())
            story.append(Paragraph("Vulnerability Details", heading_style))
            story.append(Spacer(1, 0.2*inch))

            # Group by risk level
            risk_order = ['critical', 'high', 'medium', 'low', 'info']
            vulnerabilities_by_risk = {risk: [] for risk in risk_order}

            for vuln in vulnerabilities:
                risk = vuln['risk_level'].lower()
                if risk in vulnerabilities_by_risk:
                    vulnerabilities_by_risk[risk].append(vuln)

            # Add vulnerabilities by risk level
            for risk_level in risk_order:
                vulns = vulnerabilities_by_risk[risk_level]
                if not vulns:
                    continue

                # Risk level header
                risk_colors = {
                    'critical': colors.HexColor('#dc2626'),
                    'high': colors.HexColor('#ea580c'),
                    'medium': colors.HexColor('#ca8a04'),
                    'low': colors.HexColor('#2563eb'),
                    'info': colors.HexColor('#6b7280')
                }

                risk_header_style = ParagraphStyle(
                    f'{risk_level}_header',
                    parent=styles['Heading3'],
                    fontSize=12,
                    textColor=risk_colors.get(risk_level, colors.black),
                    spaceAfter=8,
                    spaceBefore=12
                )

                story.append(Paragraph(f"{risk_level.upper()} Risk Vulnerabilities ({len(vulns)})", risk_header_style))

                for idx, vuln in enumerate(vulns, 1):
                    # Vulnerability box
                    vuln_data = [
                        [Paragraph(f"<b>{vuln['title']}</b>", styles['Normal'])],
                        [Paragraph(f"<b>Category:</b> {vuln['category']} | <b>Type:</b> {vuln['type']}", styles['Normal'])],
                        [Paragraph(f"<b>Description:</b> {vuln['description']}", styles['Normal'])],
                        [Paragraph(f"<b>Affected Resource:</b> {vuln['affected_resource']}", styles['Normal'])],
                    ]

                    if vuln.get('port'):
                        vuln_data.append([Paragraph(f"<b>Port:</b> {vuln['port']}", styles['Normal'])])

                    if vuln.get('cve_ids'):
                        vuln_data.append([Paragraph(f"<b>CVE:</b> {', '.join(vuln['cve_ids'])}", styles['Normal'])])

                    if vuln.get('cwe_ids'):
                        vuln_data.append([Paragraph(f"<b>CWE:</b> {', '.join(vuln['cwe_ids'])}", styles['Normal'])])

                    vuln_data.append([Paragraph(f"<b>Remediation:</b> {vuln['remediation']}", styles['Normal'])])

                    vuln_table = Table(vuln_data, colWidths=[6.5*inch])
                    vuln_table.setStyle(TableStyle([
                        ('BACKGROUND', (0, 0), (-1, 0), risk_colors.get(risk_level, colors.grey)),
                        ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                        ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                        ('FONTSIZE', (0, 0), (-1, -1), 9),
                        ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#e5e7eb')),
                        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
                        ('LEFTPADDING', (0, 0), (-1, -1), 10),
                        ('RIGHTPADDING', (0, 0), (-1, -1), 10),
                        ('TOPPADDING', (0, 0), (-1, -1), 6),
                        ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
                    ]))
                    story.append(vuln_table)
                    story.append(Spacer(1, 0.15*inch))

        # Build PDF
        doc.build(story)
        buffer.seek(0)

        return Response(
            content=buffer.getvalue(),
            media_type="application/pdf",
            headers={
                "Content-Disposition": f"attachment; filename=scan_report_{scan_id}.pdf"
            }
        )

    else:
        raise HTTPException(status_code=400, detail="Invalid format. Supported formats: json, pdf")
