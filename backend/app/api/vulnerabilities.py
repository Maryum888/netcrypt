"""
API endpoints for vulnerability querying and filtering
"""

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from sqlalchemy import func, or_
from typing import List, Optional

from ..db.database import get_db
from ..models.models import Vulnerability, ScanResult, Agent, RiskLevelEnum, VulnerabilityCategoryEnum
import sys
sys.path.append('/Users/apple/Code/mannan_network_vuln_scanner')
from shared.schemas.vulnerability import Vulnerability as VulnerabilitySchema

router = APIRouter()


@router.get("/", response_model=List[VulnerabilitySchema])
async def list_vulnerabilities(
    risk_level: Optional[str] = None,
    category: Optional[str] = None,
    agent_id: Optional[str] = None,
    search: Optional[str] = None,
    limit: int = 100,
    offset: int = 0,
    db: Session = Depends(get_db)
):
    """
    List vulnerabilities with filtering options
    """
    query = db.query(Vulnerability)

    # Apply filters
    if risk_level:
        query = query.filter(Vulnerability.risk_level == risk_level)

    if category:
        query = query.filter(Vulnerability.category == category)

    if agent_id:
        query = query.join(ScanResult).filter(ScanResult.agent_id == agent_id)

    if search:
        search_pattern = f"%{search}%"
        query = query.filter(
            or_(
                Vulnerability.title.like(search_pattern),
                Vulnerability.description.like(search_pattern),
                Vulnerability.affected_resource.like(search_pattern)
            )
        )

    # Order by severity and date
    severity_order = {
        "critical": 0,
        "high": 1,
        "medium": 2,
        "low": 3,
        "info": 4
    }

    vulnerabilities = query.order_by(
        Vulnerability.discovered_at.desc()
    ).offset(offset).limit(limit).all()

    # Sort by risk level manually after fetching
    vulnerabilities.sort(key=lambda v: (severity_order.get(v.risk_level, 5), -v.discovered_at.timestamp()))

    return [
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
        for v in vulnerabilities
    ]


@router.get("/{vulnerability_id}", response_model=VulnerabilitySchema)
async def get_vulnerability(
    vulnerability_id: int,
    db: Session = Depends(get_db)
):
    """
    Get detailed vulnerability information
    """
    vulnerability = db.query(Vulnerability).filter(Vulnerability.id == vulnerability_id).first()

    if not vulnerability:
        raise HTTPException(status_code=404, detail="Vulnerability not found")

    return VulnerabilitySchema(
        id=str(vulnerability.id),
        title=vulnerability.title,
        description=vulnerability.description,
        category=vulnerability.category,
        type=vulnerability.type,
        risk_level=vulnerability.risk_level,
        affected_resource=vulnerability.affected_resource,
        port=vulnerability.port,
        protocol=vulnerability.protocol,
        cve_ids=vulnerability.cve_ids or [],
        cwe_ids=vulnerability.cwe_ids or [],
        nist_references=vulnerability.nist_references or [],
        evidence=vulnerability.evidence or {},
        remediation=vulnerability.remediation,
        remediation_complexity=vulnerability.remediation_complexity,
        discovered_at=vulnerability.discovered_at,
        scanner_module=vulnerability.scanner_module,
        confidence=vulnerability.confidence
    )


@router.get("/stats/by-risk-level")
async def get_vulnerability_stats_by_risk(
    agent_id: Optional[str] = None,
    db: Session = Depends(get_db)
):
    """
    Get vulnerability statistics grouped by risk level
    """
    query = db.query(
        Vulnerability.risk_level,
        func.count(Vulnerability.id).label("count")
    )

    if agent_id:
        query = query.join(ScanResult).filter(ScanResult.agent_id == agent_id)

    stats = query.group_by(Vulnerability.risk_level).all()

    return {
        risk_level: count
        for risk_level, count in stats
    }


@router.get("/stats/by-category")
async def get_vulnerability_stats_by_category(
    agent_id: Optional[str] = None,
    db: Session = Depends(get_db)
):
    """
    Get vulnerability statistics grouped by category
    """
    query = db.query(
        Vulnerability.category,
        func.count(Vulnerability.id).label("count")
    )

    if agent_id:
        query = query.join(ScanResult).filter(ScanResult.agent_id == agent_id)

    stats = query.group_by(Vulnerability.category).all()

    return {
        category: count
        for category, count in stats
    }


@router.get("/stats/by-type")
async def get_vulnerability_stats_by_type(
    category: Optional[str] = None,
    agent_id: Optional[str] = None,
    limit: int = 20,
    db: Session = Depends(get_db)
):
    """
    Get vulnerability statistics grouped by type
    """
    query = db.query(
        Vulnerability.type,
        func.count(Vulnerability.id).label("count")
    )

    if category:
        query = query.filter(Vulnerability.category == category)

    if agent_id:
        query = query.join(ScanResult).filter(ScanResult.agent_id == agent_id)

    stats = query.group_by(Vulnerability.type).order_by(func.count(Vulnerability.id).desc()).limit(limit).all()

    return {
        vuln_type: count
        for vuln_type, count in stats
    }
