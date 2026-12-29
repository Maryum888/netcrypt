"""
API endpoints for dashboard statistics and overview
"""

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from sqlalchemy import func, desc
from datetime import datetime, timedelta
from typing import Dict, List, Any

from ..db.database import get_db
from ..models.models import (
    Agent, ScanResult, Vulnerability,
    RiskLevelEnum, VulnerabilityCategoryEnum, AgentStatusEnum
)

router = APIRouter()


@router.get("/overview")
async def get_dashboard_overview(db: Session = Depends(get_db)) -> Dict[str, Any]:
    """
    Get overall dashboard statistics
    """
    # Agent statistics
    total_agents = db.query(func.count(Agent.id)).scalar()
    online_agents = db.query(func.count(Agent.id)).filter(
        Agent.status == AgentStatusEnum.ONLINE
    ).scalar()
    scanning_agents = db.query(func.count(Agent.id)).filter(
        Agent.status == AgentStatusEnum.SCANNING
    ).scalar()

    # Scan statistics
    total_scans = db.query(func.count(ScanResult.id)).scalar()
    scans_last_24h = db.query(func.count(ScanResult.id)).filter(
        ScanResult.scan_completed_at >= datetime.utcnow() - timedelta(days=1)
    ).scalar()

    # Vulnerability statistics
    total_vulnerabilities = db.query(func.count(Vulnerability.id)).scalar()

    vuln_by_risk = db.query(
        Vulnerability.risk_level,
        func.count(Vulnerability.id)
    ).group_by(Vulnerability.risk_level).all()

    risk_stats = {risk: 0 for risk in ["critical", "high", "medium", "low", "info"]}
    for risk_level, count in vuln_by_risk:
        risk_stats[risk_level] = count

    vuln_by_category = db.query(
        Vulnerability.category,
        func.count(Vulnerability.id)
    ).group_by(Vulnerability.category).all()

    category_stats = {cat: 0 for cat in ["crypto", "host", "network"]}
    for category, count in vuln_by_category:
        category_stats[category] = count

    return {
        "agents": {
            "total": total_agents,
            "online": online_agents,
            "scanning": scanning_agents,
            "offline": total_agents - online_agents - scanning_agents
        },
        "scans": {
            "total": total_scans,
            "last_24h": scans_last_24h
        },
        "vulnerabilities": {
            "total": total_vulnerabilities,
            "by_risk_level": risk_stats,
            "by_category": category_stats
        }
    }


@router.get("/recent-scans")
async def get_recent_scans(
    limit: int = 10,
    db: Session = Depends(get_db)
) -> List[Dict[str, Any]]:
    """
    Get most recent scans with summary
    """
    scans = db.query(ScanResult).order_by(
        desc(ScanResult.scan_completed_at)
    ).limit(limit).all()

    result = []
    for scan in scans:
        agent = scan.agent
        result.append({
            "scan_id": scan.id,
            "agent_id": scan.agent_id,
            "agent_hostname": agent.hostname,
            "agent_ip": agent.ip_address,
            "scan_completed_at": scan.scan_completed_at.isoformat(),
            "duration_seconds": (scan.scan_completed_at - scan.scan_started_at).total_seconds(),
            "total_vulnerabilities": scan.total_vulnerabilities,
            "critical_count": scan.critical_count,
            "high_count": scan.high_count,
            "medium_count": scan.medium_count,
            "low_count": scan.low_count
        })

    return result


@router.get("/critical-vulnerabilities")
async def get_critical_vulnerabilities(
    limit: int = 20,
    db: Session = Depends(get_db)
) -> List[Dict[str, Any]]:
    """
    Get most critical vulnerabilities across all agents
    """
    vulns = db.query(Vulnerability).filter(
        Vulnerability.risk_level.in_([RiskLevelEnum.CRITICAL, RiskLevelEnum.HIGH])
    ).order_by(
        desc(Vulnerability.discovered_at)
    ).limit(limit).all()

    result = []
    for vuln in vulns:
        scan = vuln.scan_result
        agent = scan.agent

        result.append({
            "vulnerability_id": vuln.id,
            "title": vuln.title,
            "risk_level": vuln.risk_level,
            "category": vuln.category,
            "type": vuln.type,
            "affected_resource": vuln.affected_resource,
            "agent_hostname": agent.hostname,
            "agent_ip": agent.ip_address,
            "discovered_at": vuln.discovered_at.isoformat()
        })

    return result


@router.get("/agent-health")
async def get_agent_health(db: Session = Depends(get_db)) -> List[Dict[str, Any]]:
    """
    Get health status of all agents
    """
    agents = db.query(Agent).all()

    result = []
    for agent in agents:
        # Calculate last scan time
        last_scan = db.query(ScanResult).filter(
            ScanResult.agent_id == agent.id
        ).order_by(desc(ScanResult.scan_completed_at)).first()

        last_scan_time = last_scan.scan_completed_at if last_scan else None

        # Count vulnerabilities for this agent
        vuln_counts = db.query(
            Vulnerability.risk_level,
            func.count(Vulnerability.id)
        ).join(ScanResult).filter(
            ScanResult.agent_id == agent.id
        ).group_by(Vulnerability.risk_level).all()

        risk_stats = {risk: 0 for risk in ["critical", "high", "medium", "low", "info"]}
        for risk_level, count in vuln_counts:
            risk_stats[risk_level] = count

        result.append({
            "agent_id": agent.id,
            "hostname": agent.hostname,
            "ip_address": agent.ip_address,
            "status": agent.status,
            "last_seen": agent.last_seen.isoformat(),
            "last_scan_completed": last_scan_time.isoformat() if last_scan_time else None,
            "total_scans": agent.total_scans_completed,
            "vulnerabilities": risk_stats,
            "total_vulnerabilities": sum(risk_stats.values())
        })

    return result


@router.get("/trends/scans")
async def get_scan_trends(
    days: int = 7,
    db: Session = Depends(get_db)
) -> List[Dict[str, Any]]:
    """
    Get scan trends over time
    """
    start_date = datetime.utcnow() - timedelta(days=days)

    scans = db.query(
        func.date(ScanResult.scan_completed_at).label("date"),
        func.count(ScanResult.id).label("count")
    ).filter(
        ScanResult.scan_completed_at >= start_date
    ).group_by(
        func.date(ScanResult.scan_completed_at)
    ).order_by(
        func.date(ScanResult.scan_completed_at)
    ).all()

    return [
        {
            "date": str(date) if date else None,
            "scan_count": count
        }
        for date, count in scans
    ]


@router.get("/trends/vulnerabilities")
async def get_vulnerability_trends(
    days: int = 7,
    db: Session = Depends(get_db)
) -> List[Dict[str, Any]]:
    """
    Get vulnerability discovery trends over time
    """
    start_date = datetime.utcnow() - timedelta(days=days)

    vulns = db.query(
        func.date(Vulnerability.discovered_at).label("date"),
        Vulnerability.risk_level,
        func.count(Vulnerability.id).label("count")
    ).filter(
        Vulnerability.discovered_at >= start_date
    ).group_by(
        func.date(Vulnerability.discovered_at),
        Vulnerability.risk_level
    ).order_by(
        func.date(Vulnerability.discovered_at)
    ).all()

    # Organize by date
    trends_by_date = {}
    for date, risk_level, count in vulns:
        date_str = str(date) if date else None
        if date_str not in trends_by_date:
            trends_by_date[date_str] = {
                "date": date_str,
                "critical": 0,
                "high": 0,
                "medium": 0,
                "low": 0,
                "info": 0
            }
        trends_by_date[date_str][risk_level] = count

    return list(trends_by_date.values())
