"""
API endpoints for agent management
"""

from fastapi import APIRouter, Depends, HTTPException, Header
from sqlalchemy.orm import Session
from typing import List, Optional
from datetime import datetime

from ..db.database import get_db
from ..db.database import get_db
from ..models.models import Agent, AgentStatusEnum, ScanJob, JobStatusEnum
from ..core.config import settings
import sys
sys.path.append('/Users/apple/Code/mannan_network_vuln_scanner')
from shared.schemas.vulnerability import AgentStatus
from pydantic import BaseModel
from typing import Dict, Any

class JobCreate(BaseModel):
    config: Dict[str, Any]

class JobResponse(BaseModel):
    id: str
    agent_id: str
    status: str
    config: Optional[Dict[str, Any]]
    created_at: datetime

router = APIRouter()


def verify_agent_key(x_api_key: str = Header(...)):
    """Verify agent API key"""
    if x_api_key != settings.AGENT_API_KEY:
        raise HTTPException(status_code=403, detail="Invalid API key")
    return x_api_key


@router.post("/register", response_model=AgentStatus)
async def register_agent(
    agent_data: AgentStatus,
    db: Session = Depends(get_db),
    api_key: str = Depends(verify_agent_key)
):
    """
    Register a new agent or update existing agent
    """
    agent = db.query(Agent).filter(Agent.id == agent_data.agent_id).first()

    if agent:
        # Update existing agent
        agent.hostname = agent_data.hostname
        agent.ip_address = agent_data.ip_address
        agent.status = agent_data.status
        agent.last_seen = datetime.utcnow()
    else:
        # Create new agent
        agent = Agent(
            id=agent_data.agent_id,
            hostname=agent_data.hostname,
            ip_address=agent_data.ip_address,
            status=agent_data.status,
            last_seen=datetime.utcnow()
        )
        db.add(agent)

    db.commit()
    db.refresh(agent)

    return AgentStatus(
        agent_id=agent.id,
        hostname=agent.hostname,
        ip_address=agent.ip_address,
        last_seen=agent.last_seen,
        status=agent.status,
        current_scan_id=agent.current_scan_id,
        total_scans_completed=agent.total_scans_completed
    )


@router.get("/", response_model=List[AgentStatus])
async def list_agents(
    status: Optional[str] = None,
    db: Session = Depends(get_db)
):
    """
    List all registered agents
    """
    query = db.query(Agent)

    if status:
        query = query.filter(Agent.status == status)

    agents = query.all()

    return [
        AgentStatus(
            agent_id=agent.id,
            hostname=agent.hostname,
            ip_address=agent.ip_address,
            last_seen=agent.last_seen,
            status=agent.status,
            current_scan_id=agent.current_scan_id,
            total_scans_completed=agent.total_scans_completed
        )
        for agent in agents
    ]


@router.get("/{agent_id}", response_model=AgentStatus)
async def get_agent(
    agent_id: str,
    db: Session = Depends(get_db)
):
    """
    Get agent details by ID
    """
    agent = db.query(Agent).filter(Agent.id == agent_id).first()

    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")

    return AgentStatus(
        agent_id=agent.id,
        hostname=agent.hostname,
        ip_address=agent.ip_address,
        last_seen=agent.last_seen,
        status=agent.status,
        current_scan_id=agent.current_scan_id,
        total_scans_completed=agent.total_scans_completed
    )


@router.post("/{agent_id}/heartbeat")
async def agent_heartbeat(
    agent_id: str,
    db: Session = Depends(get_db),
    api_key: str = Depends(verify_agent_key)
):
    """
    Update agent last seen timestamp
    """
    agent = db.query(Agent).filter(Agent.id == agent_id).first()

    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")

    agent.last_seen = datetime.utcnow()
    db.commit()

    return {"status": "ok", "last_seen": agent.last_seen}


@router.delete("/{agent_id}")
async def delete_agent(
    agent_id: str,
    db: Session = Depends(get_db)
):
    """
    Delete an agent and all its scan data
    """
    agent = db.query(Agent).filter(Agent.id == agent_id).first()

    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")

    db.delete(agent)
    db.commit()

    return {"status": "deleted", "agent_id": agent_id}


@router.post("/{agent_id}/jobs", response_model=JobResponse)
async def create_scan_job(
    agent_id: str,
    job_data: JobCreate,
    db: Session = Depends(get_db)
):
    """
    Queue a new scan job for an agent
    """
    agent = db.query(Agent).filter(Agent.id == agent_id).first()
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")

    import uuid
    job_id = str(uuid.uuid4())
    
    job = ScanJob(
        id=job_id,
        agent_id=agent_id,
        status=JobStatusEnum.PENDING,
        config=job_data.config,
        created_at=datetime.utcnow()
    )
    
    db.add(job)
    db.commit()
    db.refresh(job)
    
    return JobResponse(
        id=job.id,
        agent_id=job.agent_id,
        status=job.status,
        config=job.config,
        created_at=job.created_at
    )


@router.get("/{agent_id}/jobs/pending", response_model=List[JobResponse])
async def get_pending_jobs(
    agent_id: str,
    db: Session = Depends(get_db),
    api_key: str = Depends(verify_agent_key)
):
    """
    Get pending jobs for an agent (Agent polling endpoint)
    """
    jobs = db.query(ScanJob).filter(
        ScanJob.agent_id == agent_id,
        ScanJob.status == JobStatusEnum.PENDING
    ).all()
    
    return [
        JobResponse(
            id=job.id,
            agent_id=job.agent_id,
            status=job.status,
            config=job.config,
            created_at=job.created_at
        )
        for job in jobs
    ]


class JobStatusUpdate(BaseModel):
    status: str
    error_message: Optional[str] = None


@router.put("/{agent_id}/jobs/{job_id}")
async def update_job_status(
    agent_id: str,
    job_id: str,
    status_update: JobStatusUpdate,
    db: Session = Depends(get_db),
    api_key: str = Depends(verify_agent_key)
):
    """
    Update job status (Agent endpoint)
    """
    job = db.query(ScanJob).filter(ScanJob.id == job_id, ScanJob.agent_id == agent_id).first()
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")
        
    try:
        new_status = JobStatusEnum(status_update.status)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid status")
        
    job.status = new_status
    if status_update.error_message:
        job.error_message = status_update.error_message
        
    if new_status == JobStatusEnum.RUNNING:
        job.started_at = datetime.utcnow()
        # Update agent status too
        job.agent.status = AgentStatusEnum.SCANNING
        job.agent.current_scan_id = job.id
    elif new_status in [JobStatusEnum.COMPLETED, JobStatusEnum.FAILED]:
        job.completed_at = datetime.utcnow()
        # Reset agent status if this was the current scan
        if job.agent.current_scan_id == job.id:
            job.agent.status = AgentStatusEnum.ONLINE
            job.agent.current_scan_id = None
            if new_status == JobStatusEnum.COMPLETED:
                job.agent.total_scans_completed += 1
            
    db.commit()
    return {"status": "updated", "job_status": job.status}
