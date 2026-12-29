"""
Database models for NetCrypt admin server
"""

from sqlalchemy import Column, Integer, String, DateTime, ForeignKey, Enum, JSON, Text, Boolean, Float
from sqlalchemy.orm import relationship
from datetime import datetime
import enum
from ..db.database import Base


class RiskLevelEnum(str, enum.Enum):
    """Risk severity levels"""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class VulnerabilityCategoryEnum(str, enum.Enum):
    """Vulnerability categories"""
    CRYPTO = "crypto"
    HOST = "host"
    NETWORK = "network"


class AgentStatusEnum(str, enum.Enum):
    """Agent status"""
    ONLINE = "online"
    OFFLINE = "offline"
    SCANNING = "scanning"


class JobStatusEnum(str, enum.Enum):
    """Scan job status"""
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class Agent(Base):
    """Agent registration and status"""
    __tablename__ = "agents"

    id = Column(String(255), primary_key=True, index=True)
    hostname = Column(String(255), nullable=False)
    ip_address = Column(String(50), nullable=False)
    os_info = Column(JSON)

    status = Column(Enum(AgentStatusEnum), default=AgentStatusEnum.OFFLINE)
    last_seen = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    registered_at = Column(DateTime, default=datetime.utcnow)

    current_scan_id = Column(String(255), nullable=True)
    total_scans_completed = Column(Integer, default=0)

    # Relationships
    scans = relationship("ScanResult", back_populates="agent", cascade="all, delete-orphan")
    jobs = relationship("ScanJob", back_populates="agent", cascade="all, delete-orphan")


class ScanResult(Base):
    """Scan results from agents"""
    __tablename__ = "scan_results"

    id = Column(String(255), primary_key=True, index=True)
    agent_id = Column(String(255), ForeignKey("agents.id"), nullable=False)

    scan_started_at = Column(DateTime, nullable=False)
    scan_completed_at = Column(DateTime, nullable=False)

    # Summary statistics
    total_vulnerabilities = Column(Integer, default=0)
    critical_count = Column(Integer, default=0)
    high_count = Column(Integer, default=0)
    medium_count = Column(Integer, default=0)
    low_count = Column(Integer, default=0)
    info_count = Column(Integer, default=0)

    # Scan coverage
    scanned_services = Column(JSON)
    scanned_ports = Column(JSON)

    # Relationships
    agent = relationship("Agent", back_populates="scans")
    vulnerabilities = relationship("Vulnerability", back_populates="scan_result", cascade="all, delete-orphan")


class Vulnerability(Base):
    """Individual vulnerability findings"""
    __tablename__ = "vulnerabilities"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    scan_id = Column(String(255), ForeignKey("scan_results.id"), nullable=False)

    title = Column(String(500), nullable=False)
    description = Column(Text, nullable=False)

    category = Column(Enum(VulnerabilityCategoryEnum), nullable=False, index=True)
    type = Column(String(100), nullable=False, index=True)
    risk_level = Column(Enum(RiskLevelEnum), nullable=False, index=True)

    # Technical details
    affected_resource = Column(String(500), nullable=False)
    port = Column(Integer, nullable=True)
    protocol = Column(String(50), nullable=True)

    # References
    cve_ids = Column(JSON)
    cwe_ids = Column(JSON)
    nist_references = Column(JSON)

    # Evidence
    evidence = Column(JSON)

    # Remediation
    remediation = Column(Text, nullable=False)
    remediation_complexity = Column(String(20), default="medium")

    # Metadata
    discovered_at = Column(DateTime, default=datetime.utcnow, index=True)
    scanner_module = Column(String(100), nullable=False)
    confidence = Column(Float, default=1.0)

    # Post-Quantum Cryptography Analysis
    encryption_algorithm = Column(String(255), nullable=True)
    is_quantum_safe = Column(Boolean, default=False)
    pqc_recommendation = Column(Text, nullable=True)
    pqc_explanation = Column(Text, nullable=True)

    # Relationships
    scan_result = relationship("ScanResult", back_populates="vulnerabilities")


class ScanJob(Base):
    """Remote scan jobs queued for agents"""
    __tablename__ = "scan_jobs"

    id = Column(String(255), primary_key=True, index=True)
    agent_id = Column(String(255), ForeignKey("agents.id"), nullable=False)
    
    status = Column(Enum(JobStatusEnum), default=JobStatusEnum.PENDING)
    config = Column(JSON, nullable=True)  # Scan configuration
    
    created_at = Column(DateTime, default=datetime.utcnow)
    started_at = Column(DateTime, nullable=True)
    completed_at = Column(DateTime, nullable=True)
    
    error_message = Column(Text, nullable=True)

    # Relationships
    agent = relationship("Agent", back_populates="jobs")
