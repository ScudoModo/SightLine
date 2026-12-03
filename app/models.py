"""Typed contracts between every stage of the pipeline."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

Severity = Literal["low", "medium", "high", "critical"]
Source = Literal["sysmon", "auditd", "cowrie"]


class Event(BaseModel):
    id: int | None = None
    ts: datetime
    host: str
    source: Source
    kind: str
    user: str | None = None
    process: str | None = None
    parent: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    path: str | None = None
    cmdline: str | None = None
    mac: str | None = None
    raw: dict[str, Any] = Field(default_factory=dict)

    @field_validator("ts")
    @classmethod
    def _tz_aware(cls, v: datetime) -> datetime:
        if v.tzinfo is None:
            raise ValueError("event timestamps must be timezone-aware")
        return v

    @property
    def entity(self) -> str:
        return self.src_ip or self.host


class Alert(BaseModel):
    rule_id: str
    title: str
    severity: Severity
    entity: str
    ts: datetime
    event_ids: list[int] = Field(default_factory=list)
    confidence: float = 0.5


class MitreHit(BaseModel):
    id: str
    tactic: str
    technique: str


class TimelineEntry(BaseModel):
    ts: datetime
    description: str
    event_id: int | None = None


class Incident(BaseModel):
    id: str
    title: str
    severity: Severity
    alerts: list[str]
    entity: str
    timeline: list[TimelineEntry] = Field(default_factory=list)
    mitre: list[MitreHit] = Field(default_factory=list)
    narrative: str = ""
    recommendations: list[str] = Field(default_factory=list)
    confidence: float = 0.0
    model: str = ""
    created_at: datetime
    injection_hits: list[str] = Field(default_factory=list)
    duration_ms: float = 0.0
    status: str = "new"
    assignee: str = "unassigned"
    device_id: str | None = None
    updated_at: datetime | None = None


class AnalystVerdict(BaseModel):
    """Strict schema the LLM must return. Anything else is rejected."""

    verdict: Literal["benign", "suspicious", "malicious"]
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    mitre: list[MitreHit] = Field(default_factory=list)
    narrative: str = Field(min_length=20)
    next_steps: list[str] = Field(default_factory=list)


class TraceRecord(BaseModel):
    n: int
    ts: datetime
    actor: str
    phase: str
    task: str
    action: str
    tool: str
    target: str = ""
    input_sha256: str = ""
    result: Literal["ok", "fail", "skip"] = "ok"
    artifacts: list[str] = Field(default_factory=list)
    committed: str = ""
