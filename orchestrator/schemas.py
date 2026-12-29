from datetime import datetime

from pydantic import BaseModel, Field


class CreateInstanceRequest(BaseModel):
    team_id: int
    box_id: str
    team_secret: str
    ttl_minutes: int | None = None
    backend: str | None = None  # None = use config.DEFAULT_BACKEND
    flag_prefix: str | None = Field(default=None, pattern=r"^[A-Z0-9_]{1,16}$")


class RenewInstanceRequest(BaseModel):
    extra_minutes: int = Field(ge=1, le=1440)


class PortBindingResponse(BaseModel):
    service_name: str
    container_port: int
    host_port: int
    protocol: str

    class Config:
        from_attributes = True


class InstanceResponse(BaseModel):
    instance_id: str
    team_id: int
    box_id: str
    status: str
    entry_host: str | None
    entry_port: int | None
    # Every published front-door port -- entry_host/entry_port above stay
    # "the" single one for backward compatibility. None for an instance
    # provisioned before this field existed.
    ports: list[PortBindingResponse] | None
    created_at: datetime
    expires_at: datetime

    class Config:
        from_attributes = True


class BoxPortInfo(BaseModel):
    container_port: int
    protocol: str


class BoxHostInfo(BaseModel):
    name: str
    front_door: bool
    ports: list[BoxPortInfo]


class BoxInfo(BaseModel):
    box_id: str
    is_multi_host: bool
    hosts: list[BoxHostInfo]
    # Mirrors BoxSpec.kubernetes_only -- ctf-platform needs this to know
    # to request backend="kubernetes" explicitly; without it, every
    # caller silently falls back to config.DEFAULT_BACKEND ("docker"),
    # which this endpoint's own create_instance handler already rejects
    # outright for a kubernetes_only box (confirmed: this exact gap is
    # why cloudbreak-expert-k8sedge/cloudbreak-god-clusterbreak were
    # unplayable through ctf-platform until this field existed).
    kubernetes_only: bool
