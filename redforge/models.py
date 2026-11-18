from pydantic import BaseModel, Field

class Host(BaseModel):
    address: str
    hostname: str | None = None

class Service(BaseModel):
    host_address: str
    port: int = Field(ge=0, le=65535)
    protocol: str = "tcp"
    name: str | None = None
    product: str | None = None
    version: str | None = None

class Evidence(BaseModel):
    source: str
    source_file_sha256: str
    detail: str

class Finding(BaseModel):
    host_address: str
    title: str
    severity: str = "informational"
    evidence: list[Evidence] = Field(default_factory=list)
