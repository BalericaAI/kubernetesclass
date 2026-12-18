"""Validate deployment identity before serving requests."""
from dataclasses import dataclass
from typing import Mapping
from uuid import UUID, uuid4
import os

PORTS = {"falcon": 12000, "lindworm": 3653}


@dataclass(frozen=True)
class Settings:
    resource: str
    port: int
    instance: UUID

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None):
        env = os.environ if env is None else env
        resource = env.get("KINGDOM", "")
        if resource not in PORTS:
            raise ValueError("KINGDOM must be falcon or lindworm")
        if env.get("PORT") != str(PORTS[resource]):
            raise ValueError("PORT must match the selected kingdom")
        # Kubernetes supplies the Pod UID via the Downward API. Local tests
        # may omit it; that local instance is not Kubernetes evidence.
        instance = UUID(env["POD_UID"]) if "POD_UID" in env else uuid4()
        return cls(resource, PORTS[resource], instance)
