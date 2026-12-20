"""Approved startup settings; Gate 07 entry point is always locked."""
from dataclasses import dataclass
import os
from pathlib import Path
import re

@dataclass(frozen=True)
class Settings:
    expected_revision: str
    policy_timeout: float=2.0
    backend_timeout: float=3.0
    def __post_init__(self):
        if not isinstance(self.expected_revision,str) or not re.fullmatch(r"sha256:[0-9a-f]{64}",self.expected_revision):
            raise ValueError("Expected reviewed policy SHA-256 revision")
        if not 0.01<=self.policy_timeout<=2.0 or not 0.01<=self.backend_timeout<=3.0:
            raise ValueError("Unapproved timeout")
    @classmethod
    def from_env(cls): return cls(os.environ["EXPECTED_POLICY_REVISION"])

# A source-tree execution uses the same authoritative contract as a built image.
def routes_path():
    bundled=Path(__file__).resolve().parents[1]/"routes.json"
    if bundled.is_file(): return bundled
    return Path(__file__).resolve().parents[3]/"requirements/routes.json"
