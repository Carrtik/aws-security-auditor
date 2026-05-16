from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, Any


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class KillChainPhase(str, Enum):
    INITIAL_ACCESS = "Initial Access"
    PERSISTENCE = "Persistence"
    PRIVILEGE_ESCALATION = "Privilege Escalation"
    DEFENSE_EVASION = "Defense Evasion"
    CREDENTIAL_ACCESS = "Credential Access"
    DISCOVERY = "Discovery"
    LATERAL_MOVEMENT = "Lateral Movement"
    COLLECTION = "Collection"
    EXFILTRATION = "Exfiltration"
    IMPACT = "Impact"


SEVERITY_COLORS: Dict[Severity, str] = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "white",
}

KILL_CHAIN_COLORS: Dict[KillChainPhase, str] = {
    KillChainPhase.INITIAL_ACCESS: "red",
    KillChainPhase.PERSISTENCE: "bright_red",
    KillChainPhase.PRIVILEGE_ESCALATION: "orange1",
    KillChainPhase.DEFENSE_EVASION: "purple",
    KillChainPhase.CREDENTIAL_ACCESS: "magenta",
    KillChainPhase.DISCOVERY: "yellow",
    KillChainPhase.LATERAL_MOVEMENT: "bright_yellow",
    KillChainPhase.COLLECTION: "bright_cyan",
    KillChainPhase.EXFILTRATION: "blue",
    KillChainPhase.IMPACT: "bright_red",
}

SEVERITY_ORDER = [
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
]


@dataclass
class Finding:
    check_id: str
    title: str
    description: str
    severity: Severity
    kill_chain_phase: KillChainPhase
    resource_type: str
    resource_id: str
    region: str
    recommendation: str
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "check_id": self.check_id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity.value,
            "kill_chain_phase": self.kill_chain_phase.value,
            "resource_type": self.resource_type,
            "resource_id": self.resource_id,
            "region": self.region,
            "recommendation": self.recommendation,
            "metadata": self.metadata,
        }
