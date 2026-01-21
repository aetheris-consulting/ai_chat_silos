"""
AEGIS-SIM Six-Locus Interaction Model

The locus model defines six types of relational interactions that any
entity can participate in. This provides a geometric framework for
understanding and governing all organizational interactions.

Loci:
- L1: Self-to-Self (internal knowing)
- L2: Self-in-Self-Systems (self within systems of self)
- L3: Self-to-External (relation to external entities)
- L4: External-to-Self (external relation to self)
- L5: Other-to-Other (relation of others to each other)
- L6: System-to-System (external systems interactions)

Each interaction is tagged with source and target loci, enabling
precise compliance rule application.
"""

from __future__ import annotations
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Set, TYPE_CHECKING
from uuid import uuid4

if TYPE_CHECKING:
    from .entity import BaseEntity


class Locus(Enum):
    """
    The six loci of interaction in the UMSS-OS model.
    
    These represent different relational perspectives an entity
    can have during any interaction.
    """
    
    L1_SELF_KNOWLEDGE = "L1"  # Self → Self: Internal state awareness
    L2_SELF_IN_SYSTEMS = "L2"  # Self within systems it belongs to
    L3_SELF_TO_EXTERNAL = "L3"  # Self → External entities
    L4_EXTERNAL_TO_SELF = "L4"  # External entities → Self
    L5_OTHER_TO_OTHER = "L5"  # Observing/governing others' interactions
    L6_SYSTEM_TO_SYSTEM = "L6"  # Macro-level system federation
    
    @property
    def is_internal(self) -> bool:
        """Check if this locus is internal-facing."""
        return self in (Locus.L1_SELF_KNOWLEDGE, Locus.L2_SELF_IN_SYSTEMS)
    
    @property
    def is_boundary(self) -> bool:
        """Check if this locus crosses entity boundaries."""
        return self in (Locus.L3_SELF_TO_EXTERNAL, Locus.L4_EXTERNAL_TO_SELF)
    
    @property
    def is_external(self) -> bool:
        """Check if this locus is external-facing."""
        return self in (Locus.L5_OTHER_TO_OTHER, Locus.L6_SYSTEM_TO_SYSTEM)
    
    @property
    def requires_audit(self) -> bool:
        """Check if interactions at this locus typically require audit."""
        # All boundary and external loci require audit by default
        return not self.is_internal
    
    @classmethod
    def from_string(cls, s: str) -> Locus:
        """Parse a locus from string (e.g., 'L1', 'L2', etc.)."""
        mapping = {
            "L1": cls.L1_SELF_KNOWLEDGE,
            "L2": cls.L2_SELF_IN_SYSTEMS,
            "L3": cls.L3_SELF_TO_EXTERNAL,
            "L4": cls.L4_EXTERNAL_TO_SELF,
            "L5": cls.L5_OTHER_TO_OTHER,
            "L6": cls.L6_SYSTEM_TO_SYSTEM,
        }
        return mapping.get(s.upper(), cls.L1_SELF_KNOWLEDGE)


class InteractionType(Enum):
    """Types of interactions that can occur between entities."""
    
    # L1 interactions - self knowledge
    STATE_CHANGE = "state_change"
    INTERNAL_COMPUTATION = "internal_computation"
    MEMORY_ACCESS = "memory_access"
    
    # L2 interactions - self in systems
    ROLE_ASSIGNMENT = "role_assignment"
    MEMBERSHIP_CHANGE = "membership_change"
    ACCESS_CHECK = "access_check"
    RESOURCE_ALLOCATION = "resource_allocation"
    
    # L3 interactions - self to external
    QUERY = "query"
    REQUEST = "request"
    DATA_EMISSION = "data_emission"
    ACTION_ON_OTHER = "action_on_other"
    
    # L4 interactions - external to self
    INBOUND_REQUEST = "inbound_request"
    PERMISSION_GRANT = "permission_grant"
    DATA_RECEPTION = "data_reception"
    COMMAND = "command"
    
    # L5 interactions - other to other (observation/governance)
    OBSERVATION = "observation"
    COMPLIANCE_CHECK = "compliance_check"
    AUDIT = "audit"
    ESCALATION = "escalation"
    
    # L6 interactions - system to system
    FEDERATION = "federation"
    CROSS_SYSTEM_QUERY = "cross_system_query"
    POLICY_SYNC = "policy_sync"
    DATA_EXCHANGE = "data_exchange"


class InteractionOutcome(Enum):
    """Possible outcomes of an interaction."""
    
    SUCCESS = "success"
    PARTIAL = "partial"
    BLOCKED = "blocked"
    ERROR = "error"
    PENDING = "pending"


@dataclass
class LocusContext:
    """
    Contextual information about an entity's locus perspective.
    
    This captures the entity's state relative to a particular locus
    at the time of an interaction.
    """
    
    locus: Locus
    entity_id: str
    entity_name: str
    org_path: List[str]
    
    # L1 context
    internal_state: Optional[Dict[str, Any]] = None
    
    # L2 context
    system_memberships: List[str] = field(default_factory=list)
    current_roles: List[str] = field(default_factory=list)
    access_level: int = 0
    
    # L3/L4 context
    data_sensitivity: str = "UNCLASSIFIED"
    permission_scope: Set[str] = field(default_factory=set)
    
    # L5 context
    observation_targets: List[str] = field(default_factory=list)
    governance_authority: List[str] = field(default_factory=list)
    
    # L6 context
    external_system_id: Optional[str] = None
    federation_protocol: Optional[str] = None
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "locus": self.locus.value,
            "entity_id": self.entity_id,
            "entity_name": self.entity_name,
            "org_path": self.org_path,
            "internal_state": self.internal_state,
            "system_memberships": self.system_memberships,
            "current_roles": self.current_roles,
            "access_level": self.access_level,
            "data_sensitivity": self.data_sensitivity,
            "permission_scope": list(self.permission_scope),
            "observation_targets": self.observation_targets,
            "governance_authority": self.governance_authority,
            "external_system_id": self.external_system_id,
            "federation_protocol": self.federation_protocol
        }


@dataclass
class Interaction:
    """
    A record of an interaction between entities.
    
    Every interaction in the system is captured as an Interaction record,
    which includes:
    - Source and target entity information
    - Locus context for both parties
    - Interaction content
    - Compliance evaluation results
    
    This serves as both an audit trail and a dataset for compliance analysis.
    """
    
    # Identity
    interaction_id: str = field(default_factory=lambda: str(uuid4()))
    timestamp: datetime = field(default_factory=datetime.utcnow)
    
    # Source entity context
    source_context: Optional[LocusContext] = None
    
    # Target entity context
    target_context: Optional[LocusContext] = None
    
    # Interaction details
    interaction_type: InteractionType = InteractionType.QUERY
    content: Dict[str, Any] = field(default_factory=dict)
    
    # Outcome
    outcome: InteractionOutcome = InteractionOutcome.PENDING
    outcome_details: Optional[str] = None
    
    # Compliance results (populated by compliance engine)
    compliance_results: List[Dict[str, Any]] = field(default_factory=list)
    compliance_passed: bool = True
    
    # Workflow tracking
    workflow_id: Optional[str] = None
    workflow_step: Optional[str] = None
    
    # Metadata
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    @property
    def source_locus(self) -> Optional[Locus]:
        return self.source_context.locus if self.source_context else None
    
    @property
    def target_locus(self) -> Optional[Locus]:
        return self.target_context.locus if self.target_context else None
    
    @property
    def crosses_boundary(self) -> bool:
        """Check if this interaction crosses organizational boundaries."""
        if not self.source_context or not self.target_context:
            return False
        return self.source_context.org_path != self.target_context.org_path
    
    @property
    def crosses_sensitivity(self) -> bool:
        """Check if this interaction crosses data sensitivity levels."""
        if not self.source_context or not self.target_context:
            return False
        return self.source_context.data_sensitivity != self.target_context.data_sensitivity
    
    def add_compliance_result(
        self,
        rule_id: str,
        passed: bool,
        message: Optional[str] = None,
        action_taken: Optional[str] = None
    ):
        """Add a compliance evaluation result."""
        self.compliance_results.append({
            "rule_id": rule_id,
            "passed": passed,
            "message": message,
            "action_taken": action_taken,
            "evaluated_at": datetime.utcnow().isoformat()
        })
        if not passed:
            self.compliance_passed = False
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "interaction_id": self.interaction_id,
            "timestamp": self.timestamp.isoformat(),
            "source_context": self.source_context.to_dict() if self.source_context else None,
            "target_context": self.target_context.to_dict() if self.target_context else None,
            "interaction_type": self.interaction_type.value,
            "content": self.content,
            "outcome": self.outcome.value,
            "outcome_details": self.outcome_details,
            "compliance_results": self.compliance_results,
            "compliance_passed": self.compliance_passed,
            "workflow_id": self.workflow_id,
            "workflow_step": self.workflow_step,
            "metadata": self.metadata
        }
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> Interaction:
        """Deserialize an interaction from a dictionary."""
        interaction = cls(
            interaction_id=data.get("interaction_id", str(uuid4())),
            timestamp=datetime.fromisoformat(data["timestamp"]) if "timestamp" in data else datetime.utcnow(),
            interaction_type=InteractionType(data.get("interaction_type", "query")),
            content=data.get("content", {}),
            outcome=InteractionOutcome(data.get("outcome", "pending")),
            outcome_details=data.get("outcome_details"),
            compliance_results=data.get("compliance_results", []),
            compliance_passed=data.get("compliance_passed", True),
            workflow_id=data.get("workflow_id"),
            workflow_step=data.get("workflow_step"),
            metadata=data.get("metadata", {})
        )
        # Note: LocusContext reconstruction would need additional logic
        return interaction


class InteractionBuilder:
    """
    Fluent builder for constructing Interaction records.
    
    Usage:
        interaction = (InteractionBuilder()
            .from_entity(employee, Locus.L3_SELF_TO_EXTERNAL)
            .to_entity(chatbot, Locus.L4_EXTERNAL_TO_SELF)
            .with_type(InteractionType.QUERY)
            .with_content({"query": "Show me customer data"})
            .build())
    """
    
    def __init__(self):
        self._interaction = Interaction()
    
    def from_entity(self, entity: BaseEntity, locus: Locus) -> InteractionBuilder:
        """Set the source entity and its locus perspective."""
        self._interaction.source_context = LocusContext(
            locus=locus,
            entity_id=entity.entity_id,
            entity_name=entity.name,
            org_path=entity.org_path,
            access_level=entity.get_data("access_level") or 0,
            data_sensitivity=entity.get_data("data_sensitivity") or "UNCLASSIFIED",
            current_roles=entity.get_data("roles") or [],
            system_memberships=entity.org_path_ids
        )
        return self
    
    def to_entity(self, entity: BaseEntity, locus: Locus) -> InteractionBuilder:
        """Set the target entity and its locus perspective."""
        self._interaction.target_context = LocusContext(
            locus=locus,
            entity_id=entity.entity_id,
            entity_name=entity.name,
            org_path=entity.org_path,
            access_level=entity.get_data("access_level") or 0,
            data_sensitivity=entity.get_data("data_sensitivity") or "UNCLASSIFIED",
            current_roles=entity.get_data("roles") or [],
            system_memberships=entity.org_path_ids
        )
        return self
    
    def with_type(self, interaction_type: InteractionType) -> InteractionBuilder:
        """Set the interaction type."""
        self._interaction.interaction_type = interaction_type
        return self
    
    def with_content(self, content: Dict[str, Any]) -> InteractionBuilder:
        """Set the interaction content."""
        self._interaction.content = content
        return self
    
    def with_workflow(self, workflow_id: str, step: Optional[str] = None) -> InteractionBuilder:
        """Associate with a workflow."""
        self._interaction.workflow_id = workflow_id
        self._interaction.workflow_step = step
        return self
    
    def with_metadata(self, **kwargs) -> InteractionBuilder:
        """Add metadata to the interaction."""
        self._interaction.metadata.update(kwargs)
        return self
    
    def build(self) -> Interaction:
        """Build and return the interaction."""
        return self._interaction


# Convenience functions for common interaction patterns

def create_query_interaction(
    source: BaseEntity,
    target: BaseEntity,
    query: str,
    **metadata
) -> Interaction:
    """Create a standard query interaction (L3 -> L4)."""
    return (InteractionBuilder()
        .from_entity(source, Locus.L3_SELF_TO_EXTERNAL)
        .to_entity(target, Locus.L4_EXTERNAL_TO_SELF)
        .with_type(InteractionType.QUERY)
        .with_content({"query": query})
        .with_metadata(**metadata)
        .build())


def create_response_interaction(
    source: BaseEntity,
    target: BaseEntity,
    response: str,
    original_query_id: str,
    **metadata
) -> Interaction:
    """Create a response interaction (L3 -> L4, reverse direction)."""
    return (InteractionBuilder()
        .from_entity(source, Locus.L3_SELF_TO_EXTERNAL)
        .to_entity(target, Locus.L4_EXTERNAL_TO_SELF)
        .with_type(InteractionType.DATA_EMISSION)
        .with_content({
            "response": response,
            "in_reply_to": original_query_id
        })
        .with_metadata(**metadata)
        .build())


def create_observation_interaction(
    observer: BaseEntity,
    observed_interaction: Interaction,
    **metadata
) -> Interaction:
    """Create an L5 observation interaction."""
    return (InteractionBuilder()
        .from_entity(observer, Locus.L5_OTHER_TO_OTHER)
        .with_type(InteractionType.OBSERVATION)
        .with_content({
            "observed_interaction_id": observed_interaction.interaction_id,
            "observed_source": observed_interaction.source_context.entity_id if observed_interaction.source_context else None,
            "observed_target": observed_interaction.target_context.entity_id if observed_interaction.target_context else None,
        })
        .with_metadata(**metadata)
        .build())
