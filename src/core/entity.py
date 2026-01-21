"""
AEGIS-SIM Core Entity Module

Implements the foundational axioms:
- Everything is a Dataset
- Everything is a File  
- Everything is an Organization
- Everything is a Workflow

Every entity in the system inherits from BaseEntity, which provides
all four aspects simultaneously.
"""

from __future__ import annotations
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum, auto
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, TypeVar, Generic
from uuid import uuid4
import json
import hashlib


class WorkflowState(Enum):
    """Universal workflow states applicable to any entity."""
    CREATED = auto()
    ACTIVE = auto()
    PENDING = auto()
    PROCESSING = auto()
    COMPLETED = auto()
    ARCHIVED = auto()
    ERROR = auto()


@dataclass
class StateTransition:
    """Record of a workflow state transition."""
    from_state: WorkflowState
    to_state: WorkflowState
    timestamp: datetime
    trigger: str
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class DataRecord:
    """A queryable data record for the dataset aspect."""
    key: str
    value: Any
    timestamp: datetime
    version: int = 1
    tags: Set[str] = field(default_factory=set)


class BaseEntity(ABC):
    """
    Base class for all entities in AEGIS-SIM.
    
    Every entity simultaneously is:
    - A Dataset: queryable collection of data records
    - A File: persistent, versionable artifact with path
    - An Organization: has parent/children hierarchy and governance
    - A Workflow: has state machine with transitions
    
    This unified model allows compliance rules to apply consistently
    across all entity types.
    """
    
    def __init__(
        self,
        entity_id: Optional[str] = None,
        name: str = "",
        parent: Optional[BaseEntity] = None,
        metadata: Optional[Dict[str, Any]] = None
    ):
        # Core identity
        self.entity_id = entity_id or str(uuid4())
        self.name = name
        self.created_at = datetime.utcnow()
        self.updated_at = self.created_at
        
        # === FILE ASPECT ===
        self._version = 1
        self._checksum: Optional[str] = None
        self._artifact_path: Optional[Path] = None
        
        # === DATASET ASPECT ===
        self._data_records: Dict[str, DataRecord] = {}
        self._data_tags_index: Dict[str, Set[str]] = {}  # tag -> record keys
        
        # === ORGANIZATION ASPECT ===
        self._parent: Optional[BaseEntity] = parent
        self._children: Dict[str, BaseEntity] = {}
        self._governance_rules: List[str] = []  # Rule IDs that apply
        
        # === WORKFLOW ASPECT ===
        self._workflow_state = WorkflowState.CREATED
        self._state_history: List[StateTransition] = []
        self._allowed_transitions: Dict[WorkflowState, Set[WorkflowState]] = {
            WorkflowState.CREATED: {WorkflowState.ACTIVE, WorkflowState.ARCHIVED},
            WorkflowState.ACTIVE: {WorkflowState.PENDING, WorkflowState.PROCESSING, WorkflowState.COMPLETED, WorkflowState.ERROR, WorkflowState.ARCHIVED},
            WorkflowState.PENDING: {WorkflowState.ACTIVE, WorkflowState.PROCESSING, WorkflowState.ERROR, WorkflowState.ARCHIVED},
            WorkflowState.PROCESSING: {WorkflowState.ACTIVE, WorkflowState.COMPLETED, WorkflowState.ERROR},
            WorkflowState.COMPLETED: {WorkflowState.ARCHIVED, WorkflowState.ACTIVE},
            WorkflowState.ERROR: {WorkflowState.ACTIVE, WorkflowState.ARCHIVED},
            WorkflowState.ARCHIVED: set()
        }
        
        # General metadata
        self._metadata = metadata or {}
        
        # Register with parent if provided
        if parent:
            parent.add_child(self)
    
    # =========================================================================
    # FILE ASPECT - Persistence and Versioning
    # =========================================================================
    
    @property
    def version(self) -> int:
        return self._version
    
    @property
    def artifact_path(self) -> Optional[Path]:
        return self._artifact_path
    
    @artifact_path.setter
    def artifact_path(self, path: Path):
        self._artifact_path = path
    
    def compute_checksum(self) -> str:
        """Compute a checksum of the entity's current state."""
        state_str = json.dumps(self.to_dict(), sort_keys=True, default=str)
        self._checksum = hashlib.sha256(state_str.encode()).hexdigest()
        return self._checksum
    
    def increment_version(self):
        """Increment version and update timestamp."""
        self._version += 1
        self.updated_at = datetime.utcnow()
        self.compute_checksum()
    
    def save(self, base_path: Optional[Path] = None) -> Path:
        """Persist entity to file system."""
        if base_path:
            self._artifact_path = base_path / f"{self.entity_id}.json"
        elif not self._artifact_path:
            self._artifact_path = Path(f"./artifacts/{self.entity_id}.json")
        
        self._artifact_path.parent.mkdir(parents=True, exist_ok=True)
        
        with open(self._artifact_path, 'w') as f:
            json.dump(self.to_dict(), f, indent=2, default=str)
        
        return self._artifact_path
    
    # =========================================================================
    # DATASET ASPECT - Queryable Data
    # =========================================================================
    
    def set_data(self, key: str, value: Any, tags: Optional[Set[str]] = None):
        """Store a data record."""
        tags = tags or set()
        
        if key in self._data_records:
            record = self._data_records[key]
            # Remove old tags from index
            for old_tag in record.tags:
                if old_tag in self._data_tags_index:
                    self._data_tags_index[old_tag].discard(key)
            record.value = value
            record.timestamp = datetime.utcnow()
            record.version += 1
            record.tags = tags
        else:
            record = DataRecord(
                key=key,
                value=value,
                timestamp=datetime.utcnow(),
                tags=tags
            )
            self._data_records[key] = record
        
        # Update tag index
        for tag in tags:
            if tag not in self._data_tags_index:
                self._data_tags_index[tag] = set()
            self._data_tags_index[tag].add(key)
        
        self.increment_version()
    
    def get_data(self, key: str) -> Optional[Any]:
        """Retrieve a data value by key."""
        record = self._data_records.get(key)
        return record.value if record else None
    
    def query_by_tag(self, tag: str) -> Dict[str, Any]:
        """Query all data records with a given tag."""
        keys = self._data_tags_index.get(tag, set())
        return {k: self._data_records[k].value for k in keys}
    
    def query(self, predicate: callable) -> Dict[str, Any]:
        """Query data records matching a predicate function."""
        return {
            k: r.value 
            for k, r in self._data_records.items() 
            if predicate(k, r)
        }
    
    # =========================================================================
    # ORGANIZATION ASPECT - Hierarchy and Governance
    # =========================================================================
    
    @property
    def parent(self) -> Optional[BaseEntity]:
        return self._parent
    
    @property
    def children(self) -> Dict[str, BaseEntity]:
        return self._children.copy()
    
    @property
    def org_path(self) -> List[str]:
        """Return the full organizational path from root to this entity."""
        if self._parent:
            return self._parent.org_path + [self.name]
        return [self.name]
    
    @property
    def org_path_ids(self) -> List[str]:
        """Return the full organizational path as entity IDs."""
        if self._parent:
            return self._parent.org_path_ids + [self.entity_id]
        return [self.entity_id]
    
    def add_child(self, child: BaseEntity):
        """Add a child entity to this organization."""
        child._parent = self
        self._children[child.entity_id] = child
        self.increment_version()
    
    def remove_child(self, child_id: str) -> Optional[BaseEntity]:
        """Remove a child entity."""
        child = self._children.pop(child_id, None)
        if child:
            child._parent = None
            self.increment_version()
        return child
    
    def get_ancestor(self, levels_up: int = 1) -> Optional[BaseEntity]:
        """Get an ancestor entity N levels up."""
        current = self
        for _ in range(levels_up):
            if current._parent is None:
                return None
            current = current._parent
        return current
    
    def get_root(self) -> BaseEntity:
        """Get the root entity of the organization tree."""
        current = self
        while current._parent is not None:
            current = current._parent
        return current
    
    def find_descendant(self, entity_id: str) -> Optional[BaseEntity]:
        """Find a descendant by ID (breadth-first search)."""
        if self.entity_id == entity_id:
            return self
        
        for child in self._children.values():
            found = child.find_descendant(entity_id)
            if found:
                return found
        return None
    
    def add_governance_rule(self, rule_id: str):
        """Apply a governance rule to this entity."""
        if rule_id not in self._governance_rules:
            self._governance_rules.append(rule_id)
            self.increment_version()
    
    def get_effective_rules(self) -> List[str]:
        """Get all rules that apply, including inherited from ancestors."""
        rules = list(self._governance_rules)
        if self._parent:
            rules = self._parent.get_effective_rules() + rules
        return rules
    
    # =========================================================================
    # WORKFLOW ASPECT - State Machine
    # =========================================================================
    
    @property
    def workflow_state(self) -> WorkflowState:
        return self._workflow_state
    
    @property
    def state_history(self) -> List[StateTransition]:
        return list(self._state_history)
    
    def can_transition_to(self, target_state: WorkflowState) -> bool:
        """Check if a state transition is allowed."""
        return target_state in self._allowed_transitions.get(self._workflow_state, set())
    
    def transition_to(
        self, 
        target_state: WorkflowState, 
        trigger: str = "manual",
        metadata: Optional[Dict[str, Any]] = None
    ) -> bool:
        """
        Attempt to transition to a new workflow state.
        
        Returns True if transition succeeded, False if not allowed.
        """
        if not self.can_transition_to(target_state):
            return False
        
        transition = StateTransition(
            from_state=self._workflow_state,
            to_state=target_state,
            timestamp=datetime.utcnow(),
            trigger=trigger,
            metadata=metadata or {}
        )
        
        self._state_history.append(transition)
        self._workflow_state = target_state
        self.increment_version()
        
        return True
    
    def activate(self) -> bool:
        """Convenience method to transition to ACTIVE state."""
        return self.transition_to(WorkflowState.ACTIVE, trigger="activate")
    
    # =========================================================================
    # SERIALIZATION
    # =========================================================================
    
    def to_dict(self) -> Dict[str, Any]:
        """Serialize entity to dictionary."""
        return {
            "entity_id": self.entity_id,
            "entity_type": self.__class__.__name__,
            "name": self.name,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
            "version": self._version,
            "checksum": self._checksum,
            "artifact_path": str(self._artifact_path) if self._artifact_path else None,
            "workflow_state": self._workflow_state.name,
            "state_history": [
                {
                    "from": t.from_state.name,
                    "to": t.to_state.name,
                    "timestamp": t.timestamp.isoformat(),
                    "trigger": t.trigger,
                    "metadata": t.metadata
                }
                for t in self._state_history
            ],
            "org_path": self.org_path,
            "parent_id": self._parent.entity_id if self._parent else None,
            "child_ids": list(self._children.keys()),
            "governance_rules": self._governance_rules,
            "data_records": {
                k: {
                    "value": r.value,
                    "timestamp": r.timestamp.isoformat(),
                    "version": r.version,
                    "tags": list(r.tags)
                }
                for k, r in self._data_records.items()
            },
            "metadata": self._metadata
        }
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any], parent: Optional[BaseEntity] = None) -> BaseEntity:
        """Deserialize entity from dictionary. Override in subclasses."""
        raise NotImplementedError("Subclasses must implement from_dict")
    
    def __repr__(self) -> str:
        return f"{self.__class__.__name__}(id={self.entity_id}, name={self.name}, state={self._workflow_state.name})"


class Universe(BaseEntity):
    """
    The root entity of all organizational hierarchies.
    
    Universe is the top-level container that represents the entire
    simulation space. All other organizations exist as descendants.
    """
    
    def __init__(self, name: str = "universe"):
        super().__init__(name=name, parent=None)
        self.activate()
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any], parent: Optional[BaseEntity] = None) -> Universe:
        universe = cls(name=data.get("name", "universe"))
        universe.entity_id = data.get("entity_id", universe.entity_id)
        return universe


# Type variable for generic entity operations
E = TypeVar('E', bound=BaseEntity)
