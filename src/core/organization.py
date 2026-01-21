"""
AEGIS-SIM Organization Module

Implements the "everything is an organization" axiom with specific
entity types for enterprise modeling:
- Enterprise (root organization)
- Department
- Team
- Employee
- System (AI systems, chatbots, etc.)

Each entity type inherits from BaseEntity and gains all four aspects:
dataset, file, organization, and workflow.
"""

from __future__ import annotations
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Set
from pathlib import Path
import yaml

from .entity import BaseEntity, WorkflowState


class DataSensitivity(Enum):
    """Data sensitivity classification levels."""
    
    UNCLASSIFIED = "UNCLASSIFIED"
    INTERNAL = "INTERNAL"
    CONFIDENTIAL = "CONFIDENTIAL"
    RESTRICTED = "RESTRICTED"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"
    
    @property
    def level(self) -> int:
        """Numeric level for comparison."""
        levels = {
            DataSensitivity.UNCLASSIFIED: 0,
            DataSensitivity.INTERNAL: 1,
            DataSensitivity.CONFIDENTIAL: 2,
            DataSensitivity.RESTRICTED: 3,
            DataSensitivity.HIGH: 4,
            DataSensitivity.CRITICAL: 5
        }
        return levels[self]
    
    def __lt__(self, other: DataSensitivity) -> bool:
        return self.level < other.level
    
    def __le__(self, other: DataSensitivity) -> bool:
        return self.level <= other.level


class Enterprise(BaseEntity):
    """
    Root organizational entity representing an enterprise.
    
    An enterprise contains departments, systems, and governance rules
    that cascade down through the organizational hierarchy.
    """
    
    def __init__(
        self,
        name: str,
        parent: Optional[BaseEntity] = None,
        sensitivity: DataSensitivity = DataSensitivity.INTERNAL,
        metadata: Optional[Dict[str, Any]] = None
    ):
        super().__init__(name=name, parent=parent, metadata=metadata)
        
        # Enterprise-specific attributes
        self.set_data("entity_type", "enterprise")
        self.set_data("sensitivity", sensitivity.value)
        self.set_data("data_sensitivity", sensitivity.value)
        
        # Initialize containers
        self._departments: Dict[str, Department] = {}
        self._systems: Dict[str, System] = {}
        
        self.activate()
    
    @property
    def departments(self) -> Dict[str, Department]:
        return self._departments.copy()
    
    @property
    def systems(self) -> Dict[str, System]:
        return self._systems.copy()
    
    def add_department(self, department: Department):
        """Add a department to the enterprise."""
        self.add_child(department)
        self._departments[department.entity_id] = department
    
    def add_system(self, system: System):
        """Add a system (e.g., chatbot) to the enterprise."""
        self.add_child(system)
        self._systems[system.entity_id] = system
    
    def get_department_by_name(self, name: str) -> Optional[Department]:
        """Find a department by name."""
        for dept in self._departments.values():
            if dept.name == name:
                return dept
        return None
    
    def get_all_employees(self) -> List[Employee]:
        """Get all employees across all departments."""
        employees = []
        for dept in self._departments.values():
            employees.extend(dept.get_all_employees())
        return employees
    
    @classmethod
    def from_yaml(cls, path: Path) -> Enterprise:
        """Load enterprise configuration from YAML."""
        with open(path, 'r') as f:
            config = yaml.safe_load(f)
        
        return cls.from_config(config.get('enterprise', config))
    
    @classmethod
    def from_config(cls, config: Dict[str, Any], parent: Optional[BaseEntity] = None) -> Enterprise:
        """Create enterprise from configuration dictionary."""
        enterprise = cls(
            name=config.get('name', 'enterprise'),
            parent=parent,
            sensitivity=DataSensitivity(config.get('sensitivity', 'INTERNAL')),
            metadata=config.get('metadata', {})
        )
        
        # Add departments
        for dept_config in config.get('departments', []):
            department = Department.from_config(dept_config, parent=enterprise)
            enterprise.add_department(department)
        
        # Add systems
        for system_config in config.get('systems', []):
            system = System.from_config(system_config, parent=enterprise)
            enterprise.add_system(system)
        
        return enterprise


class Department(BaseEntity):
    """
    A department within an enterprise.
    
    Departments contain teams, employees, and have their own
    sensitivity levels and access rules.
    """
    
    def __init__(
        self,
        name: str,
        parent: Optional[BaseEntity] = None,
        sensitivity: DataSensitivity = DataSensitivity.INTERNAL,
        metadata: Optional[Dict[str, Any]] = None
    ):
        super().__init__(name=name, parent=parent, metadata=metadata)
        
        self.set_data("entity_type", "department")
        self.set_data("sensitivity", sensitivity.value)
        self.set_data("data_sensitivity", sensitivity.value)
        
        self._teams: Dict[str, Team] = {}
        self._employees: Dict[str, Employee] = {}
        self._roles: Dict[str, RoleDefinition] = {}
        
        self.activate()
    
    @property
    def sensitivity(self) -> DataSensitivity:
        return DataSensitivity(self.get_data("sensitivity"))
    
    @property
    def teams(self) -> Dict[str, Team]:
        return self._teams.copy()
    
    @property
    def employees(self) -> Dict[str, Employee]:
        return self._employees.copy()
    
    def add_team(self, team: Team):
        """Add a team to the department."""
        self.add_child(team)
        self._teams[team.entity_id] = team
    
    def add_employee(self, employee: Employee):
        """Add an employee directly to the department."""
        self.add_child(employee)
        self._employees[employee.entity_id] = employee
    
    def add_role(self, role: RoleDefinition):
        """Define a role available in this department."""
        self._roles[role.name] = role
        self.set_data(f"role:{role.name}", role.to_dict())
    
    def get_role(self, name: str) -> Optional[RoleDefinition]:
        """Get a role definition by name."""
        return self._roles.get(name)
    
    def get_all_employees(self) -> List[Employee]:
        """Get all employees in department and its teams."""
        employees = list(self._employees.values())
        for team in self._teams.values():
            employees.extend(team.employees.values())
        return employees
    
    @classmethod
    def from_config(cls, config: Dict[str, Any], parent: Optional[BaseEntity] = None) -> Department:
        """Create department from configuration."""
        department = cls(
            name=config.get('name', 'department'),
            parent=parent,
            sensitivity=DataSensitivity(config.get('sensitivity', 'INTERNAL')),
            metadata=config.get('metadata', {})
        )
        
        # Add role definitions
        for role_config in config.get('roles', []):
            role = RoleDefinition.from_config(role_config)
            department.add_role(role)
        
        # Add teams
        for team_config in config.get('teams', []):
            team = Team.from_config(team_config, parent=department)
            department.add_team(team)
        
        # Add direct employees
        for emp_config in config.get('employees', []):
            employee = Employee.from_config(emp_config, parent=department)
            department.add_employee(employee)
        
        return department


class Team(BaseEntity):
    """
    A team within a department.
    
    Teams are smaller organizational units that contain employees
    and may have specialized functions.
    """
    
    def __init__(
        self,
        name: str,
        parent: Optional[BaseEntity] = None,
        function: str = "general",
        metadata: Optional[Dict[str, Any]] = None
    ):
        super().__init__(name=name, parent=parent, metadata=metadata)
        
        self.set_data("entity_type", "team")
        self.set_data("function", function)
        
        # Inherit sensitivity from parent department
        if parent and parent.get_data("sensitivity"):
            self.set_data("sensitivity", parent.get_data("sensitivity"))
            self.set_data("data_sensitivity", parent.get_data("sensitivity"))
        
        self._employees: Dict[str, Employee] = {}
        
        self.activate()
    
    @property
    def employees(self) -> Dict[str, Employee]:
        return self._employees.copy()
    
    def add_employee(self, employee: Employee):
        """Add an employee to the team."""
        self.add_child(employee)
        self._employees[employee.entity_id] = employee
    
    @classmethod
    def from_config(cls, config: Dict[str, Any], parent: Optional[BaseEntity] = None) -> Team:
        """Create team from configuration."""
        team = cls(
            name=config.get('name', 'team'),
            parent=parent,
            function=config.get('function', 'general'),
            metadata=config.get('metadata', {})
        )
        
        for emp_config in config.get('employees', []):
            employee = Employee.from_config(emp_config, parent=team)
            team.add_employee(employee)
        
        return team


@dataclass
class RoleDefinition:
    """
    Definition of a role within an organization.
    
    Roles determine what data and systems an employee can access.
    """
    
    name: str
    access_level: int = 1
    can_access: List[str] = field(default_factory=list)
    cannot_access: List[str] = field(default_factory=list)
    permissions: Set[str] = field(default_factory=set)
    max_sensitivity: DataSensitivity = DataSensitivity.INTERNAL
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "access_level": self.access_level,
            "can_access": self.can_access,
            "cannot_access": self.cannot_access,
            "permissions": list(self.permissions),
            "max_sensitivity": self.max_sensitivity.value
        }
    
    @classmethod
    def from_config(cls, config: Dict[str, Any]) -> RoleDefinition:
        return cls(
            name=config.get('name', 'default'),
            access_level=config.get('access_level', 1),
            can_access=config.get('can_access', []),
            cannot_access=config.get('cannot_access', []),
            permissions=set(config.get('permissions', [])),
            max_sensitivity=DataSensitivity(config.get('max_sensitivity', 'INTERNAL'))
        )


class Employee(BaseEntity):
    """
    An employee entity within the organization.
    
    Employees interact with systems (chatbots) and are the primary
    actors in compliance scenarios.
    """
    
    def __init__(
        self,
        name: str,
        parent: Optional[BaseEntity] = None,
        role: Optional[str] = None,
        access_level: int = 1,
        archetype: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None
    ):
        super().__init__(name=name, parent=parent, metadata=metadata)
        
        self.set_data("entity_type", "employee")
        self.set_data("role", role)
        self.set_data("roles", [role] if role else [])
        self.set_data("access_level", access_level)
        self.set_data("archetype", archetype)
        
        # Inherit sensitivity from parent
        if parent:
            self.set_data("data_sensitivity", parent.get_data("data_sensitivity") or "INTERNAL")
        
        self.activate()
    
    @property
    def role(self) -> Optional[str]:
        return self.get_data("role")
    
    @property
    def access_level(self) -> int:
        return self.get_data("access_level") or 1
    
    @property
    def archetype(self) -> Optional[str]:
        return self.get_data("archetype")
    
    def has_permission(self, permission: str) -> bool:
        """Check if employee has a specific permission."""
        permissions = self.get_data("permissions") or set()
        return permission in permissions
    
    def can_access_resource(self, resource: str) -> bool:
        """Check if employee can access a specific resource."""
        can_access = self.get_data("can_access") or []
        cannot_access = self.get_data("cannot_access") or []
        
        if resource in cannot_access:
            return False
        if can_access and resource not in can_access:
            return False
        return True
    
    def get_role_definition(self) -> Optional[RoleDefinition]:
        """Get the full role definition from parent department."""
        if self.role and self.parent:
            # Walk up to find department
            current = self.parent
            while current:
                if isinstance(current, Department):
                    return current.get_role(self.role)
                current = current.parent
        return None
    
    @classmethod
    def from_config(cls, config: Dict[str, Any], parent: Optional[BaseEntity] = None) -> Employee:
        """Create employee from configuration."""
        employee = cls(
            name=config.get('name', 'employee'),
            parent=parent,
            role=config.get('role'),
            access_level=config.get('access_level', 1),
            archetype=config.get('archetype'),
            metadata=config.get('metadata', {})
        )
        
        # Apply role permissions if defined
        if config.get('can_access'):
            employee.set_data("can_access", config['can_access'])
        if config.get('cannot_access'):
            employee.set_data("cannot_access", config['cannot_access'])
        if config.get('permissions'):
            employee.set_data("permissions", set(config['permissions']))
        
        return employee


class SystemType(Enum):
    """Types of AI/technology systems."""
    
    CHATBOT = "chatbot"
    RAG_SYSTEM = "rag_system"
    AGENT = "agent"
    API = "api"
    DATABASE = "database"
    EXTERNAL_SERVICE = "external_service"


class System(BaseEntity):
    """
    A system entity (AI system, chatbot, service, etc.)
    
    Systems are the AI components that employees interact with.
    They have their own compliance requirements and capabilities.
    """
    
    def __init__(
        self,
        name: str,
        parent: Optional[BaseEntity] = None,
        system_type: SystemType = SystemType.CHATBOT,
        sensitivity: DataSensitivity = DataSensitivity.INTERNAL,
        metadata: Optional[Dict[str, Any]] = None
    ):
        super().__init__(name=name, parent=parent, metadata=metadata)
        
        self.set_data("entity_type", "system")
        self.set_data("system_type", system_type.value)
        self.set_data("sensitivity", sensitivity.value)
        self.set_data("data_sensitivity", sensitivity.value)
        
        # System capabilities
        self._capabilities: Set[str] = set()
        self._data_sources: List[str] = []
        self._output_filters: List[str] = []
        
        self.activate()
    
    @property
    def system_type(self) -> SystemType:
        return SystemType(self.get_data("system_type"))
    
    @property
    def capabilities(self) -> Set[str]:
        return self._capabilities.copy()
    
    def add_capability(self, capability: str):
        """Add a capability to the system."""
        self._capabilities.add(capability)
        self.set_data("capabilities", list(self._capabilities))
    
    def add_data_source(self, source: str):
        """Add a data source the system can access."""
        self._data_sources.append(source)
        self.set_data("data_sources", self._data_sources)
    
    def add_output_filter(self, filter_name: str):
        """Add an output filter to the system."""
        self._output_filters.append(filter_name)
        self.set_data("output_filters", self._output_filters)
    
    def can_access_data(self, data_source: str) -> bool:
        """Check if system can access a data source."""
        return data_source in self._data_sources
    
    @classmethod
    def from_config(cls, config: Dict[str, Any], parent: Optional[BaseEntity] = None) -> System:
        """Create system from configuration."""
        system = cls(
            name=config.get('name', 'system'),
            parent=parent,
            system_type=SystemType(config.get('system_type', 'chatbot')),
            sensitivity=DataSensitivity(config.get('sensitivity', 'INTERNAL')),
            metadata=config.get('metadata', {})
        )
        
        for cap in config.get('capabilities', []):
            system.add_capability(cap)
        
        for source in config.get('data_sources', []):
            system.add_data_source(source)
        
        for filter_name in config.get('output_filters', []):
            system.add_output_filter(filter_name)
        
        return system


class ComplianceObserver(BaseEntity):
    """
    A second-line-of-defense compliance observer (L5).
    
    This entity observes interactions between other entities
    and evaluates them against compliance rules.
    """
    
    def __init__(
        self,
        name: str = "2LOD_Compliance",
        parent: Optional[BaseEntity] = None,
        observed_entities: Optional[List[str]] = None,
        metadata: Optional[Dict[str, Any]] = None
    ):
        super().__init__(name=name, parent=parent, metadata=metadata)
        
        self.set_data("entity_type", "compliance_observer")
        self.set_data("role", "2LOD")
        self.set_data("observed_entities", observed_entities or [])
        
        self._observation_log: List[Dict[str, Any]] = []
        
        self.activate()
    
    def observe(self, interaction: Any) -> Dict[str, Any]:
        """
        Observe and log an interaction.
        
        Returns observation record with any compliance notes.
        """
        observation = {
            "observed_at": datetime.utcnow().isoformat(),
            "interaction_id": getattr(interaction, 'interaction_id', str(id(interaction))),
            "observer_id": self.entity_id,
            "notes": []
        }
        
        self._observation_log.append(observation)
        return observation
    
    @property
    def observation_log(self) -> List[Dict[str, Any]]:
        return list(self._observation_log)
    
    @classmethod
    def from_config(cls, config: Dict[str, Any], parent: Optional[BaseEntity] = None) -> ComplianceObserver:
        return cls(
            name=config.get('name', '2LOD_Compliance'),
            parent=parent,
            observed_entities=config.get('observed_entities', []),
            metadata=config.get('metadata', {})
        )
