"""
AEGIS-SIM: Enterprise AI Compliance Simulation Framework

A digital twin sandbox for testing AI governance architectures
against realistic enterprise organizational dynamics.
"""

__version__ = "0.1.0"
__author__ = "Thomas @ Aetheris Consulting"

from .core.entity import BaseEntity, Universe, WorkflowState
from .core.locus import Locus, Interaction, InteractionType, InteractionBuilder
from .core.organization import (
    Enterprise,
    Department,
    Team,
    Employee,
    System,
    DataSensitivity,
    SystemType,
    ComplianceObserver
)
from .compliance.rules import (
    ComplianceEngine,
    ComplianceRule,
    RuleCondition,
    RuleAction,
    RuleSeverity,
    ComplianceEvaluation,
    ComplianceOutcome
)
from .simulation.archetypes import (
    Archetype,
    ArchetypeType,
    SyntheticInteractionGenerator
)

__all__ = [
    # Core
    "BaseEntity",
    "Universe",
    "WorkflowState",
    
    # Locus
    "Locus",
    "Interaction",
    "InteractionType",
    "InteractionBuilder",
    
    # Organization
    "Enterprise",
    "Department",
    "Team",
    "Employee",
    "System",
    "DataSensitivity",
    "SystemType",
    "ComplianceObserver",
    
    # Compliance
    "ComplianceEngine",
    "ComplianceRule",
    "RuleCondition",
    "RuleAction",
    "RuleSeverity",
    "ComplianceEvaluation",
    "ComplianceOutcome",
    
    # Simulation
    "Archetype",
    "ArchetypeType",
    "SyntheticInteractionGenerator",
]
