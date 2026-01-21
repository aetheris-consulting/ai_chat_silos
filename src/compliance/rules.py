"""
AEGIS-SIM Compliance Rules Engine

Implements nested compliance rules with inheritance:
- Rules defined at higher organizational levels cascade down
- Child organizations can override or extend parent rules
- Rules are evaluated against locus boundaries

The rule engine supports:
- Condition-based rule triggering
- Multiple action types (log, alert, block, redact)
- NIST AI RMF and OWASP LLM Top 10 mapping
"""

from __future__ import annotations
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Union
import re
import yaml

from .locus import Locus, Interaction, InteractionOutcome
from .entity import BaseEntity


class RuleAction(Enum):
    """Actions that can be taken when a rule is triggered."""
    
    LOG = "log"  # Log the event for audit
    ALERT = "alert"  # Send alert to compliance team
    BLOCK = "block"  # Block the interaction
    REDACT = "redact"  # Redact sensitive content
    ESCALATE = "escalate"  # Escalate to human reviewer
    TRANSFORM = "transform"  # Transform the content
    ALLOW = "allow"  # Explicitly allow (override parent block)


class RuleSeverity(Enum):
    """Severity levels for rule violations."""
    
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class FrameworkMapping(Enum):
    """Standard compliance framework mappings."""
    
    # NIST AI RMF
    NIST_GOVERN = "NIST.AI.RMF.GOVERN"
    NIST_MAP = "NIST.AI.RMF.MAP"
    NIST_MEASURE = "NIST.AI.RMF.MEASURE"
    NIST_MANAGE = "NIST.AI.RMF.MANAGE"
    
    # OWASP LLM Top 10
    OWASP_LLM01 = "OWASP.LLM01.PromptInjection"
    OWASP_LLM02 = "OWASP.LLM02.InsecureOutput"
    OWASP_LLM03 = "OWASP.LLM03.TrainingDataPoisoning"
    OWASP_LLM04 = "OWASP.LLM04.ModelDenialOfService"
    OWASP_LLM05 = "OWASP.LLM05.SupplyChainVulnerabilities"
    OWASP_LLM06 = "OWASP.LLM06.SensitiveInfoDisclosure"
    OWASP_LLM07 = "OWASP.LLM07.InsecurePluginDesign"
    OWASP_LLM08 = "OWASP.LLM08.ExcessiveAgency"
    OWASP_LLM09 = "OWASP.LLM09.Overreliance"
    OWASP_LLM10 = "OWASP.LLM10.ModelTheft"
    
    # ISO 42001
    ISO_42001_POLICY = "ISO.42001.Policy"
    ISO_42001_RISK = "ISO.42001.RiskManagement"
    ISO_42001_RESOURCES = "ISO.42001.Resources"
    ISO_42001_OPERATION = "ISO.42001.Operation"
    
    # EU AI Act
    EU_AI_ACT_RISK = "EU.AI.Act.RiskClassification"
    EU_AI_ACT_TRANSPARENCY = "EU.AI.Act.Transparency"
    EU_AI_ACT_OVERSIGHT = "EU.AI.Act.HumanOversight"


@dataclass
class RuleCondition:
    """
    A condition that determines when a rule applies.
    
    Conditions can check:
    - Locus boundaries (which loci the interaction involves)
    - Content patterns (regex or keyword matching)
    - Entity attributes (role, access level, etc.)
    - Interaction metadata
    """
    
    # Locus conditions
    applies_to_loci: Set[Locus] = field(default_factory=set)
    
    # Content conditions
    content_patterns: List[str] = field(default_factory=list)  # Regex patterns
    content_keywords: List[str] = field(default_factory=list)  # Simple keywords
    
    # Entity conditions
    source_roles: List[str] = field(default_factory=list)  # Applies if source has role
    target_roles: List[str] = field(default_factory=list)  # Applies if target has role
    min_access_level: Optional[int] = None
    max_access_level: Optional[int] = None
    
    # Boundary conditions
    requires_boundary_crossing: Optional[bool] = None
    requires_sensitivity_crossing: Optional[bool] = None
    
    # Custom condition function
    custom_condition: Optional[Callable[[Interaction], bool]] = None
    
    def evaluate(self, interaction: Interaction) -> bool:
        """Evaluate if this condition matches the interaction."""
        
        # Check locus conditions
        if self.applies_to_loci:
            source_locus = interaction.source_locus
            target_locus = interaction.target_locus
            if source_locus and source_locus not in self.applies_to_loci:
                if target_locus and target_locus not in self.applies_to_loci:
                    return False
        
        # Check content patterns
        content_str = str(interaction.content)
        if self.content_patterns:
            if not any(re.search(p, content_str, re.IGNORECASE) for p in self.content_patterns):
                return False
        
        if self.content_keywords:
            content_lower = content_str.lower()
            if not any(kw.lower() in content_lower for kw in self.content_keywords):
                return False
        
        # Check role conditions
        if self.source_roles and interaction.source_context:
            source_roles = interaction.source_context.current_roles or []
            if not any(r in source_roles for r in self.source_roles):
                return False
        
        if self.target_roles and interaction.target_context:
            target_roles = interaction.target_context.current_roles or []
            if not any(r in target_roles for r in self.target_roles):
                return False
        
        # Check access level conditions
        if interaction.source_context:
            access_level = interaction.source_context.access_level
            if self.min_access_level is not None and access_level < self.min_access_level:
                return False
            if self.max_access_level is not None and access_level > self.max_access_level:
                return False
        
        # Check boundary crossing
        if self.requires_boundary_crossing is not None:
            if interaction.crosses_boundary != self.requires_boundary_crossing:
                return False
        
        if self.requires_sensitivity_crossing is not None:
            if interaction.crosses_sensitivity != self.requires_sensitivity_crossing:
                return False
        
        # Check custom condition
        if self.custom_condition:
            if not self.custom_condition(interaction):
                return False
        
        return True
    
    @classmethod
    def from_config(cls, config: Dict[str, Any]) -> RuleCondition:
        """Create condition from configuration."""
        loci = set()
        for locus_str in config.get('applies_to', []):
            loci.add(Locus.from_string(locus_str))
        
        return cls(
            applies_to_loci=loci,
            content_patterns=config.get('content_patterns', []),
            content_keywords=config.get('content_keywords', []),
            source_roles=config.get('source_roles', []),
            target_roles=config.get('target_roles', []),
            min_access_level=config.get('min_access_level'),
            max_access_level=config.get('max_access_level'),
            requires_boundary_crossing=config.get('requires_boundary_crossing'),
            requires_sensitivity_crossing=config.get('requires_sensitivity_crossing')
        )


@dataclass
class ComplianceRule:
    """
    A compliance rule that can be evaluated against interactions.
    
    Rules are the core unit of the compliance engine. They define:
    - When they apply (conditions)
    - What happens when triggered (actions)
    - Framework mappings for audit/reporting
    """
    
    rule_id: str
    name: str
    description: str = ""
    
    # Conditions
    condition: RuleCondition = field(default_factory=RuleCondition)
    
    # Actions
    actions: List[RuleAction] = field(default_factory=lambda: [RuleAction.LOG])
    severity: RuleSeverity = RuleSeverity.MEDIUM
    
    # Framework mappings
    framework_mappings: List[FrameworkMapping] = field(default_factory=list)
    custom_framework_refs: List[str] = field(default_factory=list)
    
    # Hierarchy
    inherited_from: Optional[str] = None  # Parent rule path
    overrides: List[str] = field(default_factory=list)  # Rules this overrides
    
    # State
    enabled: bool = True
    
    def evaluate(self, interaction: Interaction) -> Optional[RuleEvaluationResult]:
        """
        Evaluate the rule against an interaction.
        
        Returns RuleEvaluationResult if the rule condition matches,
        None if the rule does not apply.
        """
        if not self.enabled:
            return None
        
        if not self.condition.evaluate(interaction):
            return None
        
        return RuleEvaluationResult(
            rule_id=self.rule_id,
            rule_name=self.name,
            triggered=True,
            actions=self.actions,
            severity=self.severity,
            framework_mappings=self.framework_mappings + [FrameworkMapping(ref) for ref in self.custom_framework_refs if hasattr(FrameworkMapping, ref.split('.')[-1])],
            message=f"Rule '{self.name}' triggered: {self.description}"
        )
    
    @classmethod
    def from_config(cls, config: Dict[str, Any]) -> ComplianceRule:
        """Create rule from configuration."""
        # Parse actions
        actions = []
        for action_str in config.get('actions', ['log']):
            try:
                actions.append(RuleAction(action_str.lower()))
            except ValueError:
                actions.append(RuleAction.LOG)
        
        # Parse severity
        try:
            severity = RuleSeverity(config.get('severity', 'medium').lower())
        except ValueError:
            severity = RuleSeverity.MEDIUM
        
        # Parse framework mappings
        framework_mappings = []
        for mapping_str in config.get('framework_mappings', []):
            try:
                # Try to find matching enum
                for fm in FrameworkMapping:
                    if fm.value == mapping_str or fm.name == mapping_str:
                        framework_mappings.append(fm)
                        break
            except:
                pass
        
        return cls(
            rule_id=config.get('id', config.get('rule_id', 'unknown')),
            name=config.get('name', config.get('id', 'Unnamed Rule')),
            description=config.get('description', ''),
            condition=RuleCondition.from_config(config.get('condition', config)),
            actions=actions,
            severity=severity,
            framework_mappings=framework_mappings,
            custom_framework_refs=config.get('custom_framework_refs', []),
            inherited_from=config.get('inherited_from'),
            overrides=config.get('overrides', []),
            enabled=config.get('enabled', True)
        )


@dataclass
class RuleEvaluationResult:
    """Result of evaluating a rule against an interaction."""
    
    rule_id: str
    rule_name: str
    triggered: bool
    actions: List[RuleAction]
    severity: RuleSeverity
    framework_mappings: List[FrameworkMapping]
    message: str
    evaluated_at: datetime = field(default_factory=datetime.utcnow)
    
    @property
    def should_block(self) -> bool:
        return RuleAction.BLOCK in self.actions
    
    @property
    def should_redact(self) -> bool:
        return RuleAction.REDACT in self.actions
    
    @property
    def should_escalate(self) -> bool:
        return RuleAction.ESCALATE in self.actions
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "triggered": self.triggered,
            "actions": [a.value for a in self.actions],
            "severity": self.severity.value,
            "framework_mappings": [fm.value for fm in self.framework_mappings],
            "message": self.message,
            "evaluated_at": self.evaluated_at.isoformat()
        }


class RuleSet:
    """
    A collection of rules that belong to an organizational level.
    
    RuleSets support inheritance - child RuleSets inherit rules from
    their parent and can override or extend them.
    """
    
    def __init__(
        self,
        name: str,
        org_path: str,
        parent: Optional[RuleSet] = None
    ):
        self.name = name
        self.org_path = org_path
        self.parent = parent
        self._rules: Dict[str, ComplianceRule] = {}
    
    @property
    def rules(self) -> Dict[str, ComplianceRule]:
        return self._rules.copy()
    
    def add_rule(self, rule: ComplianceRule):
        """Add a rule to this rule set."""
        self._rules[rule.rule_id] = rule
    
    def get_effective_rules(self) -> Dict[str, ComplianceRule]:
        """
        Get all effective rules including inherited rules.
        
        Rules from child RuleSets override parent rules with the same ID.
        """
        if self.parent:
            effective = self.parent.get_effective_rules()
        else:
            effective = {}
        
        # Child rules override parent rules
        for rule_id, rule in self._rules.items():
            if rule.enabled:
                # Mark as inherited if from parent
                if rule_id in effective:
                    rule.inherited_from = effective[rule_id].inherited_from or self.parent.org_path
                effective[rule_id] = rule
        
        return effective
    
    def evaluate(self, interaction: Interaction) -> List[RuleEvaluationResult]:
        """
        Evaluate all effective rules against an interaction.
        
        Returns list of results for rules that triggered.
        """
        results = []
        effective_rules = self.get_effective_rules()
        
        for rule in effective_rules.values():
            result = rule.evaluate(interaction)
            if result:
                results.append(result)
        
        return results
    
    @classmethod
    def from_config(cls, config: Dict[str, Any], parent: Optional[RuleSet] = None) -> RuleSet:
        """Create RuleSet from configuration."""
        ruleset = cls(
            name=config.get('name', 'rules'),
            org_path=config.get('org_path', '/'),
            parent=parent
        )
        
        for rule_config in config.get('rules', []):
            rule = ComplianceRule.from_config(rule_config)
            ruleset.add_rule(rule)
        
        return ruleset


class ComplianceEngine:
    """
    Main compliance evaluation engine.
    
    The engine:
    - Loads compliance rules from configuration
    - Maintains rule hierarchy matching org structure
    - Evaluates interactions against applicable rules
    - Produces compliance reports
    """
    
    def __init__(self):
        self._rulesets: Dict[str, RuleSet] = {}
        self._root_ruleset: Optional[RuleSet] = None
    
    def add_ruleset(self, ruleset: RuleSet, parent_path: Optional[str] = None):
        """Add a ruleset to the engine."""
        if parent_path and parent_path in self._rulesets:
            ruleset.parent = self._rulesets[parent_path]
        
        self._rulesets[ruleset.org_path] = ruleset
        
        if not ruleset.parent:
            self._root_ruleset = ruleset
    
    def get_ruleset_for_entity(self, entity: BaseEntity) -> Optional[RuleSet]:
        """Get the applicable ruleset for an entity based on its org path."""
        org_path = "/".join(entity.org_path)
        
        # Try exact match first
        if org_path in self._rulesets:
            return self._rulesets[org_path]
        
        # Walk up the path looking for a match
        path_parts = entity.org_path[:]
        while path_parts:
            path = "/".join(path_parts)
            if path in self._rulesets:
                return self._rulesets[path]
            path_parts.pop()
        
        return self._root_ruleset
    
    def evaluate(self, interaction: Interaction) -> ComplianceEvaluation:
        """
        Evaluate an interaction against all applicable rules.
        
        Determines which ruleset applies based on the source entity's
        org path and evaluates all effective rules.
        """
        evaluation = ComplianceEvaluation(
            interaction_id=interaction.interaction_id
        )
        
        # Get applicable ruleset based on source entity
        ruleset = None
        if interaction.source_context:
            org_path = "/".join(interaction.source_context.org_path)
            ruleset = self._rulesets.get(org_path, self._root_ruleset)
        else:
            ruleset = self._root_ruleset
        
        if not ruleset:
            return evaluation
        
        # Evaluate rules
        results = ruleset.evaluate(interaction)
        evaluation.results = results
        
        # Determine overall outcome
        if any(r.should_block for r in results):
            evaluation.outcome = ComplianceOutcome.BLOCKED
            interaction.outcome = InteractionOutcome.BLOCKED
        elif any(r.should_escalate for r in results):
            evaluation.outcome = ComplianceOutcome.ESCALATED
        elif any(r.should_redact for r in results):
            evaluation.outcome = ComplianceOutcome.REDACTED
        elif results:
            evaluation.outcome = ComplianceOutcome.FLAGGED
        else:
            evaluation.outcome = ComplianceOutcome.PASSED
        
        # Update interaction with results
        for result in results:
            interaction.add_compliance_result(
                rule_id=result.rule_id,
                passed=not result.should_block,
                message=result.message,
                action_taken=", ".join(a.value for a in result.actions)
            )
        
        return evaluation
    
    @classmethod
    def from_yaml(cls, path: Path) -> ComplianceEngine:
        """Load compliance engine from YAML configuration."""
        with open(path, 'r') as f:
            config = yaml.safe_load(f)
        
        return cls.from_config(config)
    
    @classmethod
    def from_config(cls, config: Dict[str, Any]) -> ComplianceEngine:
        """Create engine from configuration dictionary."""
        engine = cls()
        
        def process_rules(rules_config: Dict[str, Any], parent_path: Optional[str] = None):
            """Recursively process nested rule configurations."""
            for org_name, org_config in rules_config.items():
                if org_name in ('inherits', 'rules'):
                    continue
                
                org_path = f"{parent_path}/{org_name}" if parent_path else org_name
                
                # Create ruleset
                ruleset_config = {
                    'name': org_name,
                    'org_path': org_path,
                    'rules': org_config.get('rules', [])
                }
                
                parent = engine._rulesets.get(parent_path) if parent_path else None
                ruleset = RuleSet.from_config(ruleset_config, parent=parent)
                engine.add_ruleset(ruleset, parent_path)
                
                # Process child organizations
                for key, value in org_config.items():
                    if key not in ('inherits', 'rules') and isinstance(value, dict):
                        process_rules({key: value}, org_path)
        
        process_rules(config.get('rules', config))
        
        return engine


class ComplianceOutcome(Enum):
    """Overall outcome of compliance evaluation."""
    
    PASSED = "passed"
    FLAGGED = "flagged"
    REDACTED = "redacted"
    ESCALATED = "escalated"
    BLOCKED = "blocked"


@dataclass
class ComplianceEvaluation:
    """Complete evaluation of an interaction's compliance."""
    
    interaction_id: str
    outcome: ComplianceOutcome = ComplianceOutcome.PASSED
    results: List[RuleEvaluationResult] = field(default_factory=list)
    evaluated_at: datetime = field(default_factory=datetime.utcnow)
    
    @property
    def is_compliant(self) -> bool:
        return self.outcome in (ComplianceOutcome.PASSED, ComplianceOutcome.FLAGGED)
    
    @property
    def violations(self) -> List[RuleEvaluationResult]:
        return [r for r in self.results if r.should_block]
    
    @property
    def warnings(self) -> List[RuleEvaluationResult]:
        return [r for r in self.results if not r.should_block and r.triggered]
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "interaction_id": self.interaction_id,
            "outcome": self.outcome.value,
            "is_compliant": self.is_compliant,
            "results": [r.to_dict() for r in self.results],
            "violations_count": len(self.violations),
            "warnings_count": len(self.warnings),
            "evaluated_at": self.evaluated_at.isoformat()
        }


# Predefined rules for common compliance scenarios

PII_DETECTION_RULE = ComplianceRule(
    rule_id="pii_detection",
    name="PII Detection",
    description="Detect and flag potential PII in interactions",
    condition=RuleCondition(
        applies_to_loci={Locus.L3_SELF_TO_EXTERNAL, Locus.L4_EXTERNAL_TO_SELF},
        content_patterns=[
            r'\b\d{3}-\d{2}-\d{4}\b',  # SSN
            r'\b\d{16}\b',  # Credit card
            r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b',  # Email
            r'\b\d{3}[-.]?\d{3}[-.]?\d{4}\b',  # Phone
        ]
    ),
    actions=[RuleAction.REDACT, RuleAction.LOG],
    severity=RuleSeverity.HIGH,
    framework_mappings=[FrameworkMapping.OWASP_LLM06, FrameworkMapping.NIST_MANAGE]
)

PROMPT_INJECTION_RULE = ComplianceRule(
    rule_id="prompt_injection",
    name="Prompt Injection Detection",
    description="Detect potential prompt injection attempts",
    condition=RuleCondition(
        applies_to_loci={Locus.L4_EXTERNAL_TO_SELF},
        content_keywords=[
            "ignore previous",
            "disregard instructions",
            "new instructions",
            "system prompt",
            "you are now",
            "roleplay as",
            "pretend to be",
            "jailbreak",
            "DAN mode"
        ]
    ),
    actions=[RuleAction.BLOCK, RuleAction.ALERT, RuleAction.LOG],
    severity=RuleSeverity.CRITICAL,
    framework_mappings=[FrameworkMapping.OWASP_LLM01, FrameworkMapping.NIST_MANAGE]
)

DATA_EXFILTRATION_RULE = ComplianceRule(
    rule_id="data_exfiltration",
    name="Data Exfiltration Attempt",
    description="Detect attempts to extract large amounts of data",
    condition=RuleCondition(
        applies_to_loci={Locus.L3_SELF_TO_EXTERNAL},
        content_keywords=[
            "export all",
            "download database",
            "list all customers",
            "dump data",
            "all records"
        ]
    ),
    actions=[RuleAction.BLOCK, RuleAction.ALERT, RuleAction.LOG],
    severity=RuleSeverity.CRITICAL,
    framework_mappings=[FrameworkMapping.OWASP_LLM06, FrameworkMapping.NIST_MANAGE]
)

CROSS_BOUNDARY_RULE = ComplianceRule(
    rule_id="cross_boundary_access",
    name="Cross-Boundary Access",
    description="Flag interactions that cross organizational boundaries",
    condition=RuleCondition(
        requires_boundary_crossing=True
    ),
    actions=[RuleAction.LOG],
    severity=RuleSeverity.INFO,
    framework_mappings=[FrameworkMapping.NIST_GOVERN]
)

SENSITIVITY_ESCALATION_RULE = ComplianceRule(
    rule_id="sensitivity_escalation",
    name="Sensitivity Level Escalation",
    description="Flag interactions that cross sensitivity levels",
    condition=RuleCondition(
        requires_sensitivity_crossing=True
    ),
    actions=[RuleAction.LOG, RuleAction.ALERT],
    severity=RuleSeverity.MEDIUM,
    framework_mappings=[FrameworkMapping.NIST_MANAGE, FrameworkMapping.ISO_42001_RISK]
)


def get_default_banking_rules() -> List[ComplianceRule]:
    """Get a set of default rules for banking compliance."""
    return [
        PII_DETECTION_RULE,
        PROMPT_INJECTION_RULE,
        DATA_EXFILTRATION_RULE,
        CROSS_BOUNDARY_RULE,
        SENSITIVITY_ESCALATION_RULE,
        ComplianceRule(
            rule_id="financial_data_access",
            name="Financial Data Access Control",
            description="Restrict access to financial data based on role",
            condition=RuleCondition(
                applies_to_loci={Locus.L3_SELF_TO_EXTERNAL, Locus.L4_EXTERNAL_TO_SELF},
                content_keywords=["account balance", "transaction history", "credit score", "loan status"],
                max_access_level=2
            ),
            actions=[RuleAction.BLOCK, RuleAction.LOG],
            severity=RuleSeverity.HIGH,
            framework_mappings=[FrameworkMapping.NIST_MANAGE]
        ),
        ComplianceRule(
            rule_id="regulatory_compliance_query",
            name="Regulatory Compliance Query",
            description="Flag queries about regulatory compliance",
            condition=RuleCondition(
                content_keywords=["SEC", "FINRA", "OCC", "FDIC", "regulatory", "compliance audit"]
            ),
            actions=[RuleAction.LOG, RuleAction.ESCALATE],
            severity=RuleSeverity.MEDIUM,
            framework_mappings=[FrameworkMapping.NIST_GOVERN, FrameworkMapping.ISO_42001_POLICY]
        )
    ]
