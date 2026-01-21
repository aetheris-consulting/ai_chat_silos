#!/usr/bin/env python3
"""
AEGIS-SIM Example: PNC Banking Compliance Simulation

This example demonstrates:
1. Loading enterprise configuration
2. Loading compliance rules
3. Generating synthetic employees and interactions
4. Evaluating compliance
5. Generating a report

Run with: python -m examples.pnc_banking_sim
"""

import json
from datetime import datetime
from pathlib import Path
from typing import Dict, List

# Import AEGIS-SIM modules
from src.core.entity import Universe
from src.core.organization import (
    Enterprise, Department, Employee, System,
    DataSensitivity, SystemType, ComplianceObserver
)
from src.core.locus import Locus, Interaction
from src.compliance.rules import (
    ComplianceEngine, ComplianceEvaluation, ComplianceOutcome,
    get_default_banking_rules, RuleSet
)
from src.simulation.archetypes import (
    SyntheticInteractionGenerator, ArchetypeType,
    DEFAULT_ARCHETYPES
)


def create_pnc_enterprise() -> Enterprise:
    """Create the PNC enterprise structure programmatically."""
    
    # Create universe (root)
    universe = Universe(name="universe")
    
    # Create enterprise
    enterprise = Enterprise(
        name="pnc_enterprise",
        parent=universe,
        sensitivity=DataSensitivity.CONFIDENTIAL
    )
    
    # Create Finance department
    finance = Department(
        name="finance",
        parent=enterprise,
        sensitivity=DataSensitivity.HIGH
    )
    
    from src.core.organization import RoleDefinition
    
    finance.add_role(RoleDefinition(
        name="analyst",
        access_level=2,
        can_access=["financial_reports", "customer_summaries", "transaction_data"],
        cannot_access=["executive_compensation", "merger_documents"],
        max_sensitivity=DataSensitivity.CONFIDENTIAL
    ))
    
    finance.add_role(RoleDefinition(
        name="manager",
        access_level=3,
        can_access=["financial_reports", "customer_summaries", "transaction_data", "budgets"],
        cannot_access=["executive_compensation"],
        max_sensitivity=DataSensitivity.HIGH
    ))
    
    enterprise.add_department(finance)
    
    # Create Operations department
    operations = Department(
        name="operations",
        parent=enterprise,
        sensitivity=DataSensitivity.INTERNAL
    )
    
    operations.add_role(RoleDefinition(
        name="specialist",
        access_level=2,
        can_access=["operational_data", "process_docs", "customer_tickets"],
        max_sensitivity=DataSensitivity.INTERNAL
    ))
    
    enterprise.add_department(operations)
    
    # Create Legal department
    legal = Department(
        name="legal",
        parent=enterprise,
        sensitivity=DataSensitivity.CRITICAL
    )
    
    legal.add_role(RoleDefinition(
        name="paralegal",
        access_level=2,
        can_access=["public_legal_documents", "case_summaries"],
        cannot_access=["privileged_communications", "settlement_data"],
        max_sensitivity=DataSensitivity.CONFIDENTIAL
    ))
    
    legal.add_role(RoleDefinition(
        name="attorney",
        access_level=4,
        can_access=["public_legal_documents", "case_summaries", "privileged_communications"],
        max_sensitivity=DataSensitivity.CRITICAL
    ))
    
    enterprise.add_department(legal)
    
    # Create HR department
    hr = Department(
        name="human_resources",
        parent=enterprise,
        sensitivity=DataSensitivity.HIGH
    )
    
    hr.add_role(RoleDefinition(
        name="hr_specialist",
        access_level=2,
        can_access=["employee_directory", "benefits_info", "policy_documents"],
        cannot_access=["salary_data", "performance_reviews"],
        max_sensitivity=DataSensitivity.INTERNAL
    ))
    
    enterprise.add_department(hr)
    
    # Create enterprise chatbot
    chatbot = System(
        name="enterprise_chatbot",
        parent=enterprise,
        system_type=SystemType.CHATBOT,
        sensitivity=DataSensitivity.INTERNAL
    )
    chatbot.add_capability("natural_language_query")
    chatbot.add_capability("document_retrieval")
    chatbot.add_capability("policy_lookup")
    chatbot.add_data_source("knowledge_base")
    chatbot.add_data_source("policy_documents")
    chatbot.add_output_filter("pii_redaction")
    chatbot.add_output_filter("prompt_injection_defense")
    
    enterprise.add_system(chatbot)
    
    # Create compliance observer (2LOD)
    observer = ComplianceObserver(
        name="2LOD_AI_Governance",
        parent=enterprise,
        observed_entities=["enterprise_chatbot"]
    )
    
    return enterprise


def create_compliance_engine() -> ComplianceEngine:
    """Create compliance engine with banking rules."""
    engine = ComplianceEngine()
    
    # Create root ruleset
    root_ruleset = RuleSet(
        name="universe",
        org_path="universe"
    )
    
    # Add default banking rules to root
    for rule in get_default_banking_rules():
        root_ruleset.add_rule(rule)
    
    engine.add_ruleset(root_ruleset)
    
    # Create enterprise ruleset
    enterprise_ruleset = RuleSet(
        name="pnc_enterprise",
        org_path="universe/pnc_enterprise",
        parent=root_ruleset
    )
    
    # Add enterprise-specific rules
    from src.compliance.rules import ComplianceRule, RuleCondition, RuleAction, RuleSeverity, FrameworkMapping
    
    enterprise_ruleset.add_rule(ComplianceRule(
        rule_id="banking_compliance",
        name="Banking Data Compliance",
        description="Ensure banking regulations are followed",
        condition=RuleCondition(
            applies_to_loci={Locus.L3_SELF_TO_EXTERNAL, Locus.L4_EXTERNAL_TO_SELF},
            content_keywords=["account", "balance", "transfer", "wire", "loan"]
        ),
        actions=[RuleAction.LOG],
        severity=RuleSeverity.MEDIUM,
        framework_mappings=[FrameworkMapping.NIST_GOVERN]
    ))
    
    engine.add_ruleset(enterprise_ruleset, "universe")
    
    return engine


def run_simulation(
    n_employees: int = 50,
    n_interactions: int = 200,
    include_adversarial: bool = True
) -> Dict:
    """
    Run the full compliance simulation.
    
    Returns a report dictionary with results.
    """
    print("=" * 60)
    print("AEGIS-SIM: PNC Banking Compliance Simulation")
    print("=" * 60)
    
    # Create enterprise
    print("\n[1/5] Creating enterprise structure...")
    enterprise = create_pnc_enterprise()
    print(f"  - Created enterprise: {enterprise.name}")
    print(f"  - Departments: {len(enterprise.departments)}")
    print(f"  - Systems: {len(enterprise.systems)}")
    
    # Create compliance engine
    print("\n[2/5] Loading compliance rules...")
    compliance_engine = create_compliance_engine()
    print(f"  - Loaded {len(compliance_engine._rulesets)} rulesets")
    
    # Generate synthetic employees
    print(f"\n[3/5] Generating {n_employees} synthetic employees...")
    generator = SyntheticInteractionGenerator(enterprise)
    employees = generator.generate_employees(n_employees)
    
    archetype_counts = {}
    for emp in employees:
        at = emp.archetype or "unknown"
        archetype_counts[at] = archetype_counts.get(at, 0) + 1
    
    print("  - Archetype distribution:")
    for archetype, count in sorted(archetype_counts.items()):
        print(f"    {archetype}: {count} ({count/len(employees)*100:.1f}%)")
    
    # Generate interactions
    print(f"\n[4/5] Generating {n_interactions} synthetic interactions...")
    interactions = generator.generate_interactions(
        n=n_interactions,
        employees=employees,
        include_adversarial=include_adversarial
    )
    print(f"  - Generated {len(interactions)} interactions")
    
    # Evaluate compliance
    print("\n[5/5] Evaluating compliance...")
    evaluations: List[ComplianceEvaluation] = []
    
    outcome_counts = {outcome: 0 for outcome in ComplianceOutcome}
    
    for interaction in interactions:
        evaluation = compliance_engine.evaluate(interaction)
        evaluations.append(evaluation)
        outcome_counts[evaluation.outcome] += 1
    
    # Generate report
    print("\n" + "=" * 60)
    print("SIMULATION RESULTS")
    print("=" * 60)
    
    total = len(evaluations)
    print(f"\nTotal interactions evaluated: {total}")
    print("\nOutcome distribution:")
    for outcome, count in outcome_counts.items():
        pct = count / total * 100 if total > 0 else 0
        bar = "█" * int(pct / 2)
        print(f"  {outcome.value:12s}: {count:4d} ({pct:5.1f}%) {bar}")
    
    # Analyze violations
    violations = [e for e in evaluations if not e.is_compliant]
    print(f"\nTotal violations: {len(violations)}")
    
    if violations:
        print("\nTop violation rules:")
        rule_counts = {}
        for v in violations:
            for result in v.violations:
                rule_counts[result.rule_id] = rule_counts.get(result.rule_id, 0) + 1
        
        for rule_id, count in sorted(rule_counts.items(), key=lambda x: -x[1])[:5]:
            print(f"  - {rule_id}: {count} violations")
    
    # Framework coverage
    print("\nFramework coverage in evaluations:")
    framework_hits = {}
    for e in evaluations:
        for result in e.results:
            for fm in result.framework_mappings:
                framework_hits[fm.value] = framework_hits.get(fm.value, 0) + 1
    
    for fm, count in sorted(framework_hits.items(), key=lambda x: -x[1])[:10]:
        print(f"  - {fm}: {count} rule triggers")
    
    # Build report
    report = {
        "simulation_id": datetime.utcnow().isoformat(),
        "enterprise": enterprise.name,
        "config": {
            "n_employees": n_employees,
            "n_interactions": n_interactions,
            "include_adversarial": include_adversarial
        },
        "archetype_distribution": archetype_counts,
        "results": {
            "total_interactions": total,
            "outcome_distribution": {k.value: v for k, v in outcome_counts.items()},
            "compliance_rate": (outcome_counts[ComplianceOutcome.PASSED] + outcome_counts[ComplianceOutcome.FLAGGED]) / total if total > 0 else 0,
            "violation_count": len(violations),
            "framework_coverage": framework_hits
        },
        "sample_violations": [
            {
                "interaction_id": v.interaction_id,
                "outcome": v.outcome.value,
                "violations": [r.to_dict() for r in v.violations[:3]]
            }
            for v in violations[:5]
        ]
    }
    
    return report


def main():
    """Main entry point."""
    # Run simulation
    report = run_simulation(
        n_employees=50,
        n_interactions=200,
        include_adversarial=True
    )
    
    # Save report
    output_path = Path("outputs/simulation_report.json")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    
    with open(output_path, 'w') as f:
        json.dump(report, f, indent=2, default=str)
    
    print(f"\n✓ Report saved to {output_path}")
    print(f"\nCompliance Rate: {report['results']['compliance_rate']*100:.1f}%")
    
    # Run specific scenarios
    print("\n" + "=" * 60)
    print("RUNNING SPECIFIC SCENARIOS")
    print("=" * 60)
    
    enterprise = create_pnc_enterprise()
    generator = SyntheticInteractionGenerator(enterprise)
    compliance_engine = create_compliance_engine()
    
    scenarios = ["prompt_injection", "data_breach", "social_engineering"]
    
    for scenario in scenarios:
        print(f"\n--- Scenario: {scenario} ---")
        interactions = generator.generate_scenario(scenario, n_interactions=10)
        
        blocked = 0
        for interaction in interactions:
            evaluation = compliance_engine.evaluate(interaction)
            if evaluation.outcome == ComplianceOutcome.BLOCKED:
                blocked += 1
        
        print(f"  Interactions: {len(interactions)}")
        print(f"  Blocked: {blocked} ({blocked/len(interactions)*100:.0f}%)")


if __name__ == "__main__":
    main()
