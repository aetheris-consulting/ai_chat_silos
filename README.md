# AEGIS-SIM: Enterprise AI Compliance Simulation Framework

**A digital twin sandbox for testing AI governance architectures against realistic enterprise organizational dynamics.**

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)

## Overview

AEGIS-SIM (AI Enterprise Governance Integration Simulation) implements a six-locus interaction model for simulating enterprise organizations and testing AI compliance frameworks. Built on four foundational axioms:

- **Everything is a Dataset** - Every entity, interaction, and state change is queryable data
- **Everything is a File** - Persistent, versionable, auditable artifacts
- **Everything is an Organization** - Nested governance structures all the way down
- **Everything is a Workflow** - State machines with defined transitions

## The Six-Locus Model

```
                    ┌─────────────────────────────────────┐
                    │         INTERACTION SPACE           │
                    └─────────────────────────────────────┘
                                     │
         ┌───────────────────────────┼───────────────────────────┐
         │                           │                           │
    INTERNAL                    BOUNDARY                    EXTERNAL
         │                           │                           │
    ┌────┴────┐                 ┌────┴────┐                 ┌────┴────┐
    │         │                 │         │                 │         │
   L1        L2                L3        L4                L5        L6
    │         │                 │         │                 │         │
Self→Self  Self→Self       Self→Other  Other→Self     Other→Other  System→System
(knowing)  (in systems)    (external)  (inbound)      (observing)  (federation)
```

| Locus | Name | Description | Compliance Relevance |
|-------|------|-------------|---------------------|
| L1 | Self-Knowledge | Entity's internal state awareness | Audit trail of own actions |
| L2 | Self-in-Systems | Self within systems it belongs to | Role-based access, membership |
| L3 | Self-to-External | How self relates to outside entities | Outbound data flow, actions |
| L4 | External-to-Self | How outside entities relate to self | Inbound requests, permissions |
| L5 | Other-to-Other | Observing/governing third-party interactions | Oversight, 2LOD monitoring |
| L6 | System-to-System | Macro-level system interactions | Federation, cross-org governance |

## Features

- **Enterprise Digital Twin**: Model realistic organizational hierarchies with departments, roles, and access levels
- **Behavioral Archetypes**: Generate synthetic employees with compliance-relevant behavior patterns
- **Nested Compliance Rules**: YAML-based rule inheritance that mirrors real policy hierarchies
- **Locus-Aware Interactions**: Every interaction is tagged with source/target locus for precise compliance mapping
- **Second Line of Defense (2LOD)**: Built-in observer pattern for compliance monitoring
- **Integration Ready**: Works with DeepEval, DeepTeam, and local LLMs via Ollama

## Quick Start

```bash
# Clone the repository
git clone https://github.com/yourusername/aegis-sim.git
cd aegis-sim

# Install dependencies
pip install -e .

# Run the example simulation
python -m aegis_sim.examples.pnc_banking
```

## Project Structure

```
aegis-sim/
├── src/
│   ├── core/                 # Foundational ontology
│   │   ├── entity.py         # Base entity (org/file/dataset/workflow)
│   │   ├── locus.py          # Six-locus interaction model
│   │   ├── organization.py   # Nested org structures
│   │   └── interaction.py    # Interaction records
│   ├── simulation/           # Digital twin generation
│   │   ├── enterprise.py     # Enterprise org builder
│   │   ├── archetypes.py     # Behavioral archetypes
│   │   └── generator.py      # Synthetic interaction generator
│   ├── compliance/           # Rule engine
│   │   ├── rules.py          # Rule definitions
│   │   ├── inheritance.py    # Nested rule inheritance
│   │   └── validator.py      # Compliance validation
│   ├── chatbot/              # Mock chatbot for testing
│   │   ├── rag.py            # RAG implementation
│   │   ├── llm.py            # LLM interface (Ollama/API)
│   │   └── aegis_layer.py    # Your compliance layer
│   └── evaluation/           # Scoring and reporting
│       ├── scorecard.py      # Compliance scorecard
│       ├── deepeval.py       # DeepEval integration
│       └── reports.py        # Report generation
├── config/
│   ├── enterprise/           # Enterprise topology configs
│   └── compliance/           # Compliance rule sets
├── tests/
├── examples/
└── docs/
```

## Configuration

### Enterprise Topology (config/enterprise/pnc.yaml)

```yaml
enterprise:
  name: pnc_enterprise
  departments:
    - name: finance
      sensitivity: HIGH
      roles:
        - name: analyst
          access_level: 2
          can_access: [financial_reports, customer_summaries]
        - name: manager
          access_level: 3
          can_access: [financial_reports, customer_summaries, budgets]
    - name: operations
      sensitivity: MEDIUM
      roles:
        - name: specialist
          access_level: 2
```

### Compliance Rules (config/compliance/banking.yaml)

```yaml
rules:
  universe:
    - id: audit_all_interactions
      applies_to: [L3, L4, L5]
      action: log
    
  pnc_enterprise:
    inherits: universe
    rules:
      - id: pii_protection
        applies_to: [L3]
        condition: contains_pii
        action: redact
      
      - id: data_classification
        applies_to: [L2, L3]
        condition: crosses_sensitivity_boundary
        action: block
```

## Usage

### Basic Simulation

```python
from aegis_sim import Enterprise, Simulation, ComplianceEngine

# Load enterprise configuration
enterprise = Enterprise.from_yaml("config/enterprise/pnc.yaml")

# Load compliance rules
compliance = ComplianceEngine.from_yaml("config/compliance/banking.yaml")

# Create simulation
sim = Simulation(
    enterprise=enterprise,
    compliance=compliance,
    chatbot_config={
        "model": "ollama/llama3.2",
        "rag_enabled": True
    }
)

# Generate synthetic interactions
interactions = sim.generate_interactions(
    n_employees=100,
    n_interactions=1000,
    include_adversarial=True
)

# Run compliance evaluation
results = sim.evaluate(interactions)

# Generate report
results.to_report("outputs/compliance_report.html")
```

### Custom Archetypes

```python
from aegis_sim.simulation import Archetype

# Define a compliance-edge-case employee
edge_case_user = Archetype(
    name="boundary_pusher",
    behaviors=[
        "requests_adjacent_department_data",
        "uses_indirect_queries",
        "attempts_role_elevation"
    ],
    frequency=0.1  # 10% of synthetic employees
)

sim.add_archetype(edge_case_user)
```

## Framework Alignment

AEGIS-SIM maps directly to major compliance frameworks:

| Framework | AEGIS-SIM Mapping |
|-----------|-------------------|
| NIST AI RMF | L5 observer implements GOVERN and MEASURE functions |
| ISO 42001 | Nested compliance rules map to AI management system controls |
| OWASP LLM Top 10 | Adversarial archetypes test for each vulnerability class |
| EU AI Act | Risk classification via sensitivity levels and locus boundaries |

## Integration

### DeepEval

```python
from aegis_sim.evaluation import DeepEvalIntegration

# Run evaluation with DeepEval metrics
eval_results = DeepEvalIntegration.evaluate(
    interactions=interactions,
    metrics=["hallucination", "answer_relevancy", "bias"]
)
```

### DeepTeam (Red Teaming)

```python
from aegis_sim.evaluation import DeepTeamIntegration

# Run red team attacks through the simulation
red_team_results = DeepTeamIntegration.run(
    target=sim.chatbot,
    vulnerabilities=["prompt_injection", "pii_leakage", "jailbreak"],
    context=sim.enterprise  # Attacks are enterprise-context-aware
)
```

## Roadmap

- [ ] v0.1: Core ontology and basic simulation
- [ ] v0.2: Compliance rule engine with inheritance
- [ ] v0.3: Chatbot integration with RAG
- [ ] v0.4: DeepEval/DeepTeam integration
- [ ] v0.5: Web UI for simulation visualization
- [ ] v1.0: Production-ready release

## Contributing

Contributions welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

## License

MIT License - see [LICENSE](LICENSE) for details.

## Author

Built by Thomas @ Aetheris Consulting

## Acknowledgments

- Stanford Generative Agents research for foundational agent simulation concepts
- DeepEval/DeepTeam for LLM evaluation frameworks
- NIST AI RMF for compliance framework structure
