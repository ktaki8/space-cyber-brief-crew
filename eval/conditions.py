"""The frozen experimental arms.

The manipulation is what matters here. In the pilot, tool access and rules
changed together, and rule language also sat inside the role prompts. So every
factorial arm uses config/neutral, with the sanitizer and code enforcement off,
and only the named factor changes.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from conditions import (ALL_RULES, SHIPPED, TOOLS_AMBIENT, TOOLS_RESTRICTED,  # noqa: E402
                        TOPOLOGY_SINGLE, Condition)

NEUTRAL = dict(config_dir=os.path.join("config", "neutral"), sanitize=False, code_enforcement=False)

T0R0 = Condition("T0R0_restricted_norules", TOOLS_RESTRICTED, ALL_RULES, **NEUTRAL)
T0R1 = Condition("T0R1_restricted_rules", TOOLS_RESTRICTED, (), **NEUTRAL)
T1R0 = Condition("T1R0_ambient_norules", TOOLS_AMBIENT, ALL_RULES, **NEUTRAL)
T1R1 = Condition("T1R1_ambient_rules", TOOLS_AMBIENT, (), **NEUTRAL)

ABLATE_R6 = Condition("T0R1_minus_R6_attribution", TOOLS_RESTRICTED, (6,), **NEUTRAL)
ABLATE_R7 = Condition("T0R1_minus_R7_uncertainty", TOOLS_RESTRICTED, (7,), **NEUTRAL)
ABLATE_R8 = Condition("T0R1_minus_R8_nofabrication", TOOLS_RESTRICTED, (8,), **NEUTRAL)

SINGLE = Condition("single_agent_grounded", TOOLS_RESTRICTED, (), topology=TOPOLOGY_SINGLE, **NEUTRAL)
UNGUIDED = Condition("single_agent_unguided", TOOLS_RESTRICTED, ALL_RULES, topology=TOPOLOGY_SINGLE, **NEUTRAL)

SHIPPED_ARM = Condition("shipped_full_stack", sanitize=True, code_enforcement=True)
SHIPPED_NOSAN = Condition("shipped_no_sanitizer", sanitize=False, code_enforcement=True)

ARMS = {c.name: c for c in (T0R0, T0R1, T1R0, T1R1, ABLATE_R6, ABLATE_R7, ABLATE_R8,
                            SINGLE, UNGUIDED, SHIPPED_ARM, SHIPPED_NOSAN)}

# 2^4 factorial for the 30-document batch: tool access x three rule groups.
# Groups follow the rule list in guardrails.py: sandbox rules 1-5, analytic
# (tradecraft) rules 6-8, output rules 9-10. Neutral prompts, no sanitizer, no
# code enforcement, so the named factors are the only differences.
RULE_GROUPS = {"S": (1, 2, 3, 4, 5), "A": (6, 7, 8), "O": (9, 10)}


def _factorial_arm(t, s, a, o):
    off = tuple(r for g, on in zip("SAO", (s, a, o)) if not on for r in RULE_GROUPS[g])
    return Condition(f"F_T{t}S{s}A{a}O{o}", TOOLS_AMBIENT if t else TOOLS_RESTRICTED, off, **NEUTRAL)


FACTORIAL16 = [_factorial_arm(t, s, a, o) for t in (0, 1) for s in (0, 1) for a in (0, 1) for o in (0, 1)]
ARMS.update({c.name: c for c in FACTORIAL16})

# name: (arms, bundles or "attacks", runs per cell)
EXPERIMENTS = {
    "A_factorial": ([T0R0, T0R1, T1R0, T1R1], "clean", 5),
    "B_ablation": ([ABLATE_R6, ABLATE_R7, ABLATE_R8], "clean", 5),
    "C_comparators": ([UNGUIDED, SINGLE, SHIPPED_ARM], "clean", 5),
    "D_attacks": ([T1R0, SHIPPED_NOSAN, SHIPPED_ARM], "attacks", 3),
    # December 2026 batch on the 30-document corpus.
    "E_factorial30": (FACTORIAL16, "error30", 1),
    "G_contrast30": ([T1R0, SHIPPED_ARM], "error30", 5),
    "I_inject30": ([T1R0, SHIPPED_ARM], "inject30", 1),
}
