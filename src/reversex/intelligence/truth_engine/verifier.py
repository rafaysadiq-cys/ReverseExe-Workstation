"""
ReverseX Static vs Runtime Truth Engine
Classifies capabilities into a 4-quadrant verification matrix to eliminate false assumptions.
"""

from typing import Dict, Any, List, Set


class TruthEngineVerifier:
    def __init__(self):
        pass

    def evaluate_truth_matrix(
        self,
        static_capabilities: Dict[str, List[str]],
        observed_runtime_events: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        """
        Evaluates discrepancy between declared static capabilities and monitored runtime actions.
        Quadrants:
        - Q1: ACTIVE_CONFIRMED (Declared Statically & Observed Active)
        - Q2: EVASIVE_DYNAMIC (Not Declared Statically, but Observed at Runtime)
        - Q3: DORMANT_GUARDED (Declared Statically, but NOT Observed at Runtime)
        - Q4: ABSENT (Neither Declared Nor Observed)
        """
        all_categories = {
            "Process Injection",
            "Process Spawning",
            "Filesystem Modification",
            "Registry Modification",
            "Network Sockets",
            "Anti-Debugging",
            "Data Encryption",
        }

        # Categories present statically
        static_present_cats: Set[str] = set()
        for cat, apis in static_capabilities.items():
            if apis:
                static_present_cats.add(cat)

        # Categories observed at runtime
        runtime_present_cats: Set[str] = set()
        for event in observed_runtime_events:
            cat = event.get("category")
            if cat:
                runtime_present_cats.add(cat)

        matrix = {
            "q1_active_confirmed": [],
            "q2_evasive_dynamic": [],
            "q3_dormant_guarded": [],
        }

        for cat in all_categories:
            in_static = cat in static_present_cats
            in_runtime = cat in runtime_present_cats

            if in_static and in_runtime:
                matrix["q1_active_confirmed"].append({
                    "category": cat,
                    "static_evidence": static_capabilities.get(cat, []),
                    "status": "CONFIRMED_ACTIVE",
                    "analyst_guidance": "Capability was both declared in binary imports and executed during monitoring.",
                })
            elif not in_static and in_runtime:
                matrix["q2_evasive_dynamic"].append({
                    "category": cat,
                    "status": "EVASIVE_OR_INJECTED",
                    "analyst_guidance": "CRITICAL: Action occurred at runtime without static imports. Likely dynamic API resolution, unpacking, or injected shellcode.",
                })
            elif in_static and not in_runtime:
                matrix["q3_dormant_guarded"].append({
                    "category": cat,
                    "static_evidence": static_capabilities.get(cat, []),
                    "status": "DORMANT_OR_GUARDED",
                    "analyst_guidance": "Binary contains code for this capability, but it did not execute. Check anti-analysis guards, arguments, or execution environment.",
                })

        return {
            "summary": {
                "active_confirmed_count": len(matrix["q1_active_confirmed"]),
                "evasive_dynamic_count": len(matrix["q2_evasive_dynamic"]),
                "dormant_guarded_count": len(matrix["q3_dormant_guarded"]),
            },
            "matrix": matrix,
        }
