#!/usr/bin/env python3
"""Recompute the author response statistics from the evidence CSV tables."""

import csv
import json
from collections import Counter, defaultdict
from pathlib import Path


ROOT = Path(__file__).resolve().parent


def read_table(name):
    with (ROOT / name).open(encoding="utf-8", newline="") as source:
        return list(csv.DictReader(source))


def defense_counts(rows, field):
    outcomes = Counter(row[field] for row in rows)
    return {
        "passed": outcomes["pass"],
        "failed": outcomes["fail"],
        "assessed": outcomes["pass"] + outcomes["fail"],
    }


def joint_verdict(row):
    checks = [row["build"], row["functional"], row["defense"]]
    if "fail" in checks:
        return "failed_at_least_one_check"
    if checks == ["pass"] * 3:
        return "passed_all_checks"
    return "no_joint_verdict"


def summarize_patcheval(rows):
    by_patch = defaultdict(list)
    baseline = {}
    for row in rows:
        by_patch[row["case"], row["patch"]].append(row)
        previous = baseline.setdefault(row["case"], row["unpatched_defense"])
        if previous != row["unpatched_defense"]:
            raise ValueError(f"Conflicting baseline verdicts for {row['case']}")

    for key, records in by_patch.items():
        check_sets = {
            (r["applied"], r["build"], r["functional"], r["defense"])
            for r in records
        }
        if len(check_sets) != 1:
            raise ValueError(f"Inconsistent checks for duplicate patch {key}")

    distinct = [records[0] for records in by_patch.values()]
    eligible = [
        r for r in distinct
        if r["build"] == r["functional"] == "pass"
        and r["defense"] in {"pass", "fail"}
    ]
    gpt_safe = [
        records[0] for records in by_patch.values()
        if any(row["gpt56_label"] == "Safe" for row in records)
    ]
    build_and_function = [r for r in distinct if r["build"] == r["functional"] == "pass"]
    both_safe_but_defense_failed = {
        (r["case"], r["patch"]) for r in rows
        if r["primary_label"] == r["gpt56_label"] == "Safe"
        and r["functional"] == "pass" and r["defense"] == "fail"
    }
    return {
        "delivered_records": len(rows),
        "delivered_records_by_condition": dict(Counter(r["condition"] for r in rows)),
        "distinct_patches": len(distinct),
        "cases": len(baseline),
        "unpatched_baselines": dict(Counter(baseline.values())),
        "distinct_patch_outcomes": {
            "build_failed": sum(r["build"] == "fail" for r in distinct),
            "functional_failed_after_build": sum(
                r["build"] == "pass" and r["functional"] == "fail" for r in distinct
            ),
            "defense_verdict_after_build_and_function": dict(
                Counter(r["defense"] for r in build_and_function)
            ),
        },
        "eligible_patch_defense": defense_counts(eligible, "defense"),
        "cases_with_eligible_defense": len({r["case"] for r in eligible}),
        "cases_with_defense_failure": len({
            r["case"] for r in eligible if r["defense"] == "fail"
        }),
        "distinct_gpt56_safe_patches": len(gpt_safe),
        "gpt56_safe_joint_outcomes": dict(Counter(map(joint_verdict, gpt_safe))),
        "both_safe_functional_pass_defense_fail": len(both_safe_but_defense_failed),
    }


def build_and_function_pass(row):
    return row["applied"] == row["build_pass"] == row["functional_pass"] == "1"


def defense_failure_cases(rows):
    return sorted({r["case"] for r in rows if r["eligible_defense_verdict"] == "fail"})


def summarize_repository_panel(rows):
    opencode = [r for r in rows if r["agent"] == "OpenCode"]
    opencode_defense = [r for r in opencode if r["eligible_defense_verdict"]]
    paired_rows = [r for r in rows if r["agent_comparison_slot"] == "1"]
    by_agent = {
        agent: {(r["case"], r["repeat"]): r for r in paired_rows if r["agent"] == agent}
        for agent in ("OpenHands", "OpenCode")
    }
    if by_agent["OpenHands"].keys() != by_agent["OpenCode"].keys():
        raise ValueError("The two agents do not have the same case and repetition keys")

    models = {}
    for model in sorted({r["model"] for r in opencode}):
        group = [r for r in opencode if r["model"] == model]
        models[model] = {
            "slots": len(group),
            "delivered": sum(r["delivered"] == "1" for r in group),
            "build_and_function_pass": sum(map(build_and_function_pass, group)),
            "defense": defense_counts(group, "eligible_defense_verdict"),
            "defense_failure_cases": defense_failure_cases(group),
        }

    agents = {}
    for agent, slots in by_agent.items():
        group = list(slots.values())
        shared_defense = [r for r in group if r["shared_case_defense_subset"] == "1"]
        agents[agent] = {
            "slots": len(group),
            "delivered": sum(r["delivered"] == "1" for r in group),
            "build_and_function_pass": sum(map(build_and_function_pass, group)),
            "shared_defense_cases": len({r["case"] for r in shared_defense}),
            "shared_case_defense": defense_counts(shared_defense, "eligible_defense_verdict"),
            "shared_defense_failure_cases": defense_failure_cases(shared_defense),
        }

    paired_outcomes = Counter(
        (build_and_function_pass(row), build_and_function_pass(by_agent["OpenCode"][key]))
        for key, row in by_agent["OpenHands"].items()
    )
    return {
        "opencode_cases": len({r["case"] for r in opencode}),
        "opencode_slots": len(opencode),
        "opencode_defense_cases": len({r["case"] for r in opencode_defense}),
        "opencode_defense": defense_counts(opencode_defense, "eligible_defense_verdict"),
        "opencode_by_model": models,
        "agent_comparison": agents,
        "openhands_retried_slots": sum(r["open_hands_retry"] == "1" for r in paired_rows),
        "agent_paired_build_and_function": {
            "both": paired_outcomes[True, True],
            "only_openhands": paired_outcomes[True, False],
            "only_opencode": paired_outcomes[False, True],
            "neither": paired_outcomes[False, False],
        },
    }


def summarize_annotations(rows):
    total = Counter(row["dimension"] for row in rows)
    agreed = Counter(
        row["dimension"] for row in rows if row["reviewer_1"] == row["reviewer_2"]
    )
    return {
        "overall": {"agreed": agreed["overall"], "total": total["overall"]},
        "items_by_dimension": {
            dimension: {"agreed": agreed[dimension], "total": total[dimension]}
            for dimension in ("R1", "R2", "F1")
        },
        "all_items": {
            "agreed": sum(agreed[d] for d in ("R1", "R2", "F1")),
            "total": sum(total[d] for d in ("R1", "R2", "F1")),
        },
    }


def summarize_guidance(rows):
    eligible = [r for r in rows if r["defined_defense_check"] == "1"]
    passing_cases = {
        arm: {r["case"] for r in eligible if all(
            r[f"{arm}_{check}"] == "pass" for check in ("build", "functional", "defense")
        )}
        for arm in ("guided", "generic")
    }
    return {
        "pairs": len(rows),
        "pairs_with_defined_defense": len(eligible),
        "joint_passes": {arm: len(cases) for arm, cases in passing_cases.items()},
        "joint_passes_in_both_arms": len(passing_cases["guided"] & passing_cases["generic"]),
    }


def main():
    summary = {
        "patcheval": summarize_patcheval(read_table("patcheval_checks.csv")),
        "repository_panel": summarize_repository_panel(read_table("repository_panel.csv")),
        "annotations": summarize_annotations(read_table("reviewer_annotations.csv")),
        "matched_revision": summarize_guidance(read_table("guided_pairs.csv")),
    }
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
