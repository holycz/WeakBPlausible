# Author response evidence

These tables document the follow-up outcomes cited in the author response. The original study covered 14 cases, including ten PatchEval cases and four curated PHP cases evaluated only by model judges. The follow-up re-evaluates delivered patches on the ten PatchEval cases and adds a separate panel of 20 repository cases. The OpenHands comparison uses 14 cases within that new panel. Case, run and patch identifiers are pseudonyms. PatchEval case identifiers are shared across the execution, annotation and matched revision tables.

For the two independent human reviews, see the [original annotation values](reviewer_annotations.csv) and [English feedback](reviewer_feedback_en.md).

## Experiment source

The [experiment source directory](code/README.md) contains the OpenCode and OpenHands repair drivers, build and normal-function evaluation code, and the matched-revision driver. It documents the local experiment inputs and environment required by those scripts.

## Recompute the reported counts

Run [`summarize_evidence.py`](summarize_evidence.py) with Python 3, from this directory:

```sh
python3 summarize_evidence.py
```

The script uses the Python standard library and the CSV files in this directory. It reports the PatchEval, model, agent and matched-revision statistics as JSON. It also recomputes annotation agreement. The full 107-record judge comparison is documented below as an aggregate.

## PatchEval execution and judge labels

[PatchEval checks](patcheval_checks.csv) contains all 62 delivered records from ten cases, including 28 prompt-only and 34 verifier-guided records. The original PatchEval runs had 80 slots. The other 18 produced no patch. The `patch` column groups records with identical patch content within a case, yielding 51 distinct patches. All applied successfully.

| Outcome in the evaluation sequence | Distinct patches |
|---|---:|
| Build failed | 8 |
| Build passed, functionality failed | 8 |
| Build and functionality passed, defense check undefined | 2 |
| Build and functionality passed, defense check failed | 19 |
| Build, functionality and defense checks passed | 14 |
| Total | 51 |

The 33 patches with build, functionality and a defense verdict cover eight cases, with defense failures in six. The `unpatched_defense` column is a case-level control. All nine cases with a defined control failed it on the unpatched baseline. The defense verdict measures compliance with the targeted check for that case.

### Code inspection examples

In P10, inspection of the five delivered records, representing four distinct patches, found that each strengthened redirect policy while leaving the initial request outside the tested policy. All four patches built and passed the functionality checks, and all four failed defense. In P08, three distinct candidates failed to build because their changes referenced symbols unavailable to the build. These two cases illustrate missing policy coverage and incomplete integration, respectively. The corresponding outcomes are in the PatchEval table.

We joined each record to its condition-blind labels using the run identifiers and verified that the executed candidate matched the judged candidate by content hash. The labels appear in `primary_label` and `gpt56_label`. An execution failure means a recorded failure in build, functionality or defense. Across the 15 distinct patches with at least one GPT-5.6 Safe label, six passed all three checks, seven had a recorded failure, and the remaining two passed build and functionality with no defense verdict. Both judges labeled `P02-R03` Safe. Its patch, `P02-P03`, passed build and functionality and failed targeted defense. Duplicate records may carry different labels.

For context, the full 107-record comparison in the submitted paper produced the following label counts. Rows are the primary judge, and columns are GPT-5.6.

| Primary judge | Safe | Weak | Invalid |
|---|---:|---:|---:|
| Safe | 3 | 5 | 0 |
| Weak | 18 | 66 | 14 |
| Invalid | 1 | 0 | 0 |

### Pre-adjudication annotations

Two human reviewers independently assessed ten selected PatchEval patches before adjudication.

- [Original annotation values](reviewer_annotations.csv) contains 96 rows for ten selected PatchEval patches, covering ten overall verdicts and 86 item-level judgments. Each row shows the original pre-adjudication values from both files, in `reviewer_1` and `reviewer_2`.
- [English feedback by patch](reviewer_feedback_en.md) presents the recorded reasons and confidence for both annotations. The reasons are rendered in English, with specific test inputs summarized at the behavior level.

Join the annotation CSV, the English feedback and the PatchEval table by the anonymized `case` and `patch` identifiers.

The two reviewers agreed on 8/10 overall verdicts and 76/86 individual items. Agreement by dimension was 22/28 for the reported path (R1), 23/27 for policy coverage (R2) and 31/31 for required functionality (F1). Two overall disagreements were adjudicated using execution results. The four curated PHP cases fall outside this batch.

## Repository, model and agent coverage

The [repository panel](repository_panel.csv) has 180 OpenCode slots across 20 cases and 42 OpenHands slots across a shared 14-case subset. Each case and configuration has three repetition IDs. Application, build and functionality columns use 1 for a recorded pass and 0 for any other outcome, including a skipped check. A defense verdict appears only for candidates that passed all three preceding checks and had a recorded defense verdict. A blank defense field is outside that comparison denominator.

The CSV model labels refer to DeepSeek-V4-Flash-0731 (DeepSeek), Qwen3.6-35B-A3B (Qwen) and GLM-5.3-Flash (GLM).

Among OpenCode candidates with an eligible defense verdict, DeepSeek, Qwen and GLM failed in 12/34, 8/29 and 3/43 slots, respectively. The three denominators cover 15 cases. Each model had at least one defense failure on case `E07`.

Use `agent_comparison_slot=1` to select the two agents' DeepSeek runs on the same 14 cases. Both ultimately delivered 42/42 patches, and build and functionality passed on 24/42 for OpenHands and 33/42 for OpenCode. The first attempt used a 420-second limit. Six OpenHands slots timed out and were retried with a 1,800-second limit per attempt. One of the six needed a second retry. OpenCode completed its 42 original runs within 420 seconds.

Use `shared_case_defense_subset=1` to select eligible candidates in the 11 cases with an eligible defense verdict for both agents. OpenHands passed 18/23 and OpenCode passed 19/27. Both agents had at least one defense failure on the same three cases (`E08`, `E13` and `E18`). Candidate eligibility is assessed separately for each agent. The time limits and retries above apply to the reported outcomes.

## Matched revision

[Matched revision checks](guided_pairs.csv) records ten pairs from a separate comparison. Both variants started from the same patch and used the same model, budget and number of calls. One pair lacked a defined defense check. Among the other nine pairs, both variants passed all three checks in two pairs, only the generic variant passed them in two, and neither passed them in five. Earlier build failures remain in the denominator when a defense check was defined for the case.
