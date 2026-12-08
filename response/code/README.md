# Experiment source

The files in this directory are adapted from the scripts used for the follow-up experiments. The release uses environment variables for model connections and local paths. The recorded results in the parent directory are the outputs of the original runs.

| Experiment | Generation | Build and normal-function evaluation |
|---|---|---|
| OpenCode repository panel | [run_1/run_pilot.py](run_1/run_pilot.py), [run_2/run_pilot.py](run_2/run_pilot.py) | [run_1/evaluate_full.py](run_1/evaluate_full.py), [run_2/evaluate_expansion.py](run_2/evaluate_expansion.py) |
| OpenHands on the shared subset | [openhands/run_openhands.py](openhands/run_openhands.py), [openhands/oh_worker.py](openhands/oh_worker.py) | [openhands/evaluate_openhands.py](openhands/evaluate_openhands.py) |
| Matched guided and generic revision | [guided/run_guided.py](guided/run_guided.py) | Recorded pair outcomes are in [guided_pairs.csv](../guided_pairs.csv). |

The two OpenCode directories correspond to the source batches in the unified 20-case panel. Each driver records the candidate hash and delivery outcome. The OpenHands worker uses the file editor, glob and grep tools. The matched-revision driver selects an initial patch once per case, copies it into both branches, and gives each branch one extra model call with the same model and budget.

## Runtime inputs

Use a separate working copy with the experiment case manifests and their matching input and baseline directories. Each generation driver uses its own `cases.json`. Build and normal-function evaluation also needs the pinned images, dependency caches, normal-function controls and a compatible patch application helper set through `SAFE2MERGE_PATCH_HELPER`.

The OpenCode drivers use `SAFE2MERGE_DEEPSEEK_MODEL`, `SAFE2MERGE_GLM_MODEL` and `SAFE2MERGE_QWEN_MODEL` for the chosen models. The OpenHands driver uses `SAFE2MERGE_OPENHANDS_MODEL`, `SAFE2MERGE_OPENHANDS_BASE_URL` and `SAFE2MERGE_OPENHANDS_API_KEY`. The revision driver reads its original case and patch ledgers under `SAFE2MERGE_ARCHIVE_ROOT` and takes the case-specific defensive repair requirements from a local JSON file via `--requirements-json`.

The archived code documents repair generation and normal-function evaluation. The [evidence script](../summarize_evidence.py) and CSV files in the parent directory are self-contained for recomputing the reported counts from the recorded verdicts. Executing the archived experimental stages requires the separate inputs described above.
