# Rule-name anchoring in LLM security alert triage

Code and aggregate results for *"Judging the Evidence or Repeating the Detector? Rule-Name Anchoring in LLM Security Alert Triage, and a Counterfactual Fine-Tuning Fix"* (A. Khayrillaev, G. Muxammadiyev; submitted to IEEE TDSC).

**Question.** When an LLM triages a security alert, does it judge the evidence or repeat what the detector's metadata says? The test keeps the evidence of each alert byte-identical and changes only the detector metadata: the real rule block, a harmless-sounding (neutral) block, another rule's block, or no block. Then it measures how many caught attacks the model withdraws.

## Layout

| Path | Contents |
|---|---|
| `src/soc_triage.ipynb` | Main experiment notebook: data preparation, prompts, zero-shot runs on local models (Ollama), tables and figures. Model answers are cached, so a rerun only rebuilds missing answers. |
| `src/experiments/` | Additional runs: hosted model, larger local models, the remote Qwen4 server, neutral-wording variants, evidence-first prompting. |
| `src/mitigation/` | Counterfactual rule-name training (CRT): data building, LoRA training, evaluation. |
| `src/analysis/` | Analysis scripts. Each one reads `results/` (and local caches) and writes to `results/analysis/`. |
| `results/` | Aggregate tables (CSV) and figures behind every number in the paper. |

## Data

- **SecAlertBench** and **AIT-ADS** are public datasets; get them from their authors (see the paper's references) and place them under `data/`. They are not redistributed here.
- The private SIEM data used in the paper's Section IV-H belongs to its operator. It is not included, and no alert content from it appears in this repository; only aggregate counts are reported.
- `data/`, `runs/` (cached model answers) and `work/` are git-ignored. Model answers and reasons quote alert evidence, so they stay local.

## Reproducing

- Python 3.12 with `pandas`, `numpy`, `scikit-learn`, `transformers`, `peft`, `trl`, `python-docx`.
- Local models are served with [Ollama](https://ollama.com) (temperature 0, seed 0, 4,096-token context).
- Run the notebook top to bottom, then any script in `src/analysis/`.
- CRT: `src/mitigation/build_data.py --pool train`, then `train_lora.py --data train_trainpool.jsonl`, then `eval_cf.py` (see each script's docstring).

## Licence

- Code: MIT (see `LICENSE`).
- Aggregate results in `results/`: [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
- The datasets keep their own licences.

## Citation

If you use this work, please cite the paper (citation will be added on publication).
