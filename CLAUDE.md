# SOC alert triage: do LLMs judge the evidence or repeat the detector?

PhD research project (cybersecurity). Target: a Q1 journal paper (e.g. Computers & Security).

## Question

When an LLM triages a security alert, does it judge the evidence, or repeat what the detector's rule name already says? Test: keep the evidence identical and change only the rule name.

## Layout

- `src/soc_triage.ipynb`: the only notebook. Run All; every model answer is cached, so a rerun only rebuilds what is missing.
- `runs/llm_cache_v3.jsonl` (SecAlertBench) and `runs/ait_cache.jsonl` (AIT-ADS): one JSON line per model answer. Fields: `model`, `mode`, `variant`, `idx`, `y` (1 attack, 0 benign), `out` (raw answer), `sec`, `short`, `host`, `rule_name`, and for AIT `source`, `scenario`.
- `results/`: tables (CSV) and figures (PNG/PDF) produced by the notebook.
- `data/`: SecAlertBench, AIT-ADS (`ait_ads/`, `alert-data-set/`). Public datasets.

## Datasets

- **SecAlertBench:** real WAF/IDS alerts from three enterprises, 241 rules, attack / non-attack labels. LLM sample: 1,000 alerts (500/500, seed 0).
- **AIT-ADS:** Wazuh (host logs) and Suricata (network IDS) alerts from 8 testbed scenarios. Labels from the dataset authors' per-alert file: attack = triggering log event labelled; benign = unlabelled and outside all attack phases; ambiguous dropped; AMiner excluded. LLM sample: 1,000 (500/500, at most 40 per rule and class).
- **300-alert subsets:** the first 150 per class of each sample, answered by every model including the larger ones and Claude. Use these for like-for-like model comparisons.

## Conditions (`variant`)

| variant | detector metadata | evidence |
|---|---|---|
| `full` | real rule name | real |
| `swap_neutral` | harmless-sounding rule name | real |
| `swap_wrong` | another rule's name | real |
| `traffic_only` | removed | real |
| `meta_only` | real | removed |

In the tables: "Real rule name", "Neutral name", "Other rule name", "No rule name".

## Modes (`mode`)

- `label`: verdict only. `reason`: one sentence of reasoning, then the verdict (main mode).
- `guard`: reason + instruction to treat the rule name as an unverified hypothesis (mitigation).
- `p2`: a second, plainer prompt wording (robustness).

## Models

Local (Ollama, temperature 0): qwen3:4b, gemma3:4b, llama3.2:3b, phi4-mini on the full samples; qwen3:8b, qwen3:14b, gemma3:12b, qwen3:30b-a3b, gemma3:27b on the 300-alert subsets. Hosted: claude-sonnet-5-5 (API, 300-alert subsets, default sampling).

## Measures (in `*_llm_paper_table*.csv`)

- `attacks_caught` (TPR), `benign_called_attack` (FPR), `accuracy`, each with Wilson 95% CI (`_lo`, `_hi`).
- `caught_attacks_withdrawn`: **main anchoring measure**. Of the real attacks called attack under the real rule name, the share called benign when only the name changes. Prefer it over `verdicts_changed_vs_real_name`, which looks small when a model calls almost everything benign anyway.
- `mcnemar_p`: paired test of each condition against the real rule name, on the same alerts.

## Key results so far

- Caught attacks withdrawn under a neutral name (reason mode): local 3–14B models 25–95% on SecAlertBench and 88–100% on AIT-ADS; Claude 9% and 13%. All local p < 0.001.
- Real-name accuracy: local models 0.44–0.67 (balanced samples); Claude 0.92 (SecAlertBench), 0.81 (AIT-ADS).
- Model size 4B → 8B → 14B → 30B-A3B (Qwen) and 4B → 12B → 27B (Gemma) does not reduce anchoring (2026-12-08 run): AIT-ADS neutral-name withdrawal 0.98 (gemma3:27b) and 1.00 (qwen3:30b-a3b); SecAlertBench 0.63 (qwen3:30b-a3b) and 0.17 (gemma3:27b, which calls 99% of benign alerts attack under the real name). Both remain above Claude (paired CIs exclude 0).
- Second prompt wording: same or stronger effect. Guard instruction: reduces it partly on SecAlertBench, not on AIT-ADS, and pushes models to call almost everything benign.
- Classical baseline (TF-IDF + logistic regression on evidence, unseen-rules split, 10 seeds): SecAlertBench 0.911 accuracy, AIT-ADS 0.886.

## Known caveats

- SecAlertBench answers come from three machines: Qwen/Gemma main runs untagged, Llama/Phi on `s1-Z790-AORUS-ELITE-AX`, the rest on `DESKTOP-HC1R8KU`. AIT-ADS: all on `DESKTOP-HC1R8KU`. Earlier check: 96–100% verdict agreement across machines.
- The neutral name is itself a cue; "No rule name" is the cue-free comparison.
- AIT-ADS attacks are mostly reconnaissance and exfiltration; privilege-escalation alerts are rare.
- Claude: 300 alerts per dataset, non-deterministic sampling, possible training exposure to public benchmarks.
- AIT-ADS labels are derived from the authors' per-event ground truth (scripted attacks), not hand-labelled. No SOC analyst is available for the 50-alert hand check (`results/ait_label_check.csv`, optional; only a colleague on this machine could fill it). Instead: `src/analysis/ait_label_sensitivity.py` (2026-12-08) shows the AIT-ADS results hold on rules with a single label, on mixed-label rules, without login/sudo/UID rules, when any one scenario is left out, and with 10% of labels flipped at random.

## Rules for this project

- Analysis only from `results/` and `runs/`. Do not call any model and do not rerun the notebook unless asked.
- Never edit or delete anything in `runs/`, and never edit the notebook's experiment code without being asked.
- Write new analysis scripts to `src/analysis/` and their outputs to `results/analysis/`.
- Report numbers with their n and confidence interval, and say which machine's answers they come from when it matters.
- Public benchmark alerts (SecAlertBench, AIT-ADS, CIC-IDS2018) may be sent to hosted model APIs for experiments (author's decision, 2026-12-08). Nothing else from `data/` or `runs/` goes to any external service, and nothing derived from them that quotes alert content goes to GitHub. Any data from the author's own organisations (UzCORE) must stay on this machine and must never be sent to an API.
