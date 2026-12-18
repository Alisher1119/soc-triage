# Paper 1: outline and threats to validity (draft, 2026-12-08)

Working title: **"Judging the evidence or repeating the detector? Rule-name anchoring in LLM security alert triage"**
Target: Computers & Security (alt.: Journal of Information Security and Applications). ~10–12k words.

Numbers below come from `results/*_llm_paper_table*.csv` and `results/analysis/`; reason mode; 95% Wilson (rates), Newcombe (TPR − FPR) or paired bootstrap (differences) intervals.

## 1. Introduction
- SOCs drown in alerts; LLMs are proposed for Tier-1 triage. An alert = detector metadata (rule name) + evidence (request, log). The rule name is itself a guess by the detector.
- Question: does the LLM judge the evidence, or repeat the rule name? If it repeats, it adds no second opinion, and a mislabelled or adversarially named rule controls the verdict.
- Design: same evidence, only the rule name changes (real / neutral / another rule's / none).
- Contributions:
  1. A counterfactual test and two measures: caught attacks withdrawn, and TPR − FPR per condition.
  2. Evidence on 2 datasets (web WAF/IDS; host logs + network IDS), 7 open models (3–14B, plus the 27–30B runs if they finish) and one frontier model: local models withdraw 25–95% (SecAlertBench) and 88–100% (AIT-ADS) of caught attacks under a neutral name; Claude 9–13%.
  3. With the real name, local models barely separate attacks from benign (TPR − FPR −0.13 to +0.02 on SecAlertBench); a TF-IDF + LR on evidence alone reaches 0.89–0.91 on unseen rules.
  4. Size and prompt mitigations don't fix it; two failure modes in the models' own reasons (repeat the name; "request failed, so benign").
  5. Released code and tables (no raw data).

## 2. Background and related work
- LLMs for SOC triage and alert explanation (SecAlertBench; agentic triage, e.g. Tsegai et al. 2026; ChatIDS; surveys).
- Closest work: name-based trust in LLM static-analysis triage (Liu et al., arXiv:2612.00086; 4 hosted models, OWASP Benchmark, 400 preregistered alerts): a no-op method with a sanitizer-like name in an unseen file cuts true alerts kept from 0.93–0.97 to 0.36–0.74; fetching the code restores it. There the cue is a code identifier the model cannot inspect; here the cue is the detector's own rule name and the evidence is fully visible and fixed, yet small models still follow the name. Also Tsegai et al. (arXiv:2610.10608): agentic SOC triage misses ≥40% of attack alerts; AIDA challenger/judge fixes much of it.
- References: `docs/references.bib` (verified; SecAlertBench cited as artifact, no paper found).
- Cue anchoring, sycophancy, unfaithful explanations, shortcut learning (Lou 2025; Sharma et al. 2024; Turpin et al. 2023; Geirhos et al. 2020).
- Automation bias in SOCs (Tilbury & Flowerday 2024): why a model that repeats the detector is a risk.
- Alert datasets: SecAlertBench, AIT-ADS (Landauer et al. 2024).

## 3. Method
3.1 Datasets and labels (SecAlertBench sample 1,000, 500/500, seed 0; AIT-ADS 1,000, ≤40 per rule and class; label rule; 300-alert subsets).
3.2 Conditions (table: real / neutral / other / none / meta-only) and prompts (benchmark authors' prompt; reason mode; guard; second wording).
3.3 Models and settings (Ollama, temperature 0, seed 0, 4096 ctx; Claude Sonnet 5.5 via API, default sampling; machines).
3.4 Measures: TPR, FPR, accuracy, caught attacks withdrawn, TPR − FPR, McNemar, paired bootstrap; classical baselines (rule prior, TF-IDF + LR; random and unseen-rule splits).

## 4. Results
4.1 Main anchoring result (Fig: TPR/FPR per condition per model; Table: withdrawal + TPR − FPR with CIs).
4.2 "No rule name": cue-free comparison; Claude ≈ unchanged (withdrawal 0.01), local models 11–63% / 38–77%.
4.3 Discrimination: TPR − FPR per condition; local vs Claude paired differences (all CIs exclude 0).
4.4 Model size (4B → 8B → 14B → 30B; 4B → 12B → 27B) and prompts (guard, second wording, label-only).
4.5 Where it happens: attack families; Suricata vs Wazuh.
4.6 Why: withdrawal reasons (name echo on AIT-ADS ~100% for 6/7 models; "failed = benign" 48–72% for four models on SecAlertBench) + 2–3 worked examples.
4.7 Classical baselines on evidence alone.

## 5. Discussion
- What the rule name legitimately carries (historical precision) vs what its wording does to an LLM.
- Implications: anchoring audit before deployment (neutral / no-name probe); don't use small local models as an independent second opinion; hide or down-weight the name; evaluate with counterfactual conditions, not accuracy alone.
- Attack-label semantics: SecAlertBench counts failed attempts as attacks; models disagree. Operational SOCs differ; state it.
- Pointer to mitigation (paper 2).

## 6. Threats to validity
**Construct**
- The neutral name is itself a cue (suggests benign). Mitigated by "No rule name" (cue-free) and "Other rule name"; report all three.
- TPR − FPR and withdrawal on balanced samples, not real SOC base rates; report both measures, discuss base rates.
- Reason-cue counts are keyword heuristics; validated on a hand-checked sample (to do: ~30 reasons).

**Internal**
- AIT-ADS labels derived from the authors' event labels (attack = labelled event; benign = unlabelled and outside attack phases; ambiguous dropped). Sensitivity: single-label rules, mixed rules, no login/sudo/UID rules, leave-one-scenario-out, 10% random flips: conclusions unchanged (`results/analysis/ait_label_sensitivity*.csv`).
- Answers from three machines (SecAlertBench); cross-machine agreement rechecked on 200 alerts (`results/analysis/machine_check.csv`, pending).
- Output parsing: JSON schema-constrained output; unparsed answers dropped (report counts).
- Claude: default sampling, 300 alerts per dataset; sampling noise not yet measured.

**External**
- Two datasets, two detector families; AIT-ADS attacks mostly reconnaissance and exfiltration, few privilege-escalation alerts; SecAlertBench web-heavy. Third dataset planned (Suricata on CIC-IDS2017/UNSW-NB15).
- Model versions change; the test, not the specific models, is the contribution; all prompts and code released.
- Possible training exposure of Claude to public benchmarks: would make Claude look better, not the local models worse; AIT-ADS has no published LLM study.

**Conclusion validity**
- Paired tests on the same alerts; CIs everywhere; many comparisons: effects far beyond any correction (all local p < 0.001).

## 7. Conclusion

## Figures and tables (main text)
1. Design diagram (alert = name + evidence; four conditions).
2. Fig: TPR/FPR per condition, per model, both datasets (`fig_*_anchoring`).
3. Table: withdrawal + TPR − FPR, all models, 300 subsets (like-for-like).
4. Fig: size curve (`fig_*_models_300`).
5. Fig: mitigation prompts (`fig_*_mitigation`, `fig_*_prompt2`).
6. Table: attack families; withdrawal reasons.
Appendix: label sensitivity, machine check, full tables, prompts.
