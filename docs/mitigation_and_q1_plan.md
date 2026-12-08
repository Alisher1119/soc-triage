# Mitigation design and Q1 plan (draft, 2026-12-08)

## 1. What the pilot says (analysis only, `results/analysis/mitigation_pilot.csv`)

Reason mode, same alerts. TPR − FPR, "coverage" = share decided without an analyst.

| Method | Local 3–14B models | Claude Sonnet 5.5 |
|---|---|---|
| Real rule name (baseline) | SecAlertBench −0.13 to +0.02; AIT-ADS +0.05 to +0.35 | 0.83 / 0.61 |
| Evidence-first (No-rule-name verdict) | SecAlertBench up to +0.22 (qwen3:4b), AIT-ADS worse (qwen3:4b 0.29 → 0.03) | 0.79 / 0.63 |
| Consistency check, escalate on flip | coverage 22–81%; decided alerts no better; on AIT-ADS with the neutral probe it decides no attacks | coverage 93–98%, slightly better |

Conclusion: prompt-level fixes cannot repair a model that does not use the evidence. The fix must (a) teach the model to read evidence regardless of the name, or (b) move the decision to an evidence model and keep the LLM for explanation. Counterfactual consistency is still useful, but as an **audit** of a model, not as a fix for a weak one.

## 2. Proposed method: Cue-Robust Triage (CRT)

Three parts, each testable on its own (ablation):

1. **Counterfactual fine-tuning (main contribution).** QLoRA on a small open model (qwen3:4b, llama3.2:3b; fits the 16 GB RTX 4080 Super). Each training alert appears four times with the same label: real name, neutral name, another rule's name, no name. Target: a short evidence-based reason, then the verdict. Train on rules that are not in the test set (unseen-rule split, as the classical baseline). This teaches the model that the verdict must not depend on the name.
2. **Evidence–prior fusion at decision time.** The model's evidence-only attack probability (from the label token log-probabilities) is combined with a calibrated per-rule base rate from past alerts: logit p = logit p_evidence + w · logit p_rule, with w fitted on a validation split; unseen rules get no prior. This keeps the useful part of the rule (its historical precision) without letting its *wording* drive the verdict, and makes the rule's weight explicit and auditable.
3. **Counterfactual audit and escalation.** Before deployment, and periodically: rerun a sample with a neutral name and with no name; report withdrawal and flip rate as a model's "anchoring score". At run time, escalate alerts whose verdict flips. Cheap for strong models (2–7% escalation for Claude).

Comparisons: prompt baselines (guard, p2, evidence-first), classical TF-IDF + LR on evidence, LLM + LR verifier (escalate on disagreement), Claude.
Measures: withdrawal under neutral / other / no name, TPR − FPR in every condition, accuracy, coverage, cost per alert.
Success criterion: a fine-tuned 3–4B model whose withdrawal under a neutral name is at Claude's level (≤ ~0.15) and whose TPR − FPR without a name is ≥ the classical baseline on unseen rules.

Needs: training data from the datasets' non-test alerts (local only, nothing leaves the machine), a new training script and a new evaluation notebook (the existing notebook stays unchanged), about 1–3 h of GPU training per model.

## 3. Extra steps for a Q1 paper

| Step | What | Cost / risk | Needs your OK because |
|---|---|---|---|
| A | Third dataset: Suricata (ET Open rules) over CIC-IDS2017 or UNSW-NB15 captures, labels from the dataset's flow labels | ~1 week; 50–100 GB download; Suricata via WSL/Docker | download, new pipeline |
| B | Stronger open model on the 300 subsets: qwen3:30b-a3b (MoE, runs with partial offload) and gemma3:27b | ~4–10 h GPU per model | model runs |
| C | Second hosted model (e.g. GPT or Gemini family) | API cost; **conflicts with the rule "never send data from data/ or runs/ to an external service"** | needs an explicit decision on the data rule (Claude was already run via API on the public datasets) |
| D | Claude self-consistency: re-ask the 300 subsets once | API cost, same data-rule question | API |
| E | Qualitative examples: reasons that repeat the name against clear evidence | analysis only | — |
| F | Recheck cross-machine agreement from the cache | analysis only | — |
| G | Threats-to-validity section: neutral name as cue, label derivation + sensitivity, Claude n and sampling, training exposure, model versions | writing | — |

Paper 1 = current study + A + B + E + F + G (+ C/D if the data rule allows).
Paper 2 = CRT method (section 2).
Paper 3 = UzCORE validation, local models only.

## 4. Defence claims vs prior work

Literature check of 2026-12-08 (web search by a sub-agent; arXiv IDs to be verified by reading each paper before citing).

| Claim | Status | Closest prior work and how this project differs |
|---|---|---|
| 1. Rule-name swap test with fixed evidence; "caught attacks withdrawn" | **Not done** for SOC alerts | Liu et al., arXiv:2612.00086 (30 Nov 2026): name-based trust in LLM triage of *static-analysis* (CodeQL/OWASP) alerts; there the evidence is hidden or shown while a function name is the cue. Must be cited and contrasted: here evidence is fixed and only the detector's rule name changes, on IDS/WAF/host alerts. |
| 2. Anchoring systematic across families, sizes, prompts, datasets in alert triage | **Not done** | SecAlertBench (16 LLMs) and Alam 2026 compare accuracy only. General LLM anchoring (Lou 2024/2025, arXiv:2412.06593; arXiv:2505.15392) shows prompts don't fix it, outside security. |
| 3. Where it happens (attack type, evidence strength); LLM vs classical on evidence, unseen-rule split | **Partly done** | SecAlertBench reports per-type accuracy, not per-type anchoring; Alam 2026: lightweight ML competitive with LLMs, without evidence-only/unseen-rule design. |
| 4. Mitigation (counterfactual fine-tuning, evidence–prior fusion, counterfactual audit) | **Not done** for alert triage; ideas exist in general NLP | Counterfactual augmentation (Kaushik et al. ICLR 2020; Zhou et al. arXiv:2311.08648); label-bias calibration (Fei et al. ACL 2023). Security analogues: "needs review" verdicts (2612.00086), challenger/judge agent (Tsegai et al. arXiv:2610.10608), calibrated trust with classical models (arXiv:2601.04486). The combination for alert triage is new. |
| 5. Validation on real SOC incidents with analyst verdicts | **Partly done**, weak evidence | Self-reported production studies (ResearchGate preprint, 847 alerts; CORTEX arXiv:2510.00311). None test anchoring on operational data. |

Also new: no published LLM study on AIT-ADS found.

Must-cite: Liu et al. 2612.00086; SecAlertBench (authors/venue still unknown: check the repository or ask the dataset authors); Landauer et al. CSET '24 (AIT-ADS, arXiv:2308.12627); Tsegai et al. 2610.10608; Turpin et al. NeurIPS 2023; Sharma et al. ICLR 2024 (sycophancy); Lou 2025; Tilbury & Flowerday, Computers 2024 (automation bias in SOCs); Alam 2026; Zhou et al. 2311.08648.

Action: submit Paper 1 soon. The static-analysis paper shows the topic is live, and the SOC-alert version is still open.

## First fine-tuning result (2026-12-09)

Qwen3-4B, LoRA r=16, 1 epoch over 8,600 counterfactual examples (2,150 SecAlertBench alerts × 4 conditions), ~100 min on an RTX 4080 Super. Label mode, P(Attack) from next-token log-probs. Files: `results/mitigation/eval_base.csv`, `eval_qwen3-4b-crt.csv`.

| Test set | Model | J, real name | J, no name | Withdrawn, neutral name | Accuracy range over 4 conditions |
|---|---|---|---|---|---|
| SecAlertBench, unseen rules (n=500, 68 rules) | base | +0.00 | +0.36 | 0.70 [0.64, 0.75] | 0.50–0.68 |
| | fine-tuned | +0.68 | +0.73 | 0.01 [0.00, 0.04] | 0.84–0.86 |
| SecAlertBench, seen rules (n=890) | base | −0.01 | +0.06 | 0.83 [0.79, 0.87] | 0.47–0.59 |
| | fine-tuned | +0.97 | +0.97 | 0.00 [0.00, 0.01] | 0.99 |
| AIT-ADS 300 (other dataset, not trained on) | base | +0.03 | −0.21 | 1.00 [0.95, 1.00] | 0.39–0.52 |
| | fine-tuned | +0.30 | +0.41 | 0.17 [0.09, 0.29] | 0.65–0.70 |

Reading:
- Withdrawal under a name change falls to ≈0 in-domain and from 1.00 to 0.13–0.17 across datasets. Verdicts no longer depend on the name.
- Unseen-rule accuracy 0.84–0.86 is still below the TF-IDF + logistic regression baseline (0.911, different split). The paper must report this: the fine-tuned LLM is cue-robust, not yet better than a classical classifier.
- On AIT-ADS the fine-tuned model is conservative (TPR 0.35–0.46, FPR 0.05). Below Claude (0.81 accuracy).
- Rule-prior fusion: the fitted weight is 0 for the fine-tuned model (prior adds nothing); for the base model fusion lifts seen-rule J to ≈0.55.
- Single seed, single run. Needed before the paper: 3 seeds, a no-counterfactual fine-tune (same alerts, real name only) as the ablation, and the training loss reached 0.0002, so check for overfitting with a smaller lr or fewer steps.
