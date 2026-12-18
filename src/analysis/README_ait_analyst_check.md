# AIT-ADS blind analyst check

`results/analysis/ait_analyst_check.csv`: one row of aggregates. The second author (a SOC analyst) labelled 50 AIT-ADS alerts blind, 25 attack and 25 benign by dataset label, in random order (seed 7), from `results/ait_label_check.csv`. He saw the alert name and evidence and gave a verdict (1 = attack, 0 = benign) and a confidence (1–3).

- Agreement: Wilson 95% CI. Cohen's kappa: bootstrap 95% CI (2,000 resamples, seed 0).
- Scored 2026-12-18 by `work/private/score_analyst_blind.py`. The filled sheet stays git-ignored because it quotes alert content.
