# Reference check (2026-12-16)

Scope: the [CHECK] list in `paper/open_questions.md` section B plus the standard entries. Sources: arXiv abstract pages, Crossref API, publisher pages (USENIX, MDPI, Elsevier via University of Gloucestershire repository), GitHub, Hugging Face, anthropic.com. DBLP, Semantic Scholar and the arXiv export API refused requests (HTTP 429 / access denied) during this check, so they were not used.

Status: VERIFIED = the draft's description matches the source. CORRECTED = the source exists but the draft's author, title, venue or claim is wrong. NOT FOUND = could not be located.

## Table

| # | Item (as in draft) | Status | Correct citation | Source |
|---|---|---|---|---|
| 1a | SecAlertBench, GitHub artifact | VERIFIED (repo) | SecAlertBench artifact, https://github.com/Dxsssu/SecAlertBench. Repo owner `Dxsssu` (GitHub profile: Huazhong University of Science and Technology, Wuhan). README: 8,322 alerts, **241 alert types** (it says "alert types", not "rules"), 2,496 Attack / 5,826 Non-Attack, alerts from SOCs of three large enterprises (IDS/IPS, WAF), 16 LLMs evaluated. No license, no author names, no citation. | https://github.com/Dxsssu/SecAlertBench ; https://api.github.com/users/Dxsssu |
| 1b | SecAlertBench, authors and accompanying paper | NOT FOUND | The README says it is the artifact for a paper titled "SecAlertBench: Evaluating Large Language Models for Tier-1 Alert Triage in Security Operations Centers", but gives no authors or venue. Tried: web search on exact title, on "8,322 alerts 241 alert types 16 LLMs", README raw text, GitHub user profile, text search of arXiv:2610.10608 and arXiv:2611.08229 (no mention). arXiv:2603.06422 (SIABench) is a different benchmark. Keep citing the artifact (existing `secalertbench` entry). | as above |
| 2 | "Alam (2026)", LLMs for SOC alert triage | CORRECTED | Rieger, M., Shah, A., **Alam, A.**, Hossain, M. J. (2026). Possibilities and limitations of using large language models (LLMs) for alert classification and prioritisation in security operations centers (SOCs). *Expert Systems with Applications* 331, 133194. doi:10.1016/j.eswa.2026.133194. Alam is the **third** author, so the in-text citation must be "Rieger et al. (2026)". (The Gloucestershire repository file name is "Alam (2026)", likely the origin of the error.) 8 LLMs, 178 manually labelled SOC alerts; finds lightweight ML baselines often match or beat LLMs on TP/FP classification and LLM prioritisation has low precision. No other 2026 SOC/LLM paper with Alam as author found (a claimed ACM TOIT 2026 paper by Alam's group could not be confirmed). | https://eprints.glos.ac.uk/16399/ ; https://api.crossref.org/works/10.1016/j.eswa.2026.133194 |
| 3 | CORTEX, arXiv:2510.00311 | VERIFIED | Wei, B., Tay, Y. S., Liu, H., Pan, J., Luo, K., Zhu, Z., Jordan, C. (2025). CORTEX: Collaborative LLM Agents for High-Stakes Alert Triage. arXiv:2510.00311 [cs.CL], submitted 30 Sep 2025. | https://arxiv.org/abs/2510.00311 |
| 4a | "Lou et al., arXiv:2505.15392", anchoring | CORRECTED | arXiv:2505.15392 is **not by Lou**. It is Huang, Y., Bie, B., Na, Z., Ruan, W., Lei, S., Yue, Y., He, X. Understanding the Anchoring Effect of LLM with Synthetic Data: Existence, Mechanism, and Potential Mitigations. arXiv:2505.15392 [cs.CL] (v1 21 May 2025, v2 29 Mar 2026; accepted at the HCAIR workshop, ICLR 2026). It is about anchoring in LLMs (SynAnchors dataset), so the topic matches; cite as "Huang et al." | https://arxiv.org/abs/2505.15392 |
| 4b | "Lou & Sun 2026, Journal of Computer and System Sciences (JCSS)" | CORRECTED | Journal is the **Journal of Computational Social Science** (Springer), not the Journal of Computer and System Sciences: Lou, J., Sun, Y. (2026). Anchoring bias in large language models: an experimental study. J. Comput. Soc. Sci. 9(1), 11. doi:10.1007/s42001-025-00435-2 (online 5 Dec 2025). arXiv:2412.06593. Already correct in `references.bib` (`lou2026anchoring`); only the draft's expansion of "JCSS" is wrong. | https://api.crossref.org/works/10.1007/s42001-025-00435-2 ; https://arxiv.org/abs/2412.06593 |
| 5 | Alahmadi et al., USENIX Security 2022 | VERIFIED (with caveat) | Alahmadi, B. A., Axon, L., Martinovic, I. (2022). 99% False Positives: A Qualitative Study of SOC Analysts' Perspectives on Security Alarms. 31st USENIX Security Symposium, pp. 2783–2800. Caveat: "99%" is a practitioner's perception quoted in the title, not a measured rate; the paper (survey n=20, interviews n=21) also finds many perceived false positives are "benign triggers" (true detections of legitimate activity). Do not cite it as evidence that 99% of alerts are false positives. | https://www.usenix.org/conference/usenixsecurity22/presentation/alahmadi |
| 6a | Hu et al., LoRA, ICLR 2022 | VERIFIED | Hu, E. J., Shen, Y., Wallis, P., Allen-Zhu, Z., Li, Y., Wang, S., Wang, L., Chen, W. LoRA: Low-Rank Adaptation of Large Language Models. ICLR 2022 (poster). arXiv:2106.09685. | https://iclr.cc/virtual/2022/poster/6319 ; https://arxiv.org/abs/2106.09685 |
| 6b | McNemar 1947 | VERIFIED | McNemar, Q. (1947). Note on the sampling error of the difference between correlated proportions or percentages. Psychometrika 12(2), 153–157. doi:10.1007/BF02295996 | Crossref |
| 6c | Wilson 1927 | VERIFIED | Wilson, E. B. (1927). Probable inference, the law of succession, and statistical inference. JASA 22(158), 209–212. doi:10.1080/01621459.1927.10502953 | Crossref |
| 6d | Landauer et al., AIT-ADS, CSET '24 | VERIFIED (in bib) | Matches `landauer2024aitads`. | https://arxiv.org/abs/2308.12627 |
| 6e | Turpin et al., NeurIPS 2023 | VERIFIED (in bib) | Matches `turpin2023unfaithful` (arXiv comment: "NeurIPS 2023"). | https://arxiv.org/abs/2305.04388 |
| 6f | Sharma et al., ICLR 2024 | VERIFIED (in bib) | Matches `sharma2024sycophancy` (19 authors, order checked). ICLR 2024 venue not shown on arXiv page; not rechecked on OpenReview (blocked by browser check). | https://arxiv.org/abs/2310.13548 |
| 6g | Liu et al., arXiv:2612.00086 | VERIFIED (in bib), one doubt | Matches `liu2026modelcannotsee`; the abstract page and HTML paper header list 5 authors (Liu, Cao, Ma, Huang, Gao). The arXiv PDF link text reads "ZhiHong Liu (1 and 2) and 10 other authors", probably a parsing artifact of the affiliation markers; check the PDF title page once by hand. | https://arxiv.org/abs/2612.00086 ; https://arxiv.org/html/2612.00086v1 |
| 6h | Tsegai et al., arXiv:2610.10608 | VERIFIED (in bib) | Matches `tsegai2026investigation`. Note: it uses its own ALERT-BENCH (built on AIT-LDSv2 + AIT-ADS labelling, 1,247 alerts), not SecAlertBench. | https://arxiv.org/abs/2610.10608 |
| 6i | Zhou et al., arXiv:2311.08648 | VERIFIED (in bib) | Matches `zhou2024concept` (ACL 2024 main). | https://arxiv.org/abs/2311.08648 |
| 6j | Tilbury & Flowerday, Computers 2024 | VERIFIED (in bib) | Matches `tilbury2024automation`, 13(7), 165. | https://www.mdpi.com/2073-431X/13/7/165 |
| 6k | GUIDE dataset, arXiv:2407.09017 | VERIFIED | Freitas, S., Kalajdjieski, J., Gharib, A., McCann, R. AI-Driven Guided Response for Security Operation Centers with Microsoft Copilot for Security. arXiv:2407.09017 [cs.LG] (v1 Jul 2024, v4 Nov 2024). Abstract: GUIDE, 13M evidences across 1M incidents with analyst triage labels. (The draft's "1.25M alerts" is the project's own count of the release, not a figure from the abstract.) | https://arxiv.org/abs/2407.09017 |
| 7a | Qwen3 | VERIFIED | Yang, A. et al. (60 authors). Qwen3 Technical Report. arXiv:2505.09388 (May 2025). | https://arxiv.org/abs/2505.09388 |
| 7b | Gemma 3 | VERIFIED | Gemma Team (Kamath, A. et al., 214 authors). Gemma 3 Technical Report. arXiv:2503.19786 (Mar 2025). | https://arxiv.org/abs/2503.19786 |
| 7c | Llama 3.2 | VERIFIED | No Llama 3.2 paper exists; Llama 3.2 (1B/3B, released 25 Sep 2024) is described only in its model card. Cite the model card, plus optionally Grattafiori, A. et al. The Llama 3 Herd of Models, arXiv:2407.21783 (2024), which covers Llama 3/3.1, not 3.2. | https://github.com/meta-llama/llama-models/blob/main/models/llama3_2/MODEL_CARD.md ; https://huggingface.co/meta-llama/Llama-3.2-3B ; https://arxiv.org/abs/2407.21783 |
| 7d | Phi-4-mini | VERIFIED | Microsoft: Abouelenin, A. et al. (74 authors). Phi-4-Mini Technical Report: Compact yet Powerful Multimodal Language Models via Mixture-of-LoRAs. arXiv:2503.01743 (Mar 2025). | https://arxiv.org/abs/2503.01743 |
| 7e | Claude Sonnet 5.5 | VERIFIED (title not read from PDF) | Anthropic (2026). Claude Sonnet 5.5 System Card. Model released 28 Sep 2026, model ID `claude-sonnet-5-5`. https://www.anthropic.com/claude-sonnet-5-5-system-card redirects to a PDF (>10 MB, could not be parsed here); confirm the exact cover title by hand. | https://www.anthropic.com/claude-sonnet-5-5 ; https://www.anthropic.com/claude-sonnet-5-5-system-card |

Not covered: "Data/code repository URL for the availability statement" and the Qwen4 model report (section B of open_questions) need the author's input.

## BibTeX (new entries only; not in `references.bib`)

```bibtex
@inproceedings{alahmadi2022falsepositives,
  title={99\% False Positives: A Qualitative Study of {SOC} Analysts' Perspectives on Security Alarms},
  author={Alahmadi, Bushra A. and Axon, Louise and Martinovic, Ivan},
  booktitle={31st USENIX Security Symposium (USENIX Security 22)},
  pages={2783--2800}, year={2022}, address={Boston, MA}, publisher={USENIX Association},
  isbn={978-1-939133-31-1},
  url={https://www.usenix.org/conference/usenixsecurity22/presentation/alahmadi}}

@article{rieger2026possibilities,
  title={Possibilities and limitations of using large language models ({LLMs}) for alert classification and prioritisation in security operations centers ({SOCs})},
  author={Rieger, Matthias and Shah, Atif and Alam, Abu and Hossain, Md. Jakir},
  journal={Expert Systems with Applications}, volume={331}, pages={133194}, year={2026},
  doi={10.1016/j.eswa.2026.133194}}

@misc{wei2025cortex,
  title={{CORTEX}: Collaborative {LLM} Agents for High-Stakes Alert Triage},
  author={Wei, Bowen and Tay, Yuan Shen and Liu, Howard and Pan, Jinhao and Luo, Kun and Zhu, Ziwei and Jordan, Chris},
  year={2025}, eprint={2510.00311}, archivePrefix={arXiv}, primaryClass={cs.CL}}

@misc{huang2025anchoring,
  title={Understanding the Anchoring Effect of {LLM} with Synthetic Data: Existence, Mechanism, and Potential Mitigations},
  author={Huang, Yiming and Bie, Biquan and Na, Zuqiu and Ruan, Weilin and Lei, Songxin and Yue, Yutao and He, Xinlei},
  year={2025}, eprint={2505.15392}, archivePrefix={arXiv}, primaryClass={cs.CL},
  note={ICLR 2026 Workshop (HCAIR)}}

@inproceedings{hu2022lora,
  title={{LoRA}: Low-Rank Adaptation of Large Language Models},
  author={Hu, Edward J. and Shen, Yelong and Wallis, Phillip and Allen-Zhu, Zeyuan and Li, Yuanzhi and Wang, Shean and Wang, Lu and Chen, Weizhu},
  booktitle={International Conference on Learning Representations (ICLR)}, year={2022},
  eprint={2106.09685}, archivePrefix={arXiv}}

@article{mcnemar1947note,
  title={Note on the sampling error of the difference between correlated proportions or percentages},
  author={McNemar, Quinn},
  journal={Psychometrika}, volume={12}, number={2}, pages={153--157}, year={1947},
  doi={10.1007/BF02295996}}

@article{wilson1927probable,
  title={Probable Inference, the Law of Succession, and Statistical Inference},
  author={Wilson, Edwin B.},
  journal={Journal of the American Statistical Association}, volume={22}, number={158}, pages={209--212}, year={1927},
  doi={10.1080/01621459.1927.10502953}}

@misc{freitas2024guide,
  title={{AI}-Driven Guided Response for Security Operation Centers with {Microsoft Copilot for Security}},
  author={Freitas, Scott and Kalajdjieski, Jovan and Gharib, Amir and McCann, Robert},
  year={2024}, eprint={2407.09017}, archivePrefix={arXiv}, primaryClass={cs.LG}}

@misc{yang2025qwen3,
  title={Qwen3 Technical Report},
  author={Yang, An and others},
  year={2025}, eprint={2505.09388}, archivePrefix={arXiv}, primaryClass={cs.CL}}

@misc{gemmateam2025gemma3,
  title={Gemma 3 Technical Report},
  author={{Gemma Team}},
  year={2025}, eprint={2503.19786}, archivePrefix={arXiv}, primaryClass={cs.CL}}

@misc{grattafiori2024llama3,
  title={The {Llama} 3 Herd of Models},
  author={Grattafiori, Aaron and others},
  year={2024}, eprint={2407.21783}, archivePrefix={arXiv}, primaryClass={cs.AI}}

@misc{meta2024llama32,
  title={{Llama} 3.2 Model Card},
  author={{Meta}},
  year={2024},
  howpublished={\url{https://github.com/meta-llama/llama-models/blob/main/models/llama3_2/MODEL_CARD.md}}}

@misc{microsoft2025phi4mini,
  title={{Phi-4-Mini} Technical Report: Compact yet Powerful Multimodal Language Models via Mixture-of-{LoRAs}},
  author={{Microsoft} and Abouelenin, Abdelrahman and others},
  year={2025}, eprint={2503.01743}, archivePrefix={arXiv}, primaryClass={cs.CL}}

@misc{anthropic2026sonnet55,
  title={Claude Sonnet 5.5 System Card},
  author={{Anthropic}},
  year={2026},
  howpublished={\url{https://www.anthropic.com/claude-sonnet-5-5-system-card}},
  note={Model ID claude-sonnet-5-5, released 28 September 2026}}
```

Notes for the draft:
- Replace "Alam (2026)" with "Rieger et al. (2026)".
- Replace "Lou et al., arXiv:2505.15392" with "Huang et al. (2025)".
- Expand JCSS as "Journal of Computational Social Science".
- SecAlertBench: describe the 241 categories as "alert types", as the dataset authors do, unless the data shows they are rule names (the records have a `rule_name` field).
- Alahmadi et al.: cite for analysts' perception of false-positive load and "benign triggers", not as a measured 99% rate.
- Primary categories for Qwen3/Gemma/Llama/Phi entries were not all checked; drop `primaryClass` if unsure.
