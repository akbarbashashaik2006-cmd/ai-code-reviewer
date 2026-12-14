# Literature Survey (Week 2): 12-Paper Comparison, Research Gap and Research Questions

Project: AI Software Code Reviewer & Secure Development Agent (UROP, SRM)
Prepared: 7 December 2026, from a web research task. Paper details were checked against
arXiv full text where available; otherwise against IEEE Xplore / ACM / Semantic Scholar abstracts.

Evidence levels: **FT** = read in full text; **ABS** = abstract only; **2nd** = reported by another
paper and not checked in the original. "Not stated" means the source we read does not give it.

## Main conclusion

None of the 12 papers combines all of our planned parts: a security rule engine (Semgrep taint rules)
feeding a code LLM, retrieval over CWE/OWASP guidance, generated fixes checked by re-scan and
compile/tests, a human approval gate, and a four-configuration ablation on a labelled benchmark.
However, recent work outside the 12 papers covers most of these parts one at a time. Our
contribution should therefore be presented as a **controlled, reproducible combination and ablation
study**, not as a new architecture.

## 1. Comparison of the 12 papers

| # | Paper | Venue, year | Task | Method | Language | Data | Key result | Evidence |
|---|---|---|---|---|---|---|---|---|
| 1 | Jaoua, Ben Sghaier, Sahraoui (base paper) | MSR 2025 | Review-comment generation | CodeLlama-7B (QLoRA) + PMD/Checkstyle combined three ways: DAT, analyzer output in the prompt ("RAG"), NCO | Java | 27,267 Java entries; 78,776 augmented; 1,245 test changes | "RAG" best hybrid for accuracy; static analyzers alone still most accurate; human–LLM judge kappa 0.72; DAT rank 1 in 49%, RAG ranks 1–2 in 70% | FT |
| 2 | Ramesh et al. (Ericsson) | ICSME 2025 | Industrial review tool | Gerrit diff → Tree-sitter enclosing method → Llama 2 / Code Llama / Mixtral | Java | Internal; 10 methods; 36 pairwise votes | Code Llama 13B preferred; 4 of 9 developers saved time; about 5–6 s per review | FT |
| 3 | İçöz, Biricik | ISAS 2025 | Defect detection | Fine-tuned CodeBERT / GraphCodeBERT / CodeT5 + 20-rule knowledge map + few-shot | Python (stated) | "CodeXGLUE" defect set (size not stated) | Best accuracy 0.687; reported F1 values do not follow from its precision and recall | FT |
| 4 | Aðalsteinsson et al. | ESEM 2025 | Human–LLM review interaction | o4-mini + LlamaIndex RAG; AI-led vs on-demand modes | Not stated | 7 interviews; 10 developers; 2 PRs | AI-led mode preferred, depending on familiarity and risk; concerns about false positives and trust | FT |
| 5 | Chowdhury et al. | SPARC 2024 | LLMs in code review | Literature, case studies and experimental data (per abstract); names ChatGPT and Bard | Not stated | Not stated | LLMs should complement, not replace, human reviewers | ABS |
| 6 | Sharanarthi, Polineni | MRAI 2025 | Adaptive multi-agent review | Review, bug and security agents + FAISS memory of past interactions + user feedback | Not stated | Not stated | Less redundant feedback (no numbers in abstract) | ABS |
| 7 | Jiao et al. (SCCA) | IEEE MASS 2025 | Security of AI-generated code | AST + LLM + data-flow agents; remediation-ready reports; Claude-4, GPT-4o | Not stated | "Diverse project types" | Claude-4 best; "high remediation success" (no numbers) | ABS |
| 8 | Saleem et al. | SATC 2026 | Agentic review with verification | LangGraph; Bandit + LLM; RAG over pull-request history; critic; human-in-the-loop | Python | Deliberately vulnerable Python samples | Critic cut false positives by 40%; line accuracy 67% → 92%; hallucination 32% → 18% | ABS |
| 9 | Liang et al. | ASE Workshops 2024 | Vulnerability detection | Code Property Graph + CodeBERT + adaptive attention / GCN | Big-Vul, C/C++ (2nd) | "Real vulnerability datasets" | F1 82.9% | ABS / 2nd |
| 10 | Zhao et al. (MGVul) | APSIPA ASC 2024 | Multi-granularity detection | Call graph of the project; mixture-of-experts GNN | Not found | Not found | +7.99% average function-level F1 from inter-function calls | ABS |
| 11 | Germano et al. | IEEE Access 2025 | Systematic review: detect, repair, explain with LLMs | Systematic review | Multiple | 208 studies (2nd) | Detection dominates; repair and explanation under-explored | ABS / 2nd |
| 12 | Bassi, Singh | IEEE Access 2023 | Systematic review: vulnerability prediction | Systematic review, 2000–2022 | Multiple | Count not found | Covers features, resampling, tuning, ML vs DL | ABS |

### Checks of claims from our Review 1 slides

| Slide claim | Verdict |
|---|---|
| [5] used ChatGPT and Bard | Confirmed (named in the abstract; no experiments with metrics described) |
| [7] SCCA uses AST, LLM and data-flow components | Confirmed |
| [8] uses LangGraph, RAG, a critic and human oversight | Confirmed, with a correction: its RAG retrieves pull-request history, not security guidance; static analysis is Bandit |
| [9] uses Code Property Graphs and CodeBERT | Confirmed |
| [11] reviewed 208 studies | Probably correct (from a later review's table); check the methods section of [11] |

## 2. Closest designs compared with our plan

| Our component | [6] | [7] SCCA | [8] Saleem et al. | Our plan |
|---|---|---|---|---|
| Static analysis + LLM | Partial (tool not stated) | Yes (AST + data-flow + LLM) | Yes (Bandit + LLM) | Semgrep taint rules + Qwen2.5-Coder |
| Retrieval of CWE / OWASP guidance | No (user-interaction memory) | Not stated | No (PR history) | FAISS over CWE entries + OWASP Cheat Sheets |
| Fix generation | Not stated | Yes | Not stated | Yes |
| Fix verification (re-scan + compile/tests) | Not stated | Not stated | Checks findings, not fixes | Yes |
| Human approval | No | No (automatic) | Yes | Yes |
| Ablation on a public labelled benchmark | No | Benchmark not stated | Ablation on unnamed samples | Four configurations on OWASP Benchmark v1.2 (+ Vul4J) |

## 3. Related work outside the 12 papers

- **LLM triage of static-analysis false positives on OWASP Benchmark v1.2:** Wagner et al., IEEE ISI 2025
  (arXiv:2506.16899); "Sifting the Noise" (arXiv:2601.22952); ZeroFalse (arXiv:2510.02534, CWE-specific prompts).
- **LLM-assisted static analysis for Java:** IRIS (ICLR 2025, arXiv:2405.17238), on CWE-Bench-Java.
- **Test-verified LLM vulnerability repair:** Wu et al., ISSTA 2023 (arXiv:2305.18607) on Vul4J;
  PredicateFix (arXiv:2503.12205).
- **Repair with static re-scan / staged validation:** Murugesan et al., MDPI J. Cybersecurity and Privacy
  6(6):198, 2026 (Semgrep re-scan); "AI-Driven Security Code Review for Distributed Digital Services",
  MDPI Information 17(11):1152, 2026 (C/C++, CodeQL re-assessment and expert approval); FDSP,
  MDPI J. Cybersecurity and Privacy 5(4):110, 2025.

## 4. Research gap (stated with care)

Across the 12 papers, security-oriented hybrid reviewers ([6], [7], [8]) are evaluated on unnamed or
private samples, with no precision/recall/FPR on a public CWE-labelled benchmark and no verified fix
validity reported in their abstracts. The code-review papers ([1]–[4]) measure comment quality, not
vulnerability ground truth. The reviews ([11], [12]) say repair and explanation are less studied than
detection.

Outside these papers, LLM triage of static-analysis alerts on OWASP Benchmark and test-verified LLM
repair on Vul4J are each established. **We found no study that, within one open-weight Java pipeline,
separates the contributions of (a) a taint-mode rule engine, (b) LLM triage and (c) CWE/OWASP-grounded
retrieval plus fix verification, using a four-configuration ablation that measures detection and fix
validity together, with human approval as the final gate.**

This field moves fast and our search was targeted, not systematic. The gap must be re-checked before
submission and phrased as "we found no study that ...".

## 5. Research questions

- **RQ1 (triage effect):** On OWASP Benchmark v1.2, how much does LLM triage reduce Semgrep's
  false-positive rate (configuration 3 vs 1), how much recall does it cost, and how do both compare
  with the LLM alone (configuration 2)?
- **RQ2 (grounding effect):** Does CWE/OWASP retrieval with verification (configuration 4 vs 3) further
  improve precision, F1 and rated explanation usefulness, and at what runtime cost?
- **RQ3 (fix validity):** What share of LLM-generated fixes compile, clear the Semgrep re-scan without new
  findings and pass the available tests (Vul4J), and how many invalid fixes does verification stop before
  they reach the human approver?

## 6. Benchmarks

| Benchmark | Facts (official sources) | Use in our project |
|---|---|---|
| OWASP Benchmark for Java v1.2 | 2,740 servlet test cases, 11 categories, each a real vulnerability or a false-alarm trap; score = TPR − FPR | Main detection benchmark (Step 1 done) |
| Juliet Test Suite, Java 1.3 | 28,881 test cases under 112 CWEs (NIST SARD page; NIST TN 1995 reports 28,886) | Secondary, per-CWE recall |
| Vul4J | 79 reproducible Java vulnerabilities from 51 projects, 25 CWEs, with proof-of-vulnerability tests | Fix validity |
| CVEfixes | First release: 5,365 CVEs, 1,754 projects, 180 CWEs | Real-world examples only, not for precision/FPR |

## References (the 12 papers)

1. I. Jaoua, O. Ben Sghaier, H. Sahraoui, MSR 2025, doi:10.1109/MSR66628.2025.00038 (arXiv:2502.06633).
2. S. Ramesh et al., ICSME 2025, doi:10.1109/ICSME64153.2025.00061 (arXiv:2507.19115).
3. B. İçöz, G. Biricik, ISAS 2025, doi:10.1109/ISAS66241.2025.11101776 (arXiv:2507.18476).
4. F. S. Aðalsteinsson et al., ESEM 2025, doi:10.1109/ESEM64174.2025.00013 (arXiv:2505.16339).
5. M. S. S. Chowdhury et al., SPARC 2024, doi:10.1109/SPARC61891.2024.10829223.
6. T. Sharanarthi, S. Polineni, MRAI 2025, doi:10.1109/MRAI65197.2025.11135756.
7. R. Jiao et al., IEEE MASS 2025, doi:10.1109/MASS66014.2025.00089.
8. A. Saleem et al., IEEE SATC 2026, doi:10.1109/SATC69565.2026.11542535.
9. C. Liang et al., ASE Workshops 2024, doi:10.1145/3691621.3694950.
10. X. Zhao et al., APSIPA ASC 2024, doi:10.1109/APSIPAASC63619.2025.10849117.
11. L. B. Germano et al., IEEE Access 13, 2025, doi:10.1109/ACCESS.2025.3631363.
12. D. Bassi, H. Singh, IEEE Access 11, 2023, doi:10.1109/ACCESS.2023.3312613.

## To do before the final paper

Get full text of [5]–[12] through the SRM library (IEEE Xplore) and fill the "not stated" cells,
especially [8]'s model and sample size, [7]'s datasets and remediation rate, and the 208-study count in [11].
