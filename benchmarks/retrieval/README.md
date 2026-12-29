# Step 3: retrieval of CWE / OWASP guidance

Runs on a normal CPU; no model download.

```bash
pip install -r requirements-rag.txt
git clone --depth 1 https://github.com/semgrep/semgrep-rules.git ../semgrep-rules
git clone --depth 1 https://github.com/OWASP/CheatSheetSeries.git ../CheatSheetSeries
python benchmarks/retrieval/evaluate_retrieval.py --rules ../semgrep-rules \
    --cheatsheets ../CheatSheetSeries/cheatsheets --out output/step3/retrieval_scores.json
```

Data: CWE 4.14 (938 entries, package `cwe2` 3.0.0), OWASP Cheat Sheet Series commit b6f92c7
(142 sheets, 2,991 passages, CC BY-SA 4.0), semgrep-rules commit 8eb1ac1 (788 distinct labelled messages).

| Test A: find the CWE from the rule message | hit@1 | hit@3 | hit@5 | hit@10 |
| --- | --- | --- | --- | --- |
| TF-IDF | 0.189 | 0.398 | 0.500 | 0.603 |
| **BM25** | **0.253** | **0.471** | **0.552** | **0.645** |
| LSA + FAISS | 0.187 | 0.322 | 0.459 | 0.604 |

Design decision: Semgrep already reports the CWE number, so the CWE entry is looked up by number.
Search (BM25) is used only for the cheat-sheet passages, skipping sheets for other languages.
The Java filter was added after seeing the unfiltered result; both results are in the JSON file.
Known weakness: the top passages for the XSS rule are not from the XSS cheat sheet (rank 5 or lower).
