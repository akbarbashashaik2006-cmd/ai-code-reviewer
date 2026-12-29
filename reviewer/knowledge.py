"""Stage 6 - Retrieval of secure-coding guidance (the "R" in RAG).

Knowledge sources
- CWE 4.14 weakness entries (from the `cwe2` Python package; CWE is a MITRE list).
- OWASP Cheat Sheet Series (cloned from GitHub; CC BY-SA 4.0).

Every CWE entry is one document. Every cheat sheet is split at its headings into passages.
Three simple search methods can be compared: TF-IDF, BM25, and LSA vectors in a FAISS index.
None of them needs a GPU or a model download.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

import numpy as np
from sklearn.feature_extraction.text import ENGLISH_STOP_WORDS, TfidfVectorizer

MAX_PASSAGE_WORDS = 220
MIN_PASSAGE_WORDS = 25


@dataclass
class Document:
    id: str        # "CWE-89" or "SQL_Injection_Prevention#Defense Option 1"
    source: str    # "CWE" or the cheat sheet's name
    title: str
    text: str


def tokenize(text: str) -> list[str]:
    """Lower-case words; camelCase names are split (executeQuery -> execute query)."""
    text = re.sub(r"([a-z])([A-Z])", r"\1 \2", text)
    return [w for w in re.findall(r"[a-z][a-z0-9]+", text.lower()) if w not in ENGLISH_STOP_WORDS]


# ---------------------------------------------------------------- loading
def _clean(element: ET.Element | None) -> str:
    return " ".join("".join(element.itertext()).split()) if element is not None else ""


def load_cwe() -> tuple[list[Document], dict[str, set[str]]]:
    """Return the CWE documents and, for each CWE, its direct parents and children."""
    import cwe2
    xml_path = next(Path(cwe2.__file__).parent.rglob("cwec_v*.xml"))
    root = ET.parse(xml_path).getroot()
    ns = {"c": root.tag.split("}")[0].strip("{")}
    docs, neighbours = [], {}
    for w in root.findall("c:Weaknesses/c:Weakness", ns):
        if w.get("Status") == "Deprecated":
            continue
        cwe_id = f"CWE-{w.get('ID')}"
        terms = " ".join(_clean(t) for t in w.findall("c:Alternate_Terms/c:Alternate_Term/c:Term", ns))
        fixes = " ".join(_clean(m) for m in w.findall("c:Potential_Mitigations/c:Mitigation/c:Description", ns))
        text = " ".join([_clean(w.find("c:Description", ns)), _clean(w.find("c:Extended_Description", ns)), terms, fixes])
        docs.append(Document(cwe_id, "CWE", w.get("Name", ""), text))
        for rel in w.findall("c:Related_Weaknesses/c:Related_Weakness", ns):
            if rel.get("Nature") == "ChildOf" and rel.get("View_ID") == "1000":
                parent = f"CWE-{rel.get('CWE_ID')}"
                neighbours.setdefault(cwe_id, set()).add(parent)
                neighbours.setdefault(parent, set()).add(cwe_id)
    return docs, neighbours


def load_cheat_sheets(folder: Path) -> list[Document]:
    """Split each cheat sheet at its headings; long sections are cut into smaller passages."""
    docs = []
    for path in sorted(folder.glob("*_Cheat_Sheet.md")):
        name = path.stem.replace("_Cheat_Sheet", "").replace("_", " ")
        heading, lines, sections, in_code = "Introduction", [], [], False
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.lstrip().startswith("```"):
                in_code = not in_code
            match = None if in_code else re.match(r"#{1,4}\s+(.*)", line)
            if match:
                sections.append((heading, lines))
                heading, lines = match.group(1).strip(), []
            else:
                lines.append(line)
        sections.append((heading, lines))
        for heading, lines in sections:
            if heading.lower() in ("references", "related articles", "authors and primary editors"):
                continue
            words = "\n".join(lines).split(" ")
            for part, start in enumerate(range(0, len(words), MAX_PASSAGE_WORDS)):
                chunk = " ".join(words[start:start + MAX_PASSAGE_WORDS]).strip()
                if len(chunk.split()) >= MIN_PASSAGE_WORDS:
                    docs.append(Document(f"{name}#{heading}" + (f" ({part + 1})" if part else ""), name, heading, chunk))
    return docs


# ---------------------------------------------------------------- searching
class Searcher:
    """search(query, k) returns [(document, score), ...], best first."""

    def __init__(self, docs: list[Document], method: str = "bm25", dimensions: int = 200):
        self.docs, self.method = docs, method
        texts = [f"{d.source if d.source != 'CWE' else ''} {d.title} {d.text}" for d in docs]
        if method == "bm25":
            from rank_bm25 import BM25Okapi
            self.bm25 = BM25Okapi([tokenize(t) for t in texts])
            return
        self.vectorizer = TfidfVectorizer(tokenizer=tokenize, token_pattern=None, lowercase=False, sublinear_tf=True)
        self.matrix = self.vectorizer.fit_transform(texts)
        if method == "lsa":
            import faiss
            from sklearn.decomposition import TruncatedSVD
            self.svd = TruncatedSVD(n_components=min(dimensions, len(docs) - 1), random_state=0)
            vectors = self.svd.fit_transform(self.matrix).astype("float32")
            faiss.normalize_L2(vectors)
            self.index = faiss.IndexFlatIP(vectors.shape[1])
            self.index.add(vectors)
        elif method != "tfidf":
            raise ValueError(f"Unknown method: {method}")

    def search(self, query: str, k: int = 5) -> list[tuple[Document, float]]:
        if self.method == "lsa":
            import faiss
            vector = self.svd.transform(self.vectorizer.transform([query])).astype("float32")
            faiss.normalize_L2(vector)
            scores, order = self.index.search(vector, k)
            return [(self.docs[i], float(s)) for i, s in zip(order[0], scores[0])]
        if self.method == "bm25":
            scores = self.bm25.get_scores(tokenize(query))
        else:
            scores = (self.matrix @ self.vectorizer.transform([query]).T).toarray().ravel()
        order = np.argsort(-scores, kind="stable")[:k]
        return [(self.docs[i], float(scores[i])) for i in order]


# ---------------------------------------------------------------- guidance for one finding
# Cheat sheets written for another language or framework are skipped for Java code.
NOT_FOR_JAVA = {"Ruby on Rails", "Django Security", "Django REST Framework", "Symfony", "Laravel",
                "Nodejs Security", "NodeJS Docker", "NPM Security", "PHP Configuration", "DotNet Security",
                "C-Based Toolchain Hardening", "React Security", "JavaScript and TypeScript Security"}


def sheets_for_java(sheets: list[Document]) -> list[Document]:
    return [d for d in sheets if d.source not in NOT_FOR_JAVA]


class GuidanceStore:
    """CWE text is looked up by its number (Semgrep already gives it); only the
    cheat-sheet passages need searching."""

    def __init__(self, cheat_sheet_folder: Path, method: str = "bm25"):
        docs, _ = load_cwe()
        self.cwe = {d.id: d for d in docs}
        self.searcher = Searcher(sheets_for_java(load_cheat_sheets(cheat_sheet_folder)), method)

    def for_finding(self, cwe_id: str, message: str, passages: int = 2, max_words: int = 150) -> tuple[str, list[str]]:
        """Return the guidance text for the prompt and the ids of the sources used."""
        entry = self.cwe[cwe_id]
        definition = " ".join(entry.text.split()[:60])
        blocks, sources = [f"[{cwe_id}] {entry.title}: {definition}"], [cwe_id]
        for doc, _ in self.searcher.search(f"{entry.title} {message}", passages):
            blocks.append(f"[OWASP {doc.source} - {doc.title}] " + " ".join(doc.text.split()[:max_words]))
            sources.append(doc.id)
        return "\n\n".join(blocks), sources
