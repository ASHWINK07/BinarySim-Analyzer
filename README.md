# 🧩 Binary Similarity Detection for Non-Stripped Binaries

This repository implements a **modular binary similarity analysis framework** designed to compare **non-stripped binaries** across versions and compiler optimizations.  
It performs *static feature extraction* and *multi-dimensional comparison* across control flow, call graphs, library imports, static strings, and semantic information — enabling identification of code similarity without requiring debug symbols or source code.

---

## 🚀 Overview

Binary similarity detection is crucial in:
- Reverse engineering
- Malware variant analysis
- Vulnerability detection
- Code reuse and plagiarism identification

Unlike dynamic approaches, this tool works **purely statically** — using `angr`, `networkx`, and transformer models to compute similarity across multiple structural and semantic dimensions.  
The tool was tested using **Linux core utility packages (coreutils, diffutils, findutils, putty, gmp)** compiled at optimization levels **O0–O3**, focusing on *non-stripped binaries*.

---

## ⚙️ Design & Architecture

The framework follows a **modular analysis pipeline** — each module extracts and compares one class of binary features.  

| Module | File | Purpose |
|--------|------|----------|
| **Control Flow Graph Analysis** | `CFGMetrics.py` | Builds and compares CFGs from binaries using `angr`. Computes average degree, cyclomatic complexity, and graph density per function. |
| **Named Call Graph Comparison** | `call_graphs.py` | Extracts and compares function call graphs using `networkx`, calculating Jaccard similarity between edges. |
| **Imported Library Similarity** | `lib_similarity.py` | Compares imported symbols (e.g., `printf`, `malloc`) using set overlap. Useful for external dependency similarity. |
| **Static String Analysis** | `static_strings.py` | Extracts readable ASCII strings from `.text`, `.rodata`, `.data`. Cleans, filters, and computes Jaccard similarity. |
| **Semantic String Similarity** | `semantic_similarity.py` | Uses `sentence-transformers` (e.g., `cross-encoder/stsb-roberta-large`) to encode help or documentation strings semantically. |
| **Function Name Overlap** | `unique_func.py` | Checks overlap in user-defined function names, excluding compiler-generated functions (`_init`, `_start`, etc.). |
| **Driver / Orchestrator** | `binary_similarity_compare.py` | Entry point for end-to-end similarity computation. Aggregates results from all modules. |
| **Utility and Support Modules** | Various (`utility.py`, `featureGen.py`, etc.) | Helpers for file parsing, CFG normalization, feature computation, and result aggregation. |

---

## 🧠 How It Works

1. **Binary Preprocessing**
   - Load both binaries using `angr.Project`.
   - Extract functions, control flow graphs, and imports.
   - Filter compiler-added functions.

2. **Feature Extraction**
   - Generate CFG metrics per function (`avg_degree`, `density`, `complexity`).
   - Extract named call graphs and imported symbols.
   - Extract static and help strings using regex filters.

3. **Feature Comparison**
   - Compute pairwise similarity across:
     - CFG vectors → Euclidean/cosine distance  
     - Call graph edges → Jaccard index  
     - Libraries → Jaccard overlap  
     - Strings → Jaccard & semantic cosine  
     - Function names → set overlap  

4. **Aggregation**
   - Each similarity is normalized to `[0,1]`.
   - A weighted final similarity score is computed.

---

## 🧰 Requirements

Install Python ≥ 3.8 and dependencies:

```bash
pip install angr networkx grakel scikit-learn sentence-transformers numpy matplotlib tqdm
