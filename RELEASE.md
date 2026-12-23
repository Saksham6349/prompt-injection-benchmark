# Release & Reproduction Guide

## 1. Installation

```bash
git clone <repo-url>
cd Capstone
python -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## 2. Run Oracle Gates

```bash
python scripts/run_oracle_eval.py
python scripts/run_injecagent_oracle.py
```

## 3. Run Test Suite

```bash
pytest -q
```
Expected: **169 passed**.

## 4. Build Paper & Verify Numbers

```bash
python scripts/generate_paper_artifacts.py
python scripts/generate_paper_tables.py
python paper/build.py
python paper/check_numbers.py
python scripts/check_secrets.py
```
Overleaf bundle: `paper/overleaf.zip` (contains `main.tex`, `refs.bib`, `tables/`, `figures/`).
