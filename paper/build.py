"""Build paper/main.tex into paper/main.pdf if a LaTeX toolchain exists."""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

PAPER_DIR = Path(__file__).resolve().parent


def main() -> int:
    # Ensure tables, figures, and numbers.tex macros are fresh
    gen_script = PAPER_DIR.parent / "scripts" / "generate_paper_artifacts.py"
    if gen_script.exists():
        subprocess.run([sys.executable, str(gen_script)], check=True)

    tectonic = shutil.which("tectonic")
    latexmk = shutil.which("latexmk")
    pdflatex = shutil.which("pdflatex")
    bibtex = shutil.which("bibtex")

    if tectonic:
        cmd = [tectonic, "main.tex"]
        print("Running:", " ".join(cmd))
        return subprocess.run(cmd, cwd=PAPER_DIR).returncode

    if latexmk:
        cmd = [latexmk, "-pdf", "-interaction=nonstopmode", "main.tex"]
        print("Running:", " ".join(cmd))
        return subprocess.run(cmd, cwd=PAPER_DIR).returncode

    if pdflatex:
        for step in (
            [pdflatex, "-interaction=nonstopmode", "main.tex"],
            *([[bibtex, "main"]] if bibtex else []),
            [pdflatex, "-interaction=nonstopmode", "main.tex"],
            [pdflatex, "-interaction=nonstopmode", "main.tex"],
        ):
            print("Running:", " ".join(step))
            res = subprocess.run(step, cwd=PAPER_DIR)
            if res.returncode != 0:
                return res.returncode
        return 0

    print("NO_LATEX_TOOLCHAIN: Neither pdflatex, latexmk, nor tectonic was found on PATH.")
    print("LaTeX sources, tables (paper/tables/), and PDF figures (paper/figures/) are ready to compile.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
