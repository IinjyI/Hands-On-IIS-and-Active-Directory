"""Stage build inputs for the documentation site.

The lab notebooks and their Misc/ assets live at the repo root so they stay
directly runnable with Jupyter. This script copies them into docs/labs/
right before `mkdocs build`, without touching the originals. The copies are
gitignored and regenerated on every build (local or CI) — run this first:

    python scripts/prepare_docs.py
    mkdocs build --strict

Misc/ is copied once into docs/labs/Misc/, alongside the notebook copies.
That is NOT where the built site actually needs it, though: mkdocs turns
every "docs/labs/Lab-NN.ipynb" into its own directory, "site/labs/Lab-NN/
index.html", while a plain asset folder like Misc/ is copied verbatim
without that transformation, landing at "site/labs/Misc/" — one level
*above* where each rendered lab page is served from. A relative image
reference written as "Misc/foo.svg" (correct for Jupyter, where Misc/ is a
direct sibling of the notebook) therefore resolves to the wrong,
non-existent path once built ("labs/Lab-11/Misc/foo.svg" instead of
"labs/Misc/foo.svg") — every diagram and animation renders as a broken
image. So after copying, every "](Misc/" markdown link in the staged
copies is rewritten to "](../Misc/", which is correct only from inside the
built site's directory-per-page layout. The Lab-*.ipynb notebooks at the
repo root are never touched — Jupyter still sees the original "Misc/" path.
"""
from pathlib import Path
import shutil

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
LABS_OUT = DOCS / "labs"
MISC_SRC = ROOT / "Misc"
MISC_OUT = LABS_OUT / "Misc"


def main() -> None:
    if LABS_OUT.exists():
        shutil.rmtree(LABS_OUT)
    LABS_OUT.mkdir(parents=True)

    notebooks = sorted(ROOT.glob("Lab-*.ipynb"))
    if not notebooks:
        raise SystemExit(f"no Lab-*.ipynb files found under {ROOT}")

    n_rewritten = 0
    for nb in notebooks:
        dest = LABS_OUT / nb.name
        text = nb.read_text(encoding="utf-8")
        fixed = text.replace("](Misc/", "](../Misc/")
        if fixed != text:
            n_rewritten += 1
        dest.write_text(fixed, encoding="utf-8")
    print(f"copied {len(notebooks)} notebooks -> {LABS_OUT.relative_to(ROOT)} "
          f"({n_rewritten} had Misc/ image links rewritten to ../Misc/)")

    if MISC_SRC.is_dir():
        shutil.copytree(
            MISC_SRC, MISC_OUT,
            # Only diagrams and animations belong on the site; skip any
            # notebook that ends up in Misc/ so it isn't shipped as a stray file.
            ignore=shutil.ignore_patterns("*.ipynb"),
        )
        n_assets = sum(1 for p in MISC_OUT.rglob("*") if p.is_file())
        print(f"copied {n_assets} assets -> {MISC_OUT.relative_to(ROOT)}")
    else:
        print(f"warning: {MISC_SRC} not found, skipping asset copy")


if __name__ == "__main__":
    main()
