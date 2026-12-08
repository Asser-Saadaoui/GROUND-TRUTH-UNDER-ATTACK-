"""Build a .ipynb from a py-percent source (`# %%` cells) and optionally execute it."""
import argparse
from pathlib import Path

import nbformat as nbf


def build(src: Path, dst: Path):
    nb = nbf.v4.new_notebook()
    cells, kind, buf = [], None, []

    def flush():
        if kind is None:
            return
        text = "\n".join(buf).strip("\n")
        if kind == "md":
            cells.append(nbf.v4.new_markdown_cell("\n".join(l[2:] if l.startswith("# ") else l.lstrip("#") for l in text.splitlines())))
        else:
            cells.append(nbf.v4.new_code_cell(text))

    for line in src.read_text().splitlines():
        if line.startswith("# %%"):
            flush()
            kind, buf = ("md" if "[markdown]" in line else "code"), []
        else:
            buf.append(line)
    flush()
    nb.cells = cells
    nb.metadata["kernelspec"] = {"name": "python3", "display_name": "Python 3", "language": "python"}
    nbf.write(nb, dst)
    return nb


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("src"); ap.add_argument("dst"); ap.add_argument("--run", action="store_true")
    a = ap.parse_args()
    nb = build(Path(a.src), Path(a.dst))
    if a.run:
        import nbclient
        nbclient.NotebookClient(nb, timeout=3600, resources={"metadata": {"path": str(Path(a.dst).parent)}}).execute()
        nbf.write(nb, a.dst)
