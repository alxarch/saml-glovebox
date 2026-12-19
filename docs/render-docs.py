#!/usr/bin/env python3
"""Writes one HTML page that shows openrpc.json for a person to read.

    python3 docs/render-docs.py OUTPUT.html

The page has the document in it, loads nothing from the network and needs no server. It has no <html>, <head> or <body>
tag: the place that shows it adds them. To see it in a browser as a file, the browser adds
them too.
"""

import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
TEMPLATE = (HERE / "docs-template.html").read_text()


def main():
    document = json.loads((HERE.parent / "openrpc.json").read_text())
    # "</" must not be in a script element as text.
    text = json.dumps(document, ensure_ascii=False).replace("</", "<\\/")
    pathlib.Path(sys.argv[1]).write_text(TEMPLATE.replace("/*OPENRPC*/null", text))


if __name__ == "__main__":
    main()
