"""Give every UUID path parameter of the OpenAPI copy ZAP imports a concrete example value (stdlib only).

The importer otherwise substitutes the literal parameter name ("id", "offering_id"), which the typed ``<uuid:...>`` URL
converters answer with 404 before any view, permission or scoping code runs. With a well-formed UUID the request reaches
the application. ``offering_id`` and ``user_id`` get real ids from the demo data; the other parameters get a random UUID
that no row has (the view answers 404 after its scope check, which is still the code worth fuzzing).

usage: prepare_openapi.py <openapi.yaml> <out.yaml> <offering-uuid> <user-uuid>
"""

from __future__ import annotations

import re
import sys
import uuid

src, dst, offering_id, user_id = sys.argv[1:5]
for value in (offering_id, user_id):
    uuid.UUID(value)
unknown = str(uuid.uuid4())
examples = {"offering_id": offering_id, "user_id": user_id}
lines = src and open(src, encoding="utf-8").read().splitlines()
out, i, patched = [], 0, 0
while i < len(lines):
    out.append(lines[i])
    match = re.fullmatch(r"(\s*)name: (id|pk|\w+_id)", lines[i])
    if match and i > 0 and lines[i - 1].strip() == "- in: path":
        out.append(f"{match.group(1)}example: {examples.get(match.group(2), unknown)}")
        patched += 1
    i += 1
open(dst, "w", encoding="utf-8").write("\n".join(out) + "\n")
print(f"prepare_openapi: {patched} path parameters given example values")
