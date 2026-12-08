# Roadmap tools

`tree_edit.py NODES.yaml EDITS.json`: targeted edits of docs/roadmap/nodes.yaml without re-dumping it. EDITS.json: {"set": {"<id>": {"state": "done", "notes_append": "...", "evidence_add": [...]}}, "add": [ {node}, ... ]}. Run the tech-tree skill build.py and check.py afterwards.
