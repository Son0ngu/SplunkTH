---
description: List every index, its sourcetypes, and the accelerated data models the knowledge plane documents
allowed-tools: Bash(node:*)
---

Run exactly this command and report its output verbatim:

```
node --env-file-if-exists=.env scripts/data-all.ts
```

The `index` and `sourcetype` lines come from live discovery. The `datamodel`
lines are a DOCUMENTED claim from the knowledge plane, not a live acceleration
probe, and the command says so on its `datamodel-src` line — preserve that
distinction when you summarise, and do not call the models "verified live". If
the command exits non-zero, show the error and the exit code.
