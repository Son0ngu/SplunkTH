---
description: Find which index and sourcetype expose a Splunk field, with coverage and sample values
argument-hint: <field-name> [--index <index>]
allowed-tools: Bash(node:*)
---

Run exactly this command and report its output verbatim:

```
node scripts/data-collect.ts $ARGUMENTS
```

Then state in one sentence whether the field exists and where it was found. Do
not invent or extrapolate results, and do not run a different query: the script
is the reading, and its `evidence` line says which plane answered (synthetic
when `SPLUNK_MCP_ENDPOINT` is unset). If the command exits non-zero, show the
error and the exit code rather than describing a result.
