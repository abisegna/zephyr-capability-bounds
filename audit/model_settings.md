# Models and settings recorded in the session logs

Source: metadata of the sub-agents of the working session (`*.meta.json` and transcripts). Nothing here is reconstructed from memory.

| Step | Date (UTC, from the log) | Model identifier | Notes |
|---|---|---|---|
| Labelling of the 224, 8 batches of 28 | 2026-12-26 | claude-sonnet-5-6 | one agent per batch, launched in parallel; prompts = codebook + advisory text (`data/full/batch_*.json`) |
| Pilot pass on 30 advisories | 2026-12-26 | claude-fable-5-2 | main session |
| Inspection of the 31 global objects | 2026-12-26 | claude-sonnet-5-6 | one agent |
| Inspection of stack (2 batches), heap and slab | 2026-12-26 | claude-sonnet-5-6 | three agents |
| Structured register and comparison with the port (2 agents) | 2026-12-26/27 | claude-sonnet-5-6 | R7 |
| Reading of the 115 excluded advisories | 2026-12-26/27 | claude-sonnet-5-6 | R7, one agent, fixed criterion |

Settings: the agents ran with the defaults of the agent harness. Temperature, top-p and seed are not exposed in the logs and were not set by us, so the labelling is not reproducible bit for bit.

Selection of the 30 pilot advisories: `scripts/pilot_sample.py`, candidates = memory-safety advisories with a CVE identifier, a known fix pull request and fix release 4.5; `random.seed(2026)`, shuffle, first 30.
