# Second pass on cited source lines: what was re-read and how it was selected

The inspection of the 65 positive predictions was produced by language-model agents. A second pass re-read the cited lines for 22 of the 65. The selection was not random.

| Round | Advisories | How selected |
|---|---|---|
| R2 (5 global objects) | CVE-2026-17051, 6688, 108512, 104377, 12633 | chosen by hand among the 31 global objects; criterion not recorded |
| R5 (14) | stack: 17054, 15894, 12634, 10666, 13214, 18418; heap, slab, pool: 10849, 11809, 10643, 112927, 8718, 13212, 114484, 12052 | verdicts other than "whole object" and the dynamic allocations |
| R7 (4) | 5066 (port source), 13478 and 10645 (slab initialisation), 13215 | cases whose outcome changed or rested on an allocator not measured before |

CVE-2026-12633 was reclassified as a pool after the R2 pass and is not among the 65. The R6 text said "19 of the 65": the correct count at R6 was 18 of the 65 plus the reclassified one. At R7 the count is 22 of the 65 (9 supported, 13 conditional, 0 unresolved).

Who did the second pass: the assisted working session. It is not an independent human check. The paper therefore says "re-read in a second pass" and does not say "checked by the authors". If the authors re-read these lines themselves, the wording can change; that is their statement to make.

Intersection with the executed cases: 7 of the 65 have an executed statement (CVE-2026-76788, 10848, 17054, 19576, 12630, 10773, 95826). Only CVE-2026-17054 is in both sets. Union: 28 of the 65.
