# Capability bounds in Zephyr RTOS: research archive

Data, scripts, test programs and logs of the manuscript

> Andrea Bisegna, Tahir Ahmad, Silvio Ranise. *Capability bounds in Zephyr RTOS: a network buffer experiment and an exploratory analysis of security advisories.*

The manuscript is under submission and has no DOI yet. `VERSION.txt` gives the label of this copy.

One command regenerates every table of the paper from the delivered inputs and checks it (section 1):

    bash reproduce.sh

## Guide: from the paper to the files

Each row gives a part of the paper, the files that hold its numbers, and the script that writes or checks them. Paths start at the root of the archive; `full/` stands for `data/full/` and `run/` for `cheri/run/`. Scripts without a folder are in `scripts/`. The rows marked *container* come from experiments in emulation: their logs are delivered and `reproduce.sh` reads them, and section 6 says how they were run.

| Paper | Content | Files | Written or checked by |
|---|---|---|---|
| Sec. 1, Fig. 1 | advisories per year | `draft/fig_years.pdf`, `draft/figures/src/data.json` | `draft/figures/src/make_data.py`, `make_figures.py` |
| Sec. 3, Table 1 | related studies | text of `draft/03-related.tex` | none |
| Sec. 4, Fig. 2 | steps of the study | drawn in `draft/04-methodology.tex` | none |
| Sec. 4.1 | corpus: 435 advisories, 339 of 2026, 224 by CWE; advisories that share a fix | `data/advisories.json`, `full/common_cause_groups.csv`, `full/excluded_screen.csv` | `excluded_check.py` |
| Sec. 4.2, Table 2 | codebook and labels | `full/codebook.md`, `full/batch_*.json`, `full/out_*.json`, `full/classification_224.csv` | `merge_full.py` |
| Sec. 4.2 | pilot of 30, presence sample of 40, three advisories reproduced with sanitizers | `data/pilot/`, `data/presence*.{json,csv}`, `data/source/`, `repro/` | `pilot_sample.py`, `presence.py`; `repro/run.sh` (*container*, `docker/`) |
| Sec. 4.2 | the 30 advisories outside the CWE filter, extended set of 254 | `full/excluded30/`, `full/excluded_reading.csv` | `excluded30.py` |
| Sec. 4.3 | outcome rules and refinements of the labels | `full/classification_224_current.csv` (column `rule_outcome_current`), `full/refinement_2026-12-26.csv`, `full/label_transitions.csv` | `current_labels.py` |
| Sec. 4.4 | versions, boards, environment | section 6 of this file, `run/env_manifest_R12.log`, `docker/` | none |
| Sec. 5.1, Table 3 | bounds given by the three allocators; out-of-bounds operations on a buffer | `run/netbuf_pools.log`, `run/netbuf_overflow.log`, `run/bounds_probe.log`, `run/samples/` | `run/run_probe.sh` (*container*) |
| Sec. 5.1 | buffer library suite, 17 of 17 with both allocators | `run/suite_netbuf.log` | `run/suite_netbuf.sh` (*container*) |
| Sec. 5.1, Table 4 | packet suite of the network stack | `run/suite_net_R10b.log`, `run/suite_net_R10c.log`, `run/suite_net_control_R8.log`, `full/tests/NETWORK_SUITE_R10.md` | `run/suite_net_R10*.sh` (*container*); `verify_tables.py` |
| Sec. 5.1, Table 5 | UDP, TCP and IPv6 suites | `full/tests/traffic_runs.csv`, `full/tests/traffic_summary.csv`, `run/traffic*_R11.log`, `full/tests/NETWORK_TRAFFIC_R11.md` | `run/traffic_all*_R11.sh` (*container*); `traffic_register.py` |
| Sec. 5.1, Fig. 3 | layout of a fixed pool | drawn in `draft/05-results.tex` | none |
| Sec. 5.1, Table 6 | cost of per-buffer bounds | `full/cost_pairs.csv`, `run/netbuf_cost_R7.log`, `run/netbuf_cost_disasm.log`, `cheri/patches/net_buf_fixed_bounds.diff` | `run/cost_netbuf.sh` (*container*); `cost_pairs.py` |
| Sec. 5.2, Fig. 4 | classes of the 224, age of the defects | `full/classification_224_current.csv`, `draft/fig_age.pdf`, `data/tags.txt` | `draft/figures/src/make_data.py`, `make_figures.py` |
| Sec. 5.3, Table 7 | user threads and kernel | `full/classification_224_current.csv` | `verify_tables.py` |
| Sec. 5.4, Tables 8 and 9 | rules and baseline estimate by attack vector | `full/classification_224_current.csv`, `full/scenarios_summary.json` | `scenarios.py`, `verify_tables.py` |
| Sec. 5.4, Table 10 | inspection of the 65 predicted as stopped | `full/inspection.csv`, `full/inspection_variants.csv`, `full/strict_count.json`, `full/objects_check/` | `build_inspection.py`, `strict_count.py` |
| Sec. 5.4, Table 11 | rules against source reading, 117 spatial advisories | `full/reconciliation_117.csv`, `full/reconciliation_matrix.csv`, `full/negatives_check/` | `reconcile_117.py` |
| Sec. 5.4, Table 12 | sensitivity to which readings are counted | `full/readings_sensitivity.{csv,json}`, `full/excluded30/` | `readings_sensitivity.py`, `scenarios_254.py` |
| Sec. 5.4, Table 13; App. B, Table B1 | statements run in two builds, and their links to advisories | `full/tests/test_links.csv`, `full/tests/test_variants.csv`, `full/tests/tests_summary.json`, `full/executions.csv`, `full/tests/expectations_R9.csv`, `run/paired_R9.log`, `run/links_R9.log`, `run/samples/cases_R9/` | `run/paired_R9.sh`, `run/links_R9.sh` (*container*); `tests_register.py` |
| Sec. 5.5, Tables 14 and 15 | cost of the defences on Cortex-M3 and RISC-V | `overhead/arm_rows.txt`, `overhead/riscv_rows.txt`, `overhead/app/` | `overhead/run_arm.sh`, `overhead/run_riscv.sh` (*container*); `overhead/table.py` |
| Sec. 6 | which advisories have a second reading or an execution | `full/evidence_coverage.csv`, `full/subsets.csv` | `coverage.py`, `subsets.py` |
| App. A, Table A1 | sensitivity grids | `full/scenarios_*.csv`, `full/tipping_points.csv`, `full/excluded30/scenarios_254_summary.json` | `scenarios.py`, `tipping.py`, `scenarios_254.py` |
| every table with numbers | each numeric cell against the regenerated data | `draft/05-results.tex`, `draft/09-appendix.tex` | `verify_tables.py` |

## 1. From start to finish

    bash reproduce.sh            # tables, registers, checks, unit tests: Python 3.9 or later, no package, no network
    bash reproduce.sh figures    # also the three figures (matplotlib; PYTHON=<interpreter> selects a Python that has it)
    bash reproduce.sh pdf        # also the PDF of the paper, with the figures of the archive (latexmk and a TeX distribution)
    bash reproduce.sh all        # figures, then the PDF

The command reruns every script of the analysis on the delivered inputs, compares each numeric cell of the tables of the paper with the regenerated data (`scripts/verify_tables.py`), runs the unit tests of the audit scoring on fictitious data, and compares the regenerated files with `MANIFEST.sha256`. It ends with `REPRODUCTION OK` and exit code 0, or names what failed.

It does not rerun the experiments on the port. Those need the container of section 6; their logs are delivered and are the inputs of the registers.

Four things are different and are kept apart here:

| What | State in this archive |
|---|---|
| Re-analysis of the frozen data: labels, registers, tables, checks, PDF | rerun by `reproduce.sh`; verified on a clean copy |
| Original sampling: the pilot of 30 and the presence sample of 40 | regenerated without network by `scripts/pilot_sample.py` and `scripts/presence.py` from the frozen list in `data/source/`, and compared with the delivered samples |
| Labelling and source readings with a language model | not rerun and not reproducible bit for bit (default sampling, no seed); inputs, codebook and raw outputs are delivered |
| Experiments in emulation | not rerun by `reproduce.sh`; logs delivered. Rebuilding the environment (section 6) was done once, on one arm64 host, and was not repeated from this archive |

`MANIFEST.sha256` shows that the files are those we delivered. It is not evidence of how they were first produced.

## 2. Layout

| Folder | Content |
|---|---|
| `draft/` | LaTeX sources of the paper, bibliography, class and style files, the figures as PDF, `figures/src/` with the scripts and the data of the figures |
| `data/` | raw corpus (`advisories.json`, pages `adv_1..5.json`), release tags, pilot sample with the patches (`pilot/`), the frozen vulnerability list behind the two samples (`source/`, with its provenance) |
| `data/full/` | labelling inputs and outputs, labels, refinements, inspection and reconciliation registers, scenarios, the 30 excluded candidates, test registers |
| `scripts/` | every script of the analysis and of the audit; each finds its inputs by a path relative to its own file |
| `audit/`, `audit_packages/` | protocol, instructions, blank sheets and packages of the human audit, with the key of the study |
| `cheri/run/` | scripts, configurations, sample programs and logs of the experiments on CHERI-Zephyr; `cheri/patches/` has the change to the allocator |
| `overhead/` | workload, scripts and raw rows of the cost measurement of the other defences (Arm Cortex-M3 and RISC-V) |
| `repro/` | three advisories reproduced on the native simulator with the sanitizers |
| `docker/` | recipe of the container used for `overhead/` and `repro/` |

`audit_packages/coordinator/audit/key_do_not_open/` holds the labels of the study. Whoever rates the advisories must receive only a folder under `audit_packages/raters_full/` or `audit_packages/raters_reduced/`, never this archive.

## 3. Data: origin and refinements

1. `data/advisories.json`: the 435 security advisories of the repository `zephyrproject-rtos/zephyr`, downloaded on 26 December 2026 through the GitHub interface for repository security advisories. `scripts/excluded_check.py` rebuilds the corpus from it: published in 2026 and at least one of 40 memory-safety CWE identifiers, 224 advisories.
2. Labelling. `data/full/codebook.md` is the instruction text given to the model; `data/full/batch_0..7.json` are the inputs (identifier, CWE, severity, summary and text of each advisory) and `out_0..7.json` the outputs. `scripts/merge_full.py` checks the values and writes `classification_224.csv`. The wrapper text of the sessions around the codebook was not saved as a file; the codebook and the two sides of every batch are complete.
3. Refinements. `refinement_2026-12-26.csv` changes the object label of 5 advisories after the inspection of the pools. `classification_224.csv` is history and is never overwritten: its columns `oggetto` and `cheri` predate the inspection. `scripts/current_labels.py` writes `classification_224_current.csv` with four more columns, and every other script reads these:

   | Column | Meaning |
   |---|---|
   | `object_current` | object label after the inspection of the pools and the 5 refinements |
   | `rule_label_current` | label of the baseline rule after the same steps, in the vocabulary of the history column |
   | `rule_outcome_current` | the five groups of the paper: `stopped` 65, `not_stopped` 97, `separate` 27 (null dereferences, reported apart), `undetermined` 20, `scenario` 15 (unvalidated user pointers) |
   | `refined` | `yes` for the 5 advisories |

   The labels are in Italian in the history columns (`fermata` = stopped, `non fermata` = not stopped, `non fermata (pool)` = not stopped because of a fixed pool, `dipende` = undetermined, `trap, esito invariato` = null dereference, `fermata per costruzione` = stopped by construction, the user-pointer scenario). `audit/MAPPING.md` maps the other fields.
4. Source reading. `inspection.csv` and `inspection_variants.csv` (the 65 positive predictions), `reconciliation_117.csv` (all the spatial advisories), with their inputs and verdicts in `objects_check/`, `negatives_check/` and the two dated files of 27 December. These are model-assisted readings that the authors reviewed without blinding.
5. The 30 advisories outside the CWE filter: `excluded_screen.csv`, `excluded_reading.csv`, `excluded30/` (inputs, two passes, differences, the extended set of 254).
6. Sensitivity: `scenarios_*.csv`, `tipping_points*.csv`, `readings_sensitivity.*`, `subsets.*`.

7. Samples. `data/source/README.md` describes the frozen list and the two samples drawn from it. Pilot: `data/pilot/candidates_129.csv` is the frame, `pilot.json` the 30 selected, with one patch file each. The patch of CVE-2026-82389 is an empty file: the download returned nothing on 26 December 2026 and was not repeated; the labels of that advisory rest on its text. Presence: `data/presence_frame.csv` is the frame of 239 entries, `presence.json` the 40 selected with the verdict of the comparison, `presence_in_corpus.csv` the 29 that are in the corpus (17 vulnerable code present, 3 file missing, 9 unclear; 3 also in the pilot).

Advisory text is data. Some advisories contain imperative sentences; no script executes anything from them.

## 4. Scripts and what they write

| Script | Writes |
|---|---|
| `merge_full.py`, `current_labels.py` | `classification_224.csv`, `classification_224_current.csv` |
| `excluded_check.py`, `excluded30.py` | corpus filter, common-cause groups, the 30 excluded and the set of 254 |
| `build_inspection.py`, `strict_count.py`, `coverage.py` | inspection register of the 65, strict count, evidence coverage |
| `reconcile_117.py` | reconciliation of the 117 spatial advisories |
| `scenarios.py`, `tipping.py`, `subsets.py`, `scenarios_254.py`, `readings_sensitivity.py` | sensitivity tables |
| `cost_pairs.py` | paired cost of the allocator change, from `cheri/run/netbuf_cost_R7.log` |
| `tests_register.py` | registers of the executed tests, from the logs in `cheri/run/` |
| `traffic_register.py` | `tests/traffic_runs.csv` and `tests/traffic_summary.csv`, from the logs of the protocol suites |
| `draft/figures/src/make_data.py`, `make_figures.py` | numbers and PDF of the figures |
| `verify_tables.py` | nothing: compares the tables of `draft/05-results.tex` with the data, exit code 1 on a mismatch |
| `make_audit_sheets.py`, `audit_sample.py`, `audit_key.py`, `build_audit_packages.py`, `score_audit.py`, `freeze_ratings.py`, `test_score_audit.py` | the human audit (section 7) |
| `build_artifact.py`, `check_manifest.py` | this archive and its check |
| `pilot_sample.py`, `presence.py` | without arguments: offline check of the two samples against the frozen list (part of `reproduce.sh`), writing `pilot/candidates_129.csv`, `presence_frame.csv`, `presence_in_corpus.csv`. With `download <new folder>` they repeat the downloads over the network into a new folder; they never overwrite a delivered file, and a missing input ends with exit code 2 |
| `parse_cves.py`, `origin_age.py`, `stats.py`, `show.py` | first steps of the study; not part of `reproduce.sh` |

## 5. Paper

`draft/main.tex` includes the ten section files. `sn-jnl.cls` and `sn-basic.bst` are the Springer Nature template files (LaTeX Project Public License, as their headers state). The figures `fig_years.pdf`, `fig_age.pdf` and `fig_cheri_vector.pdf` are delivered and can be redrawn with `bash reproduce.sh figures`; the current text uses the first two.

## 6. Experiments on the port

Target: CHERI-Zephyr at tag `collab-cheri-v0.5.0`, commit `3910bda93c4215e2fea9a5941585b12f2e7fdb60` (`https://github.com/CHERI-Alliance/CHERI-zephyr`), with one change, `cheri/patches/net_buf_fixed_bounds.diff`, compiled in only when `NETBUF_CHERI_BOUNDS` is defined. Boards: `qemu_riscv64cheri_zcheripurecap` (pure-capability) and `qemu_riscv64cheri` (integer pointers).

Toolchain: two container images built from the Dockerfiles of the branch `docker-release` of the same repository, at commit `47e89e7b2334aee902246f96f6ec48a04d8a43f1`, with the change in `cheri/patches/docker_release_arm64.diff` for an arm64 host (the packages `gcc-multilib` and `g++-multilib` removed, the three `ninja` builds limited to four jobs). The recipes pin their sources: QEMU `CHERI-Alliance/qemu` branch `codasip-cheri-riscv_v3` at `2a2e882b`, LLVM `CHERI-Alliance/llvm-project` branch `codasip-cheri-riscv` at `1ca584e7`, GDB `CHERI-Alliance/gdb` at `df929d4d`.

How the environment was built, on 26 December 2026 (macOS host, arm64, Docker):

    git clone https://github.com/CHERI-Alliance/CHERI-zephyr.git docker-release && cd docker-release
    git checkout 47e89e7b2334aee902246f96f6ec48a04d8a43f1
    git apply <archive>/cheri/patches/docker_release_arm64.diff        # arm64 hosts only
    cd .. && docker build --build-arg FEATURE_CHERIBUILD=false --build-arg FEATURE_CODASIP=true --build-arg FEATURE_CODASIP_PATCHED=true -t cheri-llvm -f docker-release/cheri-zephyr-llvm.Dockerfile .
    docker build -t cheri-zephyr-west -f docker-release/cheri-zephyr-west.Dockerfile .

    git clone https://github.com/CHERI-Alliance/CHERI-zephyr.git zephyr && cd zephyr
    git checkout 3910bda93c4215e2fea9a5941585b12f2e7fdb60                # tag collab-cheri-v0.5.0
    git apply <archive>/cheri/patches/net_buf_fixed_bounds.diff         # the change is compiled only with NETBUF_CHERI_BOUNDS

Smoke test, which builds and runs one sample on the pure-capability board (about a minute once the image exists):

    docker run --rm -v <port>:/home/user/zephyrproject/zephyr -v <archive>/cheri/run:/run_cheri:ro cheri-zephyr-west bash /run_cheri/smoke_cheri.sh samples/hello_world      # prints "Hello World! qemu_riscv64cheri_zcheripurecap/qemu_virt_riscv64"; log of our run of 27 December: cheri/run/smoke_R12.log

What we recorded of the resulting environment is in `cheri/run/env_manifest_R12.log`, written by `cheri/run/env_manifest.sh` inside the container: Ubuntu 24.04.5, clang 17.0.0 (`CHERI-Alliance/llvm-project` `1ca584e7265029ea60a6358fff4e0cd3ca3590a1`), QEMU 6.2.0 (`v6.2.0-cheri-codasip-3-dirty`), west 1.5.0, cmake 3.28.3, the Python and system packages with their versions, and the projects of the west manifest of the port (in the image only the port itself is checked out; the 56 modules of the manifest are not cloned and the tests in the paper do not use them). Local image identifiers: `cheri-zephyr-west` `sha256:ad97dbe1892da3fd4b1c3cf57ae17bd7e47904cb518a3db55c61c15376680340`, `cheri-llvm` `sha256:6399ccbdbab3a6c609442eeb904219b7238190b656139701e8cb5ac998213fae`. They identify our build and are not registry digests: the images were not pushed anywhere, are about 5.6 GB and 13.2 GB, and are not in the archive.

Limits. The first image compiles LLVM and QEMU from source and takes hours. The recipes install system packages with `apt upgrade` and Python packages without pinned versions, so a rebuild on another day can differ from ours in those packages; the pinned commits above do not change. We built the images once and did not rebuild them from these instructions, and we did not rerun the experiments from a copy of this archive. The experiments are therefore documented and their logs can be checked, but we do not claim that they are reproducible end to end from the archive alone.

Each script in `cheri/run/` runs inside the container with the port mounted:

    docker run --rm -v <port>:/home/user/zephyrproject/zephyr -v <archive>/cheri/run:/run_cheri:ro cheri-zephyr-west bash /run_cheri/<script>.sh > <log>

| Result of the paper | Script | Log |
|---|---|---|
| Bounds of each allocator, overflow and pull on a fixed pool | `run_probe.sh`, `samples/netbuf_pools`, `samples/netbuf_overflow` | `netbuf_pools.log`, `netbuf_overflow.log`, `bounds_probe.log` |
| Library suite, 17 of 17 with both allocators | `suite_netbuf.sh` | `suite_netbuf.log` |
| Cost of the change: 4 bytes of code, estimated one instruction per allocation | `cost_netbuf.sh`, `cost_disasm.sh`, `samples/netbuf_cost` | `netbuf_cost_R7.log` (sizes of the sections and instruction counts of both builds), `netbuf_cost_disasm.log` (the function with 27 and 28 instructions) |
| 25 statements in two builds, twice | `paired_R9.sh`, `samples/cases_R9` | `paired_R9.log`, `paired_abi_R8.log` |
| Library operations linked to advisories | `links_R9.sh`, `samples/netbuf_links_R9` | `links_R9.log` |
| Packet suite of the network stack | `suite_net_R9.sh`, `suite_net_R10.sh`, `suite_net_diag_R10.sh`, `suite_net_R10b.sh`, `suite_net_R10c.sh`, `samples/heap_var_pool`, `net_pkt_stacks.conf` | the logs of the same names; `data/full/tests/NETWORK_SUITE_R10.md` has the diagnosis |
| Protocol suites (UDP, TCP, IPv6) in emulation, R11 | `traffic_all_R11.sh`, `traffic_all2_R11.sh`, `traffic_all3_R11.sh` (they call `traffic_R11b.sh` and `traffic_R11c.sh`), `traffic_*.conf`, `cover_probe_R11.sh` | `traffic_R11.log`, `traffic2_R11.log`, `traffic3_R11.log`, and the earlier attempts kept as they ran; `data/full/tests/NETWORK_TRAFFIC_R11.md` |

`data/full/tests/EXCEPTION_CODES.md` gives the meaning of the exception codes and how the registers decode them. `expectations_R9.csv` was written before the runs of R9, with its hash in `expectations_R9.sha256`.

Everything was observed on one emulated board. No hardware was used.

## 7. Review of the labels, and material for an independent re-rating

The authors reviewed by hand the labels and the outcome of every advisory, without blinding (paper, Sections 4.2 and 6). No independent human rating exists, and the paper reports no agreement between raters.

The material for a blind re-rating by two independent raters is delivered for whoever wants to repeat that step: `audit/PROTOCOL.md` (version 4; `PROTOCOL_HISTORY.md` keeps the earlier text) is the protocol, `audit/RATER_INSTRUCTIONS.md` what a rater receives, `audit_packages/coordinator/README.md` the procedure of the coordinator. The unit tests of the scoring use identifiers that start with `FAKE-` in a temporary folder; nothing fictitious is stored with the data.

## 8. Cost of the other defences

`overhead/` has the workload (`app/`), the scripts for the Arm and RISC-V targets and the raw rows (`arm_rows.txt`, `riscv_rows.txt`, `v1/`) behind the cost tables; `overhead/table.py` formats them. `docker/Dockerfile` builds the container for these runs (Zephyr SDK 1.0.1, Zephyr 4.4.0).

## 9. Licences

| Material | Terms |
|---|---|
| Zephyr and CHERI-Zephyr (not in the archive; `cheri/patches/net_buf_fixed_bounds.diff` is a change to one of their files) | Apache License 2.0 |
| `draft/sn-jnl.cls`, `draft/sn-basic.bst` | LaTeX Project Public License 1.3c |
| Advisory records in `data/` | published by the Zephyr project on GitHub; redistributed here as downloaded. The terms of redistribution are to be confirmed by the authors before publication |
| `data/source/vulnerabilities_2026-12-26.rst`, the patches in `data/pilot/` | part of the Zephyr documentation and changes to Zephyr source: Apache License 2.0 |
| `cheri/patches/docker_release_arm64.diff` | a change to two recipes of the branch `docker-release` of CHERI-Zephyr; the terms of that branch apply |
| Scripts, test programs and container recipe written for this study | MIT License (`LICENSE`) |
| Files that reproduce lines of Zephyr: the harnesses in `repro/`, the configuration files in `cheri/run/` adapted from Zephyr tests | Apache License 2.0, as Zephyr |
| Registers, labels, logs and documentation written for this study | Creative Commons Attribution 4.0 International (`LICENSE-DATA.md`) |
| Manuscript sources in `draft/` | copyright of the authors; no licence is granted before publication |

## 10. What the archive does not establish

The corpus counts are estimates produced by rules and readings, not measurements of effectiveness. The labels and readings are model-assisted and were reviewed by hand by the authors without blinding; no independent rater checked them. The tests were chosen by the authors and are not a sample of the corpus. The 224 advisories are not 224 independent defects: `common_cause_groups.csv` lists those that share a fix.

## 11. How to cite

The manuscript is under submission. This section will give the reference when the article is published.
