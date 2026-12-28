# Capability bounds in Zephyr RTOS: research archive

One command regenerates every derived table from the delivered inputs and checks that nothing has changed (section 1):

    bash reproduce.sh

## Guide: from the paper to the files

Each row gives a part of the paper, the files that hold its numbers, and the script that writes or checks them. The manuscript is not part of the archive; `supplement/extended_report.pdf` is the extended report, with the methodology and the results in full and every table, and `supplement/online_resource_1.pdf` is Online Resource 1 of the article, an excerpt of the report with the same table numbers. Below, "report" means the extended report. Section and table numbers in the rows below are those of the first submitted version, which that document keeps in the same order (Sections S1 and S2, Tables S1 to S16). Paths start at the root of the archive; `full/` stands for `data/full/` and `run/` for `cheri/run/`. Scripts without a folder are in `scripts/`. The rows marked *container* come from experiments in emulation: their logs are delivered and `reproduce.sh` reads them, and section 6 says how they were run.

| Paper | Content | Files | Written or checked by |
|---|---|---|---|
| Sec. 1, Fig. 1 | advisories per year | `figures/fig_years.pdf`, `figures/data.json` | `figures/make_data.py`, `make_figures.py` |
| Sec. 6, Table 9 | related studies | text of the article | none |
| Sec. 3, Fig. 2 | steps of the study | drawn in the article | none |
| Sec. 3.1 | corpus: 435 advisories, 339 of 2026, 224 by CWE; advisories that share a fix | `data/advisories.json`, `full/common_cause_groups.csv`, `full/excluded_screen.csv` | `excluded_check.py` |
| Sec. 3.2, Table 1 | codebook and labels | `full/codebook.md`, `full/batch_*.json`, `full/out_*.json`, `full/classification_224.csv` | `merge_full.py` |
| Sec. 3.2 | pilot of 30, presence sample of 40, three advisories reproduced with sanitizers | `data/pilot/`, `data/presence*.{json,csv}`, `data/source/`, `repro/` | `pilot_sample.py`, `presence.py`; `repro/run.sh` (*container*, `docker/`) |
| Sec. 3.2 | the 30 advisories outside the CWE filter, extended set of 254 | `full/excluded30/`, `full/excluded_reading.csv` | `excluded30.py` |
| Sec. 3.3 | outcome rules and refinements of the labels | `full/classification_224_current.csv` (column `rule_outcome_current`), `full/refinement_2026-12-26.csv`, `full/label_transitions.csv` | `current_labels.py` |
| Sec. 3.4 | versions, boards, environment | section 6 of this file, `run/env_manifest_R12.log`, `docker/` | none |
| Sec. 4.1; report, Table S2 | bounds given by the three allocators; out-of-bounds operations on a buffer | `run/netbuf_pools.log`, `run/netbuf_overflow.log`, `run/bounds_probe.log`, `run/samples/` | `run/run_probe.sh` (*container*) |
| Sec. 4.1 | buffer library suite, 17 of 17 with both allocators | `run/suite_netbuf.log` | `run/suite_netbuf.sh` (*container*) |
| Sec. 4.1; report, Table S3 | packet suite of the network stack | `run/suite_net_R10b.log`, `run/suite_net_R10c.log`, `run/suite_net_control_R8.log`, `full/tests/NETWORK_SUITE_R10.md` | `run/suite_net_R10*.sh` (*container*) |
| Sec. 4.1; report, Table S4 | UDP, TCP and IPv6 suites | `full/tests/traffic_runs.csv`, `full/tests/traffic_summary.csv`, `run/traffic*_R11.log`, `full/tests/NETWORK_TRAFFIC_R11.md` | `run/traffic_all*_R11.sh` (*container*); `traffic_register.py` |
| Sec. 4.1, Fig. 3 | layout of a fixed pool | drawn in the article | none |
| Sec. 4.1; report, Table S5 | cost of per-buffer bounds | `full/cost_pairs.csv`, `run/netbuf_cost_R7.log`, `run/netbuf_cost_disasm.log`, `cheri/patches/net_buf_fixed_bounds.diff` | `run/cost_netbuf.sh` (*container*); `cost_pairs.py` |
| Sec. 4.2, Fig. 4 | classes of the 224, age of the defects | `full/classification_224_current.csv`, `figures/fig_age.pdf`, `data/tags.txt` | `figures/make_data.py`, `make_figures.py` |
| Sec. 4.3, Table 3 | user threads and kernel | `full/classification_224_current.csv` | `current_labels.py` |
| Sec. 4.4, Table 4; report, Table S8 | rules and baseline estimate by attack vector | `full/classification_224_current.csv`, `full/scenarios_summary.json` | `scenarios.py` |
| Sec. 4.4, Table 5 | inspection of the 65 predicted as stopped | `full/inspection.csv`, `full/inspection_variants.csv`, `full/strict_count.json`, `full/objects_check/` | `build_inspection.py`, `strict_count.py` |
| Sec. 4.4; report, Table S10 | rules against source reading, 117 spatial advisories | `full/reconciliation_117.csv`, `full/reconciliation_matrix.csv`, `full/negatives_check/` | `reconcile_117.py` |
| Sec. 4.4; report, Table S12 | the 23 advisories on fixed pools with per-buffer bounds, derived from the register of the reading by one written rule (no new reading, no execution) | `full/fixed_pool_with_bounds.csv`, `full/fixed_pool_with_bounds.json` | `fixed_pool_bounds.py` |
| Sec. 3.1 | how the advisories of the corpus were published and credited | `advisories.json`, `full/provenance.json` | `provenance.py` |
| Sec. 4.4; report, Table S11 | sensitivity to which readings are counted | `full/readings_sensitivity.{csv,json}`, `full/excluded30/` | `readings_sensitivity.py`, `scenarios_254.py` |
| Sec. 4.5; report, Tables S13 and S17 | statements run in two builds, and their links to advisories | `full/tests/test_links.csv`, `full/tests/test_variants.csv`, `full/tests/tests_summary.json`, `full/executions.csv`, `full/tests/expectations_R9.csv`, `run/paired_R9.log`, `run/links_R9.log`, `run/samples/cases_R9/` | `run/paired_R9.sh`, `run/links_R9.sh` (*container*); `tests_register.py` |
| Sec. 4.1, 4.5, 5, Tables 2 and 6, Fig. 5; report, Sections S5 to S8 | experiments of 28 December 2026: allocation interfaces, vulnerable functions called unmodified, repetition of the labels, FreeRTOS | `full/tests/*_R25.*`, `*_R26.*`, `*_R27.*`, `*_R28.*`, `full/relabel/` | section 6 of this file; `r25_tex.py`, `r26_tex.py`, `r27_tex.py`, `r28_tex.py` |
| Sec. 4.5, 4.6, 5.2; report, Section S9 | runs of 28 December 2026, fifth group: presence of the vulnerable code in the port, sub-object bounds, software hardening of the buffer library, RISC-V without compressed instructions | `presence_all.json`, `presence_all.csv`, `full/tests/*_R29.*` | section 6 of this file; `presence_all.py`, `r29_tables.py`, `r29_tex.py` |
| Sec. 4.6, Tables 7 and 8 | cost of the defences on Cortex-M3 and RISC-V | `overhead/arm_rows.txt`, `overhead/riscv_rows.txt`, `overhead/app/` | `overhead/run_arm.sh`, `overhead/run_riscv.sh` (*container*); `overhead/table.py` |
| Sec. 5 | which advisories have a second reading or an execution | `full/evidence_coverage.csv`, `full/subsets.csv` | `coverage.py`, `subsets.py` |
| report, Section S3, Table S16 | sensitivity grids | `full/scenarios_*.csv`, `full/tipping_points.csv`, `full/excluded30/scenarios_254_summary.json` | `scenarios.py`, `tipping.py`, `scenarios_254.py` |

## 1. From start to finish

    bash reproduce.sh            # tables, registers, checks, unit tests: Python 3.9 or later, no package, no network
    bash reproduce.sh figures    # also the three figures (matplotlib; PYTHON=<interpreter> selects a Python that has it)

The command reruns every script of the analysis on the delivered inputs, runs the unit tests of the audit scoring on fictitious data, and compares the regenerated files with `MANIFEST.sha256`. It ends with `REPRODUCTION OK` and exit code 0, or names what failed.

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
| `figures/` | the scripts and the data of the figures, and the figures as PDF |
| `supplement/` | `extended_report.pdf`: the methodology and the results in full; `online_resource_1.pdf`: Online Resource 1 of the article, an excerpt of the report |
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
| `fixed_pool_bounds.py`, `provenance.py` | fixed-pool advisories with per-buffer bounds; publication and credits of the corpus |
| `reconcile_117.py` | reconciliation of the 117 spatial advisories |
| `scenarios.py`, `tipping.py`, `subsets.py`, `scenarios_254.py`, `readings_sensitivity.py` | sensitivity tables |
| `cost_pairs.py` | paired cost of the allocator change, from `cheri/run/netbuf_cost_R7.log` |
| `tests_register.py` | registers of the executed tests, from the logs in `cheri/run/` |
| `traffic_register.py` | `tests/traffic_runs.csv` and `tests/traffic_summary.csv`, from the logs of the protocol suites |
| `figures/make_data.py`, `make_figures.py` | numbers and PDF of the figures |
| `make_audit_sheets.py`, `audit_sample.py`, `audit_key.py`, `build_audit_packages.py`, `score_audit.py`, `freeze_ratings.py`, `test_score_audit.py` | the human audit (section 7) |
| `r25_cases.py`, `r25_compare.py`, `r25_tables.py`, `r25_tex.py` | cases, tables and Section S5 of the supplement for the first group of experiments of 28 December |
| `r26_tables.py`, `r26_tex.py` | tables and Section S6 of the supplement for the second group |
| `relabel_agreement.py`, `r27_tables.py`, `r27_tex.py` | agreement between the three passes of the labels; tables and Section S7 of the supplement for the third group |
| `r28_tables.py`, `r28_tex.py` | tables and Section S8 of the supplement for the fourth group |
| `presence_all.py`, `r29_tables.py`, `r29_tex.py` | comparison of the fix of every advisory with three source trees (`download <new folder>` fetches the diffs; without arguments it reads `data/presence_all.json` and writes `data/presence_all.csv`); tables and Section S9 of the report for the fifth group |
| `build_artifact.py`, `check_manifest.py` | this archive and its check |
| `pilot_sample.py`, `presence.py` | without arguments: offline check of the two samples against the frozen list (part of `reproduce.sh`), writing `pilot/candidates_129.csv`, `presence_frame.csv`, `presence_in_corpus.csv`. With `download <new folder>` they repeat the downloads over the network into a new folder; they never overwrite a delivered file, and a missing input ends with exit code 2 |
| `parse_cves.py`, `origin_age.py`, `stats.py`, `show.py` | first steps of the study; not part of `reproduce.sh` |

## 5. Figures

`figures/make_data.py` writes `figures/data.json` from the data, and `figures/make_figures.py` draws `fig_years.pdf`, `fig_age.pdf` and `fig_cheri_vector.pdf` from it (matplotlib). The three PDF are delivered and can be redrawn with `bash reproduce.sh figures`. The manuscript is not part of this archive.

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

### Experiments of 28 December 2026, first group (report, Section S5)

The matrix of what was planned and what was executed, with failed and inconclusive runs, is `data/full/tests/experiments_R25.csv`. The selection criteria and the expectations were written before the runs: `data/full/tests/selection_R25.md`, `cases_R25.csv`, `expectations_R25.csv` (written by `scripts/r25_cases.py`).

| Experiment | Runner in `cheri/run/` | Log in `cheri/run/` | Table in `data/full/tests/` |
|---|---|---|---|
| Bounds of 16 hand-out interfaces of the port | `census_R25.sh` | `census_R25.log` | `census_R25.csv` |
| Protection of 13 interfaces by executed accesses, also after a free | `alloc_protect_R25.sh` | `alloc_protect_R25.log`; first attempt, stopped by a corrupted heap reference: `alloc_protect_R25_first.log` | `allocators_R25.csv`, `representability_R25.csv` |
| Access reproduction for the 19 conditional fixed-pool advisories, 113 executions per build; the DNS function of the port (CVE-2026-1678) | `advisories_R25.sh` | `advisories_R25.log` | `executions_R25.csv`, `advisories_R25.csv`, `summary_R25.json` (`scripts/r25_compare.py`) |
| The logging function of the port (CVE-2026-10682), a stack array (CVE-2026-19669), the CoAP function of the port (CVE-2026-18416) | `advisories2_R25.sh` | `advisories2_R25.log` (the CoAP image did not build), `advisories2b_R25.log` (second attempt) | `original_functions_R25.csv`, `screen_R25.csv` |
| Per-buffer bounds over 27 pool geometries, 3 optimisation settings | `sens_R25.sh` | `sens_R25.log` | `sensitivity_R25.csv`, `fragments_R25.csv`, `alloc_paths_R25.csv` |
| Size of the image and of the modified routine | `overhead_R25.sh` | `overhead_R25.log` | `overhead_R25.csv` |
| Network buffers of FreeRTOS-Plus-TCP: dynamic and static scheme | `freertos_R25.sh` | `freertos_R25.log` | `freertos_R25.csv` |

`scripts/r25_tables.py` writes the tables other than those of `r25_compare.py`. All runners use the pure-capability board in the emulator; `r25_lib.sh` holds the common steps. With the per-buffer bounds the programs are built with `-DNETBUF_CHERI_BOUNDS=1`.

Three kinds of test are kept apart. Class A calls the vulnerable function of the source tree of the port, unmodified, with a crafted input (3 advisories). Class B repeats the access that the register documents, with the library operation, the pool geometry and the lengths of the register, on a pool defined in the test program (19 advisories; in 5 of them part of the geometry is a value chosen here, flagged `stand_in`). Class C exercises the mechanism only (1 advisory). A class B or C result is not a reproduction of the vulnerability.

The FreeRTOS run compiles `portable/MemMang/heap_4.c` of `github.com/CTSRD-CHERI/FreeRTOS-Kernel`, branch `hmka2`, commit `4f7fde3`, unmodified (its SHA-256 is in the log), with three header files written for the purpose (`samples/freertos_netbuf_R25/src/shim/`), on the same emulated board; the static scheme repeats the buffer assignment of one driver of FreeRTOS-Plus-TCP. The FreeRTOS kernel and network stack are not built or run: mount a clone of that repository at `/freertos/FreeRTOS-Kernel` to repeat the run. The third group, below, builds and runs that system in full.

### Experiments of 28 December 2026, second group (report, Section S6)

Bounds for the three other interfaces without per-object bounds, the second pure-capability board of the port, and vulnerable functions of the port called unmodified in the integer and in the pure-capability build. What was planned and what was executed, with the attempts that failed: `data/full/tests/experiments_R26.csv`. The expected outcome of each input of the function tests was written before the runs: `expectations_R26.csv` (hash and time in `expectations_R26.sha256`). The screening of the 33 supported advisories that chose the functions: `screen_supported_R26.csv`.

| Experiment | Runner in `cheri/run/` | Log in `cheri/run/` | Table in `data/full/tests/` |
|---|---|---|---|
| 13 interfaces, port as it is and with all the changes, 64-bit board; Zephyr suites of the changed libraries | `objbounds_R26.sh` | `objbounds_R26.log` (stopped by us during the second library suite), `objbounds_R26b.log` (the remaining suites) | `allocators_R26.csv`, `contiguous_R26.csv`, `suites_R26.csv` |
| Size of the changed routines | `cost_R26.sh` | `cost_R26.log` | `cost_R26.csv` |
| The same programs and suites on the 32-bit board, and the 27 pool geometries | `rv32_R26.sh` | `rv32_R26.log` | `allocators_R26.csv`, `suites_R26.csv`, `sensitivity_rv32_R26.csv`, `representability_rv32_R26.csv` |
| Vulnerable functions of 7 advisories, 28 inputs, two builds | `orig_R26.sh`, `orig2_R26.sh`, `orig3_R26.sh` | `orig_R26.log`, `orig2_R26.log`, `orig3_R26.log` (every attempt is kept) | `original_functions_R26.csv` (all rows, with `valid_attempt`), `original_results_R26.csv` (one row per input, against the expectation), `original_sites_R26.csv` |

`chain_R26_host.sh` starts the runners one after the other. `scripts/r26_tables.py` writes the tables and `r26_summary.json`; `scripts/r26_tex.py` writes Section S6 of the supplement and stops if a number of its text differs from the tables. The changes to the port are `cheri/patches/object-bounds-ring-pbuf-blocks_R26.patch` (ring buffer, the two packet buffers, the contiguous request of the block allocator), active with `-DOBJ_CHERI_BOUNDS=1`; they are not part of the pull request for the fixed pool. On 28 December 2026 the same changes, without the compile option, were sent as a second pull request (https://github.com/CHERI-Alliance/CHERI-zephyr/pull/3): `cheri/patches/ring_pbuf_blocks_bounds.diff` is its diff against commit 3910bda9, and `cheri/run/pull3_tree_1.sh` and `pull3_tree_2.sh`, with their logs, are the runs of the four suites and of the interface program on its tree (the scripts expect their own folder mounted at `/extra`). The index of the stress framework of the Zephyr tests was reported to the Zephyr project on the same day (https://github.com/zephyrproject-rtos/zephyr/pull/131077): `cheri/patches/ztress_progress_index.diff` is the correction against commit 475e362343 of Zephyr, and `cheri/run/ztress_native.sh` builds `tests/lib/spsc_pbuf` of that tree for the native simulator with the address sanitizer; `ztress_native_before.log` is the run with the unmodified file and `ztress_native_after.log` the run with the correction. The test programs are `cheri/run/samples/adv_orig_*_R26`.

### Experiments of 28 December 2026, third group (report, Section S7)

Five checks of what the first two groups left open. What was planned and what was executed, with the attempts that failed or were not run: `data/full/tests/experiments_R27.csv`. The expectations were written before the runs: `data/full/tests/expectations_R27.md` and `expectations_R27.csv`, with the SHA-256 in `expectations_R27.sha256`.

| Experiment | Runner | Log | Table |
|---|---|---|---|
| The labels of the 224 advisories produced two more times, by Claude Sonnet 5.6 and Claude Opus 5.6, from the same input and codebook and without the labels of the corpus | none (model passes; inputs and outputs in `data/full/relabel/`) | `data/full/relabel/sonnet/`, `data/full/relabel/opus/` | `data/full/relabel/agreement.csv`, `counts.csv`, `disagreements.csv`, `summary.json` (`scripts/relabel_agreement.py`) |
| Executed cost of the changes of the second group, 2,000 repetitions, two boards | `cheri/run/cost_R27.sh` | `cost_R27.log` | `data/full/tests/cost_exec_R27.csv` |
| The two packet-buffer suites that halt on the port as it is: halting tests, cause, and the remaining tests | `cheri/run/suites_R27.sh` | `suites_R27.log` | `suites_halts_R27.csv`, `suites_R27.csv` |
| Vulnerable functions of 5 more advisories, 21 inputs, two builds (a sixth program, for CVE-2026-5067, was written and not run: `samples/adv_orig_ws_R27/NOTES.md`) | `cheri/run/orig_R27.sh` | `orig_R27.log`, `orig_tls_R27.log`, and for the first attempt of the TLS program `orig_tls_R27_attempt1.log`, `orig_tls_debug_R27.log`, `orig_tls_debug2_R27.log` | `original_results_R27.csv`, `original_functions_R27.csv`, `original_sites_R27.csv` |
| FreeRTOS with CHERI built in full, network buffers of FreeRTOS-Plus-TCP | `cheri/run/freertos_build_R27.sh`, `freertos_R27.sh` | `freertos_R27.log`, `freertos_logs_R27/` (every build attempt) | `freertos_R27.csv`, `freertos_env_R27.csv` |

`scripts/r27_tables.py` writes the tables and `r27_summary.json`; `scripts/r27_tex.py` writes Section S7 of the supplement and stops if a number of its text differs from the tables. The repetition of the labels is a repetition by models of the same family as the first pass: it measures how stable the labelling is, and it is not a human rating.

The function tests use the programs `cheri/run/samples/adv_orig_*_R27/`, each with a `NOTES.md` on the function, the inputs and the settings that are ours. The TLS program needs the mbedTLS module of Zephyr at the revision of the manifest of the port (`5f889934`), mounted at `modules/crypto/mbedtls`; the module is not in the archive.

The FreeRTOS run uses the image `ctsrd/cheri-sdk` (linux/amd64; digest, compiler and emulator versions and the commit of each source repository are in `freertos_R27.log`) and the sources of `github.com/CTSRD-CHERI` (cheribuild, FreeRTOS with its submodules, newlib, llvm-project for compiler-rt), which are not in the archive. The preparation done by hand is listed at the top of `freertos_build_R27.sh`. The test task and its build file are in `cheri/run/freertos_netbuf_R27/`; the only change to a third-party file is `cheri/patches/cheribuild_no_relax_R27.diff`, to the build tool. No source file of FreeRTOS is changed.

### Experiments of 28 December 2026, fourth group (report, Section S8)

Two runs that the third group left open, the cause of the three halting tests, and three more measurements. What was planned and what was executed, with the attempts that failed: `data/full/tests/experiments_R28.csv`. The expectations were written before the runs: `data/full/tests/expectations_R28.md`, with the SHA-256 in `expectations_R28.sha256`.

| Experiment | Runner | Log | Table |
|---|---|---|---|
| Executed cost on the 32-bit board, three runs per build | `cheri/run/cost_R28.sh` | `cost_R28.log` | `data/full/tests/cost32_R28.csv` |
| WebSocket upgrade of the HTTP server (CVE-2026-5067) called unmodified, with the stale stack bytes set by the test | `cheri/run/orig_R27.sh` with `PROGS=adv_orig_ws_R28:0,1 TAG=orig_ws_R28` | `orig_ws_R28.log` | `original_results_R28.csv` |
| Cause of the three tests that halt on the port; the single-producer suite with a corrected copy of the stress framework | `cheri/run/suites_diag_R28.sh`, `suites_diag2_R28.sh` | `suites_diag_R28.log` (includes a build that failed), `suites_diag2_R28.log` | `suites_diag_R28.csv` |
| Instructions executed by the five protocol suites in three builds, three runs each | `cheri/run/traffic_cost_R28.sh` (pilot of the counter: `plugin_pilot_R28.sh`) | `traffic_cost_R28.log`, `plugin_pilot_R28.log` | `traffic_cost_R28.csv`, `traffic_cost_summary_R28.csv` |
| Random sequences of operations and random accesses on network buffers, three builds | `cheri/run/fuzz_R28.sh` | `fuzz_R28.log` | `fuzz_R28.csv` |
| Static buffer scheme of FreeRTOS-Plus-TCP on CHERI FreeRTOS, as assigned and with one bounds call | `cheri/run/freertos_build_R28.sh`, `freertos_static_R28.sh` | `freertos_static_R28.log`, `freertos_logs_R28/`, and for the first attempt `freertos_static_R28_attempt1.log` | `freertos_static_R28.csv` |

`scripts/r28_tables.py` writes the tables and `r28_summary.json`; `scripts/r28_tex.py` writes Section S8 of the supplement and stops if a number of its text differs from the tables.

The WebSocket program is `cheri/run/samples/adv_orig_ws_R28/`; its `NOTES.md` says which precondition the test sets. The random-sequence program is `cheri/run/samples/netbuf_fuzz_R28/`, with a fixed seed. The corrected copy of the stress framework is made by `suites_diag2_R28.sh` inside the container and its difference from the file of the tree is printed in the log; the tree is not changed. The instruction counts come from the instruction-count plugin of the emulator and vary between runs of one image: the summary table gives the range next to each difference.

The FreeRTOS test is in `cheri/run/freertos_static_R28/` and uses the container prepared for the third group. It compiles an unmodified copy of `BufferAllocation_1.c` of the stack together with the test, because the library of the demo is built with the dynamic scheme. In the first attempt the linker took the functions of the library and the image ran the dynamic scheme; the logs of that attempt are kept. The second attempt gives a suffix to the names of the static scheme, for the two files of the test only.

### Runs of 28 December 2026, fifth group (report, Section S9)

Four questions that the earlier groups left open. What was planned and what was executed, with the attempt that failed: `data/full/tests/experiments_R29.csv`. The expected outcomes of the two test programs were written before their first run (`expectations_R29.csv`, `expectations_hardening_R29.csv`, each with its `.sha256`).

| Run | Script | Log | Table |
|---|---|---|---|
| Fix of 201 advisories compared with the port, release 4.4.0 and release 4.5.0 (automatic, textual) | `scripts/presence_all.py` (network for the download; offline afterwards) | `data/presence_all.json` | `data/presence_all.csv` |
| Sub-object bounds on the 25 statements (application only, four values of `-cheri-bounds`) and on the whole image | `cheri/run/subobj_R29.sh` | `subobj_R29.log` | `subobject_statements_R29.csv` |
| Sub-object bounds on the 13 advisories whose object is a member of a structure, 26 cases | `cheri/run/subobj13_R29.sh` | `subobj13_R29.log` | `cases_R29.csv`, `subobject_R29.csv`, `subobject_advisories_R29.csv` |
| `CONFIG_NET_BUF_HARDENING` on Cortex-M3: the 40 fixed-pool accesses and the cost of three phases of legal use | `overhead/run_hardening_R29.sh` | `overhead/hardening_R29.log` | `hardening_R29.csv`, `hardening_advisories_R29.csv`, `hardening_cost_R29.csv` |
| RISC-V comparison with the standard build without compressed instructions and with a word-sized `memcpy` | `overhead/run_riscv_R29.sh` (flags and sizes: `overhead/diag_R29.sh`) | `overhead/riscv_rows_R29.txt` | `riscv_R29.csv` |

`scripts/r29_tables.py` writes the tables from the logs; `scripts/r29_tex.py` writes Section S9 of the report and stops if a count differs from the one its text states.

Two further runs of the same day close Section S9 (its two last subsections). The expected outcomes of the padded pools were written after the probe of the rounding rule and before the first padded build (`expectations_pad_R29.csv`, `expectations_pad_R29.md`, each with its `.sha256`).

| Run | Script | Log | Table |
|---|---|---|---|
| Rounding rule of the capability format, lengths 1 to 2^20, both pure-capability boards | `cheri/run/crrl_probe_R29.sh` | `crrl_probe_R29.log` | `capability_rounding_R29.csv` |
| Fixed pools with slots padded to a representable length: 27 pools, 76 positions, without and with padding; suite of the buffer library; cost program | `cheri/run/pad_R29.sh` | `pad_R29.log` (first run, with the check that failed: `pad_R29_attempt1.log`) | `padding_R29.csv`, `padding_summary_R29.csv`, `padding_memory_R29.csv`, `padding_cost_R29.csv`, `padding_suite_R29.csv` |
| `memset` of the minimal C library of the port, four boards, two settings | `cheri/run/memset_probe_R29.sh` | `memset_probe_R29.log` | `memset_R29.csv` |
| The same probe and the suite of the C library with `memset` corrected (`cheri/patches/memset_word_fill_R29.diff`: the correction and a new test); the suite also without the correction | `cheri/run/memset_fix_R29.sh` (the tree to test is the one mounted as the Zephyr tree; `LABEL`, `PARTS`, `TESTDIR`) | `memset_fix_R29_fixed.log`, `memset_fix_R29_unfixed.log` (first run, earlier wording of the test: `memset_fix_R29_first.log`) | `memset_fix_R29.csv` |

`scripts/r29b_tables.py` writes these tables and stops if a padded combination differs from its expectation. The padded variant is `cheri/patches/net_buf_fixed_padded_R29.diff` (option `NETBUF_CHERI_PAD`, together with `NETBUF_CHERI_BOUNDS`); it is not part of the pull requests. The first run of the padded pools filled the next buffer with `memset` and the value `0xA5`; in the speed and debug builds the word-wise `memset` of the port leaves zeros in half of the bytes of each word, so the check of the next buffer failed also where the write had raised an exception. The check now uses a byte loop; `memset_probe_R29` documents the routine. The correction of `memset` and its test were sent to the maintainers of the port on 28 December 2026: https://github.com/CHERI-Alliance/CHERI-zephyr/pull/4.

The sub-object program is `cheri/run/samples/subobj13_R29/`: it declares each structure with the overflowed member and its neighbours and does not build the vulnerable functions; `data/full/tests/subobject_sites_R29.md` has the notes on the 13 code sites. `cheri/run/samples/cases_subobj_R29/` is the statement program of `cases_R9` with the compiler option added.

The hardening runs need a Zephyr tree that has the option: the main branch at commit `2639447b4c29dc5e2c110dc81abd2003c680041e`, mounted read-only at `/up` in the container of section 8, together with the workspace of release 4.4.0 at `/work` for the two CMSIS modules. The tree is outside the west workspace, so the script calls `cmake` and `ninja`. The programs are in `overhead/hardening_R29/`; `data/full/tests/hardening_reading_R29.md` is the reading of the source that fixes the form of each of the 40 cases.

## 7. Review of the labels, and material for an independent re-rating

The authors reviewed by hand the labels and the outcome of every advisory, without blinding, and compared the outcomes of the executed tests with their logs (paper, Sections 3.2 and 5; report, Sections S5 to S9, except the two last subsections of S9, on padded pools and on `memset`, which are reported from the logs and tables). No independent human rating exists, and the paper reports no agreement between raters.

The material for a blind re-rating by two independent raters is delivered for whoever wants to repeat that step: `audit/PROTOCOL.md` (version 4; `PROTOCOL_HISTORY.md` keeps the earlier text) is the protocol, `audit/RATER_INSTRUCTIONS.md` what a rater receives, `audit_packages/coordinator/README.md` the procedure of the coordinator. The unit tests of the scoring use identifiers that start with `FAKE-` in a temporary folder; nothing fictitious is stored with the data.

## 8. Cost of the other defences

`overhead/` has the workload (`app/`), the scripts for the Arm and RISC-V targets and the raw rows (`arm_rows.txt`, `riscv_rows.txt`, `riscv_rows_R29.txt`, `v1/`) behind the cost tables; `overhead/table.py` formats them. `docker/Dockerfile` builds the container for these runs (Zephyr SDK 1.0.1, Zephyr 4.4.0).

## 9. Licences

| Material | Terms |
|---|---|
| Zephyr and CHERI-Zephyr (not in the archive; `cheri/patches/net_buf_fixed_bounds.diff` is a change to one of their files) | Apache License 2.0 |
| Advisory records in `data/` | published by the Zephyr project on GitHub; redistributed here as downloaded. The terms of redistribution are to be confirmed by the authors before publication |
| `data/source/vulnerabilities_2026-12-26.rst`, the patches in `data/pilot/` | part of the Zephyr documentation and changes to Zephyr source: Apache License 2.0 |
| `cheri/patches/docker_release_arm64.diff` | a change to two recipes of the branch `docker-release` of CHERI-Zephyr; the terms of that branch apply |
| Scripts, test programs and container recipe written for this study | MIT License (`LICENSE`) |
| Files that reproduce lines of Zephyr: the harnesses in `repro/`, the configuration files in `cheri/run/` adapted from Zephyr tests | Apache License 2.0, as Zephyr |
| Registers, labels, logs and documentation written for this study | Creative Commons Attribution 4.0 International (`LICENSE-DATA.md`) |

---

Fondazione Bruno Kessler, Center for Cybersecurity
