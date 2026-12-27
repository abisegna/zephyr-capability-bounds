# Frozen input of the two samples

`vulnerabilities_2026-12-26.rst` is the file `doc/security/vulnerabilities.rst` of the repository `zephyrproject-rtos/zephyr`, branch `main`, downloaded on 26 December 2026 from `https://raw.githubusercontent.com/zephyrproject-rtos/zephyr/main/doc/security/vulnerabilities.rst`. The commit of `main` at that moment was not recorded. Size 806,385 bytes, SHA-256 `fcc07880ce43249cb717f96b6ee09e5ac4178aadee54be941940edb2695cd14c`. It is part of the Zephyr documentation (Apache License 2.0). It has 502 entries, each with a CVE identifier and, where known, the pull request of the fix and the release that contains it.

It is the frame of two samples of the study, which `scripts/pilot_sample.py` and `scripts/presence.py` regenerate from it without network:

| Sample | Frame | Seed | Selected |
|---|---|---|---|
| Pilot (`data/pilot/pilot.json`) | the 129 advisories of the corpus whose entry names a pull request and the release 4.5 | 2026 | 30 |
| Presence of the code in the port (`data/presence.json`) | the 239 entries, of any year and not restricted to the corpus, that name a pull request and a release and whose text matches a list of memory-safety keywords | 11 | 40, of which 29 are in the corpus |

Until R11 the two scripts read this file from a temporary folder of the session in which the study was run. The file above is that same file, copied unchanged on 27 December 2026; both samples regenerate from it identically.
