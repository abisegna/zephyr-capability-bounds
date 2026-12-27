# Instructions for the raters

You receive two or three CSV sheets and this file. Work alone. Do not use a language model to decide a value. Do not read the paper, the data of the study or the other rater's file, and do not discuss a case with the other rater, until the coordinator says that both files are complete. Do not reorder, add or delete rows. Leave a cell empty only if you did not rate that row; an empty cell is reported as "not rated".

Sources you may use: the advisory at the address in the sheet, the fix it links, and the Zephyr source (release 4.4.0, the code before the fix, or CHERI-Zephyr at tag collab-cheri-v0.5.0).

## Sheet 1: class, user mode, context and vector
- `primary_class`, the kind of memory error that the advisory describes, by its manifestation and not by its weakness identifier: `spatial` (an access outside the bounds of an object), `temporal` (use after free, double free, use of a dangling reference), `null_dereference`, `user_pointer` (a pointer or a kernel object reference passed by an unprivileged thread is used without validation), `type_confusion`, `uninitialised` (use of uninitialised memory), `other` (a memory error outside these six; name it in `doubt`), `unknown`, `mixed` (two or more defects of different classes; list them in `doubt`).
- `user_mode_only`: `yes` if the defect exists only in builds with `CONFIG_USERSPACE` (for example a system-call verification function, the handling of kernel objects for unprivileged threads, a permission check); `no` if the defective code is also compiled and reachable without it, even when the reported attacker is a user-mode thread; `unknown` if the advisory and the fix do not allow a decision. This is a different question from `context`.
- `context`: `supervisor` (the defect is in code that runs in supervisor mode on behalf of the kernel or a driver), `interrupt_or_peripheral` (interrupt handler or peripheral data path), `user_thread_candidate` (code that could run in an unprivileged thread, so that user-mode isolation might contain it), `unknown`, `mixed`.
- `vector`: `ip` (a peer on an IP network), `radio_or_bus` (a device in radio range or on a field bus), `user_thread` (an unprivileged thread through a system call), `peripheral` (a peripheral or removable medium), `local` (local configuration, shell, files), `unknown`, `mixed`.
- `unknown`: the advisory and the fix do not allow a decision. Do not guess.
- `mixed`: two or more affected paths with different values; list them in `doubt`.
- Evidence: a quote of at most 25 words or a file and line, for each of the four fields (`evidence_for_class`, `evidence_for_user_mode_only`, `evidence_for_context`, `evidence_for_vector`). Every rated cell needs it.

## Sheet 3: user mode only (only if you received it)
The same field `user_mode_only`, with `evidence_for_user_mode_only`, on a different list of advisories. Some are also in sheet 1: answer in both sheets.

## Sheet 2: object bounds
For each advisory read the code and fill:
- `release_read`, `file_and_line`: the release or commit you read and the file and line of the access. Every rated row needs them.
- `object_category`, the object that the faulty access starts from, in the categories of the study: `stack`, `heap` (kernel heap or a heap of the application), `slab`, `net_buf` (the data of a network buffer, whatever its pool), `other_pool` (a pool that is not a net_buf pool), `global` (a global or static variable, when the access leaves the whole variable), `sub_object` (a member of a structure, when the access lands in sibling members), `hardware` (a register or a memory-mapped region), `undetermined` (the advisory and the code do not identify the object), `mixed` (two or more objects in different categories; list them in `variants`). `global` and `sub_object` follow the boundary that the access crosses, not the place where the object is stored.
- `net_buf_pool`: `fixed` (pool defined with a fixed data size), `variable_or_heap` (variable-size or heap-backed pool), `unknown` (the object is a net_buf and its pool cannot be identified), `not_applicable` (the object is not a net_buf). Use `not_applicable` for every object that is not a net_buf and never for a net_buf; with `mixed` name the pool of the net_buf, if there is one.
- `allocator`: free text, how the object is allocated (for example stack local, variable-length array, static, kernel heap, slab, name of the pool). It documents `object_category`; it is not scored.
- `buffer_reported` and `container` with sizes, `bytes_between_buffer_end_and_container_end`, `access_direction`, `documented_range`.
- Four separate questions, each `yes`, `no` or `unknown`:
  - `code_present_in_zephyr`: the affected code exists in the Zephyr release you read;
  - `declaration_present_in_port`: the declaration of the object exists in CHERI-Zephyr at tag collab-cheri-v0.5.0;
  - `code_in_scope`: the code is built under a configuration that the tree documents;
  - `bounds_readable`: you could read the declaration or allocation and its size.
- `outcome`, one of five values, the question being whether the documented access leaves the bounds of the variable or allocation that a capability would cover:
  - `supported`: it leaves them for every documented length and every variant;
  - `conditional`: only beyond a length, for some layouts, for some positions of the buffer, or in some variants;
  - `within_bounds`: every documented access stays inside;
  - `no_faulty_access`: you find no out-of-bounds access on the path that the advisory describes;
  - `unresolved`: the evidence is insufficient (code absent, bounds not readable).
  With several variants, list them in `variants` with the outcome of each, apply the rule in OUTCOME_RULE.md and write the one resulting outcome. `mixed` is not accepted in `outcome`.
- `evidence`: a quote of at most 25 words of the statement or declaration that identifies the object and decides the outcome. Every rated row needs it, together with `release_read` and `file_and_line`.
- Several accesses: rate the first out-of-bounds access in program order and list the others in `variants`.
- Insufficient evidence is `unresolved`, `undetermined` or `unknown`, never a best guess and never an empty cell: these values are ratings. Do not choose the object, the allocator or the container to fit an outcome you expect. `object_category` is asked before `outcome` on purpose: decide it from the code, not from the outcome.

Return the completed files to the coordinator only.
