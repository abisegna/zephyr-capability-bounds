# Rule for advisories with more than one variant (frozen 27 December 2026, before the remaining variants were read)

Unit: one advisory. A variant is one combination of object, access path and configuration that the advisory text or its fix covers.

1. Scope. A variant is in scope when its code path exists in the inspected release (Zephyr 4.4.0, or the pre-fix code where 4.4.0 is already fixed) under a configuration that the tree documents (a Kconfig option, a driver, a backend). A variant is out of scope only when its code is absent from the inspected tree; the reason is recorded in the register.
2. Outcome of a variant: trap (the access leaves the bounds of the capability for every length the advisory documents), conditional (it leaves them only beyond a length or for some layouts), no trap (it stays within the bounds), no out-of-bounds access (the variant has no faulty access in that configuration), unresolved (declaration or allocation could not be read).
3. Outcome of the advisory:
   - supported: every in-scope variant is "trap";
   - unresolved: at least one in-scope variant is unresolved;
   - conditional: every other case (at least one in-scope variant is conditional, no trap, or has no out-of-bounds access, and none is unresolved).
4. A variant that was not inspected is inspected before the rule is applied. An advisory keeps no "not inspected" variant in scope.
5. Every change of an advisory outcome caused by this rule is listed by identifier in the change log.

The rule is stricter than the R7 practice in two places: an advisory with one supported and one uninspected variant was recorded as supported (2 advisories) or unresolved (1); an advisory with one variant inside the bounds and one that traps was recorded as unresolved (1).
