# Proposed specification CI gate — not applied

Task 022 authorizes commits only below `docs/spec/` and `scripts/spec/`.
The current `.github/workflows/ci.yml` has no specification-validator invocation.
The following append-only job needs separate explicit workflow scope authority.
It changes no existing job, trigger, release workflow or product source.

```yaml
  canonical-spec:
    name: canonical specification identity, coverage and falsification
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          fetch-depth: 0
      - name: source-bound specification and current remote freshness
        run: python3 -B scripts/spec/check_spec.py --ci --check-remote --json
      - name: complete content-addressed companion bundle
        run: python3 -B scripts/spec/update_bundle.py
      - name: known-bad fixtures must fail closed
        run: python3 -B scripts/spec/test_check_spec.py --ci
```

`--ci` checks current source and the HELD record, explicitly reporting that the
private unpushed Task020 source was not inspected. Local full validation still
requires that exact HELD branch/tree. Neither mode promotes HELD to CURRENT.
The scripts launch no services, write no result by default and mutate no API.

## Admission work before applying this proposal

The validator must explicitly distinguish the canonical product-source inventory
from this authorized append-only CI addition. It currently requires every one of
the 519 canonical source blobs to remain byte-identical, including `ci.yml`.
Before adding the job, bind the exact appended fragment in the spec bundle and
prove that the original workflow prefix and every existing job/permission/trigger
remain unchanged. Re-run source drift, immutable-Action and release-control
falsification and inspect the generated PR merge tree. Do not waive source drift.

The new context is not currently in main's 14 configured required checks. Adding
it to protection would be a separate GitHub-setting mutation requiring authority.
All existing applicable CI jobs must execute natively; local validator success
does not satisfy the requested remote validation.
