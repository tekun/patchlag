# patchlag

**Does your fork actually carry the upstream security fixes?**

Chains, rollups and protocols fork security-critical code (CometBFT, Cosmos SDK, go-ethereum, OP Stack, OpenZeppelin, …) and then drift. When upstream publishes a security advisory, the fix has to be ported by hand — and sometimes it isn't, for weeks.

`patchlag` checks that in one command. For every published GitHub Security Advisory (GHSA) of the upstream repo it:

1. finds the fix commits (commits that mention the GHSA id; otherwise the commits between the last vulnerable and the first patched release),
2. takes the source lines those fixes add (tests, docs and changelogs ignored),
3. looks for those lines in your fork at the ref you deploy.

```
$ python patchlag.py cometbft/cometbft berachain/cometbft --ref 77702b71815b --since 2025-06-01 --ghsa GHSA-hrhf-2vcr-ghch
patchlag: berachain/cometbft@77702b71815b vs cometbft/cometbft (advisories since 2025-06-01)
  PATCHED  GHSA-hrhf-2vcr-ghch [high] 2025-10-14 ASA-2025-003: Invalid BitArray handling can lead to network halt  (17/17 fix lines present)
```

Status per advisory: `PATCHED` (≥80 % of fix lines present) · `PARTIAL` · `MISSING` (≤20 %) · `UNKNOWN` (no fix commit found, or the fixed files don't exist in the fork). Exit code 1 when anything is `MISSING`/`PARTIAL`, so it works as a CI gate.

## Install / run

Needs Python 3.9+ and an authenticated [GitHub CLI](https://cli.github.com) (`gh auth login`). No other dependencies.

```
python patchlag.py <upstream-owner/repo> <fork-owner/repo> [--ref <tag|branch|sha>] [--since YYYY-MM-DD] [--ghsa GHSA-…] [--json]
```

### As a GitHub Action (nightly check of your own fork)

```yaml
name: patchlag
on: { schedule: [{ cron: "17 3 * * *" }], workflow_dispatch: {} }
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: tekun/patchlag@v0.1
        with:
          upstream: cometbft/cometbft
          fork: ${{ github.repository }}
          ref: ${{ github.ref_name }}
        env:
          GH_TOKEN: ${{ github.token }}
```

## Read this before acting on a result

`patchlag` is a **triage tool, not a verdict**. It compares text, not semantics:

- A fork can be safe while showing `MISSING`/`PARTIAL`: the fix was ported with different wording, the code path doesn't exist, or the feature is disabled (e.g. a BFT-time fix on a chain that runs PBTS).
- A fork can show `PATCHED` and still be wrong if the port was incomplete in a way the added lines don't reveal.

Every `MISSING`/`PARTIAL` needs a human look at the actual code path before anyone calls it a vulnerability.

**If you find a real gap in someone else's fork, report it privately** (the project's GitHub Security Advisory form or `SECURITY.md` contact) and give them time to patch. Do not open public issues, and never test against live networks.

## Why

We built this after finding a production fork that had not picked up an upstream consensus fix two days after the advisory went public (reported privately to the maintainers). Checking that by hand took an hour; it should take seconds.

## Help

Running a fork and want a patch-gap review, or continuous monitoring with private alerts across all your forked dependencies? Open an issue titled `review request` (no vulnerability details in public issues) and we'll get in touch.

MIT licensed.
