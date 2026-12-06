# CI

`github-actions.yml` is the GitHub Actions workflow for this repository: build, all tests with 2,000 fuzz runs, a
check that the gas snapshots match the code, a re-extraction of the NIST ACVP vectors from the pinned release, and
the offline gas table.

It is kept here rather than in `.github/workflows/` so it can be reviewed before it runs. To enable it:

```sh
mkdir -p .github/workflows && git mv ci/github-actions.yml .github/workflows/ci.yml
```

Locally, the same checks are:

```sh
FOUNDRY_PROFILE=ci forge test -vv
node script/acvp-slh-dsa.mjs && git diff --exit-code -- test/vectors/slh-dsa/sha2-128?.json
node script/gas-table.mjs --offline && git diff --exit-code -- README.md
```
