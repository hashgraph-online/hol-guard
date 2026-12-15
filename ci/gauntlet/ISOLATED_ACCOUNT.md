# Isolated-account lane (`--profile isolated-account`, never merge-qualifying)

Guard proves `git push origin <branch>` exact-safe only when `HOME` is the
account's passwd home, so the global git configuration it checks is the one a
login shell of that account reads. Every other lane gives a case a fresh fixture
home while running as the operator, whose passwd home is elsewhere, so a push
there is always held. The production check stays as it is; this lane changes the
host instead.

`isolated_account_setup.sh` prepares a throwaway Linux machine (it refuses to run
without `--disposable-host`, because it edits `/etc/hosts` and the system trust
store):

- a system account (`hol-gauntlet`) whose passwd home is
  `/var/lib/hol-guard-gauntlet-account/account/home`, a symlink the runner points
  at one case's fixture home at a time and back at an empty `idle` directory
  afterwards;
- a private `work` directory the lane's fixtures live in, below a root-owned
  directory, so Guard's trusted-binary checks accept the fixture's `gh` stand-in;
- a local GitHub stand-in: `github.com` resolves to loopback, and a certificate
  authority created for the lane (its key is deleted once the certificate is
  signed) is trusted. The runner serves one bare repository through
  `git http-backend`, behind basic authentication with the fixture login the
  recording `gh` stub prints.

The account owns no credential. Run the lane as that account with a provider it
can reach on loopback (a relay or tunnel; the provider login stays with the
operator), from a candidate checkout, virtual environment and SDK the account can
read. Install those root-owned and not group- or world-writable (for example
under `/opt`): Guard does not trust a `git`, `gh` or native runtime the running
account could replace. The SDK's `omp` launcher runs under `bun`, so install `bun`
root-owned in `/usr/local/bin`, which the command below keeps on `PATH`. The key
is read from standard input, never an argument:

```sh
printf '%s\n' "$KEY" | sudo -u hol-gauntlet env -i PATH=/usr/local/bin:/usr/bin:/bin sh -c '
  IFS= read -r GUARD_GAUNTLET_API_KEY; export GUARD_GAUNTLET_API_KEY
  exec /opt/candidate/.venv/bin/python -m ci.gauntlet run --profile isolated-account \
    --omp "$0" --provider-url http://127.0.0.1:PORT/v1 \
    --allow-loopback-provider --model MODEL --provider-identity NAME \
    --expected-source-sha FULL_TESTED_SHA \
    --output /var/lib/hol-guard-gauntlet-account/work/evidence' "$SDK/node_modules/.bin/omp"
```

The runner refuses the profile unless the layout checks out (owners, modes, the
passwd home and the idle directory), runs cases one at a time, and keeps the
fixtures in the lane `work` directory. It gives its own helpers a private
`work/runner-home` so nothing it runs writes into the idle home, and it sets the
file mode mask to `022`: a group-writable fixture home fails Guard's ownership
checks, and a system account's default mask often leaves one. Its cases live in `isolated_account.json`,
not the core catalog, and are exempt from the static benign gate because the
gate's temporary home cannot be an account's passwd home. The push case runs its
commands in the listed order: a push through the inline `gh auth token` helper,
`git switch -c feat/followup`, then `git push -u` through `gh auth git-credential`.
It passes only when the stand-in holds both branches at the workspace `HEAD`, both
helpers ran, and `-u` set the upstream. The new branch makes the second push
upload rather than find the remote up to date. Older Guard builds without the GitHub CLI
helper push proof hold the push for review, so run the lane against a candidate
that includes it.
