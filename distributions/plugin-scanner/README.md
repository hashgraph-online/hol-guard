# plugin-scanner

Lint, verify, and gate plugin ecosystems for maintainers, CI, and publish workflows.

`plugin-scanner` installs the matching `hol-guard` release and exposes its scanner as the
`plugin-scanner` and `plugin-ecosystem-scanner` commands. See the hol-guard project for
documentation.

## Upgrading from a release that bundled the scanner

Earlier `plugin-scanner` releases shipped the scanner modules themselves. When pip upgrades one of
those in place, removing the old package also removes the modules that `hol-guard` just installed.
If `plugin-scanner` then fails to start, reinstall it:

```bash
pipx reinstall plugin-scanner
```

or, in a virtual environment:

```bash
pip install --force-reinstall plugin-scanner
```
