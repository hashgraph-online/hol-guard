# npm dependency install scripts

npm lockfile versions 2 and 3 can mark package entries with install scripts. The scanner reports the count of
marked entries and the lockfile path. It uses `npm-shrinkwrap.json` when present and reads `package-lock.json`
otherwise. This informational finding has no score weight.

Search the reported lockfile for `"hasInstallScript": true`. Review the resolved packages' scripts and any
files they call before allowing the scripts to run. A lockfile marker describes declared package metadata.
An absent marker does not establish that the scanned release contains no install scripts.

[npm lockfile package fields](https://docs.npmjs.com/files/package-lock.json/#packages)
