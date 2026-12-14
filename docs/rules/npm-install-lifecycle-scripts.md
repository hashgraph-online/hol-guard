# npm install lifecycle scripts

The scanner found an explicit install lifecycle script in `package.json` or a root `binding.gyp`
that npm can use for a default native build. This informational finding has no score weight.
The scanner names the lifecycle events without executing or displaying their commands.

Review each script and the files it invokes. Document why it runs during installation and what it
changes. Move build steps that are only needed to produce a release into the release workflow.

Review `binding.gyp` and the files it references if npm can start a native build. npm suppresses the
default build when the package defines an install or preinstall command or sets `gypfile` to `false`.
Dependency install scripts require separate evidence.
[npm lifecycle scripts](https://docs.npmjs.com/cli/using-npm/scripts/#life-cycle-operation-order)
