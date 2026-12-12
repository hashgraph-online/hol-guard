# npm install lifecycle scripts

The scanner found an explicit install lifecycle script in the scanned package's `package.json`.
The informational finding names the lifecycle events. It has no score weight. The scanner reads the
manifest without executing the scripts, and the finding omits their commands.

Review each script and the files it invokes. Document why it runs during installation and what it
changes. Move build steps that are only needed to produce a release into the release workflow.

This check covers explicit declarations in the scanned package. Dependency install scripts and
implicit builds such as npm's default `binding.gyp` behavior require separate evidence.
[npm lifecycle scripts](https://docs.npmjs.com/cli/using-npm/scripts/#life-cycle-operation-order)
