# Check an MCP skill for changes

**Before you run either command**, review the server configuration and executable. The scanner
runs the command in `.mcp.json` before it compares the skill digest. A pull request can change
that command. Run untrusted changes in an isolated environment without CI secrets.

Run this command from the directory containing `.mcp.json`. Replace `notes` with the configured
stdio server name and use the skill URI it advertises. The scanner starts that server and reads
the files listed in the selected skill manifest.

```sh
plugin-scanner verify . --mcp-skill notes skill:///notes/SKILL.md --format json
```

Review the files before trusting the first successful scan. Save `traces[0].skillManifestSha256`
as `EXPECTED_SKILL_SHA256` in trusted CI configuration. Keep the saved value outside the pull
request being checked. Compare later scans against that value with this command.

```sh
plugin-scanner verify . --mcp-skill notes skill:///notes/SKILL.md \
  --expect-skill-sha256 "$EXPECTED_SKILL_SHA256" --format json
```

The command fails if the configured name, skill URI or verified files change. File order and
diagnostic messages do not affect the digest. An incomplete check also fails and gives you no
new digest to save. Review changes before replacing a trusted digest. A match does not authenticate
the server.
