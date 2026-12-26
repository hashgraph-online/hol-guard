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
request being checked. Also save `traces[0].skillSnapshot.originSha256` as
`EXPECTED_SKILL_ORIGIN`. Check both values on later runs.

```sh
plugin-scanner verify . --mcp-skill notes skill:///notes/SKILL.md \
  --expect-skill-origin-sha256 "$EXPECTED_SKILL_ORIGIN" \
  --expect-skill-sha256 "$EXPECTED_SKILL_SHA256" --format json
```

The command fails if the configured name, skill URI or verified files change. File order and
diagnostic messages do not affect the digest. An incomplete file read also fails and gives you no
new digest to save. Review changes before replacing a trusted digest. A match does not authenticate
the server.

The origin check runs before launch. It covers the configured server name, absolute launcher
path, arguments and exact skill URI. Use the same launcher path on each runner. An executable,
script or dependency can change in place without changing this value. Pin those inputs separately.

The local JSON report includes the verified file count, the shortest `ttlMs` and the strictest
`cacheScope` from the [skill entry](https://modelcontextprotocol.io/extensions/skills/overview)
and all files. Zero means refresh immediately. Keep private results within the account that
performed the check. Even a public cache hint provides no permission to publish the report.
The scanner reads the files again on every run.

If the selected URI appears in the catalog, the scanner compares its frontmatter
and any fixed file manifest against the direct lookup. Order can change. A change
in file size, digest, declared tools or metadata types prevents a verified pin and cache snapshot.
Check all catalog pages after a release and retry once the files and metadata agree.

If a file response omits or misstates `ttlMs` or `cacheScope`, the cache check fails
and the report omits `skillSnapshot`. The content pin can still match. Keep the pin
and correct the server response before relying on its cache hints.
