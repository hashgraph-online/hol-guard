# Scanner coverage context

The scanner can show a contextual Guard coverage section when a package contains
a runtime-bearing surface. The section is a report-only bridge between scanner
findings and the Guard harness claims in [`harness-claims.md`](harness-claims.md).

## What it reports

- The package surfaces detected by the scanner, such as prompts, MCP servers,
  hooks, or command modules.
- The matching Guard harness and its declared event claims for those surfaces.
- Links to the coverage matrix and the local installation guide.
- A boundary statement that separates static package analysis from runtime
  protection.

Standalone MCP servers, Agent Skills, and portable plugins can run in several
hosts. The scanner shows setup guidance for these integrations and leaves host
claims empty until it detects a package tied to a supported host.

The bridge reads the checked-in
`harness-protection-contracts.v1.json` contract. It does not inspect the local
host, install Guard, execute package code, or make a network request. A
`configured` claim means Guard declares that boundary in its contract. It does
not prove that a user installed Guard, that a host version is supported, or that
a live action was blocked.

## Which host versions does the package declare?

Check `packages[].hostFormat` in JSON or **Host compatibility** in Markdown.
The package's own `version` stays separate. A static scan leaves `hostVersion`
null because it never starts the host. A missing range can mean the author
omitted it or used a range the scanner cannot safely display. It gives no
compatibility guarantee and adds no trust points.

The December 16, 2026 format review covered these declarations. The
`reviewedOn` date records when the scanner adapter was checked.

| Format | What to check |
| --- | --- |
| [OpenAI plugins](https://developers.openai.com/plugins/build/plugins) | Root portable manifest or the compatibility manifest under `.codex-plugin` |
| [Claude Code](https://code.claude.com/docs/en/plugins-reference) | Manifest, marketplace components and `engines.claude-code` |
| [Gemini CLI](https://geminicli.com/docs/extensions/reference/) | `gemini-extension.json`, MCP servers and hooks |
| [Kimi Code](https://www.kimi.com/code/docs/en/kimi-code-cli/customization/plugins.html) | `kimi.plugin.json`, commands, skills and session startup |
| [OpenCode](https://opencode.ai/docs/plugins) | Project JSON or JSONC config and local plugin directories |
| [DeepSeek Harness](https://github.com/deepseek-ai/deepseek-harness/blob/master/docs/user/develop/basic/publish.md) | `engines.dsh` and each ordered `dsh.bundle.patch` file |

`declaredHostRange` displays simple numeric engine ranges and wildcards.
Peer dependencies and complex ranges need manual review. For portable plugins
and MCP registry records, `specVersion` comes from the recognized schema URL.
An MCP registry schema date describes the document format. Check the protocol
negotiation separately to learn which protocol version a server supports.

## JSON shape

JSON reports add an optional `guardCoverage` object only when a mapped runtime
surface is present. Its schema is `guard-coverage-bridge.v1` and includes
`detectedSurfaces`, the matching `harnesses`, and the `boundary` statement.
The object contains no source content, findings text, secrets, environment
values, or local paths.

If the selected report helper cannot return a valid answer for detected hosts,
the section still lists the scanner's detected surfaces and setup links, but
its boundary explicitly says coverage is unavailable and its `harnesses`
list is empty. No host claim or live protection is established by that
section. This is distinct from a completed report with no matching host
claims and does not change the static scanner's findings or score. Purely
host-independent setup guidance remains available without a host claim.

For a release workflow that attests scanner and Plugin Kit results, see
[Scanner to release evidence starter](scanner-to-release-starter.md).
