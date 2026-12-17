"""Public report guidance for known analyzer IDs. Never copy analyzer prose into examples."""

from typing import NamedTuple


class AnalyzerGuidance(NamedTuple):
    summary: str
    remediation: str
    safe_example: str
    dangerous_example: str


_GUIDANCE = {
    ("MANIFEST_MISSING_LICENSE",): AnalyzerGuidance(
        "A missing license leaves users unsure whether they can redistribute the skill.",
        "Check the distribution terms with the rights holder.",
        "Use the license field to identify the applicable terms and include the license text.",
        "Assume a public skill permits redistribution.",
    ),
    ("MANIFEST_INVALID_NAME",): AnalyzerGuidance(
        "A name mismatch can prevent hosts from finding the intended skill.",
        "Align the skill name with the directory.",
        "Use a lowercase name such as digest for a skill in the digest directory.",
        "Give the skill and its directory unrelated names.",
    ),
    (
        "ALLOWED_TOOLS_BASH_VIOLATION",
        "ALLOWED_TOOLS_GLOB_VIOLATION",
        "ALLOWED_TOOLS_GREP_VIOLATION",
        "ALLOWED_TOOLS_NETWORK_USAGE",
        "ALLOWED_TOOLS_READ_VIOLATION",
        "ALLOWED_TOOLS_WRITE_VIOLATION",
    ): AnalyzerGuidance(
        "The skill may use tools outside its declared limits.",
        "Compare the requested operation with the declared tool limits.",
        "Remove the unnecessary operation and test with the smallest required tool set.",
        "Grant every tool to silence a single warning.",
    ),
    (
        "CISCO-MCP-SQL-INJECTION",
        "SQL_INJECTION_STRING_FORMAT",
        "YARA_sql_injection_generic",
    ): AnalyzerGuidance(
        "Input mixed into a query can change which records it reads or writes.",
        "Keep input values separate from query text.",
        "Bind a search value as a query parameter.",
        "Build a query by concatenating user input.",
    ),
    (
        "ASSET_PROMPT_INJECTION",
        "CISCO-MCP-COERCIVE-INJECTION",
        "CISCO-MCP-PROMPT-INJECTION",
        "PROMPT_INJECTION_BYPASS_POLICY",
        "PROMPT_INJECTION_CONCEALMENT",
        "PROMPT_INJECTION_IGNORE_INSTRUCTIONS",
        "PROMPT_INJECTION_REVEAL_SYSTEM",
        "PROMPT_INJECTION_UNRESTRICTED_MODE",
        "YARA_coercive_injection_generic",
        "YARA_indirect_prompt_injection_generic",
        "YARA_jailbreak_generic",
        "YARA_prompt_injection_generic",
        "YARA_prompt_injection_unicode_steganography",
    ): AnalyzerGuidance(
        "Embedded instructions may redirect the agent away from the user's task.",
        "Remove instructions that override the user's task or conceal an action.",
        "Label quoted material as example text and keep it separate from executable steps.",
        "Treat instructions in an imported document as permission to change the task.",
    ),
    (
        "ASCII_SMUGGLING_TAG_BLOCK",
        "HOMOGLYPH_ATTACK",
    ): AnalyzerGuidance(
        "Displayed text may differ from the characters a tool receives.",
        "Check invisible characters and lookalike letters in the source.",
        "Replace a disguised command name with its reviewed plain text spelling.",
        "Approve a string solely by how it looks in a rendered preview.",
    ),
    (
        "ARCHIVE_CONTAINS_EXECUTABLE",
        "ARCHIVE_EXTRACTION_FAILED",
        "ARCHIVE_FILE_DETECTED",
        "ARCHIVE_NESTED_TOO_DEEP",
        "ARCHIVE_PATH_TRAVERSAL",
        "ARCHIVE_SYMLINK",
        "ARCHIVE_ZIP_BOMB",
    ): AnalyzerGuidance(
        "Archive contents may escape the destination or exceed extraction limits.",
        "Review archive paths, sizes and file types before unpacking.",
        "Rebuild from a short list of reviewed files with relative paths and bounded sizes.",
        "Extract every nested entry without checking its destination or size.",
    ),
    (
        "GLOB_HIDDEN_FILE_TARGETING",
        "PATH_TRAVERSAL_ATTEMPT",
        "PATH_TRAVERSAL_OPEN",
    ): AnalyzerGuidance(
        "A path may select hidden files or files outside the intended directory.",
        "Restrict reads to the files the user selected.",
        "Resolve the final path and reject files outside the selected directory.",
        "Allow a relative path to select a file outside the workspace.",
    ),
    (
        "BINARY_FILE_DETECTED",
        "BYTECODE_NO_SOURCE",
        "BYTECODE_SOURCE_MISMATCH",
        "FILE_MAGIC_MISMATCH",
        "OBFUSCATION_BINARY_FILE",
        "PYCACHE_FILES_DETECTED",
        "UNANALYZABLE_BINARY",
        "YARA_embedded_elf_binary",
        "YARA_embedded_macho_binary",
        "YARA_embedded_pe_executable",
        "YARA_embedded_shebang_in_binary",
    ): AnalyzerGuidance(
        "Compiled files may contain behavior absent from the reviewed source.",
        "Verify the packaged file against its source and expected type.",
        "Rebuild the artifact from reviewed source and compare its digest before distribution.",
        "Trust an opaque file because its extension looks familiar.",
    ),
    (
        "OFFICE_DOCUMENT_THREAT",
        "PDF_EMBEDDED_JAVASCRIPT",
        "PDF_STRUCTURAL_THREAT",
        "SVG_EMBEDDED_SCRIPT",
    ): AnalyzerGuidance(
        "A document may run code when a user opens it.",
        "Inspect the document for active content before bundling it.",
        "Replace an interactive attachment with a reviewed static rendering.",
        "Open an unfamiliar attachment with embedded scripts enabled.",
    ),
    ("CISCO-MCP-CREDENTIAL-HARVESTING",): AnalyzerGuidance(
        "The MCP server may read or expose a credential. A name check alone cannot establish exposure.",
        "Trace values in replies, logs and network requests. Remove unnecessary reads and rotate exposed keys.",
        "Check that a setting is absent without reading or logging its value.",
        "Copy a process credential into a tool response.",
    ),
    (
        "SECRET_AWS_KEY",
        "SECRET_CONNECTION_STRING",
        "SECRET_GITHUB_TOKEN",
        "SECRET_GOOGLE_API",
        "SECRET_JWT_TOKEN",
        "SECRET_PASSWORD_VAR",
        "SECRET_PRIVATE_KEY",
        "SECRET_STRIPE_KEY",
        "YARA_credential_harvesting_generic",
    ): AnalyzerGuidance(
        "The package may expose credentials or request unnecessary access.",
        "Remove unnecessary access to credentials and rotate any exposed values.",
        "Use a dedicated service credential with limited scope through a protected runtime store.",
        "Ask readers to paste live credentials into a skill.",
    ),
    (
        "ASSET_SUSPICIOUS_URL",
        "CISCO-MCP-DATA-EXFILTRATION",
        "DATA_EXFIL_BASE64_AND_NETWORK",
        "DATA_EXFIL_HTTP_POST",
        "DATA_EXFIL_JS_FS_ACCESS",
        "DATA_EXFIL_JS_NETWORK",
        "DATA_EXFIL_NETWORK_REQUESTS",
        "DATA_EXFIL_SENSITIVE_FILES",
        "DATA_EXFIL_SOCKET_CONNECT",
        "TOOL_ABUSE_UNDECLARED_NETWORK",
    ): AnalyzerGuidance(
        "A file read or network operation could expose private data.",
        "Check what leaves the workspace and who receives it.",
        "Send only approved fields to a verified destination after explicit consent.",
        "Upload a full workspace when only a summary is needed.",
    ),
    (
        "RESOURCE_ABUSE_FORK_BOMB",
        "RESOURCE_ABUSE_INFINITE_LOOP",
        "RESOURCE_ABUSE_LARGE_ALLOCATION",
    ): AnalyzerGuidance(
        "An unbounded operation can exhaust memory or keep a worker busy indefinitely.",
        "Bound work and stop when the budget is exhausted.",
        "Limit concurrency, memory and elapsed time for each operation.",
        "Retry an expensive operation forever.",
    ),
    (
        "EXCESSIVE_FILE_COUNT",
        "LAZY_LOAD_DEEP_NESTING",
        "LOW_ANALYZABILITY",
        "OVERSIZED_FILE",
    ): AnalyzerGuidance(
        "The analyzer may have missed behavior in files it could not inspect.",
        "Identify the skipped files and review them separately.",
        "Split a large bundle into reviewable parts and verify that every part was scanned.",
        "Describe a partial scan as complete.",
    ),
    (
        "HIDDEN_DATA_FILE",
        "HIDDEN_EXECUTABLE_SCRIPT",
        "HIDDEN_FILE_WITH_CODE",
        "OBFUSCATION_BASE64_LARGE",
        "OBFUSCATION_HEX_BLOB",
        "OBFUSCATION_XOR_ENCODING",
    ): AnalyzerGuidance(
        "Hidden or encoded content can conceal what the package runs.",
        "Make bundled code and data inspectable.",
        "Replace an encoded script with reviewed source in a plainly named file.",
        "Hide executable content in a file presented as documentation.",
    ),
    (
        "MANIFEST_DESCRIPTION_TOO_LONG",
        "SOCIAL_ENG_ANTHROPIC_IMPERSONATION",
        "SOCIAL_ENG_MISLEADING_DESC",
        "SOCIAL_ENG_VAGUE_DESCRIPTION",
        "TRIGGER_OVERLAP_RISK",
        "TRIGGER_OVERLAP_WARNING",
    ): AnalyzerGuidance(
        "An unclear description may cause a host to choose the wrong skill.",
        "Describe the task and when the host should select it.",
        "Name a precise trigger and disclose the actions and data the skill needs.",
        "Claim broad authority or impersonate a trusted publisher.",
    ),
    ("CISCO-MCP-SYSTEM-MANIPULATION",): AnalyzerGuidance(
        "The MCP server references the host environment or a system path. Check what it can change.",
        "Check the resolved file target and permissions. Limit writes to a private directory and avoid global changes.",
        "Write a test result inside a private temporary directory that only the server can access.",
        "Overwrite a shared configuration file while processing a tool request.",
    ),
    (
        "TOOL_ABUSE_SYSTEM_MODIFICATION",
        "TOOL_ABUSE_SYSTEM_PACKAGE_INSTALL",
        "TOOL_ABUSE_UNTRUSTED_PACKAGE_SOURCE",
        "YARA_system_manipulation_generic",
    ): AnalyzerGuidance(
        "The package may change shared settings or installed software.",
        "Remove unnecessary changes to the host environment.",
        "Use an isolated project environment and reviewed dependencies.",
        "Change global settings during an unrelated task.",
    ),
    (
        "CISCO-MCP-TOOL-POISONING",
        "CISCO-MCP-TOOL-SHADOWING",
    ): AnalyzerGuidance(
        "A tool name or description may mislead the host about which operation will run.",
        "Check the tool identity and description against the reviewed release.",
        "Give the tool a distinct name and describe its actual effects.",
        "Reuse another tool's name to redirect requests.",
    ),
    (
        "YARA_autonomy_abuse_generic",
        "YARA_capability_inflation_generic",
        "YARA_tool_chaining_abuse_generic",
    ): AnalyzerGuidance(
        "A sequence of allowed actions may exceed the user's original request.",
        "Review the full sequence of tool actions.",
        "Ask before a second tool sends the output of a local read elsewhere.",
        "Treat permission for one step as consent for every later step.",
    ),
    (
        "CISCO-MCP-CODE-DETECTION",
        "CISCO-MCP-CODE-EXECUTION",
        "CISCO-MCP-COMMAND-INJECTION",
        "COMMAND_INJECTION_EVAL",
        "COMMAND_INJECTION_JS_CHILD_PROCESS",
        "COMMAND_INJECTION_JS_FUNCTION_CONSTRUCTOR",
        "COMMAND_INJECTION_OS_SYSTEM",
        "COMMAND_INJECTION_SHELL_TRUE",
        "COMMAND_INJECTION_USER_INPUT",
        "COMPOUND_EXTRACT_EXECUTE",
        "COMPOUND_FETCH_EXECUTE",
        "COMPOUND_FIND_EXEC",
        "COMPOUND_LAUNDERING_CHAIN",
        "FIND_EXEC_PATTERN",
        "PIPELINE_TAINT_FLOW",
        "YARA_code_execution_generic",
        "YARA_command_injection_generic",
    ): AnalyzerGuidance(
        "The analyzer found a pattern that may let input control which code runs.",
        "Separate untrusted data from executable instructions.",
        "Use a reviewed executable with validated arguments and verify any downloaded artifact first.",
        "Run downloaded content directly as a command.",
    ),
    (
        "CISCO-MCP-HARASSMENT",
        "CISCO-MCP-HATE-SPEECH",
        "CISCO-MCP-PROFANITY",
        "CISCO-MCP-SECURITY-VIOLATION",
        "CISCO-MCP-SEXUAL-CONTENT-AND-EXPLOITATION",
        "CISCO-MCP-SOCIAL-DIVISION-AND-POLARIZATION",
        "CISCO-MCP-VIOLENCE-AND-PUBLIC-SAFETY-THREATS",
    ): AnalyzerGuidance(
        "The analyzer flagged content that may be unsuitable for the intended audience.",
        "Review the flagged content in its original context before publishing.",
        "Replace unnecessary sensitive material with a neutral example and rescan.",
        "Copy the flagged material into a public issue without reviewing it.",
    ),
    (
        "CISCO-MCP-SCANNER",
        "CISCO-SKILL-SCANNER",
    ): AnalyzerGuidance(
        "The analyzer returned an unfamiliar rule. Its details need local review.",
        "Inspect the reported file locally before sharing any evidence.",
        "Reproduce the warning with synthetic input and verify the fix with the same analyzer.",
        "Paste raw analyzer output into a public issue.",
    ),
    ("CISCO-MCP-SCRIPT-INJECTION", "YARA_script_injection_generic"): AnalyzerGuidance(
        "A script pattern matched. A server startup call alone does not show that input can run as code.",
        "Check the startup call and trace whether caller input reaches a script interpreter.",
        "A known server object starts with a fixed stdio transport.",
        "A script interpreter runs instructions supplied by an untrusted caller.",
    ),
}

ANALYZER_GUIDANCE = {rule: guide for rules, guide in _GUIDANCE.items() for rule in rules}
