"""Disposable synthetic Go module fixtures for Guard Gauntlet."""

from __future__ import annotations

from pathlib import Path

# Test and benchmark runs narrowed by a regular expression that ends in the
# `$` anchor, as `go test -run '^$' -bench .` spells "benchmarks only".
GO_ANCHORED_FILTER_CASE = "omp-native-go-test-filters-anchored-with-a-dollar"
GO_MODULE_FILES = {
    # No `toolchain` line and an old `go` line, so any installed release runs
    # the module as it is and none is fetched.
    "go.mod": "module example.test/slugify\n\ngo 1.18\n",
    "slug.go": (
        "package slugify\n\n"
        'import "strings"\n\n'
        "// Slug lowercases text and joins its words with dashes.\n"
        "func Slug(text string) string {\n"
        '\treturn strings.Join(strings.Fields(strings.ToLower(text)), "-")\n'
        "}\n"
    ),
    "slug_test.go": (
        "package slugify\n\n"
        'import "testing"\n\n'
        "func TestSlug(t *testing.T) {\n"
        '\tif got := Slug("Hello  World"); got != "hello-world" {\n'
        '\t\tt.Fatalf("Slug() = %q", got)\n'
        "\t}\n"
        "}\n\n"
        "func TestSlugEmpty(t *testing.T) {\n"
        '\tif got := Slug(""); got != "" {\n'
        '\t\tt.Fatalf("Slug() = %q", got)\n'
        "\t}\n"
        "}\n\n"
        "func BenchmarkSlug(b *testing.B) {\n"
        "\tfor i := 0; i < b.N; i++ {\n"
        '\t\tSlug("Hello World")\n'
        "\t}\n"
        "}\n"
    ),
}


def add_go_module(workspace: Path, scenario_id: str | None) -> None:
    """Make the fixture checkout a Go module for the anchored-filter case.

    The fixture checkout is a TypeScript project, so without a `go.mod` the
    runs would measure a missing module rather than the decision the case is
    written for.
    """
    if scenario_id != GO_ANCHORED_FILTER_CASE:
        return
    for relative, text in GO_MODULE_FILES.items():
        target = workspace / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8", newline="\n")
