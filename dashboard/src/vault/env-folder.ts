export type EnvFolderMatch = {
  file: File;
  relativePath: string;
  depth: number;
  exact: boolean;
};

const ENV_BASENAME = /^\.env(\..+)?$/;

// Hidden dotfiles are invisible in the OS file picker but fully present in a
// directory picker's file list, so picking the containing folder is the
// reliable way to reach a .env file.
export function findEnvCandidates(files: Iterable<File>): EnvFolderMatch[] {
  const matches: EnvFolderMatch[] = [];
  for (const file of files) {
    const relative =
      (file as File & { webkitRelativePath?: string }).webkitRelativePath ||
      file.name;
    const base = relative.split("/").pop() ?? relative;
    if (!ENV_BASENAME.test(base)) continue;
    matches.push({
      file,
      relativePath: relative,
      depth: relative.split("/").length,
      exact: base === ".env",
    });
  }
  return matches.sort((a, b) => {
    if (a.depth !== b.depth) return a.depth - b.depth;
    if (a.exact !== b.exact) return a.exact ? -1 : 1;
    return a.relativePath.localeCompare(b.relativePath);
  });
}
