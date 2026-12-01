//! Whether a contained JavaScript test run needs the private esbuild image.
//!
//! Vitest and the tsx loader transform every file they run through esbuild,
//! so their run cannot start without a private copy of the project's esbuild.
//! Jest, Mocha, AVA and the other runners planned through the same read-only
//! route load esbuild only when the project's own configuration asks for it.
//! An esbuild manifest that some other dependency installed is no reason to
//! refuse their run. Without an image the run's allowed executables leave the
//! project's esbuild out, so a run that does reach for it fails there instead
//! of starting a binary nobody copied.
//!
//! Both sinks ask this one answer: the native read-only sink directly and the
//! hook sink through the `transform_image_required` operation.

use std::path::PathBuf;

/// The tsx package a contained `--import` loader names, read as
/// `urllib.parse` reads its `file:` URL.
pub fn tsx_package_dir(command: &[String]) -> Option<PathBuf> {
    command.windows(2).find_map(|pair| {
        let value = pair[1]
            .strip_prefix("file:")
            .filter(|_| pair[0] == "--import")?;
        let value = value.split(['#', '?']).next().unwrap_or_default();
        let path = match value.strip_prefix("//") {
            Some(authority) => authority.find('/').map_or("", |at| &authority[at..]),
            None => value,
        };
        let path = PathBuf::from(crate::local_supply_chain::unquote(path));
        let dist = path.parent()?;
        let package = dist.parent()?;
        (path.file_name()? == "loader.mjs"
            && dist.file_name()? == "dist"
            && package.file_name()? == "tsx")
            .then(|| package.to_path_buf())
    })
}

/// Whether the planned run transforms its files through esbuild itself.
pub fn transforms_through_esbuild(command: &[String]) -> bool {
    tsx_package_dir(command).is_some() || command.iter().any(|word| super::local_vitest_entry(word))
}
