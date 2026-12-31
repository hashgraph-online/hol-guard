//! Regenerate the public, packaged native host refusal catalog.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let catalog = guard_contracts::host_refusal_catalog().map_err(std::io::Error::other)?;
    println!("{}", serde_json::to_string_pretty(&catalog)?);
    Ok(())
}
