//! Guard Cloud's production signing key, pinned in the release.
//!
//! Without it an unmanaged device has no anchor at all, because sync-advertised
//! keys are never authority on their own, and every Cloud policy bundle is
//! rejected with `untrusted_signing_key`. The same key signs the public files
//! that belong to no workspace. Rotating it requires a release.

pub const BUILTIN_KEY_ID: &str = "guard-bundle-key-prod-2026-06";
/// SHA-256 of the public key.
pub const BUILTIN_KEY_FINGERPRINT: &str =
    "4c8f2d81f564e4a5b108896b87599001bdaf30be8ae961769fe958590b3ebb52";
pub const BUILTIN_PUBLIC_KEY_PEM: &str = "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAre602aUcqrQTE/V0TKnO\nm4WW9dZ6cJUoUKPyBvrb90y8YKPmlzQJb4Ua8cZpUfNUstnpRNyLV/qaBxcHMcbM\n0xU7hwOi7nMjOgVDb9qKfFeZF/1HH21fzfnkLbDYynkoGPoiOL/toc7RGNeLGMLz\naP+X+CsTRG5kaFLAkNFzVCOGvui1JwsYl5gkdSJIuF1GANOKBh9J/2sEo4pw5JiV\n6OKSfXNE8uXsejMJZT2/WhiqCaf1NbBb4lKETcMD2ul6uobflTpLRafg7L8TMHRp\nTkJCkPeFpNeWG4FzDkGUU+chwgXmZxrB4hAWaSLkeevgJiPglTj0PyEyVkvMShcX\nXQIDAQAB\n-----END PUBLIC KEY-----";
