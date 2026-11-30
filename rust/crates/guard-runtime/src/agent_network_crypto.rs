//! Small AEAD seam used by the alpha envelope adapter.
//! MLS owns group keys and epochs. Guard owns this endpoint primitive so a
//! broker-facing envelope can never be assembled from plaintext fields.

use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use zeroize::{Zeroize, Zeroizing};

pub(crate) const NONCE_BYTES: usize = 12;

pub(crate) fn seal(
    key: &[u8; 32],
    plaintext: &[u8],
    aad: &[u8],
    nonce_bytes: [u8; NONCE_BYTES],
) -> Result<Vec<u8>, &'static str> {
    let unbound = UnboundKey::new(&AES_256_GCM, key).map_err(|_| "network_key_invalid")?;
    let key = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    let mut output = plaintext.to_vec();
    key.seal_in_place_append_tag(nonce, Aad::from(aad), &mut output)
        .map_err(|_| "network_seal_failed")?;
    let result = output.clone();
    output.zeroize();
    Ok(result)
}

pub(crate) fn open(
    key: &[u8; 32],
    ciphertext: &[u8],
    aad: &[u8],
    nonce_bytes: [u8; NONCE_BYTES],
) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let unbound = UnboundKey::new(&AES_256_GCM, key).map_err(|_| "network_key_invalid")?;
    let key = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    let mut input = Zeroizing::new(ciphertext.to_vec());
    let plain = key
        .open_in_place(nonce, Aad::from(aad), &mut input)
        .map_err(|_| "network_open_failed")?;
    Ok(Zeroizing::new(plain.to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn aad_binds_the_ciphertext() {
        let key = [7u8; 32];
        let nonce = [9u8; NONCE_BYTES];
        let ciphertext = seal(&key, b"secret", b"network|epoch=1", nonce).unwrap();
        assert_eq!(
            &*open(&key, &ciphertext, b"network|epoch=1", nonce).unwrap(),
            b"secret"
        );
        assert!(open(&key, &ciphertext, b"network|epoch=2", nonce).is_err());
    }
}
