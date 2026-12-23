use super::*;
use openmls_traits::{crypto::OpenMlsCrypto, storage::StorageProvider, types::HpkeCiphertext};

// Separate from MLS EncryptWithLabel. Hide the tree and invitation metadata
// as well as the inner Welcome. Preview never consumes the pending request.
const INFO: &[u8] = b"hol-guard/cluster-invitation/v1";

impl LocalMlsGroup {
    pub(crate) fn seal_invite(
        &self,
        package: &KeyPackage,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Option<Vec<u8>> {
        self.member
            .provider
            .crypto()
            .hpke_seal(
                AGENT_NETWORK_CIPHERSUITE.hpke_config(),
                package.hpke_init_key().as_slice(),
                INFO,
                aad,
                plaintext,
            )
            .ok()?
            .tls_serialize_detached()
            .ok()
    }
}

impl LocalMlsMember {
    pub(crate) fn open_invite(
        &self,
        package: &[u8],
        aad: &[u8],
        sealed: &[u8],
    ) -> Option<Zeroizing<Vec<u8>>> {
        let crypto = self.provider.crypto();
        let key = KeyPackageIn::tls_deserialize_exact(package)
            .ok()?
            .validate(crypto, ProtocolVersion::Mls10)
            .ok()?;
        let reference = key.hash_ref(crypto).ok()?;
        let bundle: KeyPackageBundle = self.provider.storage().key_package(&reference).ok()??;
        let input = HpkeCiphertext::tls_deserialize_exact(sealed).ok()?;
        crypto
            .hpke_open(
                AGENT_NETWORK_CIPHERSUITE.hpke_config(),
                &input,
                bundle.init_private_key(),
                INFO,
                aad,
            )
            .ok()
            .map(Zeroizing::new)
    }
}

#[test]
fn invite_preview_is_bound_to_one_pending_request() {
    let mut group = LocalMlsMember::new(b"owner")
        .unwrap()
        .create_group(b"test")
        .unwrap();
    let guest = LocalMlsMember::new(b"guest").unwrap();
    let package = guest.key_package().unwrap();
    let request = package.key_package().tls_serialize_detached().unwrap();
    let other = guest
        .key_package()
        .unwrap()
        .key_package()
        .tls_serialize_detached()
        .unwrap();
    let welcome = group.add_member(package.key_package()).unwrap();
    let mut sealed = group
        .seal_invite(package.key_package(), b"route", &welcome)
        .unwrap();
    assert!(guest.open_invite(&other, b"route", &sealed).is_none());
    assert!(guest.open_invite(&request, b"changed", &sealed).is_none());
    for _ in 0..2 {
        assert_eq!(
            *guest.open_invite(&request, b"route", &sealed).unwrap(),
            welcome
        );
    }
    *sealed.last_mut().unwrap() ^= 1;
    assert!(guest.open_invite(&request, b"route", &sealed).is_none());
    *sealed.last_mut().unwrap() ^= 1;
    guest
        .accept_invitation(&welcome, b"test", &group.serialized_ratchet_tree().unwrap())
        .unwrap();
    assert!(guest.open_invite(&request, b"route", &sealed).is_none());
}
