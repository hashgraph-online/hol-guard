use super::*;
use openmls_traits::storage::StorageProvider;

pub(super) fn decode_welcome(bytes: &[u8]) -> Result<Welcome, String> {
    match MlsMessageIn::tls_deserialize_exact(bytes)
        .map_err(|error| format!("deserialize MLS Welcome: {error:?}"))?
        .extract()
    {
        MlsMessageBodyIn::Welcome(welcome) => Ok(welcome),
        _ => Err("MLS join payload was not a Welcome".into()),
    }
}

impl LocalMlsMember {
    /// Keep outstanding requests out of the joined group's encrypted snapshot.
    /// OpenMLS consumes the selected key during staging, even if staging fails.
    /// Stage on a separate provider and retire the original only on success.
    pub(crate) fn accept_invitation(
        &self,
        welcome: &[u8],
        network_id: &[u8],
        tree: &[u8],
    ) -> Result<LocalMlsGroup, String> {
        let storage = self.provider.storage();
        let message = decode_welcome(welcome)?;
        for secret in message.secrets() {
            let reference = secret.new_member();
            let Some(bundle): Option<KeyPackageBundle> = storage
                .key_package(&reference)
                .map_err(|_| "MLS request lookup failed")?
            else {
                continue;
            };
            let provider = GuardMlsProvider::default();
            self.signer
                .store(provider.storage())
                .map_err(|_| "MLS signer staging failed")?;
            provider
                .storage()
                .write_key_package(&reference, &bundle)
                .map_err(|_| "MLS request staging failed")?;
            let signer = SignatureKeyPair::read(
                provider.storage(),
                self.signer.public(),
                AGENT_NETWORK_CIPHERSUITE.signature_algorithm(),
            )
            .ok_or("MLS signer missing")?;
            let member = Self {
                provider,
                signer,
                credential: self.credential.clone(),
            };
            let joined = join_group_from_serialized(member, welcome, network_id, tree)?;
            storage
                .delete_key_package(&reference)
                .map_err(|_| "MLS request retirement failed")?;
            return Ok(joined);
        }
        Err("No pending MLS request matches this Welcome".into())
    }
}
