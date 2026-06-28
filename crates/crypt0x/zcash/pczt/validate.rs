use alloc::vec::Vec;

use ff::PrimeField;
use hito_core::info;
use pasta_curves::pallas;
use redjubjub::{SigningKey as SaplingSigningKey, SpendAuth as SaplingSpendAuth};

use crate::orchard::keys::{SpendAuthorizingKey as OrchardSpendAuthorizingKey, SpendingKey};
use crate::pczt::{
    OrchardAction, OrchardBundle, PcztPayload, SaplingBundle, SaplingSpend, Transparent,
    TransparentInput, Zip32Derivation,
};
use crate::primitives::redpallas::{
    SigningKey as OrchardSigningKey, SpendAuth as OrchardSpendAuth, VerificationKey,
};
use crate::signer::constants::{HARDENED, TESTNET_COIN_TYPE, ZCASH_MAINNET_COIN_TYPE};
use crate::signer::vault::VaultDummy;
use crate::zip32::sapling::{ChildIndex as SaplingChildIndex, ExtendedSpendingKey};
use crate::{Error, Result};

// fn validate_envelope(bytes: &[u8]) -> Result<Envelope<'_>> {
//     Envelope::parse(bytes)
// }

pub fn validate_pczt_payload(payload: &PcztPayload, seed: &[u8]) -> Result<()> {
    validate_pczt_parts(
        &payload.transparent,
        &payload.sapling,
        &payload.orchard,
        payload.global.coin_type,
        seed,
    )
}

pub(crate) fn validate_pczt_payload_for_parsing(payload: &PcztPayload, seed: &[u8]) -> Result<()> {
    validate_transparent(&payload.transparent, seed)
}

pub(crate) fn validate_pczt_parts(
    transparent: &Transparent,
    sapling: &SaplingBundle,
    orchard: &OrchardBundle,
    coin_type: u32,
    seed: &[u8],
) -> Result<()> {
    info!("Verifying PCZT payload with coin type {}", coin_type);
    validate_transparent(transparent, seed)?;
    info!("Transparent part validation passed");
    validate_sapling(sapling, coin_type, seed)?;
    info!("Sapling part validation passed");
    validate_orchard(orchard, coin_type, seed)?;
    info!("Orchard part validation passed");
    Ok(())
}

pub fn verify_sapling_spend_ownership(spend: &SaplingSpend, seed: &[u8]) -> Result<()> {
    info!("Verifying Sapling spend ownership for rk: {:02x?}", spend.rk);
    verify_sapling_spend_ownership_for_coin_type(spend, ZCASH_MAINNET_COIN_TYPE, seed)
}

pub fn verify_orchard_action_ownership(action: &OrchardAction, seed: &[u8]) -> Result<()> {
    info!("Verifying Orchard action ownership for rk: {:02x?}", action.spend.rk);
    verify_orchard_action_ownership_for_coin_type(action, ZCASH_MAINNET_COIN_TYPE, seed)
}

pub fn verify_sapling_spend_ownership_for_coin_type(
    spend: &SaplingSpend,
    coin_type: u32,
    seed: &[u8],
) -> Result<()> {
    let derivation = match &spend.zip32_derivation {
        Some(derivation) => derivation,
        None if spend.dummy_ask.is_some() => {
            return Err(Error::UnsupportedShieldedOwnershipValidation);
        }
        None => return Err(Error::MissingSaplingDerivation),
    };

    validate_shielded_zip32_derivation(derivation, coin_type)?;

    verify_seed_fingerprint(derivation, seed)?;

    let alpha = spend.alpha.ok_or(Error::MissingSaplingRandomizer)?;
    let alpha = Option::<jubjub::Scalar>::from(jubjub::Scalar::from_repr(alpha))
        .ok_or(Error::MissingSaplingRandomizer)?;

    let ask = derive_sapling_ask(derivation, seed)?;
    let randomized_key = ask.randomize(&alpha);
    let randomized_public_key = redjubjub::VerificationKey::from(&randomized_key);
    let randomized_public_key_bytes: [u8; 32] = randomized_public_key.into();

    info!("Verifying Sapling spend ownership: rk from transaction = {:02x?}, derived randomized public key = {:02x?}",
        spend.rk, randomized_public_key_bytes);

    if randomized_public_key_bytes != spend.rk {
        return Err(Error::InvalidSaplingOwnership);
    }

    Ok(())
}

fn verify_seed_fingerprint(derivation: &Zip32Derivation, seed: &[u8]) -> Result<()> {
    let vault_seed: [u8; 64] = seed.try_into().map_err(|_| Error::InvalidSeedLength)?;
    let vault = VaultDummy::new(vault_seed);
    if vault.get_seed_fingerprint() != derivation.seed_fingerprint {
        return Err(Error::InvalidSeedFingerprint);
    }
    Ok(())
}

pub fn verify_orchard_action_ownership_for_coin_type(
    action: &OrchardAction,
    coin_type: u32,
    seed: &[u8],
) -> Result<()> {

    let derivation = match &action.spend.zip32_derivation {
        Some(derivation) => derivation,
        None if action.spend.dummy_sk.is_some() => {
            return Err(Error::UnsupportedShieldedOwnershipValidation);
        }
        None => return Err(Error::MissingOrchardDerivation),
    };

    info!("Derivation for Orchard action: {:?}", derivation);

    if is_orchard_action_output(action) {
        info!("Orchard action already has spend_auth_sig, skipping signing");
        return Ok(()); // Skip ownership validation for output-only actions
    }

    let path = validate_shielded_zip32_derivation(derivation, coin_type)?;

    let alpha = action.spend.alpha.ok_or(Error::MissingOrchardRandomizer)?;
    info!("Orchard action alpha (randomizer): {:02x?}", alpha);
    let alpha = Option::<pallas::Scalar>::from(pallas::Scalar::from_repr(alpha))
        .ok_or(Error::MissingOrchardRandomizer)?;

    verify_seed_fingerprint(derivation, seed)?;

    let ask = derive_orchard_ask(seed, path.coin_type, path.account)?;
    let randomized_key = ask.randomize(&alpha);
    let randomized_public_key = VerificationKey::from(&randomized_key);
    let randomized_public_key_bytes: [u8; 32] = (&randomized_public_key).into();

    if randomized_public_key_bytes != action.spend.rk {
        return Err(Error::InvalidOrchardOwnership);
    }

    Ok(())
}

fn validate_sapling(sapling: &SaplingBundle, coin_type: u32, seed: &[u8]) -> Result<()> {
    for spend in &sapling.spends {
        verify_sapling_spend_ownership_for_coin_type(spend, coin_type, seed)?;
    }

    Ok(())
}

pub fn is_orchard_action_output(action: &OrchardAction) -> bool {
    // A simple heuristic: if the spend part is empty (no rk, no alpha, no derivation), then it's probably an output-only action.
    action.spend.spend_auth_sig.is_some()
}

fn validate_orchard(orchard: &OrchardBundle, coin_type: u32, seed: &[u8]) -> Result<()> {
    for action in &orchard.actions {
        if action.spend.dummy_sk.is_some() && action.spend.zip32_derivation.is_none() {
            return Err(Error::UnsupportedShieldedOwnershipValidation);
        }
        if is_orchard_action_output(action) {
            info!("Skipping ownership validation for Orchard output-only action");
            continue; // Skip ownership validation for output-only actions
        }
        // info!("Validating ownership for Orchard action with rk: {:02x?}", action.spend.rk);
        verify_orchard_action_ownership_for_coin_type(action, coin_type, seed)?;
    }

    Ok(())
}

fn derive_sapling_ask(
    derivation: &Zip32Derivation,
    seed: &[u8],
) -> Result<SaplingSigningKey<SaplingSpendAuth>> {
    let path = parse_sapling_zip32_path(derivation)?;
    let spending_key = ExtendedSpendingKey::from_path(seed, &path)?;

    SaplingSigningKey::<SaplingSpendAuth>::try_from(spending_key.expsk.ask.to_bytes())
        .map_err(|_| Error::InvalidSpendingKey)
}

fn parse_sapling_zip32_path(derivation: &Zip32Derivation) -> Result<Vec<SaplingChildIndex>> {
    derivation
        .derivation_path
        .iter()
        .map(|index| {
            let child =
                SaplingChildIndex::from_index(*index).ok_or(Error::InvalidDerivationPath)?;
            if !child.is_hardened() {
                return Err(Error::InvalidDerivationPath);
            }
            Ok(child)
        })
        .collect()
}

fn derive_orchard_ask(
    seed: &[u8],
    coin_type: u32,
    account: u32,
) -> Result<OrchardSigningKey<OrchardSpendAuth>> {
    let spending_key = SpendingKey::from_zip32_seed(seed, coin_type, account)?;
    let ask = OrchardSpendAuthorizingKey::from(&spending_key);

    Ok(ask.randomize(&pallas::Scalar::zero()))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ShieldedZip32Path {
    coin_type: u32,
    account: u32,
}

fn validate_shielded_zip32_derivation(
    derivation: &Zip32Derivation,
    expected_coin_type: u32,
) -> Result<ShieldedZip32Path> {
    if !is_supported_zcash_coin_type(expected_coin_type) {
        return Err(Error::InvalidDerivationPath);
    }

    let path = derivation.derivation_path.as_slice();

    if path.len() != 3 {
        return Err(Error::InvalidDerivationPath);
    }

    let purpose = unharden(path[0])?;
    let coin_type = unharden(path[1])?;
    let account = unharden(path[2])?;

    if purpose != 32 || coin_type != expected_coin_type {
        return Err(Error::InvalidDerivationPath);
    }

    Ok(ShieldedZip32Path { coin_type, account })
}

fn is_supported_zcash_coin_type(coin_type: u32) -> bool {
    coin_type == ZCASH_MAINNET_COIN_TYPE || coin_type == TESTNET_COIN_TYPE
}

fn unharden(value: u32) -> Result<u32> {
    if value & HARDENED == 0 {
        return Err(Error::InvalidDerivationPath);
    }

    Ok(value ^ HARDENED)
}

fn validate_transparent(transparent: &Transparent, seed: &[u8]) -> Result<()> {
    for input in &transparent.inputs {
        validate_transparent_input(input, seed)?;
    }
    Ok(())
}

fn validate_p2pkh_script_pubkey(script_pubkey: &[u8], public_key: &[u8]) -> Result<()> {
    // P2PKH script size:
    // OP_DUP OP_HASH160 PUSH20 <20 bytes> OP_EQUALVERIFY OP_CHECKSIG
    if script_pubkey.len() != 25 {
        return Err(Error::InvalidTransparentBundle);
    }

    if script_pubkey[0] != 0x76 {
        return Err(Error::InvalidTransparentBundle); // OP_DUP
    }

    if script_pubkey[1] != 0xa9 {
        return Err(Error::InvalidTransparentBundle); // OP_HASH160
    }

    if script_pubkey[2] != 0x14 {
        return Err(Error::InvalidTransparentBundle); // push 20 bytes
    }

    if script_pubkey[23] != 0x88 {
        return Err(Error::InvalidTransparentBundle); // OP_EQUALVERIFY
    }

    if script_pubkey[24] != 0xac {
        return Err(Error::InvalidTransparentBundle); // OP_CHECKSIG
    }

    let expected_pubkey_hash = &script_pubkey[3..23];

    let pubkey_hash = libcrypt0_sys::sha::hash160(public_key);

    if pubkey_hash.as_slice() != expected_pubkey_hash {
        return Err(Error::InvalidTransparentBundle);
    }

    Ok(())
}

fn validate_transparent_input(input: &TransparentInput, seed: &[u8]) -> Result<()> {
    if input.bip32_derivation.is_empty() {
        return Err(Error::InvalidTransparentBundle);
    }
    let mut vault_seed: [u8; 64] = [0u8; 64];
    vault_seed.copy_from_slice(seed);
    let vault = VaultDummy::new(vault_seed);

    let (expected_pubkey_bytes, zip32_derivation) = match input.bip32_derivation.iter().next() {
        Some(v) => v,
        None => return Err(Error::InvalidTransparentBundle),
    };

    let derivation_path = zip32_derivation.to_derivation_path();

    let private_key = match vault.derive_private_key(&derivation_path) {
        Ok(k) => k,
        Err(_) => return Err(Error::InvalidTransparentBundle),
    };

    verify_seed_fingerprint(zip32_derivation, seed)?;

    let derived_pubkey = match libcrypt0_sys::secp256k1::public_key_compressed(&private_key) {
        Ok(pk) => pk,
        Err(_) => return Err(Error::InvalidTransparentOwnership),
    };

    if &derived_pubkey != expected_pubkey_bytes {
        return Err(Error::InvalidTransparentOwnership);
    }

    validate_p2pkh_script_pubkey(&input.script_pubkey, &derived_pubkey)?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pczt::{Global, OrchardOutput, OrchardSpend};

    extern crate std;

    fn hardened(value: u32) -> u32 {
        value | HARDENED
    }

    fn valid_zip32_derivation(seed: &[u8]) -> Zip32Derivation {
        let vault_seed: [u8; 64] = seed.try_into().expect("seed must be 64 bytes");
        let vault = VaultDummy::new(vault_seed);
        Zip32Derivation {
            seed_fingerprint: vault.get_seed_fingerprint(),
            derivation_path: alloc::vec![
                hardened(32),
                hardened(ZCASH_MAINNET_COIN_TYPE),
                hardened(0),
            ],
        }
    }

    fn invalid_zip32_derivation() -> Zip32Derivation {
        Zip32Derivation {
            seed_fingerprint: [0; 32],
            derivation_path: alloc::vec![
                hardened(44),
                hardened(ZCASH_MAINNET_COIN_TYPE),
                hardened(0),
            ],
        }
    }

    fn valid_sapling_spend() -> SaplingSpend {
        let seed = [0u8; 64];
        let derivation = valid_zip32_derivation(&seed);
        let path = parse_sapling_zip32_path(&derivation).unwrap();
        let spending_key = ExtendedSpendingKey::from_path(&seed, &path).unwrap();
        let ask =
            SaplingSigningKey::<SaplingSpendAuth>::try_from(spending_key.expsk.ask.to_bytes())
                .unwrap();
        let alpha = jubjub::Scalar::from(7u64).to_repr();
        let randomized_key = ask.randomize(&jubjub::Scalar::from(7u64));
        let randomized_public_key = redjubjub::VerificationKey::from(&randomized_key);

        SaplingSpend {
            rk: randomized_public_key.into(),
            alpha: Some(alpha),
            zip32_derivation: Some(derivation),
            ..SaplingSpend::default()
        }
    }

    fn valid_orchard_action() -> OrchardAction {
        let seed = [0u8; 64];
        let derivation = valid_zip32_derivation(&seed);
        let ask = derive_orchard_ask(&seed, ZCASH_MAINNET_COIN_TYPE, 0).unwrap();
        let alpha = pallas::Scalar::from(11u64).to_repr();
        let randomized_key = ask.randomize(&pallas::Scalar::from(11u64));
        let randomized_public_key = VerificationKey::from(&randomized_key);

        OrchardAction {
            spend: OrchardSpend {
                rk: (&randomized_public_key).into(),
                alpha: Some(alpha),
                zip32_derivation: Some(derivation),
                ..OrchardSpend::default()
            },
            output: OrchardOutput::default(),
            ..OrchardAction::default()
        }
    }

    fn empty_payload() -> PcztPayload {
        PcztPayload {
            global: Global {
                coin_type: ZCASH_MAINNET_COIN_TYPE,
                ..Global::default()
            },
            transparent: Transparent::default(),
            sapling: SaplingBundle::default(),
            orchard: OrchardBundle::default(),
        }
    }

    #[test]
    fn sapling_missing_derivation_is_rejected() {
        let mut spend = valid_sapling_spend();
        spend.zip32_derivation = None;

        let seed = [0u8; 64]; // Replace with actual seed if available

        assert_eq!(
            verify_sapling_spend_ownership(&spend, &seed),
            Err(Error::MissingSaplingDerivation)
        );
    }

    #[test]
    fn sapling_invalid_path_is_rejected() {
        let mut spend = valid_sapling_spend();
        spend.zip32_derivation = Some(invalid_zip32_derivation());
        let seed = [0u8; 64]; // Replace with actual seed if available

        assert_eq!(
            verify_sapling_spend_ownership(&spend, &seed),
            Err(Error::InvalidDerivationPath)
        );
    }

    #[test]
    fn sapling_missing_randomizer_is_rejected() {
        let mut spend = valid_sapling_spend();
        spend.alpha = None;
        let seed = [0u8; 64]; // Replace with actual seed if available

        assert_eq!(
            verify_sapling_spend_ownership(&spend, &seed),
            Err(Error::MissingSaplingRandomizer)
        );
    }

    #[test]
    fn sapling_unsupported_dummy_key_fails_closed() {
        let mut spend = valid_sapling_spend();
        spend.zip32_derivation = None;
        spend.dummy_ask = Some([1; 32]);
        let seed = [0u8; 64]; // Replace with actual seed if available

        assert_eq!(
            verify_sapling_spend_ownership(&spend, &seed),
            Err(Error::UnsupportedShieldedOwnershipValidation)
        );
    }

    #[test]
    fn orchard_missing_derivation_is_rejected() {
        let mut action = valid_orchard_action();
        action.spend.zip32_derivation = None;
        let seed = [0u8; 64]; // Replace with actual seed if available

        assert_eq!(
            verify_orchard_action_ownership_for_coin_type(
                &action,
                ZCASH_MAINNET_COIN_TYPE,
                &seed,
            ),
            Err(Error::MissingOrchardDerivation)
        );
    }

    #[test]
    fn orchard_invalid_path_is_rejected() {
        let mut action = valid_orchard_action();
        action.spend.zip32_derivation = Some(invalid_zip32_derivation());
        let seed = [0u8; 64]; // Replace with actual seed if available

        assert_eq!(
            verify_orchard_action_ownership_for_coin_type(
                &action,
                ZCASH_MAINNET_COIN_TYPE,
                &seed,
            ),
            Err(Error::InvalidDerivationPath)
        );
    }

    #[test]
    fn orchard_missing_randomizer_is_rejected() {
        let mut action = valid_orchard_action();
        action.spend.alpha = None;
        let seed = [0u8; 64]; // Replace with actual seed if available

        assert_eq!(
            verify_orchard_action_ownership_for_coin_type(
                &action,
                ZCASH_MAINNET_COIN_TYPE,
                &seed,
            ),
            Err(Error::MissingOrchardRandomizer)
        );
    }

    #[test]
    fn orchard_unsupported_dummy_key_fails_closed() {
        let mut action = valid_orchard_action();
        action.spend.zip32_derivation = None;
        action.spend.dummy_sk = Some([1; 32]);
        let seed = [0u8; 64]; // Replace with actual seed if available

        assert_eq!(
            verify_orchard_action_ownership_for_coin_type(
                &action,
                ZCASH_MAINNET_COIN_TYPE,
                &seed,
            ),
            Err(Error::UnsupportedShieldedOwnershipValidation)
        );
    }

    #[test]
    fn top_level_validation_invokes_sapling_validator() {
        let mut payload = empty_payload();
        let mut spend = valid_sapling_spend();
        spend.zip32_derivation = None;
        payload.sapling.spends.push(spend);
        let seed = [0u8; 64]; // Replace with actual seed if available

        assert_eq!(
            validate_pczt_payload(&payload, &seed),
            Err(Error::MissingSaplingDerivation)
        );
    }

    #[test]
    fn top_level_validation_invokes_orchard_validator() {
        let mut payload = empty_payload();
        let mut action = valid_orchard_action();
        action.spend.zip32_derivation = None;
        payload.orchard.actions.push(action);
        let seed = [0u8; 64]; // Replace with actual seed if available

        assert_eq!(
            validate_pczt_payload(&payload, &seed),
            Err(Error::MissingOrchardDerivation)
        );
    }

    #[test]
    fn top_level_validation_invokes_transparent_validator() {
        let mut payload = empty_payload();
        payload.transparent.inputs.push(TransparentInput::default());
        let seed = [0u8; 64]; // Replace with actual seed if available

        assert_eq!(
            validate_pczt_payload(&payload, &seed),
            Err(Error::InvalidTransparentBundle)
        );
    }
}
