//! Validated, non-secret onboarding manifest for a NULS Mars chain.
//!
//! The manifest is intentionally limited to public identity, capability and
//! *environment-variable names*. Runtime endpoint URLs and bearer tokens stay
//! outside the file and are resolved only inside the private ingestion worker.

use std::collections::BTreeSet;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::is_valid_chain_key;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChainManifest {
    pub schema_version: u16,
    pub key: String,
    pub adapter: String,
    pub identity: ChainIdentity,
    pub endpoints: ChainEndpointEnvironment,
    pub finality: ChainFinality,
    #[serde(default)]
    pub capabilities: ChainCapabilities,
    /// Explicit test/protocol token declarations that have been verified
    /// against the private node before entering the public token catalog.
    #[serde(default)]
    pub token_declarations: Vec<TokenDeclaration>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TokenDeclaration {
    pub vm_type: String,
    pub contract: String,
    pub name: String,
    pub symbol: String,
    pub decimals: u8,
    pub supply: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChainIdentity {
    pub expected_chain_id: u16,
    pub display_name: String,
    pub short_name: String,
    pub native_asset: NativeAsset,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NativeAsset {
    pub symbol: String,
    pub decimals: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChainEndpointEnvironment {
    pub api_base_url_env: String,
    #[serde(default)]
    pub api_auth_token_env: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChainFinality {
    pub mode: String,
    pub confirmations: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChainCapabilities {
    #[serde(default)]
    pub blocks: bool,
    #[serde(default)]
    pub transactions: bool,
    #[serde(default)]
    pub accounts: bool,
    #[serde(default)]
    pub validators: bool,
    #[serde(default)]
    pub consensus: bool,
    #[serde(default)]
    pub contracts: bool,
    #[serde(default)]
    pub assets: bool,
    #[serde(default)]
    pub logs: bool,
    #[serde(default)]
    pub token_transfers: bool,
    #[serde(default)]
    pub nfts: bool,
    #[serde(default)]
    pub evm: bool,
    #[serde(default)]
    pub svm: bool,
    #[serde(default)]
    pub r#move: bool,
    /// Whether the chain exposes contracts executed by the native WASM VM.
    /// This is separate from `contracts` so clients can advertise the
    /// concrete runtimes that are actually indexed.
    #[serde(default)]
    pub wasm: bool,
    /// Whether the chain exposes a formal ZK-validated shielded pool total.
    #[serde(default)]
    pub privacy: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicChainDescriptor {
    pub key: String,
    pub name: String,
    pub short_name: String,
    pub chain_id: String,
    pub currency: String,
    pub schema_version: u16,
    pub adapter: String,
    pub finality_mode: String,
    pub finality_depth: u32,
    pub capabilities: ChainCapabilities,
}

impl ChainManifest {
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != 1 {
            return Err("chain manifest schemaVersion must be 1".to_owned());
        }
        if !is_valid_chain_key(&self.key) {
            return Err("chain manifest key is invalid".to_owned());
        }
        if self.adapter != "nuls-mars" {
            return Err("chain manifest adapter must be nuls-mars".to_owned());
        }
        if self.identity.display_name.trim().is_empty()
            || self.identity.short_name.trim().is_empty()
            || self.identity.native_asset.symbol.trim().is_empty()
        {
            return Err("chain manifest identity fields are required".to_owned());
        }
        if self.identity.native_asset.decimals > 38 {
            return Err("chain manifest native asset decimals exceed 38".to_owned());
        }
        match self.finality.mode.as_str() {
            "confirmations" if self.finality.confirmations == 0 => {
                return Err("confirmation finality requires at least one confirmation".to_owned())
            }
            "instant" | "pbft" if self.finality.confirmations != 0 => {
                return Err("instant and pbft finality must use zero confirmations".to_owned())
            }
            "confirmations" | "instant" | "pbft" => {}
            _ => return Err("chain manifest finality mode is unsupported".to_owned()),
        }
        validate_env_name(&self.endpoints.api_base_url_env, "apiBaseUrlEnv")?;
        if let Some(name) = &self.endpoints.api_auth_token_env {
            validate_env_name(name, "apiAuthTokenEnv")?;
        }
        let mut token_contracts = BTreeSet::new();
        for token in &self.token_declarations {
            if !matches!(token.vm_type.as_str(), "evm" | "svm" | "move" | "wasm") {
                return Err("token declaration vmType must be evm, svm, move, or wasm".to_owned());
            }
            if token.name.trim().is_empty() || token.symbol.trim().is_empty() {
                return Err("token declaration name and symbol are required".to_owned());
            }
            if token.decimals > 38
                || token.supply.trim().is_empty()
                || !token.supply.bytes().all(|byte| byte.is_ascii_digit())
            {
                return Err("token declaration decimals or supply is invalid".to_owned());
            }
            let contract = crate::nuls_mars_rpc::normalized_contract_address(&token.contract)
                .map_err(|_| "token declaration contract address is invalid".to_owned())?;
            if !token_contracts.insert((token.vm_type.clone(), contract)) {
                return Err("token declaration contracts must be unique per VM".to_owned());
            }
        }
        Ok(())
    }

    pub fn public_descriptor(&self) -> PublicChainDescriptor {
        PublicChainDescriptor {
            key: self.key.clone(),
            name: self.identity.display_name.clone(),
            short_name: self.identity.short_name.clone(),
            chain_id: self.identity.expected_chain_id.to_string(),
            currency: self.identity.native_asset.symbol.clone(),
            schema_version: self.schema_version,
            adapter: self.adapter.clone(),
            finality_mode: self.finality.mode.clone(),
            finality_depth: self.finality.confirmations,
            capabilities: self.capabilities.clone(),
        }
    }
}

pub fn load_chain_manifests(path: &Path) -> Result<Vec<ChainManifest>, String> {
    let contents = std::fs::read_to_string(path)
        .map_err(|_| "chain manifest file could not be read".to_owned())?;
    let manifests = serde_json::from_str::<Vec<ChainManifest>>(&contents)
        .map_err(|_| "chain manifest file must be a valid JSON array".to_owned())?;
    if manifests.is_empty() {
        return Err("chain manifest file must declare at least one chain".to_owned());
    }
    let mut keys = BTreeSet::new();
    let mut chain_ids = BTreeSet::new();
    for manifest in &manifests {
        manifest.validate()?;
        if !keys.insert(manifest.key.clone()) {
            return Err("chain manifest keys must be unique".to_owned());
        }
        if !chain_ids.insert(manifest.identity.expected_chain_id) {
            return Err("chain manifest expected chain IDs must be unique".to_owned());
        }
    }
    Ok(manifests)
}

fn validate_env_name(value: &str, label: &str) -> Result<(), String> {
    if value.is_empty()
        || !value.bytes().enumerate().all(|(index, byte)| match index {
            0 => byte.is_ascii_uppercase(),
            _ => byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_',
        })
    {
        return Err(format!(
            "chain manifest {label} must be an uppercase environment name"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(key: &str) -> ChainManifest {
        ChainManifest {
            schema_version: 1,
            key: key.to_owned(),
            adapter: "nuls-mars".to_owned(),
            identity: ChainIdentity {
                expected_chain_id: 2,
                display_name: "NULS Mars Testnet".to_owned(),
                short_name: "Mars Testnet".to_owned(),
                native_asset: NativeAsset {
                    symbol: "NULS".to_owned(),
                    decimals: 12,
                },
            },
            endpoints: ChainEndpointEnvironment {
                api_base_url_env: "MARS_TESTNET_NULS_API_URL".to_owned(),
                api_auth_token_env: Some("MARS_TESTNET_NULS_API_TOKEN".to_owned()),
            },
            finality: ChainFinality {
                mode: "confirmations".to_owned(),
                confirmations: 12,
            },
            capabilities: ChainCapabilities {
                blocks: true,
                transactions: true,
                accounts: true,
                contracts: true,
                ..ChainCapabilities::default()
            },
            token_declarations: Vec::new(),
        }
    }

    #[test]
    fn manifest_keeps_endpoints_private_and_exports_only_safe_chain_metadata() {
        let manifest = manifest("mars-testnet");
        manifest.validate().unwrap();
        let public = serde_json::to_string(&manifest.public_descriptor()).unwrap();
        assert!(public.contains("mars-testnet"));
        assert!(!public.contains("API_TOKEN"));
        assert!(!public.contains("API_URL"));
    }

    #[test]
    fn manifest_rejects_bad_adapter_or_secret_values() {
        let mut value = manifest("Mars Testnet");
        assert!(value.validate().is_err());
        value.key = "mars-testnet".to_owned();
        value.adapter = "evm".to_owned();
        assert!(value.validate().is_err());
        value.adapter = "nuls-mars".to_owned();
        value.endpoints.api_base_url_env = "https://private.example".to_owned();
        assert!(value.validate().is_err());
    }

    #[test]
    fn checked_in_multichain_example_matches_the_runtime_manifest_contract() {
        let manifests: Vec<ChainManifest> =
            serde_json::from_str(include_str!("../examples/chains.example.json")).unwrap();
        assert_eq!(manifests.len(), 2);
        let keys = manifests
            .iter()
            .map(|manifest| manifest.key.as_str())
            .collect::<Vec<_>>();
        assert_eq!(keys, ["mars-testnet", "partner-mars"]);
        for manifest in manifests {
            manifest.validate().unwrap();
        }
    }

    #[test]
    fn checked_in_local_testnet_example_matches_the_runtime_manifest_contract() {
        let manifests: Vec<ChainManifest> = serde_json::from_str(include_str!(
            "../examples/chains.local-testnet.example.json"
        ))
        .unwrap();
        assert_eq!(manifests.len(), 1);
        assert_eq!(manifests[0].key, "mars-local");
        assert_eq!(manifests[0].finality.mode, "pbft");
        assert_eq!(manifests[0].finality.confirmations, 0);
        manifests[0].validate().unwrap();
    }

    #[test]
    fn checked_in_docker_testnet_manifest_keeps_its_private_source_contract() {
        let manifests: Vec<ChainManifest> = serde_json::from_str(include_str!(
            "../../../deploy/testnet/docker/nuls-service-api.testnet.json"
        ))
        .unwrap();
        assert_eq!(manifests.len(), 1);
        let manifest = &manifests[0];
        assert_eq!(manifest.key, "mars-testnet");
        assert_eq!(manifest.identity.expected_chain_id, 2);
        assert_eq!(manifest.finality.mode, "confirmations");
        assert_eq!(manifest.finality.confirmations, 12);
        assert_eq!(
            manifest.endpoints.api_auth_token_env.as_deref(),
            Some("MARS_TESTNET_NULS_API_TOKEN")
        );
        assert!(manifest.capabilities.r#move);
        assert!(manifest.capabilities.wasm);
        manifest.validate().unwrap();
    }
}
