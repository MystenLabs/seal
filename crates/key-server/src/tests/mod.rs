// Copyright (c), Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use crate::key_server_options::{KeyServerOptions, RpcConfig, ServerMode};
use crate::master_keys::MasterKeys;
use crate::tests::KeyServerType::Open;
use crate::time::from_mins;
use crate::types::Network;
use crate::{DefaultEncoding, Server};
use crypto::ibe;
use crypto::ibe::public_key_from_master_key;
use fastcrypto::ed25519::Ed25519KeyPair;
use fastcrypto::encoding::Encoding;
use fastcrypto::serde_helpers::ToFromByteArray;
use key_server::sui_rpc_client::build_grpc_client;
use key_server::sui_rpc_client::RetryConfig;
use key_server::sui_rpc_client::SuiRpcClient;
use move_package::PackageLoader;
use rand::thread_rng;
use seal_committee::grpc_helper::fetch_key_server_by_id;
use semver::VersionReq;
use serde_json::json;
use std::collections::HashMap;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use sui_json::SuiJsonValue;
use sui_move_build::BuildConfig;
use sui_rpc::client::Client as SuiGrpcClient;
use sui_rpc::proto::sui::rpc::v2::GetServiceInfoRequest;
use sui_rpc_api::client::ExecutedTransaction;
use sui_sdk_types::Address;
use sui_types::base_types::{ObjectID, SuiAddress};
use sui_types::crypto::get_key_pair_from_rng;
use sui_types::effects::TransactionEffectsAPI;
use sui_types::move_package::UpgradePolicy;
use test_cluster::{TestCluster, TestClusterBuilder};

// Helper trait to add compatibility methods to ExecutedTransaction for tests
pub(crate) trait ExecutedTransactionTestExt {
    fn status_ok(&self) -> anyhow::Result<bool>;
    fn find_created_object_by_type(&self, type_name: &str) -> Option<ObjectID>;
    fn find_mutated_object_by_type(
        &self,
        type_name: &str,
    ) -> Option<(ObjectID, sui_types::base_types::SequenceNumber, [u8; 32])>;
}

impl ExecutedTransactionTestExt for ExecutedTransaction {
    fn status_ok(&self) -> anyhow::Result<bool> {
        Ok(self.effects.status().is_ok())
    }

    fn find_created_object_by_type(&self, type_name: &str) -> Option<ObjectID> {
        self.effects.created().iter().find_map(|obj_ref| {
            // Check if the object type matches by looking at changed_objects
            // Use ends_with to avoid matching dynamic fields that contain the type name
            self.changed_objects.iter().find_map(|changed| {
                if let Some(object_type) = &changed.object_type
                    && object_type.ends_with(&format!("::{}", type_name))
                    && let Some(object_id_str) = &changed.object_id
                    && let Ok(object_id) = ObjectID::from_str(object_id_str)
                    && object_id == obj_ref.0 .0
                {
                    return Some(object_id);
                }
                None
            })
        })
    }

    fn find_mutated_object_by_type(
        &self,
        type_name: &str,
    ) -> Option<(ObjectID, sui_types::base_types::SequenceNumber, [u8; 32])> {
        self.effects.mutated().iter().find_map(|obj_ref| {
            self.changed_objects.iter().find_map(|changed| {
                if let Some(object_type) = &changed.object_type
                    && object_type.contains(type_name)
                    && let Some(object_id_str) = &changed.object_id
                    && let Ok(object_id) = ObjectID::from_str(object_id_str)
                    && object_id == obj_ref.0 .0
                {
                    // Extract digest bytes from ObjectDigest
                    let digest_bytes = obj_ref.0 .2.into_inner();
                    return Some((object_id, obj_ref.0 .1, digest_bytes));
                }
                None
            })
        })
    }
}

/// Register a package as its own first version in the package id cache.
pub(crate) fn add_package(pkg_id: Address) {
    crate::common::PACKAGE_ID_CACHE.insert(pkg_id, pkg_id);
}

/// Register an upgraded package pointing to its first version in the package id cache.
pub(crate) fn add_upgraded_package(pkg_id: Address, new_pkg_id: Address) {
    crate::common::PACKAGE_ID_CACHE.insert(new_pkg_id, pkg_id);
}

mod e2e;
mod externals;
mod pd;
mod tle;
pub(crate) mod whitelist;

mod server;
mod test_utils;

/// Converts a `sui_types::ObjectID` to the `sui_sdk_types::Address` used by the
/// key server APIs.
pub(crate) fn to_sdk_address(id: ObjectID) -> Address {
    Address::new(id.into_bytes())
}

/// Converts a PTB built with the `sui_types` `ProgrammableTransactionBuilder` into
/// the BCS-compatible `sui_sdk_types` PTB accepted by the key server APIs.
pub(crate) fn to_sdk_ptb(
    ptb: sui_types::transaction::ProgrammableTransaction,
) -> sui_sdk_types::ProgrammableTransaction {
    bcs::from_bytes(&bcs::to_bytes(&ptb).unwrap()).unwrap()
}

/// Wrapper for Sui test cluster with some Seal specific functionality.
pub(crate) struct SealTestCluster {
    cluster: TestCluster,
    /// Shared gRPC client for the test cluster's fullnode, built once at
    /// cluster creation and cloned wherever tests need a client.
    grpc_client: SuiGrpcClient,
    #[allow(dead_code)]
    pub(crate) registry: (ObjectID, ObjectID),
    pub(crate) servers: Vec<(ObjectID, Server)>,
    pub(crate) users: Vec<SealUser>,
}

pub(crate) struct SealUser {
    address: SuiAddress,
    keypair: Ed25519KeyPair,
}

/// Key server types allowed in tests
pub enum KeyServerType {
    Open(ibe::MasterKey),
    Permissioned {
        seed: Vec<u8>,
        package_ids: Vec<ObjectID>,
    },
}

impl SealTestCluster {
    /// Create a new SealTestCluster with the given number users. To add servers, use the `add_server` method.
    pub async fn new(users: usize, module: &str) -> Self {
        let cluster = TestClusterBuilder::new()
            .with_num_validators(1)
            .build()
            .await;
        Self::from_cluster(cluster, users, module).await
    }

    async fn from_cluster(cluster: TestCluster, users: usize, module: &str) -> Self {
        let grpc_client = build_grpc_client(cluster.rpc_url(), Duration::from_secs(30))
            .expect("Failed to create SuiGrpcClient");
        let registry = Self::publish_internal(&cluster, module, vec![]).await;
        Self {
            cluster,
            grpc_client,
            servers: vec![],
            registry,
            users: (0..users)
                .map(|_| {
                    let (address, keypair) = get_key_pair_from_rng(&mut thread_rng());
                    SealUser { address, keypair }
                })
                .collect(),
        }
    }

    pub fn get_services(&self) -> Vec<ObjectID> {
        self.servers.iter().map(|(id, _)| *id).collect()
    }

    /// Returns a clone of the shared gRPC client for the test cluster's fullnode.
    pub fn grpc_client(&self) -> SuiGrpcClient {
        self.grpc_client.clone()
    }

    /// Get a mutable reference to the [TestCluster].
    pub fn test_cluster(&self) -> &TestCluster {
        &self.cluster
    }

    pub async fn add_open_server(&mut self, seal_package: ObjectID) {
        self.add_open_server_with_allowed_staleness(seal_package, Duration::from_secs(120))
            .await;
    }

    pub async fn add_open_servers(&mut self, num_servers: usize, seal_package: ObjectID) {
        for _ in 0..num_servers {
            self.add_open_server(seal_package).await;
        }
    }

    pub async fn add_open_server_with_allowed_staleness(
        &mut self,
        seal_package: ObjectID,
        allowed_staleness: Duration,
    ) {
        let master_key = ibe::generate_key_pair(&mut thread_rng()).0;
        let name = DefaultEncoding::encode(public_key_from_master_key(&master_key).to_byte_array());
        self.add_server_with_allowed_staleness(
            Open(master_key),
            &name,
            seal_package,
            allowed_staleness,
        )
        .await;
    }

    pub async fn add_server_with_options(
        &mut self,
        server: KeyServerType,
        options: KeyServerOptions,
    ) {
        match server {
            Open(master_key) => {
                let key_server_object_id = match &options.server_mode {
                    ServerMode::Open {
                        key_server_object_id,
                    } => ObjectID::new(key_server_object_id.into_inner()),
                    _ => panic!("Expected ServerMode::Open"),
                };
                let server = Server {
                    sui_rpc_client: SuiRpcClient::new(
                        self.grpc_client(),
                        RetryConfig::default(),
                        None,
                    ),
                    master_keys: Arc::new(MasterKeys::Open { master_key }),
                    key_server_oid_to_pop: Arc::new(RwLock::new(HashMap::new())),
                    options,
                };
                self.servers.push((key_server_object_id, server));
            }
            _ => panic!(),
        };
    }

    pub async fn add_server_with_allowed_staleness(
        &mut self,
        server: KeyServerType,
        name: &str,
        seal_package: ObjectID,
        allowed_staleness: Duration,
    ) {
        match server {
            Open(master_key) => {
                let key_server_object_id = self
                    .register_key_server(
                        name,
                        "http://localhost:8080", // Dummy URL, not used in this test
                        public_key_from_master_key(&master_key),
                    )
                    .await;
                self.add_server_with_options(
                    server,
                    KeyServerOptions {
                        network: Network::TestCluster {
                            seal_package: to_sdk_address(seal_package),
                        },
                        node_url: None,
                        server_mode: ServerMode::Open {
                            key_server_object_id: to_sdk_address(key_server_object_id),
                        },
                        metrics_host_port: 0,
                        rgp_update_interval: Duration::from_secs(60),
                        ts_sdk_version_requirement: VersionReq::from_str(">=0.4.6").unwrap(),
                        aggregator_version_requirement: VersionReq::from_str(">=0.5.15").unwrap(),
                        rust_sdk_version_requirement: VersionReq::from_str(">=0.0.0").unwrap(),
                        python_sdk_version_requirement: VersionReq::from_str(">=0.0.0").unwrap(),
                        allowed_staleness,
                        session_key_ttl_max: from_mins(30),
                        rpc_config: RpcConfig::default(),
                        metrics_push_config: None,
                        enable_event_monitoring: true,
                    },
                )
                .await;
            }
            _ => panic!(),
        }
    }

    pub fn server(&self) -> &Server {
        &self.servers[0].1
    }

    /// Publish the Move module in /move/<module> and return the package id and upgrade cap.
    pub async fn publish(&self, module: &str) -> (ObjectID, ObjectID) {
        Self::publish_internal(&self.cluster, module, vec![]).await
    }

    /// Publish with explicit dependency addresses (for packages that depend on other packages)
    pub async fn publish_with_deps(
        &self,
        module: &str,
        deps: Vec<(&str, ObjectID)>,
    ) -> (ObjectID, ObjectID) {
        Self::publish_internal(&self.cluster, module, deps).await
    }

    pub async fn publish_internal(
        cluster: &TestCluster,
        module: &str,
        deps: Vec<(&str, ObjectID)>,
    ) -> (ObjectID, ObjectID) {
        let mut path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        path.extend(["..", "..", "move", module]);
        Self::publish_path_internal(cluster, path, deps).await
    }

    pub async fn publish_path(&self, path: PathBuf) -> (ObjectID, ObjectID) {
        Self::publish_path_internal(&self.cluster, path, vec![]).await
    }

    async fn publish_path_internal(
        cluster: &TestCluster,
        path: PathBuf,
        deps: Vec<(&str, ObjectID)>,
    ) -> (ObjectID, ObjectID) {
        let mut grpc_client = build_grpc_client(cluster.rpc_url(), Duration::from_secs(30))
            .expect("Failed to create SuiGrpcClient");
        // Use ephemeral package loader. This skips Published.toml and uses an ephemeral publication
        // file instead.
        let chain_id = {
            let info = grpc_client
                .ledger_client()
                .get_service_info(GetServiceInfoRequest::default())
                .await
                .ok()
                .and_then(|r| r.into_inner().chain_id);
            info.unwrap_or_else(|| "localnet".to_string())
        };

        let ephemeral_pub_file = PathBuf::from(format!("Published.test.{}.toml", chain_id));

        let mut root_pkg = PackageLoader::new_ephemeral(
            &path,
            Some("testnet".to_string()),
            chain_id.clone(),
            ephemeral_pub_file.clone(),
            sui_package_alt::SuiFlavor::new(),
        )
        .load()
        .await
        .unwrap();

        let mut move_config = BuildConfig::new_for_testing();

        for (addr_name, obj_id) in &deps {
            move_config
                .config
                .additional_named_addresses
                .insert((*addr_name).to_string(), (*obj_id).into());
        }

        move_config.config.root_as_zero = true;
        move_config.config.set_unpublished_deps_to_zero = true;

        let compiled_package = move_config
            .build_async_from_root_pkg(&mut root_pkg)
            .await
            .unwrap();

        // Clean up ephemeral file immediately after build
        std::fs::remove_file(&ephemeral_pub_file).ok();

        let mut dep_ids = compiled_package.get_dependency_storage_package_ids();
        // Add any dependencies we explicitly passed that aren't in the storage IDs
        for (_, obj_id) in deps {
            if !dep_ids.contains(&obj_id) {
                dep_ids.push(obj_id);
            }
        }

        let builder = cluster.grpc_client().transaction_builder();
        let tx = builder
            .publish(
                cluster.get_address_0(),
                compiled_package.get_package_bytes(false),
                dep_ids,
                None,
                40_000_000_000,
            )
            .await
            .unwrap();
        let response = cluster.sign_and_execute_transaction(&tx).await;
        assert!(response.status_ok().unwrap());

        // Return the package id of the first (and only) published package
        let package_id = response
            .get_new_package_obj()
            .expect("Package should be published")
            .0;

        let upgrade_cap = response
            .get_new_package_upgrade_cap()
            .expect("UpgradeCap should be created")
            .0;

        add_package(to_sdk_address(package_id));

        (package_id, upgrade_cap)
    }

    /// Upgrade the package with the given package id and return the new package id.
    pub async fn upgrade(
        &mut self,
        package_id: ObjectID,
        upgrade_cap: ObjectID,
        path: PathBuf,
    ) -> ObjectID {
        let compiled_package = BuildConfig::new_for_testing().build(&path).unwrap();

        // Publish package
        let builder = self.cluster.grpc_client().transaction_builder();

        let tx = builder
            .upgrade(
                self.cluster.get_address_0(),
                package_id,
                compiled_package.get_package_bytes(true),
                compiled_package.get_dependency_storage_package_ids(),
                upgrade_cap,
                UpgradePolicy::COMPATIBLE,
                compiled_package.get_package_digest(true).to_vec(),
                None,
                40_000_000_000,
            )
            .await
            .unwrap();
        let response = self.cluster.sign_and_execute_transaction(&tx).await;
        assert!(response.status_ok().unwrap());

        let new_package_id = response
            .get_new_package_obj()
            .expect("Upgraded package should be published")
            .0;

        // Add new package id to internal registry
        add_upgraded_package(to_sdk_address(package_id), to_sdk_address(new_package_id));

        new_package_id
    }

    /// Register a key server with the given package id, description, url, and public key.
    /// Return the Object ID of the registered key server.
    async fn register_key_server(
        &self,
        description: &str,
        url: &str,
        pk: ibe::PublicKey,
    ) -> ObjectID {
        let tx = self
            .cluster
            .grpc_client()
            .transaction_builder()
            .move_call(
                self.cluster.get_address_0(),
                self.registry.0,
                "key_server",
                "create_and_transfer_v2_independent_server",
                vec![],
                vec![
                    SuiJsonValue::from_str(description).unwrap(),
                    SuiJsonValue::from_str(url).unwrap(), // Dummy url, not used in this test
                    SuiJsonValue::from_str(&0u8.to_string()).unwrap(), // Fix to BF-IBE
                    SuiJsonValue::new(json!(pk.to_byte_array().to_vec())).unwrap(),
                ],
                None,
                50_000_000,
                None,
            )
            .await
            .unwrap();
        let response = self.cluster.sign_and_execute_transaction(&tx).await;

        response
            .find_created_object_by_type("KeyServer")
            .expect("KeyServer should be created")
    }

    /// Get the public keys of the key servers v2 with the given Object IDs.
    pub async fn get_public_keys(&self, object_ids: &[ObjectID]) -> Vec<ibe::PublicKey> {
        let mut pks = Vec::new();
        let mut grpc_client = self.grpc_client();
        for id in object_ids {
            let address = Address::new(id.into_bytes());
            let key_server_v2 = fetch_key_server_by_id(&mut grpc_client, &address)
                .await
                .unwrap();
            pks.push(
                ibe::PublicKey::from_byte_array(&key_server_v2.pk.try_into().unwrap()).unwrap(),
            );
        }
        pks
    }
}

#[tokio::test]
async fn test_pkg_upgrade() {
    let mut setup = SealTestCluster::new(0, "seal").await;
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/tests/whitelist_v1");
    let (package_id, upgrade_cap) = setup.publish_path(path).await;
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/tests/whitelist_v2");
    let new_package_id = setup.upgrade(package_id, upgrade_cap, path).await;
    assert_ne!(package_id, new_package_id);
}
