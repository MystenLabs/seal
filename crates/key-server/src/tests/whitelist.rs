// Copyright (c), Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use super::externals::{get_key, get_key_as, sign_personal_message};
use crate::errors::InternalError;
use crate::tests::{to_sdk_ptb, ExecutedTransactionTestExt, SealTestCluster};
use serde_json::json;
use std::path::PathBuf;
use sui_json::SuiJsonValue;
use sui_sdk_types::{Address, ProgrammableTransaction};
use sui_types::{
    base_types::{ObjectID, SuiAddress},
    crypto::{SignatureScheme, SuiKeyPair},
    effects::TransactionEffectsAPI,
    programmable_transaction_builder::ProgrammableTransactionBuilder,
    transaction::{ObjectArg, SharedObjectMutability},
    utils::{get_zklogin_user_address, sign_zklogin_personal_msg},
    Identifier, SUI_ADDRESS_ALIAS_STATE_OBJECT_ID, SUI_FRAMEWORK_PACKAGE_ID,
};
use test_cluster::{TestCluster, TestClusterBuilder};
use tracing_test::traced_test;

#[traced_test]
#[tokio::test]
async fn test_whitelist() {
    let cluster = TestClusterBuilder::new()
        .with_num_validators(1)
        .with_epoch_duration_ms(30_000)
        .with_default_jwks()
        .build()
        .await;
    let mut tc = SealTestCluster::from_cluster(cluster, 2, "seal").await;
    let (staleness_package, _) = tc.publish("seal_staleness").await;
    let (seal_package, _) = tc.publish("seal").await;
    let (package_id, _) = tc
        .publish_with_deps("patterns", vec![("seal", seal_package)])
        .await;

    tc.add_open_server(staleness_package).await;
    tc.add_open_server(staleness_package).await;

    let (whitelist, cap, initial_shared_version) =
        create_whitelist(tc.test_cluster(), package_id).await;

    let user_address = tc.users[0].address;
    add_user_to_whitelist(tc.test_cluster(), package_id, whitelist, cap, user_address).await;

    let ptb = whitelist_create_ptb(package_id, whitelist, initial_shared_version);
    assert!(
        get_key(tc.server(), &package_id, ptb.clone(), &tc.users[0].keypair)
            .await
            .is_ok()
    );
    assert!(
        get_key(tc.server(), &package_id, ptb.clone(), &tc.users[1].keypair)
            .await
            .is_err()
    );

    let canonical = tc.test_cluster().get_address_0();
    let canonical_sdk = Address::new(canonical.to_inner());
    let alias = tc.users[0].address;
    let mut key_bytes = [2; 33];
    key_bytes[0] = SignatureScheme::MLDSA65.flag();
    let mldsa_keypair = SuiKeyPair::from_bytes(&key_bytes).unwrap();
    let mldsa_alias = SuiAddress::from(&mldsa_keypair.public());
    let zklogin_alias = get_zklogin_user_address();
    let ed25519_signer = |message| sign_personal_message(message, &tc.users[0].keypair);
    let mldsa_signer = |message| sign_personal_message(message, &mldsa_keypair);
    let zklogin_signer = |message| sign_zklogin_personal_msg(message).1;
    add_user_to_whitelist(tc.test_cluster(), package_id, whitelist, cap, canonical).await;

    // The alias cannot sign for the canonical address before aliasing is enabled.
    assert!(get_key_as(
        tc.server(),
        &package_id,
        ptb.clone(),
        &tc.users[0].keypair,
        ed25519_signer,
        canonical_sdk,
    )
    .await
    .is_err());

    let builder = tc.test_cluster().grpc_client().transaction_builder();
    let enable = builder
        .move_call(
            canonical,
            SUI_FRAMEWORK_PACKAGE_ID,
            "address_alias",
            "enable",
            vec![],
            vec![SuiJsonValue::from_object_id(
                SUI_ADDRESS_ALIAS_STATE_OBJECT_ID,
            )],
            None,
            50_000_000,
            None,
        )
        .await
        .unwrap();
    let response = tc
        .test_cluster()
        .sign_and_execute_transaction(&enable)
        .await;
    assert!(response.status_ok().unwrap());
    let aliases = response
        .find_created_object_by_type("AddressAliases")
        .expect("AddressAliases should be created");

    replace_address_aliases(
        tc.test_cluster(),
        aliases,
        vec![canonical, alias, mldsa_alias, zklogin_alias],
    )
    .await;
    tc.test_cluster()
        .wait_for_authenticator_state_update()
        .await;

    // Each configured alias can now sign for the canonical address.
    assert!(get_key_as(
        tc.server(),
        &package_id,
        ptb.clone(),
        &tc.users[0].keypair,
        ed25519_signer,
        canonical_sdk,
    )
    .await
    .is_ok());
    assert!(get_key_as(
        tc.server(),
        &package_id,
        ptb.clone(),
        &tc.users[1].keypair,
        mldsa_signer,
        canonical_sdk,
    )
    .await
    .is_ok());
    assert!(get_key_as(
        tc.server(),
        &package_id,
        ptb.clone(),
        &tc.users[1].keypair,
        zklogin_signer,
        canonical_sdk,
    )
    .await
    .is_ok());

    replace_address_aliases(tc.test_cluster(), aliases, vec![alias]).await;
    // Replacing the set preserves the retained alias and revokes the other two.
    assert!(get_key_as(
        tc.server(),
        &package_id,
        ptb.clone(),
        &tc.users[0].keypair,
        ed25519_signer,
        canonical_sdk,
    )
    .await
    .is_ok());
    assert!(matches!(
        get_key_as(
            tc.server(),
            &package_id,
            ptb.clone(),
            &tc.users[1].keypair,
            mldsa_signer,
            canonical_sdk,
        )
        .await,
        Err(InternalError::InvalidSignature)
    ));
    assert!(matches!(
        get_key_as(
            tc.server(),
            &package_id,
            ptb,
            &tc.users[1].keypair,
            zklogin_signer,
            canonical_sdk,
        )
        .await,
        Err(InternalError::InvalidSignature)
    ));
}

#[traced_test]
#[tokio::test]
async fn test_whitelist_with_upgrade() {
    let mut tc = SealTestCluster::new(1, "seal").await;
    let (staleness_package, _) = tc.publish("seal_staleness").await;
    tc.add_open_server(staleness_package).await;

    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/tests/whitelist_v1");
    let (package_id_1, upgrade_cap) = tc.publish_path(path).await;
    println!("Old pkg: {package_id_1}");

    let (whitelist, cap, initial_shared_version) =
        create_whitelist(tc.test_cluster(), package_id_1).await;
    let user_address = tc.users[0].address;
    add_user_to_whitelist(
        tc.test_cluster(),
        package_id_1,
        whitelist,
        cap,
        user_address,
    )
    .await;

    // Succeeds with initial version
    let ptb = whitelist_create_ptb(package_id_1, whitelist, initial_shared_version);
    assert!(get_key(
        tc.server(),
        &package_id_1,
        ptb.clone(),
        &tc.users[0].keypair
    )
    .await
    .is_ok());

    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/tests/whitelist_v2");
    let package_id_2 = tc.upgrade(package_id_1, upgrade_cap, path).await;

    // Succeeds with old package id (since we didn't upgrade)
    let ptb = whitelist_create_ptb(package_id_1, whitelist, initial_shared_version);
    assert!(get_key(
        tc.server(),
        &package_id_1,
        ptb.clone(),
        &tc.users[0].keypair
    )
    .await
    .is_ok());

    // But fails with new version
    let ptb = whitelist_create_ptb(package_id_2, whitelist, initial_shared_version);
    assert!(get_key(
        tc.server(),
        &package_id_1,
        ptb.clone(),
        &tc.users[0].keypair
    )
    .await
    .is_err());

    // upgrade version
    upgrade_whitelist(tc.test_cluster(), package_id_2, whitelist, cap).await;

    // Succeeds with new package
    let ptb = whitelist_create_ptb(package_id_2, whitelist, initial_shared_version);
    assert!(get_key(
        tc.server(),
        &package_id_1,
        ptb.clone(),
        &tc.users[0].keypair
    )
    .await
    .is_ok());

    // But fails with old version
    let ptb = whitelist_create_ptb(package_id_1, whitelist, initial_shared_version);
    assert!(get_key(
        tc.server(),
        &package_id_1,
        ptb.clone(),
        &tc.users[0].keypair
    )
    .await
    .is_err());
}

// TODO: fix next test (as the router was modified)
// #[traced_test]
// #[tokio::test]
// async fn test_whitelist_router() {
//     let (addr, kp) = create_user(0);
//     let (id, ptb) = whitelist_create_ptb(addr.clone());
//     let ptb_str = Hex::encode(bcs::to_bytes(&ptb).unwrap());
//     let eg_pk = elgamal::genkey(&mut thread_rng()).1;
//     let msg_to_sign = signed_message(&id, &ptb_str, &eg_pk);
//     let personal_msg = PersonalMessage {
//         message: msg_to_sign.as_bytes().to_vec(),
//     };
//     let msg_with_intent = IntentMessage::new(Intent::personal_message(), personal_msg.clone());
//     let sig = GenericSignature::Signature(Signature::new_secure(&msg_with_intent, &kp));
//
//     let bcs_bytes = Hex::encode(bcs::to_bytes(&ptb).unwrap());
//     let srd = serde_json::to_string(&FetchKeyRequest {
//         enc_key: eg_pk,
//         signature: sig,
//         active_subscription: ObjectID::ZERO,
//         ptb: bcs_bytes,
//     })
//     .unwrap();
//     let s = Server::new(fixed_key(), Network::Devnet).await;
//     let app = get_router(s.into());
//     let res = app
//         .oneshot(
//             Request::get("/v1/fetch_key")
//                 .header("Content-Type", "application/json")
//                 .body(Body::from(srd))
//                 .unwrap(),
//         )
//         .await
//         .unwrap();
//     assert_eq!(res.status(), 200);
// }

pub fn whitelist_create_ptb(
    package_id: ObjectID,
    whitelist_id: ObjectID,
    initial_shared_version: u64,
) -> ProgrammableTransaction {
    let mut builder = ProgrammableTransactionBuilder::new();
    // the prefix of id should be the object id
    let ids = builder.pure(whitelist_id.to_vec()).unwrap();
    let list = builder
        .obj(ObjectArg::SharedObject {
            id: whitelist_id,
            initial_shared_version: initial_shared_version.into(),
            mutability: SharedObjectMutability::Immutable,
        })
        .unwrap();

    builder.programmable_move_call(
        package_id,
        Identifier::new("whitelist").unwrap(),
        Identifier::new("seal_approve").unwrap(),
        vec![],
        vec![ids, list],
    );

    to_sdk_ptb(builder.finish())
}

pub(crate) async fn create_whitelist(
    cluster: &TestCluster,
    package_id: ObjectID,
) -> (ObjectID, ObjectID, u64) {
    // Create new whitelist
    let tx = cluster
        .grpc_client()
        .transaction_builder()
        .move_call(
            cluster.get_address_0(),
            package_id,
            "whitelist",
            "create_whitelist_entry",
            vec![],
            vec![],
            None,
            50_000_000,
            None,
        )
        .await
        .unwrap();
    let response = cluster.sign_and_execute_transaction(&tx).await;

    // Read the id of the Whitelist and Cap objects
    let whitelist = response
        .find_created_object_by_type("Whitelist")
        .expect("Whitelist should be created");
    let cap = response
        .find_created_object_by_type("Cap")
        .expect("Cap should be created");

    // Get initial version from the created whitelist
    let initial_version = response
        .effects
        .created()
        .iter()
        .find(|obj_ref| obj_ref.0 .0 == whitelist)
        .map(|obj_ref| obj_ref.0 .1.value())
        .expect("Whitelist should have a version");

    (whitelist, cap, initial_version)
}

pub(crate) async fn add_user_to_whitelist(
    cluster: &TestCluster,
    package_id: ObjectID,
    whitelist: ObjectID,
    cap: ObjectID,
    user: SuiAddress,
) {
    // Add the first user to the whitelist
    let tx = cluster
        .grpc_client()
        .transaction_builder()
        .move_call(
            cluster.get_address_0(),
            package_id,
            "whitelist",
            "add",
            vec![],
            vec![
                SuiJsonValue::from_object_id(whitelist),
                SuiJsonValue::from_object_id(cap),
                SuiJsonValue::new(json!(user)).unwrap(),
            ],
            None,
            50_000_000,
            None,
        )
        .await
        .unwrap();
    let response = cluster.sign_and_execute_transaction(&tx).await;
    assert!(response.status_ok().unwrap());
}

async fn replace_address_aliases(
    cluster: &TestCluster,
    aliases: ObjectID,
    new_aliases: Vec<SuiAddress>,
) {
    let tx = cluster
        .grpc_client()
        .transaction_builder()
        .move_call(
            cluster.get_address_0(),
            SUI_FRAMEWORK_PACKAGE_ID,
            "address_alias",
            "replace_all",
            vec![],
            vec![
                SuiJsonValue::from_object_id(aliases),
                SuiJsonValue::new(json!(new_aliases)).unwrap(),
            ],
            None,
            50_000_000,
            None,
        )
        .await
        .unwrap();
    let response = cluster.sign_and_execute_transaction(&tx).await;
    assert!(response.status_ok().unwrap());
}

pub(crate) async fn upgrade_whitelist(
    cluster: &TestCluster,
    package_id: ObjectID,
    whitelist: ObjectID,
    cap: ObjectID,
) {
    // Add the first user to the whitelist
    let tx = cluster
        .grpc_client()
        .transaction_builder()
        .move_call(
            cluster.get_address_0(),
            package_id,
            "whitelist",
            "upgrade_version",
            vec![],
            vec![
                SuiJsonValue::from_object_id(whitelist),
                SuiJsonValue::from_object_id(cap),
            ],
            None,
            50_000_000,
            None,
        )
        .await
        .unwrap();
    let response = cluster.sign_and_execute_transaction(&tx).await;
    assert!(response.status_ok().unwrap());
}
