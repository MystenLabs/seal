// Copyright (c), Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use crate::tests::externals::sign;
use crate::tests::to_sdk_ptb;
use crate::tests::SealTestCluster;
use crate::time::current_epoch_time;
use crate::valid_ptb::ValidPtb;
use crate::InternalError;
use crypto::elgamal;
use fastcrypto::ed25519::Ed25519KeyPair;
use fastcrypto::traits::KeyPair;
use rand::thread_rng;
use sui_sdk_types::ProgrammableTransaction;
use sui_types::{
    base_types::ObjectID,
    programmable_transaction_builder::ProgrammableTransactionBuilder,
    transaction::{ObjectArg, SharedObjectMutability},
    Identifier, SUI_CLOCK_OBJECT_ID,
};
use tracing_test::traced_test;

#[traced_test]
#[tokio::test]
async fn test_tle_policy() {
    let mut tc = SealTestCluster::new(1, "seal").await;
    let (staleness_package, _) = tc.publish("seal_staleness").await;
    let (seal_package, _) = tc.publish("seal").await;
    let (package_id, _) = tc
        .publish_with_deps("patterns", vec![("seal", seal_package)])
        .await;

    tc.add_open_server(staleness_package).await;

    {
        // old time
        let ptb = tle_create_ptb(package_id, 1);
        let (_, pk, vk) = elgamal::genkey(&mut thread_rng());
        let (cert, req_sig) = sign(
            &package_id,
            &ptb,
            &pk,
            &vk,
            &tc.users[0].keypair,
            current_epoch_time(),
            1,
        );

        let result = tc
            .server()
            .check_request(
                &ValidPtb::try_from(ptb).unwrap(),
                &pk,
                &vk,
                &req_sig,
                &cert,
                1000,
                None,
                None,
                None,
            )
            .await;
        assert!(result.is_ok());
        let (_pkg_id, key_ids) = result.unwrap();
        assert_eq!(key_ids.len(), 2);
        assert_ne!(key_ids[0], key_ids[1]);
    }
    {
        // future time
        let ptb = tle_create_ptb(package_id, u64::MAX);
        let (_, pk, vk) = elgamal::genkey(&mut thread_rng());
        let (cert, req_sig) = sign(
            &package_id,
            &ptb,
            &pk,
            &vk,
            &tc.users[0].keypair,
            current_epoch_time(),
            1,
        );

        let result = tc
            .server()
            .check_request(
                &ValidPtb::try_from(ptb).unwrap(),
                &pk,
                &vk,
                &req_sig,
                &cert,
                1000,
                None,
                None,
                None,
            )
            .await;
        assert!(matches!(result, Err(InternalError::NoAccess(_))));
    }
}

#[traced_test]
#[tokio::test]
async fn test_tle_certificate() {
    let mut tc = SealTestCluster::new(1, "seal").await;
    let (staleness_package, _) = tc.publish("seal_staleness").await;
    let (seal_package, _) = tc.publish("seal").await;
    let (package_id, _) = tc
        .publish_with_deps("patterns", vec![("seal", seal_package)])
        .await;
    tc.add_open_server(staleness_package).await;

    let ptb = tle_create_ptb(package_id, 1);
    let (_, pk, vk) = elgamal::genkey(&mut thread_rng());
    let (cert, req_sig) = sign(
        &package_id,
        &ptb,
        &pk,
        &vk,
        &tc.users[0].keypair,
        current_epoch_time(),
        5,
    );

    let valid_ptb = ValidPtb::try_from(ptb.clone()).unwrap();

    // valid cert should work
    let result = tc
        .server()
        .check_request(
            &valid_ptb, &pk, &vk, &req_sig, &cert, 1000, None, None, None,
        )
        .await;
    assert!(result.is_ok());

    // invalid certs should fail
    let mut invalid_cert = cert.clone();
    invalid_cert.creation_time = cert.creation_time - 1000;
    let result = tc
        .server()
        .check_request(
            &valid_ptb,
            &pk,
            &vk,
            &req_sig,
            &invalid_cert,
            1000,
            None,
            None,
            None,
        )
        .await;
    assert_eq!(result.err(), Some(InternalError::InvalidSignature));

    let mut invalid_cert = cert.clone();
    invalid_cert.ttl_min += 1;
    let result = tc
        .server()
        .check_request(
            &valid_ptb,
            &pk,
            &vk,
            &req_sig,
            &invalid_cert,
            1000,
            None,
            None,
            None,
        )
        .await;
    assert_eq!(result.err(), Some(InternalError::InvalidSignature));

    let mut invalid_cert = cert.clone();
    invalid_cert.session_vk = Ed25519KeyPair::generate(&mut thread_rng()).public().clone();
    let result = tc
        .server()
        .check_request(
            &valid_ptb,
            &pk,
            &vk,
            &req_sig,
            &invalid_cert,
            1000,
            None,
            None,
            None,
        )
        .await;
    assert_eq!(result.err(), Some(InternalError::InvalidSignature));

    // RPC failures must stay distinct from rejected certificate signatures.
    {
        use axum::http::StatusCode;
        use axum::response::IntoResponse;
        use key_server::sui_rpc_client::{build_grpc_client, RetryConfig, SuiRpcClient};
        use std::sync::{Arc, RwLock};
        use std::time::Duration;
        use sui_rpc::proto::sui::rpc::v2::signature_verification_service_server::{
            SignatureVerificationService, SignatureVerificationServiceServer,
        };
        use sui_rpc::proto::sui::rpc::v2::{VerifySignatureRequest, VerifySignatureResponse};
        use tonic::{Response, Status};

        #[derive(Clone)]
        struct VerificationService {
            reply: Arc<RwLock<Result<VerifySignatureResponse, Status>>>,
        }

        #[tonic::async_trait]
        impl SignatureVerificationService for VerificationService {
            async fn verify_signature(
                &self,
                request: tonic::Request<VerifySignatureRequest>,
            ) -> Result<Response<VerifySignatureResponse>, Status> {
                let request = request.into_inner();
                assert_eq!(request.check_address_aliases, Some(true));
                assert_eq!(request.message.unwrap().name(), "PersonalMessage");
                self.reply.read().unwrap().clone().map(Response::new)
            }
        }

        let reply = Arc::new(RwLock::new(Ok(VerifySignatureResponse::default()
            .with_is_valid(true)
            .with_address_aliases_checked(true))));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let service = VerificationService {
            reply: reply.clone(),
        };
        let rpc_server = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(SignatureVerificationServiceServer::new(service))
                .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
                .await
                .unwrap();
        });

        let mut server = tc.server().clone();
        server.sui_rpc_client = SuiRpcClient::new(
            build_grpc_client(&format!("http://{addr}"), Duration::from_secs(5)).unwrap(),
            RetryConfig {
                max_retries: 1,
                ..RetryConfig::default()
            },
            None,
        );
        let check = || {
            server.check_signature(
                &ptb,
                &pk,
                &vk,
                &req_sig,
                &cert,
                package_id.to_hex_uncompressed(),
                None,
            )
        };
        assert!(check().await.is_ok());

        *reply.write().unwrap() = Ok(VerifySignatureResponse::default()
            .with_is_valid(false)
            .with_address_aliases_checked(true));
        let invalid = check().await.unwrap_err();
        assert_eq!(invalid, InternalError::InvalidSignature);
        assert_eq!(invalid.into_response().status(), StatusCode::FORBIDDEN);

        for response in [
            Ok(VerifySignatureResponse::default().with_is_valid(true)),
            Ok(VerifySignatureResponse::default()
                .with_is_valid(true)
                .with_address_aliases_checked(false)),
            Ok(VerifySignatureResponse::default().with_address_aliases_checked(true)),
            Err(Status::unavailable("node unavailable")),
            Err(Status::deadline_exceeded("node timeout")),
            Err(Status::unimplemented("verification unavailable")),
        ] {
            *reply.write().unwrap() = response;
            let error = check().await.unwrap_err();
            assert!(matches!(error, InternalError::Failure(_)), "{error:?}");
            assert_eq!(
                error.into_response().status(),
                StatusCode::SERVICE_UNAVAILABLE
            );
        }
        rpc_server.abort();
    }

    // old cert should fail
    let (_, pk, vk) = elgamal::genkey(&mut thread_rng());
    let (cert, req_sig) = sign(&package_id, &ptb, &pk, &vk, &tc.users[0].keypair, 1, 1);
    let result = tc
        .server()
        .check_request(
            &valid_ptb, &pk, &vk, &req_sig, &cert, 1000, None, None, None,
        )
        .await;
    assert_eq!(result.err(), Some(InternalError::InvalidCertificate));

    // cert with large ttl should fail
    let (_, pk, vk) = elgamal::genkey(&mut thread_rng());
    let (cert, req_sig) = sign(
        &package_id,
        &ptb,
        &pk,
        &vk,
        &tc.users[0].keypair,
        current_epoch_time(),
        100,
    );
    let result = tc
        .server()
        .check_request(
            &valid_ptb, &pk, &vk, &req_sig, &cert, 1000, None, None, None,
        )
        .await;
    assert_eq!(result.err(), Some(InternalError::InvalidCertificate));
}

#[traced_test]
#[tokio::test]
async fn test_tle_signed_request() {
    let mut tc = SealTestCluster::new(1, "seal").await;
    let (staleness_package, _) = tc.publish("seal_staleness").await;
    let (seal_package, _) = tc.publish("seal").await;
    let (package_id, _) = tc
        .publish_with_deps("patterns", vec![("seal", seal_package)])
        .await;
    tc.add_open_server(staleness_package).await;

    let ptb = tle_create_ptb(package_id, 1);
    let (_, pk, vk) = elgamal::genkey(&mut thread_rng());
    let (cert, req_sig) = sign(
        &package_id,
        &ptb,
        &pk,
        &vk,
        &tc.users[0].keypair,
        current_epoch_time(),
        1,
    );

    let valid_ptb = ValidPtb::try_from(ptb).unwrap();
    let result = tc
        .server()
        .check_request(
            &valid_ptb, &pk, &vk, &req_sig, &cert, 1000, None, None, None,
        )
        .await;
    assert!(result.is_ok());

    let (_, pk2, vk2) = elgamal::genkey(&mut thread_rng());
    let result = tc
        .server()
        .check_request(
            &valid_ptb, &pk2, &vk2, &req_sig, &cert, 1000, None, None, None,
        )
        .await;
    assert_eq!(result.err(), Some(InternalError::InvalidSessionSignature));
}

fn get_tle_id(time: u64) -> Vec<u8> {
    bcs::to_bytes(&time).unwrap()
}

fn tle_create_ptb(package_id: ObjectID, time: u64) -> ProgrammableTransaction {
    let mut builder = ProgrammableTransactionBuilder::new();
    let id = builder.pure(get_tle_id(time)).unwrap();
    let id_0 = builder.pure(get_tle_id(0)).unwrap(); // used to test ptb with 2 commands
    let clock = builder
        .obj(ObjectArg::SharedObject {
            id: SUI_CLOCK_OBJECT_ID,
            initial_shared_version: 1.into(),
            mutability: SharedObjectMutability::Immutable,
        })
        .unwrap();

    builder.programmable_move_call(
        package_id,
        Identifier::new("tle").unwrap(),
        Identifier::new("seal_approve").unwrap(),
        vec![],
        vec![id, clock],
    );
    builder.programmable_move_call(
        package_id,
        Identifier::new("tle").unwrap(),
        Identifier::new("seal_approve").unwrap(),
        vec![],
        vec![id_0, clock],
    );

    to_sdk_ptb(builder.finish())
}
