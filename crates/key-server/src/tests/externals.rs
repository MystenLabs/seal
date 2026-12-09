// Copyright (c), Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use crate::errors::InternalError;
use crate::signed_message::signed_request;
use crate::time::current_epoch_time;
use crate::valid_ptb::ValidPtb;
use crate::{Certificate, Server};
use crypto::elgamal;
use fastcrypto::ed25519::Ed25519Signature;
use fastcrypto::traits::{KeyPair, Signer};
use fastcrypto::{ed25519::Ed25519KeyPair, groups::bls12381::G1Element};
use rand::thread_rng;
use seal_sdk::signed_message;
use seal_sdk::types::{ElGamalPublicKey, ElgamalVerificationKey};
use shared_crypto::intent::{Intent, IntentMessage, PersonalMessage};
use sui_sdk_types::{Address, ProgrammableTransaction, UserSignature};
use sui_types::{
    base_types::{ObjectID, SuiAddress},
    crypto::Signature,
    signature::GenericSignature,
};

pub(super) fn sign(
    pkg_id: &ObjectID,
    ptb: &ProgrammableTransaction,
    eg_pk: &ElGamalPublicKey,
    eg_vk: &ElgamalVerificationKey,
    kp: &Ed25519KeyPair,
    creation_time: u64,
    ttl_min: u16,
) -> (Certificate, Ed25519Signature) {
    sign_as(
        pkg_id,
        ptb,
        eg_pk,
        eg_vk,
        kp,
        |message| sign_personal_message(message, kp),
        Address::new(SuiAddress::from(kp.public()).to_inner()),
        creation_time,
        ttl_min,
    )
}

pub(super) fn sign_personal_message(
    message: PersonalMessage,
    signer: &dyn Signer<Signature>,
) -> GenericSignature {
    let intent = IntentMessage::new(Intent::personal_message(), message);
    GenericSignature::Signature(Signature::new_secure(&intent, signer))
}

#[allow(clippy::too_many_arguments)]
fn sign_as(
    pkg_id: &ObjectID,
    ptb: &ProgrammableTransaction,
    eg_pk: &ElGamalPublicKey,
    eg_vk: &ElgamalVerificationKey,
    kp: &Ed25519KeyPair,
    certificate_signer: impl FnOnce(PersonalMessage) -> GenericSignature,
    user: Address,
    creation_time: u64,
    ttl_min: u16,
) -> (Certificate, Ed25519Signature) {
    // create the cert
    let msg_to_sign = signed_message(
        pkg_id.to_hex_uncompressed(),
        kp.public(),
        creation_time,
        ttl_min,
    );
    let personal_msg = PersonalMessage {
        message: msg_to_sign.as_bytes().to_vec(),
    };
    let cert_sig = certificate_signer(personal_msg);
    let cert = Certificate {
        user,
        session_vk: kp.public().clone(),
        creation_time,
        ttl_min,
        signature: UserSignature::from_bytes(cert_sig.as_ref()).expect("valid signature encoding"),
        mvr_name: None,
    };
    // session sig
    let signed_msg = signed_request(ptb, eg_pk, eg_vk);
    let request_sig = kp.sign(&signed_msg);
    (cert, request_sig)
}

pub(crate) async fn get_key_as(
    server: &Server,
    pkg_id: &ObjectID,
    ptb: ProgrammableTransaction,
    kp: &Ed25519KeyPair,
    certificate_signer: impl FnOnce(PersonalMessage) -> GenericSignature,
    user: Address,
) -> Result<G1Element, InternalError> {
    let (sk, pk, vk) = elgamal::genkey(&mut thread_rng());
    let (cert, req_sig) = sign_as(
        pkg_id,
        &ptb,
        &pk,
        &vk,
        kp,
        certificate_signer,
        user,
        current_epoch_time(),
        1,
    );
    server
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
        .await
        .map(|(pkg_id, ids)| {
            elgamal::decrypt(
                &sk,
                &server.create_response(pkg_id, ids, &pk).decryption_keys[0].encrypted_key,
            )
        })
}

pub(crate) async fn get_key(
    server: &Server,
    pkg_id: &ObjectID,
    ptb: ProgrammableTransaction,
    kp: &Ed25519KeyPair,
) -> Result<G1Element, InternalError> {
    let (sk, pk, vk) = elgamal::genkey(&mut thread_rng());
    let (cert, req_sig) = sign(pkg_id, &ptb, &pk, &vk, kp, current_epoch_time(), 1);
    server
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
        .await
        .map(|(pkg_id, ids)| {
            elgamal::decrypt(
                &sk,
                &server.create_response(pkg_id, ids, &pk).decryption_keys[0].encrypted_key,
            )
        })
}
