//! Server side of the rendezvous key exchange (the client's `secure_tcp`).
//!
//! hbbs offers it right after accepting a TCP connection; the client reads that first frame,
//! verifies it with the configured server key and answers with its own ephemeral key and a
//! symmetric key sealed to ours. Version 0 uses that key for both directions; version 1 splits it
//! into one key per direction, bound to the transcript, and needs the server to sign its
//! parameters.
//!
//! Why hbbs needs it at all: the controller sends its WebRTC SDP offer only once this exchange
//! encrypted the connection (that socket then carries every candidate of both machines), so a
//! server that does not offer it gets no WebRTC at all.

use hbb_common::{
    bail,
    protobuf::Message as _,
    rendezvous_proto::{KeyExchange, KxParams},
    tcp::{Encrypt, KxTranscript, KX_PARAMS_DOMAIN, KX_VERSION_LATEST},
    ResultType,
};
use sodiumoxide::crypto::{box_, sign};

/// Our half of an exchange, kept until the client's reply arrives.
pub(crate) struct Offer {
    sk: box_::SecretKey,
    /// The ephemeral public key as signed, i.e. with the version 1 marker bit set. Both the
    /// client's reply and our own `KxTranscript` carry these exact bytes.
    pk: [u8; box_::PUBLICKEYBYTES],
}

/// Builds the `KeyExchange` hbbs sends first on a TCP connection.
pub(crate) fn offer(server_sk: &sign::SecretKey) -> ResultType<(KeyExchange, Offer)> {
    let (pk, sk) = box_::gen_keypair();
    let mut pk = pk.0;
    // Bit 255 tells the client to require `signed_params`, so they cannot be stripped. X25519
    // ignores that bit, so clients from before version 1 use the key unchanged.
    pk[box_::PUBLICKEYBYTES - 1] |= 0x80;
    let params = KxParams {
        pk: pk.to_vec().into(),
        version: KX_VERSION_LATEST,
        ..Default::default()
    };
    let mut payload = KX_PARAMS_DOMAIN.to_vec();
    payload.extend_from_slice(&params.write_to_bytes()?);
    let ex = KeyExchange {
        keys: vec![sign::sign(&pk, server_sk).into()],
        version: KX_VERSION_LATEST,
        signed_params: sign::sign(&payload, server_sk).into(),
        ..Default::default()
    };
    Ok((ex, Offer { sk, pk }))
}

/// Completes the exchange with the client's reply. The returned state encrypts what we send and
/// decrypts what we receive; clone it for the two directions, each clone only advances its own
/// nonce counter.
pub(crate) fn complete(offer: &Offer, reply: &KeyExchange) -> ResultType<Encrypt> {
    if reply.keys.len() != 2 {
        bail!("invalid key exchange reply");
    }
    if reply.version > KX_VERSION_LATEST {
        bail!("unsupported key exchange version {}", reply.version);
    }
    let key = Encrypt::decode(&reply.keys[1], &reply.keys[0], &offer.sk)?;
    if reply.version == 0 {
        return Ok(Encrypt::new(key));
    }
    Encrypt::new_split(
        key,
        false,
        &KxTranscript {
            initiator_pk: &reply.keys[0],
            responder_pk: &offer.pk,
            advertised: KX_VERSION_LATEST,
            picked: reply.version,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Mirrors what the client does with our offer: verify it with the server key, check the
    /// signed parameters, then seal a fresh symmetric key to our ephemeral public key.
    fn client_reply(
        ex: &KeyExchange,
        server_pk: &sign::PublicKey,
        picked: u32,
    ) -> ResultType<(KeyExchange, hbb_common::sodiumoxide::crypto::secretbox::Key, [u8; box_::PUBLICKEYBYTES])> {
        let their_pk = sign::verify(&ex.keys[0], server_pk)
            .map_err(|_| hbb_common::anyhow::anyhow!("offer signature mismatch"))?;
        if their_pk.len() != box_::PUBLICKEYBYTES {
            bail!("wrong key length");
        }
        let signed = sign::verify(&ex.signed_params, server_pk)
            .map_err(|_| hbb_common::anyhow::anyhow!("params signature mismatch"))?;
        let params =
            KxParams::parse_from_bytes(signed.strip_prefix(KX_PARAMS_DOMAIN).ok_or_else(|| {
                hbb_common::anyhow::anyhow!("missing params domain")
            })?)?;
        if params.pk[..] != their_pk[..] || params.version != ex.version {
            bail!("signed parameters do not match the offer");
        }
        let mut server_ephemeral = [0u8; box_::PUBLICKEYBYTES];
        server_ephemeral.copy_from_slice(&their_pk);
        let key = hbb_common::sodiumoxide::crypto::secretbox::gen_key();
        let (our_pk, our_sk) = box_::gen_keypair();
        let sealed = box_::seal(
            &key.0,
            &box_::Nonce([0u8; box_::NONCEBYTES]),
            &box_::PublicKey(server_ephemeral),
            &our_sk,
        );
        let reply = KeyExchange {
            keys: vec![our_pk.0.to_vec().into(), sealed.into()],
            version: picked,
            ..Default::default()
        };
        Ok((reply, key, server_ephemeral))
    }

    #[test]
    fn offer_marks_version_one_and_signs_its_parameters() {
        let (pk, sk) = sign::gen_keypair();
        let (ex, offer) = offer(&sk).expect("offer");
        assert_eq!(ex.version, KX_VERSION_LATEST);
        assert_eq!(ex.keys.len(), 1);
        assert!(!ex.signed_params.is_empty());
        assert_eq!(offer.pk[box_::PUBLICKEYBYTES - 1] & 0x80, 0x80);
        assert!(sign::verify(&ex.keys[0], &pk).is_ok());
    }

    #[test]
    fn version_zero_recovers_the_clients_symmetric_key() {
        let (pk, sk) = sign::gen_keypair();
        let (ex, offer) = offer(&sk).expect("offer");
        let (reply, key, _) = client_reply(&ex, &pk, 0).expect("client reply");
        let mut enc = complete(&offer, &reply).expect("complete");
        // Version 0: one key both ways, and both sides start their nonce counters at zero. The
        // first frame uses sequence number 1 (`Encrypt` increments before sealing/opening), so
        // the client's first sealed frame must be the server's first frame to decrypt.
        let plaintext = b"rendezvous frame";
        let mut nonce_bytes = [0u8; 24];
        nonce_bytes[..8].copy_from_slice(&1u64.to_le_bytes());
        let nonce = hbb_common::sodiumoxide::crypto::secretbox::Nonce(nonce_bytes);
        let sealed = hbb_common::sodiumoxide::crypto::secretbox::seal(plaintext, &nonce, &key);
        let mut buf = hbb_common::bytes::BytesMut::from(&sealed[..]);
        enc.dec(&mut buf).expect("decrypt");
        assert_eq!(&buf[..], plaintext);
    }
    #[test]
    fn version_one_splits_the_key_so_both_directions_work() {
        let (pk, sk) = sign::gen_keypair();
        let (ex, offer) = offer(&sk).expect("offer");
        let (reply, client_key, server_ephemeral) =
            client_reply(&ex, &pk, KX_VERSION_LATEST).expect("client reply");
        let server_enc = complete(&offer, &reply).expect("complete");

        // The client's side of the same transcript, built the way its key_exchange() does.
        let client_enc = Encrypt::new_split(
            client_key,
            true,
            &KxTranscript {
                initiator_pk: &reply.keys[0],
                responder_pk: &server_ephemeral,
                advertised: KX_VERSION_LATEST,
                picked: KX_VERSION_LATEST,
            },
        )
        .expect("client split");

        // Server (responder) receives what the client (initiator) sends.
        let mut server_recv = server_enc;
        let mut client_send = client_enc.clone();
        let sealed = client_send.enc(b"hello from controller");
        let mut buf = hbb_common::bytes::BytesMut::from(&sealed[..]);
        server_recv
            .dec(&mut buf)
            .expect("server decrypts client frame");
        assert_eq!(&buf[..], b"hello from controller");

        // And the other way round, on a fresh pair from the same offer.
        let mut server_send = complete(&offer, &reply).expect("complete again");
        let mut client_recv = client_enc;
        let sealed = server_send.enc(b"hello from hbbs");
        let mut buf = hbb_common::bytes::BytesMut::from(&sealed[..]);
        client_recv
            .dec(&mut buf)
            .expect("client decrypts server frame");
        assert_eq!(&buf[..], b"hello from hbbs");
    }

    #[test]
    fn a_reply_with_the_wrong_key_count_is_rejected() {
        let (_, sk) = sign::gen_keypair();
        let (_, offer) = offer(&sk).expect("offer");
        let reply = KeyExchange {
            keys: vec![vec![0u8; 32].into()],
            ..Default::default()
        };
        assert!(complete(&offer, &reply).is_err());
    }

    #[test]
    fn an_unsupported_version_is_rejected() {
        let (_, sk) = sign::gen_keypair();
        let (_, offer) = offer(&sk).expect("offer");
        let reply = KeyExchange {
            keys: vec![vec![0u8; 32].into(), vec![0u8; 48].into()],
            version: KX_VERSION_LATEST + 1,
            ..Default::default()
        };
        assert!(complete(&offer, &reply).is_err());
    }
}
