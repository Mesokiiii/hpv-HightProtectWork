//! Server-side Post-Quantum Hybrid VPN Handshake responder.

use crate::crypto::classical::{X25519Public, X25519Secret};
use crate::crypto::envelope::combiner::session_keys::Role;
use crate::crypto::envelope::ratchet::state::RatchetChannel;
use crate::crypto::pq::mlkem::{encaps_from_coins, MlKem1024Ek};
use crate::lowlevel::memory::{SecretBuf, Zeroize};
use crate::os::win32::entropy::csprng::random_array;

use super::shared::{compute_transcript_hash, derive_master_and_confirm, monotonic_secs};
use super::wire::{ClientHello, ServerHello};
use crate::net::tunnel::TunnelError;

/// Responds to a length-framed `ClientHello` using the shared 256-bit `psk`.
///
/// Validates the `ClientHello` frame and ML-KEM-1024 encapsulation key, performs
/// fresh CSPRNG X25519 DH + ML-KEM-1024 encapsulation, combines all secrets via
/// the Dual-PRF Hybrid Combiner, computes the KMAC256 confirmation tag, and
/// returns `(encoded_server_hello_frame, responder_ratchet_channel)`.
pub fn server_respond(
    client_hello: &[u8],
    psk: &[u8; 32],
) -> Result<(Vec<u8>, RatchetChannel), TunnelError> {
    let ch = ClientHello::decode(client_hello)?;
    let client_ek = MlKem1024Ek(ch.client_mlkem1024_ek);

    let x_seed = SecretBuf::new(
        random_array::<32>().map_err(|_| TunnelError::Entropy("server x25519 keygen"))?,
    );
    let server_x25519_sk = X25519Secret::from_bytes(*x_seed.as_bytes());
    let server_x25519_pk = server_x25519_sk.public_key().to_bytes();

    let kem_coins = SecretBuf::new(
        random_array::<32>().map_err(|_| TunnelError::Entropy("mlkem encaps coins"))?,
    );
    let server_nonce = random_array::<32>().map_err(|_| TunnelError::Entropy("server nonce"))?;

    let peer_x25519 = X25519Public::from_bytes(ch.client_x25519_pk);
    let mut raw_x25519_ss = server_x25519_sk
        .diffie_hellman(&peer_x25519)
        .map_err(|_| TunnelError::WeakSharedSecret)?;
    let x25519_ss = SecretBuf::new(raw_x25519_ss);
    raw_x25519_ss.zeroize();

    let (mlkem_ct, mut raw_mlkem_ss) = encaps_from_coins(&client_ek, kem_coins.as_bytes())
        .map_err(|_| TunnelError::InvalidKeyMaterial("invalid ML-KEM-1024 encapsulation key"))?;
    let mlkem_ss = SecretBuf::new(raw_mlkem_ss);
    raw_mlkem_ss.zeroize();

    let transcript_hash = compute_transcript_hash(
        client_hello,
        &server_x25519_pk,
        mlkem_ct.as_bytes(),
        &server_nonce,
    );
    let (master, confirm_mac) = derive_master_and_confirm(
        x25519_ss.as_bytes(),
        mlkem_ss.as_bytes(),
        psk,
        &transcript_hash,
    );

    let server_hello = ServerHello {
        server_x25519_pk,
        mlkem1024_ct: *mlkem_ct.as_bytes(),
        server_nonce,
        confirm_mac,
    };
    let wire = server_hello.encode();
    let channel = RatchetChannel::new(&master, Role::Responder, monotonic_secs());

    Ok((wire, channel))
}
