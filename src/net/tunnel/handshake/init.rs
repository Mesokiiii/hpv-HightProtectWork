//! Client-side Post-Quantum Hybrid VPN Handshake initiator.

use crate::crypto::classical::{X25519Public, X25519Secret};
use crate::crypto::envelope::combiner::session_keys::Role;
use crate::crypto::envelope::ratchet::state::RatchetChannel;
use crate::crypto::pq::mlkem::{decaps, keygen_from_seed, MlKem1024Ct, MlKem1024Dk};
use crate::lowlevel::ct::compare::ct_eq_32;
use crate::lowlevel::memory::{SecretBuf, Zeroize};
use crate::os::win32::entropy::csprng::random_array;

use super::shared::{compute_transcript_hash, derive_master_and_confirm, monotonic_secs};
use super::wire::{ClientHello, ServerHello};
use crate::net::tunnel::TunnelError;

/// In-flight client initiator state for the X25519 + ML-KEM-1024 + PSK handshake.
///
/// All ephemeral private keys and PSK copies are stored in self-zeroizing containers.
pub struct ClientHandshake {
    psk: SecretBuf<32>,
    x25519_sk: X25519Secret,
    mlkem_dk: MlKem1024Dk,
    client_hello_wire: Vec<u8>,
}

impl ClientHandshake {
    /// Generates fresh CSPRNG X25519 and ML-KEM-1024 keypairs plus a 32-byte nonce,
    /// returning `(ClientHandshake, encoded_client_hello_frame)`.
    pub fn start(mut psk: [u8; 32]) -> Result<(Self, Vec<u8>), TunnelError> {
        let psk_buf = SecretBuf::new(psk);
        psk.zeroize();

        let x_seed = SecretBuf::new(
            random_array::<32>().map_err(|_| TunnelError::Entropy("x25519 keygen"))?,
        );
        let x25519_sk = X25519Secret::from_bytes(*x_seed.as_bytes());
        let client_x25519_pk = x25519_sk.public_key().to_bytes();

        let mlkem_d = SecretBuf::new(
            random_array::<32>().map_err(|_| TunnelError::Entropy("mlkem seed d"))?,
        );
        let mlkem_z = SecretBuf::new(
            random_array::<32>().map_err(|_| TunnelError::Entropy("mlkem seed z"))?,
        );
        let (mlkem_ek, mlkem_dk) = keygen_from_seed(mlkem_d.as_bytes(), mlkem_z.as_bytes());

        let client_nonce =
            random_array::<32>().map_err(|_| TunnelError::Entropy("client nonce"))?;

        let hello = ClientHello {
            client_x25519_pk,
            client_mlkem1024_ek: *mlkem_ek.as_bytes(),
            client_nonce,
        };
        let wire = hello.encode();

        let state = Self {
            psk: psk_buf,
            x25519_sk,
            mlkem_dk,
            client_hello_wire: wire.clone(),
        };
        Ok((state, wire))
    }

    /// Processes the length-framed `ServerHello`, verifies the server's KMAC256
    /// confirmation MAC in constant time, and returns an initialized initiator
    /// [`RatchetChannel`].
    pub fn finish(self, server_hello: &[u8]) -> Result<RatchetChannel, TunnelError> {
        let sh = ServerHello::decode(server_hello)?;

        let peer_x25519 = X25519Public::from_bytes(sh.server_x25519_pk);
        let mut raw_x25519_ss = self
            .x25519_sk
            .diffie_hellman(&peer_x25519)
            .map_err(|_| TunnelError::WeakSharedSecret)?;
        let x25519_ss = SecretBuf::new(raw_x25519_ss);
        raw_x25519_ss.zeroize();

        let ct = MlKem1024Ct(sh.mlkem1024_ct);
        let mut raw_mlkem_ss = decaps(&self.mlkem_dk, &ct);
        let mlkem_ss = SecretBuf::new(raw_mlkem_ss);
        raw_mlkem_ss.zeroize();

        let transcript_hash = compute_transcript_hash(
            &self.client_hello_wire,
            &sh.server_x25519_pk,
            &sh.mlkem1024_ct,
            &sh.server_nonce,
        );
        let (master, expected_mac) = derive_master_and_confirm(
            x25519_ss.as_bytes(),
            mlkem_ss.as_bytes(),
            self.psk.as_bytes(),
            &transcript_hash,
        );

        if !ct_eq_32(&expected_mac, &sh.confirm_mac) {
            return Err(TunnelError::AuthenticationFailed);
        }

        Ok(RatchetChannel::new(&master, Role::Initiator, monotonic_secs()))
    }
}
