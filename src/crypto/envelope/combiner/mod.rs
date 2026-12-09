//! Dual-hash transcript, Dual-PRF hybrid key combiner, and directional session keys.

pub mod dual_prf;
pub mod session_keys;
pub mod transcript;

pub use dual_prf::{combine_hybrid_secrets, dual_prf_expand, MasterSecret, MASTER_SECRET_LEN};
pub use session_keys::{
    derive_chain_pair, derive_directional_keys, derive_session_pair, direction_key_context,
    DirectionalKeys, Role,
};
pub use transcript::{Transcript, DEFAULT_PROTOCOL_LABEL};
