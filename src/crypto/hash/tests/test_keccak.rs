//! Official NIST FIPS 202 SHA3-256, SHA3-512, SHAKE128, and SHAKE256 test vectors.

use super::to_hex;
use crate::crypto::hash::keccak::{
    sha3_256, sha3_512, shake128, shake256, Sha3_256, Sha3_512, Shake128, Shake256,
};

#[test]
fn sha3_256_nist_vectors() {
    assert_eq!(
        to_hex(&sha3_256(b"")),
        "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
    );
    assert_eq!(
        to_hex(&sha3_256(b"abc")),
        "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
    );
    assert_eq!(
        to_hex(&sha3_256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")),
        "41c0dba2a9d6240849100376a8235e2c82e1b9998a999e21db32dd97496d3376"
    );
    let long_input = [0xA3u8; 200];
    assert_eq!(
        to_hex(&sha3_256(&long_input)),
        "79f38adec5c20307a98ef76e8324afbfd46cfd81b22e3973c65fa1bd9de31787"
    );

    let mut h = Sha3_256::new();
    for chunk in long_input.chunks(13) {
        h.update(chunk);
    }
    assert_eq!(h.finalize(), sha3_256(&long_input));
}

#[test]
fn sha3_512_nist_vectors() {
    assert_eq!(
        to_hex(&sha3_512(b"")),
        "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6\
         15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"
    );
    assert_eq!(
        to_hex(&sha3_512(b"abc")),
        "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e\
         10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
    );
    let long_input = [0xA3u8; 200];
    assert_eq!(
        to_hex(&sha3_512(&long_input)),
        "e76dfad22084a8b1467fcf2ffa58361bec7628edf5f3fdc0e4805dc48caeeca8\
         1b7c13c30adf52a3659584739a2df46be589c51ca1a4a8416df6545a1ce8ba00"
    );

    let mut h = Sha3_512::new();
    for chunk in long_input.chunks(19) {
        h.update(chunk);
    }
    assert_eq!(h.finalize(), sha3_512(&long_input));
}

#[test]
fn shake128_and_shake256_nist_vectors() {
    let mut out32 = [0u8; 32];
    shake128(b"", &mut out32);
    assert_eq!(
        to_hex(&out32),
        "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"
    );
    shake128(b"abc", &mut out32);
    assert_eq!(
        to_hex(&out32),
        "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8"
    );

    let mut out200 = [0u8; 200];
    shake128(b"abc", &mut out200);
    assert_eq!(
        to_hex(&out200[160..200]),
        "cc29082f5647584e6aa01b3f5af057805f973ff8\
         ecb8b226ac32ada6f01c1fcd4818cb006aa5b4cd"
    );

    let mut xof = Shake128::new();
    xof.update(b"a");
    xof.update(b"bc");
    xof.finalize_xof();
    let mut streamed = [0u8; 200];
    for chunk in streamed.chunks_mut(7) {
        xof.squeeze(chunk);
    }
    assert_eq!(streamed, out200);

    let mut out64 = [0u8; 64];
    shake256(b"", &mut out64);
    assert_eq!(
        to_hex(&out64),
        "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f\
         d75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be"
    );
    shake256(b"abc", &mut out64);
    assert_eq!(
        to_hex(&out64),
        "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739\
         d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4"
    );

    let mut x256 = Shake256::new();
    x256.update(b"abc");
    let mut s256 = [0u8; 64];
    x256.squeeze(&mut s256[..29]);
    x256.squeeze(&mut s256[29..]);
    assert_eq!(s256, out64);
}
