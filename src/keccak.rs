//! Keccak-256 as used by Ethereum, written against the standard library only.
//!
//! Ethereum hashes with the original Keccak padding byte (`0x01`), not the
//! `0x06` domain separator that NIST later picked for SHA3-256. Mixing the two
//! up produces a different digest for every input, so the padding is spelled
//! out here instead of reusing a SHA3 helper.

const RATE: usize = 136;

const ROUND_CONSTANTS: [u64; 24] = [
    0x0000_0000_0000_0001, 0x0000_0000_0000_8082, 0x8000_0000_0000_808a, 0x8000_0000_8000_8000,
    0x0000_0000_0000_808b, 0x0000_0000_8000_0001, 0x8000_0000_8000_8081, 0x8000_0000_0000_8009,
    0x0000_0000_0000_008a, 0x0000_0000_0000_0088, 0x0000_0000_8000_8009, 0x0000_0000_8000_000a,
    0x0000_0000_8000_808b, 0x8000_0000_0000_008b, 0x8000_0000_0000_8089, 0x8000_0000_0000_8003,
    0x8000_0000_0000_8002, 0x8000_0000_0000_0080, 0x0000_0000_0000_800a, 0x8000_0000_8000_000a,
    0x8000_0000_8000_8081, 0x8000_0000_0000_8080, 0x0000_0000_8000_0001, 0x8000_0000_8000_8008,
];

/// Rotation amount for each lane, indexed as `x + 5 * y`.
const ROTATIONS: [u32; 25] = [
     0,  1, 62, 28, 27,
    36, 44,  6, 55, 20,
     3, 10, 43, 25, 39,
    41, 45, 15, 21,  8,
    18,  2, 61, 56, 14,
];

fn keccak_f1600(state: &mut [u64; 25]) {
    for round in ROUND_CONSTANTS {
        let mut columns = [0u64; 5];
        for x in 0..5 {
            columns[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        for x in 0..5 {
            let mix = columns[(x + 4) % 5] ^ columns[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                state[x + 5 * y] ^= mix;
            }
        }

        let mut lanes = [0u64; 25];
        for x in 0..5 {
            for y in 0..5 {
                let target = y + 5 * ((2 * x + 3 * y) % 5);
                lanes[target] = state[x + 5 * y].rotate_left(ROTATIONS[x + 5 * y]);
            }
        }

        for x in 0..5 {
            for y in 0..5 {
                let here = lanes[x + 5 * y];
                let next = lanes[(x + 1) % 5 + 5 * y];
                let after = lanes[(x + 2) % 5 + 5 * y];
                state[x + 5 * y] = here ^ (!next & after);
            }
        }

        state[0] ^= round;
    }
}

/// Hashes `input` with Keccak-256 (Ethereum flavour, `0x01` padding).
pub fn keccak256(input: &[u8]) -> [u8; 32] {
    let mut state = [0u64; 25];
    let mut message = input.to_vec();
    message.push(0x01);
    while message.len() % RATE != 0 {
        message.push(0x00);
    }
    if let Some(last) = message.last_mut() {
        *last |= 0x80;
    }

    for block in message.chunks(RATE) {
        for (index, lane) in block.chunks(8).enumerate() {
            let mut bytes = [0u8; 8];
            bytes.copy_from_slice(lane);
            state[index] ^= u64::from_le_bytes(bytes);
        }
        keccak_f1600(&mut state);
    }

    let mut digest = [0u8; 32];
    for (index, lane) in state.iter().take(4).enumerate() {
        digest[index * 8..index * 8 + 8].copy_from_slice(&lane.to_le_bytes());
    }
    digest
}

#[cfg(test)]
mod tests {
    use super::keccak256;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn empty_input_matches_known_digest() {
        let digest = keccak256(b"");
        assert_eq!(
            hex(&digest),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
    }

    #[test]
    fn ascii_input_matches_known_digest() {
        let digest = keccak256(b"abc");
        assert_eq!(
            hex(&digest),
            "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
        );
    }

    #[test]
    fn multi_block_input_is_absorbed_fully() {
        let long = vec![b'a'; 200];
        let shorter = vec![b'a'; 199];
        assert_eq!(keccak256(&long).len(), 32);
        assert_ne!(keccak256(&long), keccak256(&shorter));
    }
}
