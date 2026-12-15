use rand::{rngs::OsRng, seq::SliceRandom, Rng, RngCore};
use zeroize::Zeroizing;

const LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz"; // 排除易混淆字符 l
const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ"; // 排除易混淆字符 I, O
const DIGITS: &[u8] = b"23456789"; // 排除易混淆字符 0, 1
const SYMBOLS: &[u8] = b"!@#$%^&*-_=+?~";

/// 生成 128-bit 操作系统密码学随机十六进制唯一 ID
pub fn random_hex_id() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    let mut out = String::with_capacity(32);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{:02x}", b);
    }
    out
}

/// 使用操作系统内核熵源 (OsRng) 生成高强度密码，保证至少包含小写、大写、数字（及可选符号）各一个
pub fn generate_password(length: usize, use_symbols: bool) -> Zeroizing<String> {
    let target_len = length.clamp(8, 64);
    let mut rng = OsRng;
    let mut chars: Vec<u8> = Vec::with_capacity(target_len);

    // 确保每类字符至少出现一次
    chars.push(LOWER[rng.gen_range(0..LOWER.len())]);
    chars.push(UPPER[rng.gen_range(0..UPPER.len())]);
    chars.push(DIGITS[rng.gen_range(0..DIGITS.len())]);
    if use_symbols {
        chars.push(SYMBOLS[rng.gen_range(0..SYMBOLS.len())]);
    }

    let mut pool = Vec::with_capacity(LOWER.len() + UPPER.len() + DIGITS.len() + SYMBOLS.len());
    pool.extend_from_slice(LOWER);
    pool.extend_from_slice(UPPER);
    pool.extend_from_slice(DIGITS);
    if use_symbols {
        pool.extend_from_slice(SYMBOLS);
    }

    while chars.len() < target_len {
        chars.push(pool[rng.gen_range(0..pool.len())]);
    }

    // Fisher-Yates 均匀打乱顺序
    chars.shuffle(&mut rng);

    let s = String::from_utf8(chars).unwrap_or_default();
    Zeroizing::new(s)
}
