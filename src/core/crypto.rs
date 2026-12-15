use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand::{rngs::OsRng, RngCore};
use std::fmt;
use zeroize::Zeroizing;

use crate::core::hardening::LockedKeyBuffer;

pub const MAGIC: [u8; 4] = *b"RPV1";
pub const LEGACY_VERSION_V1: u8 = 1;
pub const FORMAT_VERSION: u8 = 2; // v2: 启用 4 KiB 块对齐长度混淆填充
pub const HEADER_LEN: usize = 4 + 1 + 4 + 4 + 4 + 16 + 24; // 57 bytes
pub const PADDING_BLOCK_SIZE: usize = 4_096; // 4 KiB 块对齐

/// OWASP 推荐级 Argon2id 默认参数：64 MiB 内存、3 轮迭代、4 并行度
pub const DEFAULT_M_COST_KIB: u32 = 65_536;
pub const DEFAULT_T_COST: u32 = 3;
pub const DEFAULT_P_COST: u32 = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub salt: [u8; 16],
}

impl KdfParams {
    pub fn generate_default() -> Self {
        let mut salt = [0u8; 16];
        OsRng.fill_bytes(&mut salt);
        Self {
            m_cost_kib: DEFAULT_M_COST_KIB,
            t_cost: DEFAULT_T_COST,
            p_cost: DEFAULT_P_COST,
            salt,
        }
    }

    #[cfg(test)]
    pub fn generate_fast_for_test() -> Self {
        let mut salt = [0u8; 16];
        OsRng.fill_bytes(&mut salt);
        Self {
            m_cost_kib: 8_192,
            t_cost: 1,
            p_cost: 1,
            salt,
        }
    }
}

/// 256-bit 派生主密钥：禁止 Clone，直接驻留于 `mlock` 锁定的物理 RAM 堆块，Drop 时先擦除后解锁
pub struct MasterKey(LockedKeyBuffer);

impl MasterKey {
    pub fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }

    #[cfg(test)]
    pub fn is_mlocked(&self) -> bool {
        self.0.is_mlocked()
    }
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey([REDACTED+MLOCKED])")
    }
}

#[derive(Debug)]
pub enum CryptoError {
    InvalidFormat(&'static str),
    UnsupportedVersion(u8),
    InvalidKdfParams,
    AuthFailed,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFormat(msg) => write!(f, "加密库格式无效：{}", msg),
            Self::UnsupportedVersion(v) => write!(f, "不支持的加密库版本：v{}", v),
            Self::InvalidKdfParams => write!(f, "密钥派生参数非法"),
            Self::AuthFailed => write!(f, "主密码错误，或数据文件已被篡改"),
        }
    }
}

impl std::error::Error for CryptoError {}

/// 使用 Argon2id 直接向已 `mlock` 的物理内存缓冲区派生 32 字节主密钥（零未锁定栈中转拷贝）
pub fn derive_master_key(master_password: &[u8], params: &KdfParams) -> Result<MasterKey, CryptoError> {
    if !(4_096..=1_048_576).contains(&params.m_cost_kib)
        || !(1..=32).contains(&params.t_cost)
        || !(1..=16).contains(&params.p_cost)
    {
        return Err(CryptoError::InvalidKdfParams);
    }

    let argon_params = Params::new(
        params.m_cost_kib,
        params.t_cost,
        params.p_cost,
        Some(32),
    )
    .map_err(|_| CryptoError::InvalidKdfParams)?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut locked_buf = LockedKeyBuffer::new_zeroed_and_locked();
    argon2
        .hash_password_into(master_password, &params.salt, locked_buf.as_mut_bytes())
        .map_err(|_| CryptoError::InvalidKdfParams)?;

    Ok(MasterKey(locked_buf))
}

/// 将原始明文封装为 4096 字节整数倍块：`[u32 真实长度 (4B LE)] + [真实明文] + [0x00 对齐填充]`
/// 隐藏真实条目数量与长度特征，外部观察者无法区分空库与存有数十条密码的库。
fn pad_plaintext_4k(plaintext: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if plaintext.len() > (u32::MAX as usize).saturating_sub(4) {
        return Err(CryptoError::InvalidFormat("数据载荷超出上限"));
    }

    let framed_len = 4 + plaintext.len();
    let blocks = framed_len.div_ceil(PADDING_BLOCK_SIZE).max(1);
    let padded_len = blocks * PADDING_BLOCK_SIZE;

    let mut buf = Zeroizing::new(vec![0u8; padded_len]);
    let len_le = (plaintext.len() as u32).to_le_bytes();
    buf[0..4].copy_from_slice(&len_le);
    buf[4..4 + plaintext.len()].copy_from_slice(plaintext);
    Ok(buf)
}

fn unpad_plaintext_4k(padded: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if padded.len() < PADDING_BLOCK_SIZE || !padded.len().is_multiple_of(PADDING_BLOCK_SIZE) {
        return Err(CryptoError::InvalidFormat("块对齐填充长度非法"));
    }

    let real_len = u32::from_le_bytes(padded[0..4].try_into().unwrap()) as usize;
    let end = 4usize
        .checked_add(real_len)
        .ok_or(CryptoError::InvalidFormat("载荷长度溢出"))?;
    if end > padded.len() {
        return Err(CryptoError::InvalidFormat("载荷长度超出填充块边界"));
    }

    // 校验填充区全为 0x00
    let mut pad_diff = 0u8;
    for &b in &padded[end..] {
        pad_diff |= b;
    }
    if pad_diff != 0 {
        return Err(CryptoError::InvalidFormat("填充区完整性异常"));
    }

    Ok(Zeroizing::new(padded[4..end].to_vec()))
}

/// 构建 57 字节文件头（同时作为 AEAD 的 Associated Data 进行完整性保护）
fn encode_header(params: &KdfParams, nonce: &[u8; 24]) -> [u8; HEADER_LEN] {
    let mut header = [0u8; HEADER_LEN];
    header[0..4].copy_from_slice(&MAGIC);
    header[4] = FORMAT_VERSION;
    header[5..9].copy_from_slice(&params.m_cost_kib.to_le_bytes());
    header[9..13].copy_from_slice(&params.t_cost.to_le_bytes());
    header[13..17].copy_from_slice(&params.p_cost.to_le_bytes());
    header[17..33].copy_from_slice(&params.salt);
    header[33..57].copy_from_slice(nonce);
    header
}

pub fn decode_header(bytes: &[u8]) -> Result<(u8, KdfParams, [u8; 24], &[u8], &[u8]), CryptoError> {
    if bytes.len() < HEADER_LEN + 16 {
        return Err(CryptoError::InvalidFormat("文件长度不足"));
    }
    if bytes[0..4] != MAGIC {
        return Err(CryptoError::InvalidFormat("文件魔数不匹配"));
    }
    let version = bytes[4];
    if version != FORMAT_VERSION && version != LEGACY_VERSION_V1 {
        return Err(CryptoError::UnsupportedVersion(version));
    }

    let m_cost_kib = u32::from_le_bytes(bytes[5..9].try_into().unwrap());
    let t_cost = u32::from_le_bytes(bytes[9..13].try_into().unwrap());
    let p_cost = u32::from_le_bytes(bytes[13..17].try_into().unwrap());

    let mut salt = [0u8; 16];
    salt.copy_from_slice(&bytes[17..33]);

    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&bytes[33..57]);

    let header_slice = &bytes[0..HEADER_LEN];
    let ciphertext = &bytes[HEADER_LEN..];

    Ok((
        version,
        KdfParams {
            m_cost_kib,
            t_cost,
            p_cost,
            salt,
        },
        nonce,
        header_slice,
        ciphertext,
    ))
}

/// 每次加密执行 4 KiB 块对齐填充、生成全新 24 字节随机 Nonce，并将整个文件头纳入 AEAD AAD 保护
pub fn seal_vault_bytes(
    key: &MasterKey,
    params: &KdfParams,
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let padded_plaintext = pad_plaintext_4k(plaintext)?;

    let mut nonce_bytes = [0u8; 24];
    OsRng.fill_bytes(&mut nonce_bytes);

    let header = encode_header(params, &nonce_bytes);
    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload {
                msg: &padded_plaintext,
                aad: &header,
            },
        )
        .map_err(|_| CryptoError::AuthFailed)?;

    let mut out = Vec::with_capacity(HEADER_LEN + ciphertext.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// 解密并校验整个文件头 + 密文的 Poly1305 MAC，随后剥离 4 KiB 对齐填充（兼容读取 v1 旧格式）
pub fn open_vault_bytes(
    master_password: &[u8],
    file_bytes: &[u8],
) -> Result<(MasterKey, KdfParams, Zeroizing<Vec<u8>>), CryptoError> {
    let (version, params, nonce_bytes, header_aad, ciphertext) = decode_header(file_bytes)?;
    let key = derive_master_key(master_password, &params)?;

    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let raw_decrypted = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(&nonce_bytes),
                Payload {
                    msg: ciphertext,
                    aad: header_aad,
                },
            )
            .map_err(|_| CryptoError::AuthFailed)?,
    );

    let unpadded = if version == FORMAT_VERSION {
        unpad_plaintext_4k(&raw_decrypted)?
    } else {
        raw_decrypted
    };

    Ok((key, params, unpadded))
}
