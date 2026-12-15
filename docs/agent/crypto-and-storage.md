# 加密格式、密钥内存与原子落盘协议

适用分支：修改 `src/core/crypto.rs`、`src/core/storage.rs`、`src/core/model.rs` 或升级加密库数据结构。

## 1. 二进制文件结构 (`vault.rpv`)

```text
Offset  Size   Field            Notes
------  -----  ---------------  ---------------------------------------------------------
0..4    4 B    Magic            固定为 b"RPV1"
4       1 B    Format Version   v2 = 4KiB 块对齐长度混淆封装；v1 = 旧版无填充载荷（仅兼容读取）
5..9    4 B    m_cost_kib (LE)  Argon2id 内存开销 (KiB)，默认 65536 (64 MiB)，校验范围 4096..=1048576
9..13   4 B    t_cost (LE)      Argon2id 迭代轮数，默认 3，校验范围 1..=32
13..17  4 B    p_cost (LE)      Argon2id 并行度，默认 4，校验范围 1..=16
17..33  16 B   Salt             创建密码库时由 OsRng 生成
33..57  24 B   XNonce           每次保存必须由 OsRng 重新生成全新的 192-bit Nonce
57..    N+16 B AEAD Ciphertext  XChaCha20-Poly1305 密文 + 16 字节 Poly1305 Tag
```

### 关键密码学约束
1. **文件头全量绑定 AAD**：`0..57` 字节明文头作为 `chacha20poly1305::aead::Payload { msg, aad: &header }` 的 `aad` 传入。新增任何文件头字段时，同步调整 `HEADER_LEN` 并将其纳入 `aad`。
2. **先验签、后解封、最后反序列化**：`open_vault_bytes` 通过 Poly1305 认证并完成 `unpad_plaintext_4k` 校验后，才将字节交给 `postcard::from_bytes`。
3. **4 KiB 块对齐封装 (`v2`)**：
   - 明文封装格式：`[u32 真实字节数 (4B LE)] + [Postcard 序列化字节] + [0x00 填充至 4096 * K 字节]`（最小 `4096` 字节，因此单块加密库文件大小恒为 `57 + 4096 + 16 = 4169` 字节）。
   - 解封时严格校验 `padded.len() % 4096 == 0`、`4 + real_len <= padded.len()`，且尾部填充字节全为 `0x00`。

## 2. Schema 升级与兼容策略

`postcard` 是非自描述的位置编码格式（positional binary format），**直接往 `Entry` 或 `VaultPayload` 中间增删字段会导致旧 `vault.rpv` 反序列化失败**。当需要扩展 `Entry` 字段时：

1. 保留旧版结构体为 `VaultPayloadV1` / `EntryV1`，将 `VaultPayload::schema_version` 递增为 `2`。
2. 解密拿到 `unpadded` 字节后，先读取首字节 `schema_version`（`VaultPayload` 的第一个字段即为 `pub schema_version: u8`），按版本分支反序列化并迁移到最新内存结构；下次 `save_atomic` 自动写出新 schema。
3. 在 `src/core/mod.rs` 的 `tests` 中新增 `v1 -> v2` 升级往返测试。

## 3. 原子落盘契约 (`VaultSession::save_atomic`)

每次增删改均立即持久化，保持以下顺序以防断电损毁或权限降级：
1. `postcard::to_allocvec` 结果立刻包裹进 `Zeroizing::new(...)`。
2. 以 `OpenOptions::mode(0o600)` 打开 `<vault>.tmp`，写入新 Nonce 加密后的完整内容，并执行 `tmp_file.sync_all()`。
3. 若原文件存在，复制为 `<vault>.bak` 并设权限 `0600`。
4. 调用 `fs::rename(&tmp_path, &self.path)` 原子覆盖，再对父目录执行 `sync_all()`。
