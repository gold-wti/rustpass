pub mod clipboard;
pub mod crypto;
pub mod generator;
pub mod hardening;
pub mod model;
pub mod storage;

#[cfg(test)]
mod tests {
    use super::crypto::{
        decode_header, derive_master_key, seal_vault_bytes, KdfParams, HEADER_LEN,
        PADDING_BLOCK_SIZE,
    };
    use super::generator::generate_password;
    use super::hardening::init_process_hardening;
    use super::model::{CommandEntry, Entry, VaultPayloadV1, VAULT_SCHEMA_VERSION_V1};
    use super::storage::VaultSession;
    use std::fs;
    use std::path::PathBuf;

    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    fn temp_vault_path(name: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "rpass_test_{}_{}.rpv",
            name,
            super::generator::random_hex_id()
        ));
        p
    }

    #[test]
    fn roundtrip_create_unlock_crud_and_permissions() {
        let path = temp_vault_path("roundtrip");
        let params = KdfParams::generate_fast_for_test();

        {
            let mut session = VaultSession::create_with_params(
                path.clone(),
                "Correct-Horse-Battery-99!",
                params,
            )
            .expect("create vault");
            let entry = Entry::new("GitHub", "admin@example.com", "Sup3rS3cret!", "个人主账号");
            session.add_entry(entry).expect("add entry");
            assert_eq!(session.entries().len(), 1);
        }

        #[cfg(unix)]
        {
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "vault file must be chmod 0600");
        }

        // 错误密码必须拒绝解锁
        let wrong = VaultSession::unlock(path.clone(), "Wrong-Password");
        assert!(wrong.is_err(), "wrong master password must fail authentication");

        // 正确密码解锁并验证数据完整
        let mut session =
            VaultSession::unlock(path.clone(), "Correct-Horse-Battery-99!").expect("unlock vault");
        assert_eq!(session.entries().len(), 1);
        assert_eq!(session.entries()[0].title, "GitHub");
        assert_eq!(session.entries()[0].username, "admin@example.com");
        assert_eq!(session.entries()[0].password, "Sup3rS3cret!");
        assert_eq!(session.entries()[0].note, "个人主账号");

        // Debug 输出绝对不能包含明文密码
        let dbg_str = format!("{:?}", session.entries()[0]);
        assert!(!dbg_str.contains("Sup3rS3cret!"));
        assert!(dbg_str.contains("[REDACTED]"));

        // 更新条目时必须旋转全新的 24 字节随机 Nonce
        let bytes_before = fs::read(&path).unwrap();
        let (_, _, nonce_before, _, _) = decode_header(&bytes_before).unwrap();

        let id = session.entries()[0].id.clone();
        session
            .update_entry(
                &id,
                "GitHub Enterprise".into(),
                "cto@company.io".into(),
                "N3wPass#2026".into(),
                "已绑硬件密钥".into(),
            )
            .expect("update entry");

        let bytes_after = fs::read(&path).unwrap();
        let (_, _, nonce_after, _, _) = decode_header(&bytes_after).unwrap();
        assert_ne!(
            nonce_before, nonce_after,
            "every save must rotate 192-bit random nonce"
        );

        // 删除并再次持久化验证
        session.delete_entry(&id).expect("delete entry");
        drop(session);

        let reopened =
            VaultSession::unlock(path.clone(), "Correct-Horse-Battery-99!").expect("reopen vault");
        assert!(reopened.entries().is_empty());

        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(path.with_extension("rpv.bak"));
    }

    #[test]
    fn tamper_header_or_ciphertext_is_rejected() {
        let path = temp_vault_path("tamper");
        let params = KdfParams::generate_fast_for_test();
        let mut session =
            VaultSession::create_with_params(path.clone(), "MasterKey#123", params).unwrap();
        session
            .add_entry(Entry::new("Bank", "62258888", "Pin987654", "工资卡"))
            .unwrap();
        drop(session);

        let original = fs::read(&path).unwrap();

        // 篡改密文任意 1 个比特
        let mut bad_cipher = original.clone();
        let last = bad_cipher.len() - 1;
        bad_cipher[last] ^= 0x01;
        fs::write(&path, &bad_cipher).unwrap();
        assert!(VaultSession::unlock(path.clone(), "MasterKey#123").is_err());

        // 篡改文件头 AAD（例如 Nonce 或参数区）任意 1 个比特，必须被 Poly1305 AAD 拦截
        let mut bad_header = original.clone();
        bad_header[HEADER_LEN - 1] ^= 0x01;
        fs::write(&path, &bad_header).unwrap();
        assert!(VaultSession::unlock(path.clone(), "MasterKey#123").is_err());

        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(path.with_extension("rpv.bak"));
    }

    #[test]
    fn length_hiding_4k_padding_and_mlock_and_rlimit() {
        init_process_hardening();

        #[cfg(unix)]
        unsafe {
            let mut lim = libc::rlimit {
                rlim_cur: 1,
                rlim_max: 1,
            };
            assert_eq!(libc::getrlimit(libc::RLIMIT_CORE, &mut lim), 0);
            assert_eq!(lim.rlim_cur, 0, "core dump soft limit must be 0");
            assert_eq!(lim.rlim_max, 0, "core dump hard limit must be 0");
        }

        let params = KdfParams::generate_fast_for_test();
        let key = derive_master_key(b"HardenedMasterPassword!", &params).unwrap();
        #[cfg(unix)]
        assert!(key.is_mlocked(), "MasterKey buffer must be mlocked in physical RAM");
        #[cfg(not(unix))]
        let _ = key.is_mlocked();

        // 验证 4 KiB 块对齐长度混淆：0 条记录的空库与 20 条记录的密码库文件字节大小必须完全相同
        let path = temp_vault_path("padding4k");
        let mut session =
            VaultSession::create_with_params(path.clone(), "HardenedMasterPassword!", params)
                .unwrap();

        let empty_size = fs::metadata(&path).unwrap().len() as usize;
        let expected_single_block_file_size = HEADER_LEN + PADDING_BLOCK_SIZE + 16; // 57 + 4096 + 16 = 4169 B
        assert_eq!(empty_size, expected_single_block_file_size);

        for i in 0..20 {
            session
                .add_entry(Entry::new(
                    format!("Service-{}", i),
                    format!("user_{}@domain.com", i),
                    "R@nd0mP@ssw0rd!2026",
                    "长度混淆测试备注",
                ))
                .unwrap();
        }

        let populated_size = fs::metadata(&path).unwrap().len() as usize;
        assert_eq!(
            empty_size, populated_size,
            "0 entries and 20 entries must produce identical 4169-byte encrypted vault files"
        );

        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(path.with_extension("rpv.bak"));
    }

    #[test]
    fn password_generator_respects_constraints() {
        let pwd = generate_password(20, true);
        assert_eq!(pwd.len(), 20);
        assert!(pwd.chars().any(|c| c.is_ascii_lowercase()));
        assert!(pwd.chars().any(|c| c.is_ascii_uppercase()));
        assert!(pwd.chars().any(|c| c.is_ascii_digit()));
        assert!(pwd.chars().any(|c| !c.is_ascii_alphanumeric()));

        let alpha_num = generate_password(16, false);
        assert_eq!(alpha_num.len(), 16);
        assert!(alpha_num.chars().all(|c| c.is_ascii_alphanumeric()));
    }

    #[test]
    fn command_crud_multiline_and_redacted_debug() {
        let path = temp_vault_path("commands");
        let params = KdfParams::generate_fast_for_test();
        let multiline_script = "export TOKEN=secret_xyz\ndocker compose pull\ndocker compose up -d";

        {
            let mut session =
                VaultSession::create_with_params(path.clone(), "CmdVault#2026!", params)
                    .expect("create vault");
            let cmd = CommandEntry::new(
                "拉取并重启服务",
                "docker",
                "export TOKEN=secret_xyz\r\ndocker compose pull\r\ndocker compose up -d\r\n",
                "生产发布用",
            );
            assert_eq!(cmd.line_count(), 3);
            assert!(cmd.matches_query("DOCKER"));
            assert!(cmd.matches_query("compose pull"));
            assert!(cmd.matches_query("生产发布"));

            let dbg_str = format!("{:?}", cmd);
            assert!(!dbg_str.contains("secret_xyz"));
            assert!(dbg_str.contains("[REDACTED]"));

            session.add_command(cmd).expect("add command");
            assert_eq!(session.commands().len(), 1);
        }

        let mut reopened =
            VaultSession::unlock(path.clone(), "CmdVault#2026!").expect("unlock vault");
        assert_eq!(reopened.commands().len(), 1);
        assert_eq!(reopened.commands()[0].command, multiline_script);

        let id = reopened.commands()[0].id.clone();
        reopened
            .update_command(
                &id,
                "清理悬空镜像".into(),
                "docker".into(),
                "docker image prune -f".into(),
                "释放磁盘".into(),
            )
            .expect("update command");
        assert_eq!(reopened.commands()[0].line_count(), 1);

        reopened.delete_command(&id).expect("delete command");
        drop(reopened);

        let after_delete =
            VaultSession::unlock(path.clone(), "CmdVault#2026!").expect("reopen vault");
        assert!(after_delete.commands().is_empty());

        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(path.with_extension("rpv.bak"));
    }

    #[test]
    fn schema_v1_migrates_seamlessly_to_v2() {
        let path = temp_vault_path("v1_to_v2");
        let params = KdfParams::generate_fast_for_test();
        let master_pwd = "Legacy-Vault-Pass!99";

        // 模拟旧版本写出的 v1 载荷加密文件
        let v1_payload = VaultPayloadV1 {
            schema_version: VAULT_SCHEMA_VERSION_V1,
            entries: vec![Entry::new("OldSite", "legacy_user", "OldP@ss!", "v1备注")],
        };
        let raw_v1 = postcard::to_allocvec(&v1_payload).expect("serialize v1");
        let key = derive_master_key(master_pwd.as_bytes(), &params).expect("derive key");
        let sealed = seal_vault_bytes(&key, &params, &raw_v1).expect("seal v1");
        fs::write(&path, &sealed).expect("write v1 vault");

        // 使用新版解锁，自动无损迁移至 v2
        let mut session = VaultSession::unlock(path.clone(), master_pwd).expect("unlock v1 vault");
        assert_eq!(session.entries().len(), 1);
        assert_eq!(session.entries()[0].title, "OldSite");
        assert_eq!(session.entries()[0].password, "OldP@ss!");
        assert!(session.commands().is_empty());

        // 新增命令触发 v2 落盘后再次读取验证
        session
            .add_command(CommandEntry::new("查看端口", "net", "lsof -i :8080", "本地调试"))
            .expect("add command after migration");
        drop(session);

        let reopened = VaultSession::unlock(path.clone(), master_pwd).expect("unlock v2 vault");
        assert_eq!(reopened.entries().len(), 1);
        assert_eq!(reopened.commands().len(), 1);
        assert_eq!(reopened.commands()[0].command, "lsof -i :8080");

        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(path.with_extension("rpv.bak"));
    }
}
