use serde::{Deserialize, Serialize};
use std::fs;
use std::net::UdpSocket;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    pub router_ip: String,
    pub ssh_port: u16,
    pub username: String,
    pub pc_ip: String,
    pub remember_password: bool,
    pub instant_toggle: bool,
    pub encrypted_password_hex: Option<String>,
}

impl Default for AppConfig {
    fn default() -> Self {
        let router_ip = "192.168.50.1".to_string();
        let pc_ip = detect_local_pc_ip(&router_ip);
        Self {
            router_ip,
            ssh_port: 22,
            username: "admin".to_string(),
            pc_ip,
            remember_password: false,
            instant_toggle: true,
            encrypted_password_hex: None,
        }
    }
}

pub fn config_file_path() -> PathBuf {
    let base = std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("asus-dualwan-helper").join("config.json")
}

/// Detects this PC's LAN IPv4 address used to reach `router_ip`.
pub fn detect_local_pc_ip(router_ip: &str) -> String {
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
        if sock.connect((router_ip, 80)).is_ok() {
            if let Ok(local) = sock.local_addr() {
                return local.ip().to_string();
            }
        }
    }
    "192.168.50.3".to_string()
}

pub fn load_config(path: &Path) -> (AppConfig, String) {
    let Ok(text) = fs::read_to_string(path) else {
        return (AppConfig::default(), String::new());
    };
    let Ok(mut cfg) = serde_json::from_str::<AppConfig>(&text) else {
        return (AppConfig::default(), String::new());
    };
    if cfg.pc_ip.trim().is_empty() {
        cfg.pc_ip = detect_local_pc_ip(&cfg.router_ip);
    }
    let password = if cfg.remember_password {
        cfg.encrypted_password_hex
            .as_deref()
            .and_then(|hex| decode_hex(hex).ok())
            .and_then(|blob| dpapi_unprotect(&blob).ok())
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .unwrap_or_default()
    } else {
        String::new()
    };
    (cfg, password)
}

pub fn save_config(path: &Path, cfg: &AppConfig, password: &str) -> Result<(), String> {
    let mut to_save = cfg.clone();
    if cfg.remember_password && !password.is_empty() {
        let protected = dpapi_protect(password.as_bytes())?;
        to_save.encrypted_password_hex = Some(encode_hex(&protected));
    } else {
        to_save.encrypted_password_hex = None;
    }

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("설정 폴더를 만들지 못했습니다: {e}"))?;
    }
    let json = serde_json::to_string_pretty(&to_save)
        .map_err(|e| format!("설정 직렬화 실패: {e}"))?;
    fs::write(path, json).map_err(|e| format!("설정 파일 저장 실패: {e}"))?;
    Ok(())
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn decode_hex(hex: &str) -> Result<Vec<u8>, String> {
    let s = hex.trim();
    if !s.len().is_multiple_of(2) {
        return Err("잘못된 16진수 길이입니다.".to_string());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        let byte = u8::from_str_radix(&s[i..i + 2], 16)
            .map_err(|_| "잘못된 16진수 문자열입니다.".to_string())?;
        out.push(byte);
    }
    Ok(out)
}

#[cfg(windows)]
mod dpapi {
    use std::ffi::c_void;
    use std::ptr;

    #[repr(C)]
    #[allow(non_snake_case)]
    struct CRYPT_INTEGER_BLOB {
        cbData: u32,
        pbData: *mut u8,
    }

    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;

    #[link(name = "crypt32")]
    extern "system" {
        fn CryptProtectData(
            pDataIn: *const CRYPT_INTEGER_BLOB,
            szDataDescr: *const u16,
            pOptionalEntropy: *const CRYPT_INTEGER_BLOB,
            pvReserved: *mut c_void,
            pPromptStruct: *mut c_void,
            dwFlags: u32,
            pDataOut: *mut CRYPT_INTEGER_BLOB,
        ) -> i32;

        fn CryptUnprotectData(
            pDataIn: *const CRYPT_INTEGER_BLOB,
            ppszDataDescr: *mut *mut u16,
            pOptionalEntropy: *const CRYPT_INTEGER_BLOB,
            pvReserved: *mut c_void,
            pPromptStruct: *mut c_void,
            dwFlags: u32,
            pDataOut: *mut CRYPT_INTEGER_BLOB,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(hMem: *mut c_void) -> *mut c_void;
    }

    pub fn protect(plain: &[u8]) -> Result<Vec<u8>, String> {
        let input = CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(plain.len()).map_err(|_| "비밀번호가 너무 깁니다.")?,
            pbData: plain.as_ptr() as *mut u8,
        };
        let mut output = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };
        // SAFETY: Valid pointers to stack structs; CryptProtectData allocates output.pbData via LocalAlloc.
        let ok = unsafe {
            CryptProtectData(
                &input,
                ptr::null(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };
        if ok == 0 {
            return Err("Windows DPAPI 암호화에 실패했습니다.".to_string());
        }
        // SAFETY: output.pbData is valid for output.cbData bytes and freed with LocalFree.
        let result = unsafe {
            let slice = std::slice::from_raw_parts(output.pbData, output.cbData as usize);
            let vec = slice.to_vec();
            LocalFree(output.pbData as *mut c_void);
            vec
        };
        Ok(result)
    }

    pub fn unprotect(cipher: &[u8]) -> Result<Vec<u8>, String> {
        let input = CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(cipher.len()).map_err(|_| "암호화 데이터가 너무 큽니다.")?,
            pbData: cipher.as_ptr() as *mut u8,
        };
        let mut output = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };
        // SAFETY: Valid pointers to stack structs; CryptUnprotectData allocates output.pbData via LocalAlloc.
        let ok = unsafe {
            CryptUnprotectData(
                &input,
                ptr::null_mut(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };
        if ok == 0 {
            return Err("Windows DPAPI 복호화에 실패했습니다.".to_string());
        }
        // SAFETY: output.pbData is valid for output.cbData bytes and freed with LocalFree.
        let result = unsafe {
            let slice = std::slice::from_raw_parts(output.pbData, output.cbData as usize);
            let vec = slice.to_vec();
            LocalFree(output.pbData as *mut c_void);
            vec
        };
        Ok(result)
    }
}

#[cfg(not(windows))]
mod dpapi {
    pub fn protect(_plain: &[u8]) -> Result<Vec<u8>, String> {
        Err("Windows 환경에서만 비밀번호 저장이 지원됩니다.".to_string())
    }
    pub fn unprotect(_cipher: &[u8]) -> Result<Vec<u8>, String> {
        Err("Windows 환경에서만 비밀번호 복호화가 지원됩니다.".to_string())
    }
}

pub fn dpapi_protect(plain: &[u8]) -> Result<Vec<u8>, String> {
    dpapi::protect(plain)
}

pub fn dpapi_unprotect(cipher: &[u8]) -> Result<Vec<u8>, String> {
    dpapi::unprotect(cipher)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpapi_roundtrip_works_on_windows() {
        let secret = b"MySuperSecretRouterPass!123";
        let encrypted = dpapi_protect(secret).expect("DPAPI protect should succeed");
        assert_ne!(encrypted, secret);
        let decrypted = dpapi_unprotect(&encrypted).expect("DPAPI unprotect should succeed");
        assert_eq!(decrypted, secret);
    }

    #[test]
    fn saved_config_never_contains_plaintext_password() {
        let temp_dir = std::env::temp_dir().join("asus_dw_helper_test_cfg");
        let path = temp_dir.join("config.json");
        let _ = fs::remove_dir_all(&temp_dir);

        let cfg = AppConfig {
            remember_password: true,
            ..AppConfig::default()
        };
        let secret = "UniquePlaintextSecret_9988!";
        save_config(&path, &cfg, secret).expect("save_config should succeed");

        let raw_json = fs::read_to_string(&path).expect("config.json should exist");
        assert!(!raw_json.contains(secret), "plaintext secret leaked to JSON!");

        let (loaded_cfg, loaded_pw) = load_config(&path);
        assert!(loaded_cfg.remember_password);
        assert_eq!(loaded_pw, secret);

        let _ = fs::remove_dir_all(&temp_dir);
    }
}
