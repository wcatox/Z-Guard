use std::ptr;

use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
};
use zeroize::Zeroizing;

const DPAPI_PREFIX: &str = "dpapi:";

pub fn protect_secret(plain: &str) -> Result<String> {
    if plain.is_empty() {
        return Ok(String::new());
    }

    let data = plain.as_bytes();
    let data_in = CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as *mut u8,
    };
    let mut data_out: CRYPT_INTEGER_BLOB = unsafe { std::mem::zeroed() };

    let ok = unsafe {
        CryptProtectData(
            &data_in,
            ptr::null(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut data_out,
        )
    };

    let encrypted: Vec<u8> = if !data_out.pbData.is_null() && data_out.cbData > 0 {
        unsafe { std::slice::from_raw_parts(data_out.pbData, data_out.cbData as usize).to_vec() }
    } else {
        Vec::new()
    };

    // ALWAYS free the output buffer (even on empty length if non-null).
    if !data_out.pbData.is_null() {
        unsafe {
            LocalFree(data_out.pbData.cast());
        }
    }

    if ok == 0 {
        // Zeroize temp copy on error; never include the plaintext in error messages.
        let _temp = Zeroizing::new(encrypted);
        bail!("DPAPI protect failed");
    }

    Ok(format!("{DPAPI_PREFIX}{}", STANDARD.encode(&encrypted)))
}

pub fn unprotect_secret(stored: &str) -> Result<String> {
    if stored.is_empty() {
        return Ok(String::new());
    }
    if !stored.starts_with(DPAPI_PREFIX) {
        return Ok(stored.to_string());
    }

    let ciphertext = STANDARD
        .decode(&stored[DPAPI_PREFIX.len()..])
        .context("base64 DPAPI ciphertext")?;

    let data_in = CRYPT_INTEGER_BLOB {
        cbData: ciphertext.len() as u32,
        pbData: ciphertext.as_ptr() as *mut u8,
    };
    let mut data_out: CRYPT_INTEGER_BLOB = unsafe { std::mem::zeroed() };
    let mut psz_descr: windows_sys::core::PWSTR = ptr::null_mut();

    let ok = unsafe {
        CryptUnprotectData(
            &data_in,
            &mut psz_descr,
            ptr::null(),
            ptr::null(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut data_out,
        )
    };

    // Copy decrypted bytes out before touching the original buffer.
    let decrypted: Vec<u8> = if !data_out.pbData.is_null() && data_out.cbData > 0 {
        unsafe { std::slice::from_raw_parts(data_out.pbData, data_out.cbData as usize).to_vec() }
    } else {
        Vec::new()
    };

    // Zeroize the decrypted out_blob.pbData buffer before LocalFree.
    if !data_out.pbData.is_null() {
        unsafe {
            data_out.pbData.write_bytes(0, data_out.cbData as usize);
            LocalFree(data_out.pbData.cast());
        }
    }
    if !psz_descr.is_null() {
        unsafe {
            LocalFree(psz_descr.cast());
        }
    }

    if ok == 0 {
        let _temp = Zeroizing::new(decrypted);
        bail!("DPAPI unprotect failed");
    }

    let plain = match String::from_utf8(decrypted) {
        Ok(s) => s,
        Err(e) => {
            // Zeroize temp Vec<u8> on UTF-8 error; never include secret bytes in error messages.
            let _temp = Zeroizing::new(e.into_bytes());
            bail!("DPAPI plaintext is not valid UTF-8");
        }
    };
    Ok(plain)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_secret() {
        let plain = "hunter2";
        let stored = protect_secret(plain).unwrap();
        assert!(stored.starts_with(DPAPI_PREFIX));
        assert_ne!(stored, plain);
        let decrypted = unprotect_secret(&stored).unwrap();
        assert_eq!(decrypted, plain);
    }

    #[test]
    fn empty_string() {
        assert_eq!(protect_secret("").unwrap(), "");
        assert_eq!(unprotect_secret("").unwrap(), "");
    }

    #[test]
    fn legacy_plaintext_passthrough() {
        let plaintext = "legacy-secret";
        let stored = unprotect_secret(plaintext).unwrap();
        assert_eq!(stored, plaintext);
    }

    #[test]
    fn corrupted_dpapi_returns_err() {
        let stored = format!(
            "{DPAPI_PREFIX}{}",
            STANDARD.encode(b"corrupted-ciphertext-bytes")
        );
        assert!(unprotect_secret(&stored).is_err());
    }

    #[test]
    fn unicode_secret_roundtrip() {
        let plain = "секрет🔐パスワード";
        let stored = protect_secret(plain).unwrap();
        assert!(stored.starts_with(DPAPI_PREFIX));
        let decrypted = unprotect_secret(&stored).unwrap();
        assert_eq!(decrypted, plain);
    }
}
