//! Authenticode signatures: inside the file, or in the catalogs Windows keeps for its own files

use std::os::windows::io::AsRawHandle;
use std::path::Path;

use windows_sys::Win32::Foundation::{
    CRYPT_E_FILE_ERROR, HWND, TRUST_E_NOSIGNATURE, TRUST_E_PROVIDER_UNKNOWN,
    TRUST_E_SUBJECT_FORM_UNKNOWN,
};
use windows_sys::Win32::Security::Cryptography::Catalog::{
    CATALOG_INFO, CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
    CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
    CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext,
};
use windows_sys::Win32::Security::Cryptography::{
    CERT_NAME_SIMPLE_DISPLAY_TYPE, CertGetNameStringW,
};
use windows_sys::Win32::Security::WinTrust::{
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA, WINTRUST_DATA_0,
    WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG, WTD_CHOICE_FILE,
    WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
};

use crate::{text, wide};

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Trust {
    /// Not checked, or the file could not be read
    #[default]
    Unknown,
    /// Valid signature, with the name of the signer
    Signed(String),
    Unsigned,
    /// A signature is there but does not hold: changed file, expired or untrusted certificate
    Invalid(String),
}

fn reason(code: i32) -> String {
    match code as u32 {
        0x8009_6010 => "the file was changed after it was signed".to_string(),
        0x800b_0101 => "the certificate has expired".to_string(),
        0x800b_0109 => "the signer is not trusted by this computer".to_string(),
        0x800b_010a => "the certificate chain is incomplete".to_string(),
        0x800b_010c => "the certificate was revoked".to_string(),
        0x800b_0111 => "the signer was blocked".to_string(),
        c => format!("error 0x{c:08x}"),
    }
}

/// Runs the check and reads the signer while its state is still there
fn check(data: &mut WINTRUST_DATA) -> (i32, String) {
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let none: HWND = std::ptr::null_mut();
    data.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
    data.dwUIChoice = WTD_UI_NONE;
    // no network: a check must not slow down or talk to anybody
    data.fdwRevocationChecks = WTD_REVOKE_NONE;
    data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    // SAFETY: `data` and what it points to live until the state is closed below
    unsafe {
        let r = WinVerifyTrust(none, &mut action, (&raw mut *data).cast());
        let mut name = String::new();
        let prov = WTHelperProvDataFromStateData(data.hWVTStateData);
        if !prov.is_null() {
            let signer = WTHelperGetProvSignerFromChain(prov, 0, 0, 0);
            if !signer.is_null() && (*signer).csCertChain > 0 && !(*signer).pasCertChain.is_null() {
                let cert = (*(*signer).pasCertChain).pCert;
                if !cert.is_null() {
                    let mut b = [0u16; 256];
                    CertGetNameStringW(
                        cert,
                        CERT_NAME_SIMPLE_DISPLAY_TYPE,
                        0,
                        std::ptr::null(),
                        b.as_mut_ptr(),
                        b.len() as u32,
                    );
                    name = text(&b);
                }
            }
        }
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(none, &mut action, (&raw mut *data).cast());
        (r, name)
    }
}

pub fn verify(path: &Path) -> Trust {
    // a file nobody lets us read says nothing about its signature
    if std::fs::File::open(path).is_err() {
        return Trust::Unknown;
    }
    let name = wide(&path.to_string_lossy());
    let mut file = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: name.as_ptr(),
        ..Default::default()
    };
    let mut data = WINTRUST_DATA {
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut file },
        ..Default::default()
    };
    let (r, signer) = check(&mut data);
    match r {
        0 => Trust::Signed(signer),
        TRUST_E_NOSIGNATURE | TRUST_E_SUBJECT_FORM_UNKNOWN | TRUST_E_PROVIDER_UNKNOWN => {
            catalog(path, &name)
        }
        CRYPT_E_FILE_ERROR => Trust::Unknown,
        r => Trust::Invalid(reason(r)),
    }
}

/// Files that belong to Windows are signed through catalogs, by their hash
fn catalog(path: &Path, name: &[u16]) -> Trust {
    let Ok(f) = std::fs::File::open(path) else {
        return Trust::Unknown;
    };
    // SHA-256 catalogs first, SHA-1 for old ones
    for algorithm in [Some(wide("SHA256")), None] {
        let mut admin = 0isize;
        let alg = algorithm.as_ref().map_or(std::ptr::null(), |a| a.as_ptr());
        // SAFETY: out parameter and a zero-terminated name
        if unsafe {
            CryptCATAdminAcquireContext2(&mut admin, std::ptr::null(), alg, std::ptr::null(), 0)
        } == 0
        {
            continue;
        }
        let result = in_catalog(admin, &f, name);
        // SAFETY: acquired above, released once
        unsafe { CryptCATAdminReleaseContext(admin, 0) };
        if let Some(t) = result {
            return t;
        }
    }
    Trust::Unsigned
}

fn in_catalog(admin: isize, f: &std::fs::File, name: &[u16]) -> Option<Trust> {
    let mut hash = [0u8; 64];
    let mut len = hash.len() as u32;
    let handle = f.as_raw_handle();
    // SAFETY: buffer and size match, the file stays open through the call
    if unsafe {
        CryptCATAdminCalcHashFromFileHandle2(admin, handle.cast(), &mut len, hash.as_mut_ptr(), 0)
    } == 0
    {
        return None;
    }
    // SAFETY: as above
    let cat = unsafe {
        CryptCATAdminEnumCatalogFromHash(admin, hash.as_ptr(), len, 0, std::ptr::null_mut())
    };
    if cat == 0 {
        return None;
    }
    let mut info = CATALOG_INFO {
        cbStruct: std::mem::size_of::<CATALOG_INFO>() as u32,
        ..Default::default()
    };
    // SAFETY: `cat` is valid until it is released below
    let ok = unsafe { CryptCATCatalogInfoFromContext(cat, &mut info, 0) };
    let mut result = None;
    if ok != 0 {
        let tag: String = hash[..len as usize]
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect();
        let tag = wide(&tag);
        let mut c = WINTRUST_CATALOG_INFO {
            cbStruct: std::mem::size_of::<WINTRUST_CATALOG_INFO>() as u32,
            pcwszCatalogFilePath: info.wszCatalogFile.as_ptr(),
            pcwszMemberTag: tag.as_ptr(),
            pcwszMemberFilePath: name.as_ptr(),
            hMemberFile: handle.cast(),
            pbCalculatedFileHash: hash.as_mut_ptr(),
            cbCalculatedFileHash: len,
            hCatAdmin: admin,
            ..Default::default()
        };
        let mut data = WINTRUST_DATA {
            dwUnionChoice: WTD_CHOICE_CATALOG,
            Anonymous: WINTRUST_DATA_0 { pCatalog: &mut c },
            ..Default::default()
        };
        let (r, signer) = check(&mut data);
        result = Some(if r == 0 {
            Trust::Signed(signer)
        } else {
            Trust::Invalid(reason(r))
        });
    }
    // SAFETY: returned by the enumeration above
    unsafe { CryptCATAdminReleaseCatalogContext(admin, cat, 0) };
    result
}
