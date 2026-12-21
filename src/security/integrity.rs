//! Package integrity of running programs: every running executable that belongs to a Debian /
//! Ubuntu package is hashed and compared with the checksum dpkg recorded at installation
//! (`/var/lib/dpkg/info/*.md5sums`, the same data `debsums` uses). Rootkits replace `sshd`,
//! `ps`, `ls`, `netstat`... with trojaned builds; a mismatch on a running binary is one of the
//! strongest compromise indicators available without a kernel agent (MITRE ATT&CK T1554).

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use md5::{Digest, Md5};

/// Result of verifying the running programs against the package database
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IntegrityReport {
    /// The dpkg database was found (otherwise nothing could be verified)
    pub package_db: bool,
    /// Executables whose checksum matched their package
    pub verified: usize,
    /// `(path, package)` of executables whose content differs from the package
    pub modified: Vec<(String, String)>,
    /// Executables in system directories that no package installed
    pub unowned: Vec<String>,
}

/// Directories whose programs are expected to come from a package
const PACKAGED_DIRS: &[&str] = &[
    "/usr/bin/",
    "/usr/sbin/",
    "/bin/",
    "/sbin/",
    "/usr/lib/",
    "/lib/",
];

/// Path as written in `md5sums` files: relative, and under `usr/` on merged-`/usr` systems
fn db_keys(path: &str) -> Vec<String> {
    let rel = path.trim_start_matches('/').to_string();
    let mut keys = vec![rel.clone()];
    if let Some(rest) = rel.strip_prefix("usr/") {
        keys.push(rest.to_string()); // listed as bin/x, running as /usr/bin/x
    } else {
        keys.push(format!("usr/{rel}"));
    }
    keys
}

/// MD5 of a file, hex encoded
pub fn md5_file(path: &Path) -> Option<String> {
    let mut file = fs::File::open(path).ok()?;
    let mut hasher = Md5::new();
    let mut buf = vec![0_u8; 1 << 16];
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(hex(&hasher.finalize()))
}

/// SHA-256 of a file, hex encoded (the identifier malware databases such as `VirusTotal` use)
pub fn sha256_file(path: &Path) -> Option<String> {
    use sha2::Sha256;
    let mut file = fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0_u8; 1 << 16];
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(hex(&hasher.finalize()))
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// Checksums recorded by dpkg for the given paths: key -> (md5, package)
fn package_checksums(
    info_dir: &Path,
    wanted: &HashSet<String>,
) -> Option<HashMap<String, (String, String)>> {
    let entries = fs::read_dir(info_dir).ok()?;
    let mut out = HashMap::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().is_none_or(|e| e != "md5sums") {
            continue;
        }
        let package = path.file_stem().map_or_default(|s| {
            s.to_string_lossy()
                .split(':')
                .next()
                .unwrap_or("")
                .to_string()
        });
        let Ok(content) = fs::read(&path) else {
            continue;
        };
        for line in String::from_utf8_lossy(&content).lines() {
            if let Some((sum, file)) = line.split_once("  ")
                && wanted.contains(file)
            {
                out.insert(file.to_string(), (sum.to_string(), package.clone()));
            }
        }
    }
    Some(out)
}

/// Verifies running executables, given as `(path, file to hash)`: the file to hash is normally
/// `/proc/<pid>/exe`, which opens the program the process is really running even if the path
/// on disk has been replaced since
pub fn verify_executables(
    info_dir: &Path,
    executables: impl IntoIterator<Item = (String, PathBuf)>,
) -> IntegrityReport {
    let candidates: Vec<(String, PathBuf)> = {
        let mut v: Vec<(String, PathBuf)> = executables
            .into_iter()
            .filter(|(e, _)| PACKAGED_DIRS.iter().any(|d| e.starts_with(d)))
            .collect();
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v.dedup_by(|a, b| a.0 == b.0);
        v
    };
    let wanted: HashSet<String> = candidates.iter().flat_map(|(e, _)| db_keys(e)).collect();
    let Some(db) = package_checksums(info_dir, &wanted) else {
        return IntegrityReport::default();
    };
    let mut report = IntegrityReport {
        package_db: true,
        ..IntegrityReport::default()
    };
    for (exe, source) in candidates {
        let Some((sum, package)) = db_keys(&exe).iter().find_map(|k| db.get(k)) else {
            report.unowned.push(exe);
            continue;
        };
        match md5_file(&source) {
            Some(actual) if actual == *sum => report.verified += 1,
            Some(_) => report.modified.push((exe, package.clone())),
            None => {} // the process exited or is unreadable: nothing to compare
        }
    }
    report
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::assert_is_empty)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "vensniffer-integrity-{name}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_hashes_match_known_vectors() {
        let dir = temp_dir("hash");
        let f = dir.join("abc");
        fs::write(&f, b"abc").unwrap();
        assert_eq!(md5_file(&f).unwrap(), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            sha256_file(&f).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_detects_modified_and_unowned_programs() {
        let dir = temp_dir("db");
        // fake executables under a fake root, referenced by absolute path
        let bin = dir.join("usr/bin");
        fs::create_dir_all(&bin).unwrap();
        fs::write(bin.join("good"), b"abc").unwrap();
        fs::write(bin.join("evil"), b"trojaned").unwrap();
        let info = dir.join("info");
        fs::create_dir_all(&info).unwrap();
        let rel = |n: &str| {
            bin.join(n)
                .to_string_lossy()
                .trim_start_matches('/')
                .to_string()
        };
        fs::write(
            info.join("coreutils.md5sums"),
            format!(
                "900150983cd24fb0d6963f7d28e17f72  {}\n900150983cd24fb0d6963f7d28e17f72  {}\n",
                rel("good"),
                rel("evil")
            ),
        )
        .unwrap();
        let good = bin.join("good").to_string_lossy().into_owned();
        let evil = bin.join("evil").to_string_lossy().into_owned();
        // the temp dir is not a packaged directory: verify through the db directly
        let wanted: HashSet<String> = [good.as_str(), evil.as_str()]
            .iter()
            .flat_map(|e| db_keys(e))
            .collect();
        let db = package_checksums(&info, &wanted).unwrap();
        assert_eq!(db.len(), 2);
        assert_eq!(db[&rel("good")].1, "coreutils");
        assert_eq!(md5_file(Path::new(&good)).unwrap(), db[&rel("good")].0);
        assert_ne!(md5_file(Path::new(&evil)).unwrap(), db[&rel("evil")].0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_merged_usr_keys() {
        assert_eq!(db_keys("/usr/bin/ls"), vec!["usr/bin/ls", "bin/ls"]);
        assert_eq!(db_keys("/bin/ls"), vec!["bin/ls", "usr/bin/ls"]);
    }

    #[test]
    fn test_running_system_programs_verify_on_this_machine() {
        if !Path::new("/var/lib/dpkg/info").is_dir() {
            return;
        }
        let r = verify_executables(
            Path::new("/var/lib/dpkg/info"),
            ["/usr/bin/ls", "/usr/bin/cat"].map(|p| (p.to_string(), PathBuf::from(p))),
        );
        assert!(r.package_db);
        assert_eq!(r.verified, 2, "{r:?}");
        assert!(r.modified.is_empty());
    }
}
