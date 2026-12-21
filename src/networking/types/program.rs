use listeners::Process;
use serde::{Deserialize, Serialize};

/// Program / App.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum Program {
    /// A known program.
    NamePath((String, String)),
    /// Not identified
    Unknown,
    /// Not applicable (ARP, ICMP, and IGMP)
    #[default]
    NotApplicable,
}

impl Program {
    pub fn to_string_with_equal_prefix(&self) -> String {
        format!("={self}")
    }

    pub fn is_unknown(&self) -> bool {
        matches!(self, Program::Unknown)
    }

    pub fn path(&self) -> String {
        match self {
            Program::NamePath((_, path)) => path.clone(),
            _ => String::new(),
        }
    }

    /// Name plus the part of the path that tells it apart from another program with the same
    /// name: the executable's file name when it differs from the name (`claude · 2.1.340`),
    /// otherwise its directory (`firefox-bin · /snap/firefox/7084/usr/lib/firefox`)
    pub fn disambiguated(&self) -> String {
        match self {
            Program::NamePath((name, path)) => {
                let p = std::path::Path::new(path);
                let file = p.file_name().map_or_default(|f| f.to_string_lossy());
                if !file.is_empty() && file != name.as_str() {
                    format!("{name} · {file}")
                } else if let Some(dir) = p.parent().filter(|d| !d.as_os_str().is_empty()) {
                    format!("{name} · {}", dir.display())
                } else {
                    name.clone()
                }
            }
            other => other.to_string(),
        }
    }

    pub fn icon_key(&self) -> &str {
        match self {
            #[allow(unused_variables)]
            Program::NamePath((name, path)) => {
                #[cfg(not(any(target_os = "windows", target_os = "macos")))]
                return name.trim();
                #[cfg(any(target_os = "windows", target_os = "macos"))]
                return path.trim();
            }
            _ => "",
        }
    }

    pub fn from_proc(proc: Option<&Process>) -> Self {
        proc.map_or(Program::Unknown, |proc| {
            Program::NamePath((proc.name.clone(), proc.path.clone()))
        })
    }
}

impl std::fmt::Display for Program {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Program::NamePath((name, _)) => write!(f, "{name}"),
            Program::Unknown => write!(f, "?"),
            Program::NotApplicable => write!(f, "-"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_disambiguated_names() {
        let p = |n: &str, path: &str| Program::NamePath((n.to_string(), path.to_string()));
        assert_eq!(
            p("tool", "/home/u/.local/share/tool/versions/2.1.340").disambiguated(),
            "tool · 2.1.340"
        );
        assert_eq!(
            p(
                "firefox-bin",
                "/snap/firefox/7084/usr/lib/firefox/firefox-bin"
            )
            .disambiguated(),
            "firefox-bin · /snap/firefox/7084/usr/lib/firefox"
        );
        assert_eq!(p("x", "").disambiguated(), "x");
        assert_eq!(Program::Unknown.disambiguated(), "?");
    }

    #[test]
    fn test_program_display_unknown() {
        assert_eq!(Program::Unknown.to_string(), "?");
    }

    #[test]
    fn test_program_display_not_applicable() {
        assert_eq!(Program::NotApplicable.to_string(), "-");
    }

    #[test]
    fn test_program_display_known() {
        assert_eq!(
            Program::NamePath(("Telegram".to_string(), String::new())).to_string(),
            "Telegram"
        );
        assert_eq!(
            Program::NamePath(("Google Chrome Helper".to_string(), "/Gg.exe".to_string()))
                .to_string(),
            "Google Chrome Helper"
        );
    }

    #[test]
    fn test_program_to_string_with_equal_prefix() {
        assert_eq!(
            Program::NamePath(("Telegram".to_string(), String::new()))
                .to_string_with_equal_prefix(),
            "=Telegram"
        );
        assert_eq!(
            Program::NamePath(("Google Chrome Helper".to_string(), "/Gg.exe".to_string()))
                .to_string_with_equal_prefix(),
            "=Google Chrome Helper"
        );
        assert_eq!(Program::NotApplicable.to_string_with_equal_prefix(), "=-");
        assert_eq!(Program::Unknown.to_string_with_equal_prefix(), "=?");
    }
}
