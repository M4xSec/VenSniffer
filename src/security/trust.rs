//! Who vouches for a program. Known on Windows, where programs carry signatures

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Trust {
    /// Not checked on this system, or not yet
    #[default]
    Unknown,
    /// Valid signature, with the name of the signer
    Signed(String),
    Unsigned,
    /// A signature is there but does not hold, with the reason
    Invalid(String),
}

impl Trust {
    pub fn is_signed(&self) -> bool {
        matches!(self, Trust::Signed(_))
    }

    /// Known not to be vouched for by anybody
    pub fn is_bad(&self) -> bool {
        matches!(self, Trust::Unsigned | Trust::Invalid(_))
    }

    pub fn label(&self) -> String {
        match self {
            Trust::Unknown => "not checked yet".to_string(),
            Trust::Signed(by) if by.is_empty() => "valid".to_string(),
            Trust::Signed(by) => format!("valid, by {by}"),
            Trust::Unsigned => "none, nobody vouches for this file".to_string(),
            Trust::Invalid(why) => format!("not valid: {why}"),
        }
    }
}
