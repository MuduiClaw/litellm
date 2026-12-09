//! The upstream TLS settings written to PgBouncer's ini file.

use std::{fmt, path::Path};

use litellm_python_compat::repr::str_repr;

use crate::{
    Error,
    tls::{CaFile, SslAccept},
};

#[derive(Clone, Copy, PartialEq, Eq, strum::EnumString, strum::Display)]
#[strum(serialize_all = "kebab-case")]
enum Mode {
    Disable,
    Allow,
    Prefer,
    Require,
    VerifyCa,
    VerifyFull,
}

/// PgBouncer can only verify a server against a CA file.
pub struct ConnectOptions {
    mode: Mode,
    ca_file: Option<CaFile>,
}

impl ConnectOptions {
    fn new(mode: Mode, ca_file: Option<CaFile>) -> Result<Self, Error> {
        if matches!(mode, Mode::VerifyCa | Mode::VerifyFull) && ca_file.is_none() {
            return Err(Error::PgBouncerCaFile);
        }
        Ok(Self { mode, ca_file })
    }

    /// Preserve the ini that the Python planner writes for an operator URL.
    pub fn from_url_settings(mode: &str, cert: &str, accept: &str) -> Result<Self, Error> {
        let mode = mode
            .parse()
            .map_err(|_| Error::PgBouncerMode(str_repr(mode)))?;
        let mode = match mode {
            Mode::VerifyCa | Mode::VerifyFull => Mode::VerifyFull,
            Mode::Require if accept.parse() == Ok(SslAccept::Strict) => Mode::VerifyFull,
            other => other,
        };
        Self::new(mode, (!cert.is_empty()).then(|| CaFile(cert.into())))
    }

    pub fn ca_source(&self) -> Option<&Path> {
        self.ca_file.as_ref().map(|file| file.0.as_path())
    }

    /// PgBouncer reads the runtime copy after dropping privileges.
    pub fn with_runtime_ca(mut self, copy: &Path) -> Self {
        self.ca_file = self.ca_file.map(|_| CaFile(copy.into()));
        self
    }
}

impl fmt::Display for ConnectOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "server_tls_sslmode = {}", self.mode)?;
        if let Some(ca) = self.ca_source() {
            write!(f, "\nserver_tls_ca_file = {}", ca.display())?;
        }
        Ok(())
    }
}
