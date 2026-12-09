//! The operator's URL, read once for the pool and for the writers that respell it for another client.

use litellm_secret_value::SecretValue;
use percent_encoding::percent_decode_str;
use std::path::PathBuf;
use url::{Host, Url};

use crate::{
    Error,
    source::{Key, Query},
    tls::{Requested, Server},
};

pub(crate) const DEFAULT_PORT: u16 = 5432;
const DEFAULT_DATABASE: &str = "postgres";

/// The `sslmode` values only libpq reads.
#[derive(strum::EnumString)]
#[strum(serialize_all = "kebab-case")]
enum LibpqOnlyMode {
    Allow,
    VerifyCa,
    VerifyFull,
}

fn keys(query: &Query) -> impl Iterator<Item = (Key, &str)> {
    query
        .pairs()
        .filter_map(|(name, value)| Some((name.parse::<Key>().ok()?, value)))
}

/// Whether the query's TLS evidence is libpq's alone. Shared keys leave the dialect open.
fn libpq_dialect(query: &Query) -> bool {
    let libpq = keys(query).any(|(key, value)| match key {
        Key::Sslrootcert | Key::Sslkey => true,
        Key::Sslmode => value.parse::<LibpqOnlyMode>().is_ok(),
        key => key.libpq_only_tls(),
    });
    let quaint = keys(query).any(|(key, _)| matches!(key, Key::Sslaccept | Key::Sslidentity));
    libpq && !quaint
}

/// Verification modes and sslrootcert also occur in historical Prisma URLs with an explicit CA override.
fn libpq_identity(query: &Query) -> bool {
    query.get(Key::Sslkey).is_some()
        || (libpq_dialect(query)
            && query.get(Key::Sslcert).is_some()
            && keys(query).any(|(key, value)| !value.is_empty() && key.libpq_only_tls()))
}

/// Parsed fields required by a database pool.
pub(crate) struct Authority {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: Option<SecretValue>,
    pub database: String,
}

/// The TLS request and ordered settings, parsed once for every consumer.
pub struct DatabaseUrl {
    pub(crate) source: &'static str,
    pub(crate) query: Query,
    pub(crate) tls: Requested,
    authority: Result<Authority, Error>,
    /// The url a writer respells. `None` for a url assembled from fields, and for a url with credentials and
    /// no host, which the `url` crate, and so quaint, refuses.
    pub(crate) written: Option<Url>,
    /// Text with a scheme that the `url` crate, and so quaint, cannot read.
    pub(crate) unreadable: bool,
    /// The server a client connects to: the url's own host, or the one `?host=` names, on the url's port.
    pub(crate) server: Server,
    /// The host and port a CA is pinned against, the url's own host when `?host=` names a socket directory.
    pub(crate) pin_target: (String, u16),
    pub(crate) libpq_identity: bool,
}

impl DatabaseUrl {
    pub fn parse(source: &'static str, text: &str) -> Self {
        let parsed = Url::parse(text);
        let unreadable = parsed
            .as_ref()
            .is_err_and(|error| *error != url::ParseError::RelativeUrlWithoutBase);
        let parsed = parsed.map_err(|error| match error {
            url::ParseError::EmptyHost => Error::Incomplete { setting: source },
            _ => Error::Url { setting: source },
        });
        let query = parsed.as_ref().map(Query::from_url).unwrap_or_default();
        let written = parsed.as_ref().ok().cloned();
        let authority_host = parsed.as_ref().ok().map(host_name).unwrap_or_default();
        let port = parsed
            .as_ref()
            .ok()
            .and_then(Url::port)
            .unwrap_or(DEFAULT_PORT);
        let named = query.get(Key::Host).map(HostParameter::from);
        let server = match named {
            Some(HostParameter::Socket(path)) => Server::Socket(PathBuf::from(path)),
            Some(HostParameter::Tcp(host)) => Server::Tcp {
                host: host.to_owned(),
                port,
            },
            _ => Server::Tcp {
                host: authority_host.clone(),
                port,
            },
        };
        let pin_target = match &server {
            Server::Tcp { host, port } => (host.clone(), *port),
            Server::Socket(_) => (authority_host, port),
        };
        let authority = parsed
            .and_then(|url| Authority::read(source, &url, &query))
            .and_then(|authority| match named {
                Some(HostParameter::List) => Err(Error::Invalid {
                    setting: format!("{source} ?{}", Key::Host),
                    expected: crate::Expected::OneHost,
                }),
                _ => Ok(authority),
            });
        let libpq_identity = libpq_identity(&query);
        Self {
            source,
            libpq_identity,
            tls: Requested::read(&query, libpq_identity),
            query,
            authority,
            written,
            unreadable,
            server,
            pin_target,
        }
    }

    pub(crate) fn from_url(source: &'static str, text: &str) -> Result<Self, Error> {
        let parsed = Self::parse(source, text);
        match parsed.authority {
            Err(error) => Err(error),
            Ok(_) => Ok(parsed),
        }
    }

    pub(crate) fn from_fields(source: &'static str, authority: Authority, query: Query) -> Self {
        let libpq_identity = libpq_identity(&query);
        Self {
            source,
            pin_target: (authority.host.clone(), authority.port),
            server: Server::Tcp {
                host: authority.host.clone(),
                port: authority.port,
            },
            authority: Ok(authority),
            libpq_identity,
            tls: Requested::read(&query, libpq_identity),
            query,
            written: None,
            unreadable: false,
        }
    }

    pub(crate) fn check_identity(&self) -> Result<(), Error> {
        if self.libpq_identity {
            return Err(Error::LibpqIdentity {
                setting: self.source,
            });
        }
        Ok(())
    }

    pub(crate) fn authority(&self) -> Result<&Authority, Error> {
        self.authority.as_ref().map_err(Clone::clone)
    }
}

/// How libpq reads `?host=`: a list of hosts, a socket directory, or one TCP host.
enum HostParameter<'a> {
    Socket(&'a str),
    Tcp(&'a str),
    List,
}

impl<'a> From<&'a str> for HostParameter<'a> {
    fn from(value: &'a str) -> Self {
        if value.contains(',') {
            Self::List
        } else if value.starts_with('/') {
            Self::Socket(value)
        } else {
            Self::Tcp(value)
        }
    }
}

impl Authority {
    fn read(source: &'static str, url: &Url, query: &Query) -> Result<Self, Error> {
        if !is_postgres(url) {
            return Err(Error::Scheme {
                setting: source,
                scheme: url.scheme().to_owned(),
            });
        }
        let host = host_name(url);
        let username = percent_decode(url.username());
        if (host.is_empty() && query.get(Key::Host).is_none()) || username.is_empty() {
            return Err(Error::Incomplete { setting: source });
        }
        let database = percent_decode(url.path().trim_start_matches('/'));
        Ok(Self {
            host: if host.is_empty() {
                "localhost".to_owned()
            } else {
                host
            },
            port: url.port().unwrap_or(DEFAULT_PORT),
            username,
            password: url
                .password()
                .map(percent_decode)
                .filter(|password| !password.is_empty())
                .map(SecretValue::new),
            database: if database.is_empty() {
                DEFAULT_DATABASE.to_owned()
            } else {
                database
            },
        })
    }
}

#[derive(strum::EnumString)]
#[strum(serialize_all = "lowercase")]
enum Scheme {
    Postgresql,
    Postgres,
}

/// Whether the url names Postgres. The `url` crate lowercases the scheme.
pub(crate) fn is_postgres(url: &Url) -> bool {
    url.scheme().parse::<Scheme>().is_ok()
}

/// The url's host in lower case, an IPv6 address without its brackets, and empty when it names none.
fn host_name(url: &Url) -> String {
    match url.host() {
        Some(Host::Domain(name)) => name.to_lowercase(),
        Some(Host::Ipv4(address)) => address.to_string(),
        Some(Host::Ipv6(address)) => address.to_string(),
        None => String::new(),
    }
}

fn percent_decode(text: &str) -> String {
    percent_decode_str(text).decode_utf8_lossy().into_owned()
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::{DatabaseUrl, libpq_dialect};

    const CLEAN: &str = "postgresql://u@db/x?sslmode=require&schema=s";

    #[rstest]
    #[case::leading_and_trailing_space(" postgresql://u@db/x?sslmode=require&schema=s \n")]
    #[case::tabs_and_line_breaks("postgresql://u@d\tb/x?ssl\nmode=require&schema=s\r")]
    #[case::scheme_in_upper_case("POSTGRESQL://u@db/x?sslmode=require&schema=s")]
    fn a_url_spelled_loosely_reads_as_its_clean_spelling(#[case] text: &str) {
        let loose = DatabaseUrl::from_url(crate::WRITER_URL, text).unwrap();
        let clean = DatabaseUrl::from_url(crate::WRITER_URL, CLEAN).unwrap();

        assert_eq!(loose.query, clean.query);
        assert_eq!(
            loose.authority().unwrap().host,
            clean.authority().unwrap().host
        );
    }

    #[rstest]
    #[case::shared("sslmode=require&sslcert=client.pem", false)]
    #[case::shared_channel_binding("channel_binding=prefer&sslcert=ca.pem", false)]
    #[case::libpq("sslmode=verify-ca", true)]
    #[case::libpq_allow("sslmode=allow", true)]
    #[case::libpq_only_key("sslcrl=crl.pem", true)]
    #[case::quaint("sslaccept=strict", false)]
    #[case::mixed("sslidentity=c.p12&sslrootcert=ca.pem", false)]
    fn only_libpq_tls_evidence_marks_the_libpq_dialect(
        #[case] query: &str,
        #[case] expected: bool,
    ) {
        let url = DatabaseUrl::parse("DATABASE_URL", &format!("postgres://app@db/name?{query}"));
        assert_eq!(libpq_dialect(&url.query), expected);
    }
}
