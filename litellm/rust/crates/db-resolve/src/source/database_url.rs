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
    /// The server the url's host and port name, which a probe asks whether it offers TLS.
    pub(crate) tcp: Server,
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
        let tcp = Server::Tcp {
            host: parsed.as_ref().ok().map(host_name).unwrap_or_default(),
            port: parsed
                .as_ref()
                .ok()
                .and_then(Url::port)
                .unwrap_or(DEFAULT_PORT),
        };
        let authority = parsed.and_then(|url| Authority::read(source, &url, &query));
        Self {
            source,
            tls: Requested::read(&query),
            query,
            authority,
            written,
            unreadable,
            tcp,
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
        Self {
            source,
            tcp: Server::Tcp {
                host: authority.host.clone(),
                port: authority.port,
            },
            authority: Ok(authority),
            tls: Requested::read(&query),
            query,
            written: None,
            unreadable: false,
        }
    }

    pub(crate) fn authority(&self) -> Result<&Authority, Error> {
        self.authority.as_ref().map_err(Clone::clone)
    }

    pub(crate) fn server(&self, authority: &Authority) -> Server {
        match self.query.get(Key::Host) {
            Some(path) => Server::Socket(PathBuf::from(path)),
            None => Server::Tcp {
                host: authority.host.clone(),
                port: authority.port,
            },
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
pub(crate) fn host_name(url: &Url) -> String {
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

    use super::DatabaseUrl;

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
}
