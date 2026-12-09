//! The url quaint connects with, for a url that spells TLS in libpq's format. quaint is the connector inside
//! Prisma's Rust engines, so its format is what the Prisma client and CLI read. It reads only
//! `sslmode=disable|prefer|require`, takes its CA from `sslcert` and verifies only under `sslaccept=strict`,
//! so it drops libpq's `sslrootcert` and reads `verify-ca` and `verify-full` as `prefer`.

use std::fmt;

use url::{Url, form_urlencoded};

use crate::{
    source::{DEFAULT_PORT, DatabaseUrl, Key, SslModeText, host_name},
    tls::{Requested, SslAccept, Tls},
};

/// Quaint verifies either always or only if the server offers TLS. Chain-only verification
/// narrows to a hostname check because quaint cannot check only the chain.
struct QuaintTls {
    mode: SslModeText,
    accept: Option<SslAccept>,
}

impl From<&Requested> for QuaintTls {
    fn from(requested: &Requested) -> Self {
        let (mode, accept) = match requested {
            Requested::Tls(Tls::Off) => (SslModeText::Disable, None),
            Requested::Tls(Tls::IfOffered) => {
                (SslModeText::Prefer, Some(SslAccept::AcceptInvalidCerts))
            }
            Requested::Tls(Tls::Required(None)) => {
                (SslModeText::Require, Some(SslAccept::AcceptInvalidCerts))
            }
            Requested::Tls(Tls::Required(Some(_))) => {
                (SslModeText::Require, Some(SslAccept::Strict))
            }
            Requested::QuaintVerifyIfOffered(_) => (SslModeText::Prefer, Some(SslAccept::Strict)),
        };
        Self { mode, accept }
    }
}

/// A CA file the url names, and the server a host narrows it down against.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RootCert {
    pub path: String,
    pub host: String,
    pub port: u16,
}

/// A url rewritten into the TLS keys quaint reads, before the host pins its CAs. `root_certs` are the CAs a
/// host may narrow down before handing them to quaint, which loads one certificate from `sslcert`.
pub struct Unpinned {
    url: Url,
    kept: Vec<(String, String)>,
    added: Vec<(Key, String)>,
    pub root_certs: Vec<RootCert>,
}

impl Unpinned {
    /// One `sslcert` per entry of `root_certs`, as the host resolved it.
    pub fn pin(self, sslcerts: Vec<String>) -> ConnectOptions {
        let set = sslcerts
            .into_iter()
            .map(|path| (Key::Sslcert, path))
            .chain(self.added)
            .map(|(key, value)| (<&'static str>::from(key), value));
        let query = form_urlencoded::Serializer::new(String::new())
            .extend_pairs(&self.kept)
            .extend_pairs(set)
            .finish();
        let mut url = self.url;
        url.set_query(Some(&query));
        ConnectOptions(url)
    }
}

/// What quaint connects with, rendered as its url by `Display`.
pub struct ConnectOptions(Url);

impl fmt::Display for ConnectOptions {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.0.as_str())
    }
}

/// `None` when the url asks for no libpq verification. Otherwise every `verify-*` mode becomes `require`,
/// every `sslrootcert` becomes an `sslcert` unless the url pins one, `sslaccept=strict` is added unless the
/// url pins an `sslaccept`, and each `sslmode=verify-ca` is kept as `libpq_sslmode=verify-ca`, which quaint
/// discards and the Rust pool reads. Every other key is kept as it is.
pub fn connect_options(url: &DatabaseUrl) -> Option<Unpinned> {
    let written = url.written.as_ref()?;
    let query = &url.query;
    let names = |key: Key| query.pairs().any(|(name, _)| name.parse() == Ok(key));
    if !query.pairs().any(|pair| libpq_check(pair).is_some()) && !names(Key::Sslrootcert) {
        return None;
    }
    // The old writer rewrites every verifying pair, even an earlier duplicate overridden by disable.
    let tls = match query.ssl_mode() {
        SslModeText::VerifyCa | SslModeText::VerifyFull => QuaintTls::from(&url.tls),
        _ => QuaintTls {
            mode: SslModeText::Require,
            accept: Some(SslAccept::Strict),
        },
    };
    let host = host_name(written);
    let port = written
        .port()
        .filter(|port| *port != 0)
        .unwrap_or(DEFAULT_PORT);
    let root_certs = query
        .pairs()
        .filter(|(name, _)| name.parse() == Ok(Key::Sslrootcert) && !names(Key::Sslcert))
        .map(|(_, path)| RootCert {
            path: path.to_owned(),
            host: host.clone(),
            port,
        })
        .collect();
    let strict = tls
        .accept
        .filter(|_| !names(Key::Sslaccept))
        .map(|accept| (Key::Sslaccept, <&str>::from(accept).to_owned()));
    let chain_only = query
        .pairs()
        .filter(|pair| libpq_check(*pair) == Some(SslModeText::VerifyCa))
        .map(|(_, value)| (Key::LibpqSslmode, value.to_owned()));
    let kept = query
        .pairs()
        .filter(|(name, _)| name.parse() != Ok(Key::Sslrootcert))
        .map(|(name, value)| match libpq_check((name, value)) {
            Some(_) => (name.to_owned(), <&str>::from(tls.mode).to_owned()),
            None => (name.to_owned(), value.to_owned()),
        })
        .collect();
    Some(Unpinned {
        url: written.clone(),
        kept,
        added: strict.into_iter().chain(chain_only).collect(),
        root_certs,
    })
}

/// The verifying mode an `sslmode` pair spells, which only libpq reads as one.
fn libpq_check((name, value): (&str, &str)) -> Option<SslModeText> {
    let mode = (name.parse() == Ok(Key::Sslmode))
        .then(|| value.parse().ok())
        .flatten()?;
    matches!(mode, SslModeText::VerifyCa | SslModeText::VerifyFull).then_some(mode)
}

#[cfg(test)]
mod tests {
    use rstest::rstest;
    use url::{Position, Url, form_urlencoded};

    use super::{RootCert, Unpinned};
    use crate::{DatabaseUrl, source::Query, tls::Requested};

    fn connect_options(url: &str) -> Option<Unpinned> {
        super::connect_options(&DatabaseUrl::parse(crate::WRITER_URL, url))
    }

    const BASE: &str = "postgresql://u@db.example.com:6543/litellm";

    fn tls(url: &str) -> Requested {
        Requested::read(&Query::from_url(&Url::parse(url).unwrap()))
    }

    /// A url as quaint reads it: everything before the query, the decoded pairs in order, and the fragment.
    fn read(url: &str) -> (String, Vec<(String, String)>, Option<String>) {
        let url = Url::parse(url).unwrap();
        (
            url[..Position::AfterPath].to_owned(),
            url.query_pairs().into_owned().collect(),
            url.fragment().map(str::to_owned),
        )
    }

    #[rstest]
    #[case::no_query("")]
    #[case::no_tls("?connection_limit=5")]
    #[case::quaint_strict("?sslmode=require&sslcert=/ca.pem&sslaccept=strict")]
    #[case::already_rewritten_verify_ca(
        "?sslmode=require&sslaccept=strict&sslcert=/ca.pem&libpq_sslmode=verify-ca"
    )]
    #[case::a_mode_spelled_in_another_case("?sslmode=VERIFY-FULL")]
    fn a_url_quaint_already_reads_is_left_alone(#[case] query: &str) {
        assert!(connect_options(&format!("{BASE}{query}")).is_none());
    }

    #[test]
    fn a_url_with_credentials_and_no_host_is_left_alone_since_quaint_refuses_it() {
        assert!(
            connect_options("postgresql://u@/litellm?host=/run/pg&sslmode=verify-full").is_none()
        );
    }

    #[rstest]
    #[case::verify_full_with_root_cert(
        "?schema=tenant&sslmode=verify-full&sslrootcert=/bundle.pem&connection_limit=5",
        "?schema=tenant&sslmode=require&connection_limit=5&sslcert=%2Fpinned.pem&sslaccept=strict"
    )]
    #[case::verify_ca_keeps_chain_only_for_the_native_pool(
        "?sslmode=verify-ca",
        "?sslmode=require&sslaccept=strict&libpq_sslmode=verify-ca"
    )]
    #[case::root_cert_alone_verifies(
        "?sslrootcert=/bundle.pem",
        "?sslcert=%2Fpinned.pem&sslaccept=strict"
    )]
    #[case::pinned_quaint_keys_win(
        "?sslmode=verify-full&sslrootcert=/ignored.pem&sslcert=/operator.pem&sslaccept=accept_invalid_certs",
        "?sslmode=require&sslcert=%2Foperator.pem&sslaccept=accept_invalid_certs"
    )]
    #[case::an_operator_marker_is_kept(
        "?sslrootcert=/bundle.pem&libpq_sslmode=verify-full",
        "?libpq_sslmode=verify-full&sslcert=%2Fpinned.pem&sslaccept=strict"
    )]
    #[case::the_fragment_follows_the_query(
        "?sslmode=verify-full#writer",
        "?sslmode=require&sslaccept=strict#writer"
    )]
    #[case::a_trailing_newline_is_not_part_of_the_mode(
        "?sslmode=verify-full\n",
        "?sslmode=require&sslaccept=strict"
    )]
    #[case::a_trailing_space_is_not_part_of_the_mode(
        "?sslmode=verify-full ",
        "?sslmode=require&sslaccept=strict"
    )]
    #[case::every_repeated_mode_is_rewritten(
        "?sslmode=verify-full&sslmode=allow",
        "?sslmode=require&sslmode=allow&sslaccept=strict"
    )]
    #[case::every_verify_ca_gets_a_marker(
        "?sslmode=verify-ca&sslmode=verify-ca",
        "?sslmode=require&sslmode=require&sslaccept=strict&libpq_sslmode=verify-ca&libpq_sslmode=verify-ca"
    )]
    #[case::every_root_cert_becomes_a_cert(
        "?sslrootcert=/a.pem&sslrootcert=/b.pem",
        "?sslcert=%2Fpinned.pem&sslcert=%2Fpinned.pem&sslaccept=strict"
    )]
    #[case::an_empty_root_cert_still_verifies(
        "?sslmode=require&sslrootcert=",
        "?sslmode=require&sslcert=%2Fpinned.pem&sslaccept=strict"
    )]
    #[case::other_keys_keep_their_values(
        "?sslmode=verify-full&options=-c%20search_path%3Dx~y*z&application_name=a+b",
        "?sslmode=require&options=-c%20search_path%3Dx~y*z&application_name=a%20b&sslaccept=strict"
    )]
    fn libpq_tls_is_rewritten_into_quaint_keys(#[case] query: &str, #[case] expected: &str) {
        let rewrite = connect_options(&format!("{BASE}{query}")).unwrap();
        let sslcerts = vec!["/pinned.pem".to_owned(); rewrite.root_certs.len()];

        assert_eq!(
            read(&rewrite.pin(sslcerts).to_string()),
            read(&format!("{BASE}{expected}"))
        );
    }

    #[rstest]
    #[case::a_named_port("postgresql://u@DB.Example.com:6543/x", "db.example.com", 6543)]
    #[case::no_port("postgresql://u@db/x", "db", 5432)]
    #[case::port_zero("postgresql://u@db:0/x", "db", 5432)]
    #[case::an_ipv6_address("postgresql://u@[0:0:0:0:0:0:0:1]:5433/x", "::1", 5433)]
    fn a_root_cert_is_pinned_against_the_urls_server(
        #[case] url: &str,
        #[case] host: &str,
        #[case] port: u16,
    ) {
        let rewrite = connect_options(&format!("{url}?sslrootcert=/bundle.pem")).unwrap();

        assert_eq!(
            rewrite.root_certs,
            vec![RootCert {
                path: "/bundle.pem".to_owned(),
                host: host.to_owned(),
                port,
            }]
        );
    }

    #[rstest]
    fn the_rewrite_reads_the_same_and_carries_only_keys_quaint_reads(
        #[values(
            None,
            Some("disable"),
            Some("allow"),
            Some("prefer"),
            Some("require"),
            Some("verify-ca"),
            Some("verify-full")
        )]
        sslmode: Option<&str>,
        #[values(None, Some("/root.pem"))] sslrootcert: Option<&str>,
        #[values(None, Some("strict"), Some("accept_invalid_certs"))] sslaccept: Option<&str>,
        #[values(None, Some("/operator.pem"))] sslcert: Option<&str>,
    ) {
        let original = format!(
            "{BASE}?{}",
            form_urlencoded::Serializer::new(String::new())
                .extend_pairs(
                    [
                        ("sslmode", sslmode),
                        ("sslrootcert", sslrootcert),
                        ("sslaccept", sslaccept),
                        ("sslcert", sslcert),
                    ]
                    .into_iter()
                    .filter_map(|(key, value)| value.map(|value| (key, value)))
                )
                .finish()
        );

        let rendered = connect_options(&original).map_or_else(
            || original.clone(),
            |rewrite| {
                let sslcerts = rewrite
                    .root_certs
                    .iter()
                    .map(|root| root.path.clone())
                    .collect();
                rewrite.pin(sslcerts).to_string()
            },
        );

        assert_eq!(tls(&rendered), tls(&original));
        assert!(
            Url::parse(&rendered)
                .unwrap()
                .query_pairs()
                .all(|(key, value)| key != "sslrootcert"
                    && !(key == "sslmode" && value.starts_with("verify-"))),
            "{rendered}"
        );
    }
}
