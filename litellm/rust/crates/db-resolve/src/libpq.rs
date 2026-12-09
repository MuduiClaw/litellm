//! The url a libpq client such as psycopg connects with, for the url quaint connects with. libpq reads
//! `sslcert` as a client certificate where quaint reads it as the CA, and refuses quaint's own keys.

use std::fmt;

use litellm_db::SslMode;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use url::Url;

use crate::{
    source::{DatabaseUrl, Key, SslModeText},
    tls::{Requested, SslAccept, Tls},
};

/// Every byte RFC 3986 does not call unreserved. libpq percent-decodes a url's credentials and query values
/// and reads `+` as itself, so they are encoded with this set.
pub(crate) const NOT_UNRESERVED: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// `url` with its credentials encoded for libpq, its query cut down to the keys libpq reads, and quaint's
/// CA moved back to `sslrootcert`. quaint verifies chain and hostname under any `sslaccept` but
/// `accept_invalid_certs`, which libpq does only in `verify-full`, so that is the mode a verifying url
/// gets unless it disables TLS. Without verification the CA is dropped and `sslmode` is kept as written.
/// A url that carries `sslkey` already speaks libpq's client certificate dialect and keeps its TLS keys.
/// `None` for a url quaint cannot read, which the caller passes on as written.
pub fn connect_options(parts: &DatabaseUrl) -> Option<ConnectOptions> {
    let written = parts.written.as_ref()?;
    let query = match written.query() {
        None | Some("") => Vec::new(),
        Some(_) => libpq_query(parts),
    };
    Some(ConnectOptions(with_query(
        with_libpq_credentials(written),
        &query,
    )))
}

fn libpq_query(parts: &DatabaseUrl) -> Vec<(Key, String)> {
    let pairs: Vec<(Option<Key>, &str)> = parts
        .query
        .pairs()
        .filter(|(_, value)| !value.is_empty())
        .map(|(name, value)| (name.parse().ok(), value))
        .collect();
    let sslaccept = pairs
        .iter()
        .find(|(key, _)| *key == Some(Key::Sslaccept))
        .map(|(_, value)| *value);
    let kept = pairs
        .iter()
        .filter_map(|(key, value)| Some(((*key)?, (*value).to_owned())))
        .filter(|(key, _)| key.read_by_libpq())
        .collect();
    libpq_tls(kept, sslaccept, &parts.tls)
}

/// What libpq connects with, rendered as its url by `Display`.
pub struct ConnectOptions(Url);

impl fmt::Display for ConnectOptions {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.0.as_str())
    }
}

/// libpq's url has no fragment, and reads a `#` as part of the database name or the last value.
fn with_query(url: Url, query: &[(Key, String)]) -> Url {
    let encoded: Vec<String> = query
        .iter()
        .map(|(key, value)| format!("{key}={}", utf8_percent_encode(value, NOT_UNRESERVED)))
        .collect();
    let mut url = url;
    url.set_query((!encoded.is_empty()).then(|| encoded.join("&")).as_deref());
    url.set_fragment(None);
    url
}

/// A url without a host carries no credentials, which is the only case the `url` crate refuses to set them.
fn with_libpq_credentials(written: &Url) -> Url {
    let mut url = written.clone();
    if url.set_username(&reencode(written.username())).is_ok() {
        let _ = url.set_password(written.password().map(reencode).as_deref());
    }
    url
}

fn reencode(text: &str) -> String {
    utf8_percent_encode(
        &percent_decode_str(text).decode_utf8_lossy(),
        NOT_UNRESERVED,
    )
    .to_string()
}

/// libpq's TLS mode and optional CA file after the server policy is settled.
struct LibpqTls {
    mode: SslModeText,
    root: Option<String>,
}

impl From<Tls> for LibpqTls {
    fn from(tls: Tls) -> Self {
        let (mode, root) = tls.ssl();
        let mode = match mode {
            SslMode::Disable => SslModeText::Disable,
            SslMode::Prefer => SslModeText::Prefer,
            SslMode::Require => SslModeText::Require,
            SslMode::VerifyCa => SslModeText::VerifyCa,
            SslMode::VerifyFull => SslModeText::VerifyFull,
        };
        Self {
            mode,
            root: root.map(|path| path.to_string_lossy().into_owned()),
        }
    }
}

impl LibpqTls {
    fn pairs(self) -> impl Iterator<Item = (Key, String)> {
        self.root
            .into_iter()
            .map(|file| (Key::Sslrootcert, file))
            .chain([(Key::Sslmode, <&str>::from(self.mode).to_owned())])
    }
}

fn libpq_tls(
    pairs: Vec<(Key, String)>,
    sslaccept: Option<&str>,
    request: &Requested,
) -> Vec<(Key, String)> {
    let has = |wanted: Key| pairs.iter().any(|(key, _)| *key == wanted);
    if !has(Key::Sslcert) || has(Key::Sslkey) {
        return pairs;
    }
    let sslmode = pairs
        .iter()
        .find(|(key, _)| *key == Key::Sslmode)
        .map(|(_, value)| value.clone());
    let rest = pairs
        .iter()
        .filter(|(key, _)| !matches!(key, Key::Sslcert | Key::Sslmode))
        .cloned();
    let accepts_any =
        sslaccept.is_none_or(|accept| accept.parse() == Ok(SslAccept::AcceptInvalidCerts));
    let disabled = sslmode
        .as_deref()
        .is_some_and(|mode| mode.parse() == Ok(SslModeText::Disable));
    if accepts_any || disabled {
        return rest
            .chain(sslmode.map(|mode| (Key::Sslmode, mode)))
            .collect();
    }
    // With a single quaint CA and strict required TLS, the settled policy already writes the old bytes.
    if let Requested::Tls(Tls::Required(Some(verify))) = request
        && !has(Key::Sslrootcert)
        && pairs.iter().filter(|(key, _)| *key == Key::Sslcert).count() == 1
        && matches!(verify, crate::tls::Verify::ChainAndHost(_))
    {
        let projected = LibpqTls::from(Tls::Required(Some(verify.clone())));
        return rest.chain(projected.pairs()).collect();
    }
    let root_certs = pairs
        .iter()
        .filter(|(key, _)| *key == Key::Sslcert && !has(Key::Sslrootcert))
        .map(|(_, path)| (Key::Sslrootcert, path.clone()));
    rest.chain(root_certs)
        .chain([(
            Key::Sslmode,
            <&str>::from(SslModeText::VerifyFull).to_owned(),
        )])
        .collect()
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::connect_options;

    fn libpq_url(url: &str) -> String {
        let parsed = crate::DatabaseUrl::parse(crate::WRITER_URL, url);
        connect_options(&parsed).unwrap().to_string()
    }

    #[rstest]
    #[case::quaint_keys_dropped_and_libpq_keys_kept(
        "postgresql://u@pooler:6543/db?schema=tenant&pgbouncer=true&connection_limit=5&connect_timeout=3&channel_binding=require&options=-c%20statement_timeout%3D5000",
        "postgresql://u@pooler:6543/db?connect_timeout=3&options=-c%20statement_timeout%3D5000"
    )]
    #[case::an_unverified_mode_is_passed_on_as_written(
        "postgresql://writer/db?sslmode=allow",
        "postgresql://writer/db?sslmode=allow"
    )]
    #[case::empty_values_are_dropped(
        "postgresql://writer/db?connect_timeout=&application_name=billing",
        "postgresql://writer/db?application_name=billing"
    )]
    #[case::a_ca_without_verification_leaves_libpq_its_defaults(
        "postgresql://writer/db?sslcert=/ca.pem",
        "postgresql://writer/db"
    )]
    #[case::strict_becomes_verify_full_with_the_ca_as_root(
        "postgresql://writer/db?sslmode=require&sslcert=/ca.pem&sslaccept=strict",
        "postgresql://writer/db?sslrootcert=%2Fca.pem&sslmode=verify-full"
    )]
    #[case::any_accept_mode_but_accept_invalid_certs_verifies(
        "postgresql://writer/db?sslmode=require&sslcert=/ca.pem&sslaccept=yes",
        "postgresql://writer/db?sslrootcert=%2Fca.pem&sslmode=verify-full"
    )]
    #[case::disable_stays_off(
        "postgresql://writer/db?sslmode=disable&sslcert=/ca.pem&sslaccept=strict",
        "postgresql://writer/db?sslmode=disable"
    )]
    #[case::prefer_with_verification_becomes_verify_full(
        "postgresql://writer/db?sslmode=prefer&sslaccept=strict&sslcert=/ca.pem",
        "postgresql://writer/db?sslrootcert=%2Fca.pem&sslmode=verify-full"
    )]
    #[case::an_explicit_root_cert_wins_over_the_quaint_ca(
        "postgresql://writer/db?sslmode=require&sslrootcert=/ca.pem&sslcert=/pinned.pem&sslaccept=strict",
        "postgresql://writer/db?sslrootcert=%2Fca.pem&sslmode=verify-full"
    )]
    #[case::every_quaint_ca_becomes_a_root_cert(
        "postgresql://writer/db?sslcert=/a.pem&sslcert=/b.pem&sslaccept=strict",
        "postgresql://writer/db?sslrootcert=%2Fa.pem&sslrootcert=%2Fb.pem&sslmode=verify-full"
    )]
    #[case::a_query_left_empty_is_dropped(
        "postgresql://writer/db?schema=x",
        "postgresql://writer/db"
    )]
    #[case::a_fragment_is_dropped_since_libpq_reads_it_into_the_database_name(
        "postgresql://writer/db?sslmode=require#frag",
        "postgresql://writer/db?sslmode=require"
    )]
    #[case::a_trailing_newline_is_not_part_of_the_query(
        "postgresql://writer/db?sslmode=require\n",
        "postgresql://writer/db?sslmode=require"
    )]
    #[case::a_trailing_space_is_not_part_of_the_value(
        "postgresql://writer/db?sslmode=require ",
        "postgresql://writer/db?sslmode=require"
    )]
    #[case::a_mixed_case_scheme_is_lowercased_for_psycopg(
        "PostgreSQL://writer/db?sslmode=require",
        "postgresql://writer/db?sslmode=require"
    )]
    #[case::an_upper_case_scheme_with_a_user_is_lowercased_for_psycopg(
        "POSTGRES://u@writer/db?connect_timeout=3",
        "postgres://u@writer/db?connect_timeout=3"
    )]
    #[case::an_empty_query_is_dropped("postgresql://writer/db?", "postgresql://writer/db")]
    #[case::a_client_certificate_url_is_left_to_libpq(
        "postgresql://writer/db?sslmode=verify-full&sslrootcert=/ca.pem&sslcert=/client.crt&sslkey=/client.key",
        "postgresql://writer/db?sslmode=verify-full&sslrootcert=%2Fca.pem&sslcert=%2Fclient.crt&sslkey=%2Fclient.key"
    )]
    #[case::a_bracketed_ipv6_host_is_kept(
        "postgresql://writer@[::1]:5433/db?connect_timeout=3",
        "postgresql://writer@[::1]:5433/db?connect_timeout=3"
    )]
    fn a_quaint_url_becomes_the_url_libpq_reads(#[case] url: &str, #[case] expected: &str) {
        assert_eq!(libpq_url(url), expected);
    }

    #[rstest]
    #[case::credentials_and_no_host("postgresql://u@/db?host=/run/pg&connection_limit=5")]
    #[case::an_ipv6_zone("postgresql://writer@[fe80::1%25eth0]/db?connection_limit=5")]
    fn a_url_quaint_cannot_read_is_not_respelled(#[case] url: &str) {
        assert!(connect_options(&crate::DatabaseUrl::parse(crate::WRITER_URL, url)).is_none());
    }

    #[rstest]
    fn credentials_are_reencoded_for_libpq() {
        let url = |password: &str| {
            let userinfo = ["u", password].join(":");
            format!("postgresql://{userinfo}@writer:5433/litellm")
        };

        assert_eq!(
            libpq_url(&url(&["wr ong", "'p%zw"].concat())),
            url(&["wr%20ong", "%27p%25zw"].concat())
        );
    }
}
