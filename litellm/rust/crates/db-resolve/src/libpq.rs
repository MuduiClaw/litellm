//! The url a libpq client such as psycopg connects with, for a url in either format. libpq reads `sslcert`
//! as a client certificate where quaint reads it as the CA, and refuses quaint's own keys.

use std::fmt;

use litellm_db::SslMode;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use url::Url;

use crate::{
    probe,
    source::{DatabaseUrl, Key, SYSTEM_ROOTS, SslModeText, is_postgres},
    tls::{Settled, Settling},
};

/// Every byte RFC 3986 does not call unreserved. libpq percent-decodes a url's credentials and query values
/// and reads `+` as itself, so they are encoded with this set.
pub(crate) const NOT_UNRESERVED: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// A url quaint cannot read. libpq echoes a url it cannot parse, password included, so such a url is refused
/// before psycopg sees it, with a message that carries no part of it.
#[derive(Debug, thiserror::Error)]
#[error("the database url cannot be read as a url")]
pub struct UnreadableUrl;

/// The TLS keys libpq reads, written from the `SettledTls` a url means so that a libpq client verifies what
/// quaint and the Rust pool verify.
struct LibpqTls {
    sslrootcert: Option<String>,
    sslmode: Option<String>,
}

impl LibpqTls {
    fn of(tls: Settled, written: Option<String>) -> Self {
        let (mode, root) = tls.ssl();
        let root = root.map(|path| path.to_string_lossy().into_owned());
        let named = |mode: SslModeText| Some(<&str>::from(mode).to_owned());
        let (sslmode, sslrootcert) = match mode {
            SslMode::Prefer => (written, None),
            SslMode::Disable => (named(SslModeText::Disable), None),
            SslMode::Require => (named(SslModeText::Require), None),
            SslMode::VerifyCa => (named(SslModeText::VerifyCa), root),
            SslMode::VerifyFull => (
                named(SslModeText::VerifyFull),
                root.or_else(|| Some(SYSTEM_ROOTS.to_owned())),
            ),
        };
        Self {
            sslrootcert,
            sslmode,
        }
    }

    fn pairs(self) -> impl Iterator<Item = (Key, String)> {
        [
            (Key::Sslrootcert, self.sslrootcert),
            (Key::Sslmode, self.sslmode),
        ]
        .into_iter()
        .filter_map(|(key, value)| Some((key, value?)))
    }
}

/// `url` with its credentials encoded for libpq, its query cut down to the keys libpq reads, and its TLS
/// keys to be written again as `LibpqTls` once the `Tls` the url means is settled. libpq has no
/// verify-if-offered mode, so such a url settles on the answer of the server its host names, as the pool's
/// does. A url that carries `sslkey` already speaks libpq's client certificate dialect and keeps its TLS
/// keys. `None` for a keyword connection string and a url without a host, which libpq reads as written.
pub fn connect_options(parts: &DatabaseUrl) -> Result<Option<Unsettled>, UnreadableUrl> {
    let Some(written) = parts.written.as_ref() else {
        return match parts.unreadable {
            true => Err(UnreadableUrl),
            false => Ok(None),
        };
    };
    if !is_postgres(written) {
        return Ok(None);
    }
    let url = with_libpq_credentials(written);
    if matches!(written.query(), None | Some("")) {
        return Ok(Some(Unsettled {
            url,
            query: Vec::new(),
            tls: None,
        }));
    }
    let query = &parts.query;
    let already_written = parts.libpq_identity
        && parts.tls.settled().is_some_and(|settled| {
            let written = query.get(Key::Sslmode);
            let projection = LibpqTls::of(settled, written.map(str::to_owned));
            projection.sslmode.as_deref() == written
                && projection.sslrootcert.as_deref() == query.get(Key::Sslrootcert)
        });
    let kept: Vec<(Key, String)> = query
        .pairs()
        .filter(|(_, value)| !value.is_empty())
        .filter_map(|(name, value)| Some((name.parse::<Key>().ok()?, value.to_owned())))
        .filter(|(key, _)| {
            key.read_by_libpq()
                && (already_written
                    || !key.spells_tls()
                    || (*key == Key::Sslcert && parts.libpq_identity))
        })
        .collect();
    let tls = (!already_written).then(|| UnsettledTls {
        settling: parts.tls.clone().settling(parts.server.clone()),
        written: query.get(Key::Sslmode).map(str::to_owned),
    });
    Ok(Some(Unsettled {
        url,
        query: kept,
        tls,
    }))
}

/// A url read for libpq whose TLS keys wait on `settle`.
pub struct Unsettled {
    url: Url,
    query: Vec<(Key, String)>,
    tls: Option<UnsettledTls>,
}

struct UnsettledTls {
    settling: Settling,
    written: Option<String>,
}

impl Unsettled {
    /// Asks the server whether it offers TLS only when its answer is what settles the url's TLS.
    pub async fn settle(self) -> ConnectOptions {
        let Self { url, query, tls } = self;
        let tls = match tls {
            Some(UnsettledTls { settling, written }) => {
                Some(LibpqTls::of(probe::settle(settling).await, written))
            }
            None => None,
        };
        settled(url, query, tls)
    }
}

fn settled(url: Url, query: Vec<(Key, String)>, tls: Option<LibpqTls>) -> ConnectOptions {
    let pairs: Vec<(Key, String)> = query
        .into_iter()
        .chain(tls.into_iter().flat_map(LibpqTls::pairs))
        .collect();
    ConnectOptions(with_query(url, &pairs))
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

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use std::path::PathBuf;

    use litellm_db::SslMode;

    use super::{LibpqTls, UnreadableUrl, Unsettled, UnsettledTls, connect_options, settled};
    use crate::{
        DatabaseUrl,
        tls::{Reply, Server, Settled, Settling},
    };

    fn answered(settling: Settling, tls_offered: impl FnOnce(&str, u16) -> bool) -> Settled {
        match settling {
            Settling::Settled(settled) => settled,
            Settling::Ask {
                host,
                port,
                pending,
            } => pending.answer(match tls_offered(&host, port) {
                true => Reply::Offers,
                false => Reply::Refuses,
            }),
        }
    }

    fn libpq_url(
        url: &str,
        tls_offered: impl FnOnce(&str, u16) -> bool,
    ) -> Result<String, UnreadableUrl> {
        let Some(Unsettled {
            url: libpq,
            query,
            tls,
        }) = connect_options(&DatabaseUrl::parse(crate::WRITER_URL, url))?
        else {
            return Ok(url.to_owned());
        };
        let tls = tls.map(|UnsettledTls { settling, written }| {
            LibpqTls::of(answered(settling, tls_offered), written)
        });
        Ok(settled(libpq, query, tls).to_string())
    }

    fn ssl(url: &str, tls_offered: bool) -> (SslMode, Option<PathBuf>) {
        let server = Server::Tcp {
            host: "db".to_owned(),
            port: 5432,
        };
        let tls = DatabaseUrl::parse(crate::WRITER_URL, url)
            .tls
            .settling(server);
        answered(tls, |_, _| tls_offered).ssl()
    }

    fn offers_tls(_host: &str, _port: u16) -> bool {
        true
    }

    #[rstest]
    #[case::quaint_keys_dropped_and_libpq_keys_kept(
        "postgresql://u@pooler:6543/db?schema=tenant&pgbouncer=true&connection_limit=5&connect_timeout=3&channel_binding=require&options=-c%20statement_timeout%3D5000",
        "postgresql://u@pooler:6543/db?connect_timeout=3&channel_binding=require&options=-c%20statement_timeout%3D5000"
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
    #[case::the_quaint_ca_wins_over_a_libpq_root_cert_as_it_does_for_quaint(
        "postgresql://writer/db?sslmode=require&sslrootcert=/ca.pem&sslcert=/pinned.pem&sslaccept=strict",
        "postgresql://writer/db?sslrootcert=%2Fpinned.pem&sslmode=verify-full"
    )]
    #[case::the_last_quaint_ca_is_the_one_read(
        "postgresql://writer/db?sslcert=/a.pem&sslcert=/b.pem&sslaccept=strict",
        "postgresql://writer/db?sslrootcert=%2Fb.pem&sslmode=verify-full"
    )]
    #[case::strict_without_a_ca_trusts_the_system_roots(
        "postgresql://writer/db?sslmode=require&sslaccept=strict",
        "postgresql://writer/db?sslrootcert=system&sslmode=verify-full"
    )]
    #[case::the_system_roots_stay_the_system_roots(
        "postgresql://writer/db?sslmode=verify-full&sslrootcert=system",
        "postgresql://writer/db?sslrootcert=system&sslmode=verify-full"
    )]
    #[case::a_chain_only_check_with_the_quaint_ca_stays_chain_only(
        "postgresql://writer/db?sslmode=verify-ca&sslcert=/ca.pem&sslaccept=strict",
        "postgresql://writer/db?sslrootcert=%2Fca.pem&sslmode=verify-ca"
    )]
    #[case::a_fragment_cannot_add_libpq_keys(
        "postgresql://writer/db?sslmode=require&sslaccept=strict&sslcert=/ca.pem#tag&sslmode=disable&host=other",
        "postgresql://writer/db?sslrootcert=%2Fca.pem&sslmode=verify-full"
    )]
    #[case::the_fragment_of_a_url_without_a_query_is_dropped(
        "postgresql://writer/db#frag",
        "postgresql://writer/db"
    )]
    #[case::a_query_left_empty_is_dropped(
        "postgresql://writer/db?schema=x",
        "postgresql://writer/db"
    )]
    #[case::an_empty_query_is_dropped("postgresql://writer/db?", "postgresql://writer/db")]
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
    #[case::a_libpq_root_cert_verifies_what_quaint_verifies(
        "postgresql://writer/db?sslmode=require&sslrootcert=/ca.pem",
        "postgresql://writer/db?sslrootcert=%2Fca.pem&sslmode=verify-full"
    )]
    #[case::a_libpq_root_cert_alone_verifies(
        "postgresql://writer/db?sslrootcert=/ca.pem",
        "postgresql://writer/db?sslrootcert=%2Fca.pem&sslmode=verify-full"
    )]
    #[case::a_libpq_verify_ca_stays_chain_only(
        "postgresql://writer/db?sslmode=verify-ca&sslrootcert=/ca.pem",
        "postgresql://writer/db?sslrootcert=%2Fca.pem&sslmode=verify-ca"
    )]
    #[case::accept_invalid_certs_checks_nothing_as_it_does_for_quaint(
        "postgresql://writer/db?sslmode=require&sslrootcert=/ca.pem&sslaccept=accept_invalid_certs",
        "postgresql://writer/db?sslmode=require"
    )]
    #[case::a_client_certificate_without_a_key_uses_libpqs_default_key(
        "postgresql://writer/db?sslmode=verify-full&sslrootcert=/ca&sslcert=/client&sslsni=1",
        "postgresql://writer/db?sslmode=verify-full&sslrootcert=%2Fca&sslcert=%2Fclient&sslsni=1"
    )]
    #[case::a_client_certificate_does_not_weaken_require_with_a_root(
        "postgresql://writer/db?sslmode=require&sslrootcert=/ca&sslcert=/client&sslsni=1",
        "postgresql://writer/db?sslcert=%2Fclient&sslsni=1&sslrootcert=%2Fca&sslmode=verify-full"
    )]
    #[case::an_explicit_libpq_identity_preserves_host_verification(
        "postgresql://writer/db?sslmode=verify-full&sslkey=client.key&sslaccept=accept_invalid_certs",
        "postgresql://writer/db?sslkey=client.key&sslrootcert=system&sslmode=verify-full"
    )]
    #[case::a_client_certificate_url_is_left_to_libpq(
        "postgresql://writer/db?sslmode=verify-full&sslrootcert=/ca.pem&sslcert=/client.crt&sslkey=/client.key",
        "postgresql://writer/db?sslmode=verify-full&sslrootcert=%2Fca.pem&sslcert=%2Fclient.crt&sslkey=%2Fclient.key"
    )]
    #[case::a_bracketed_ipv6_host_is_kept(
        "postgresql://writer@[::1]:5433/db?connect_timeout=3",
        "postgresql://writer@[::1]:5433/db?connect_timeout=3"
    )]
    fn a_quaint_url_becomes_the_url_libpq_reads(#[case] url: &str, #[case] expected: &str) {
        assert_eq!(libpq_url(url, offers_tls).unwrap(), expected);
    }

    #[rstest]
    #[case::a_keyword_connection_string("host=writer sslmode=require connection_limit=5")]
    fn a_url_libpq_reads_as_written_is_passed_on(#[case] url: &str) {
        assert_eq!(libpq_url(url, offers_tls).unwrap(), url);
    }

    #[rstest]
    fn credentials_are_reencoded_for_libpq() {
        let url = |password: &str| {
            let userinfo = ["u", password].join(":");
            format!("postgresql://{userinfo}@writer:5433/litellm")
        };

        assert_eq!(
            libpq_url(&url(&["wr ong", "'p%zw"].concat()), offers_tls).unwrap(),
            url(&["wr%20ong", "%27p%25zw"].concat())
        );
    }

    #[rstest]
    #[case::an_unclosed_bracket("[::1/db?sslmode=require")]
    #[case::an_unclosed_bracket_without_a_query("[::1/db")]
    #[case::a_closing_bracket_alone("::1]/db")]
    #[case::text_after_the_brackets("[::1]x/db")]
    #[case::text_before_the_brackets("h[::1]/db")]
    #[case::empty_brackets("[]/db")]
    #[case::an_ipv4_address_in_brackets("[127.0.0.1]/db")]
    #[case::an_ipv6_zone("[fe80::1%25eth0]/db")]
    #[case::a_port_that_is_not_a_number("db:port/db")]
    #[case::a_socket_and_no_host_which_prisma_refuses("/db?host=/run/pg")]
    fn a_url_quaint_cannot_read_is_refused_without_echoing_it(#[case] host_and_path: &str) {
        let secret = ["credential", "value"].join("-");
        let url = format!("postgresql://u:{secret}@{host_and_path}");

        let error = libpq_url(&url, offers_tls).unwrap_err().to_string();

        assert!(!error.contains(&secret), "{error}");
        assert_eq!(error, UnreadableUrl.to_string());
    }

    #[rstest]
    fn libpq_reads_the_tls_quaint_and_the_pool_read(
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
        #[values(None, Some("strict"), Some("accept_invalid_certs"), Some("yes"))]
        sslaccept: Option<&str>,
        #[values(None, Some("/ca.pem"))] sslcert: Option<&str>,
        #[values(None, Some("/root.pem"), Some("system"))] sslrootcert: Option<&str>,
        #[values(true, false)] tls_offered: bool,
    ) {
        let url = format!(
            "postgresql://u@db/proxy?{}",
            url::form_urlencoded::Serializer::new(String::new())
                .extend_pairs(
                    [
                        ("sslmode", sslmode),
                        ("sslaccept", sslaccept),
                        ("sslcert", sslcert),
                        ("sslrootcert", sslrootcert),
                    ]
                    .into_iter()
                    .filter_map(|(key, value)| value.map(|value| (key, value)))
                )
                .finish()
        );

        let libpq = libpq_url(&url, |_, _| tls_offered).unwrap();

        assert_eq!(
            ssl(&libpq, tls_offered),
            ssl(&url, tls_offered),
            "{url} -> {libpq}"
        );
    }

    /// libpq has no verify-if-offered mode, so the server is asked once whether it offers TLS, as the pool
    /// asks it, and the url pins the answer.
    #[rstest]
    #[case::prefer_with_verification_and_tls_offered_verifies(
        "postgresql://writer/db?sslmode=prefer&sslaccept=strict",
        true,
        "postgresql://writer/db?sslrootcert=system&sslmode=verify-full"
    )]
    #[case::prefer_with_verification_and_no_tls_offered_is_plaintext(
        "postgresql://writer/db?sslmode=prefer&sslaccept=strict",
        false,
        "postgresql://writer/db?sslmode=disable"
    )]
    #[case::a_ca_with_no_tls_offered_is_plaintext(
        "postgresql://writer/db?sslcert=/ca.pem&sslaccept=strict",
        false,
        "postgresql://writer/db?sslmode=disable"
    )]
    fn a_check_only_if_tls_is_offered_follows_the_server(
        #[case] url: &str,
        #[case] tls_offered: bool,
        #[case] expected: &str,
    ) {
        assert_eq!(libpq_url(url, |_, _| tls_offered).unwrap(), expected);
    }

    #[rstest]
    #[case::the_default_port(
        "postgresql://u@db.example.com/x?sslmode=prefer&sslaccept=strict",
        "db.example.com",
        5432
    )]
    #[case::an_ipv6_host(
        "postgresql://u@[::1]:6543/x?sslmode=prefer&sslaccept=strict",
        "::1",
        6543
    )]
    #[case::the_host_a_host_parameter_names_on_the_urls_port(
        "postgresql://u@db.invalid:6543/x?host=127.0.0.1&sslmode=prefer&sslaccept=strict",
        "127.0.0.1",
        6543
    )]
    #[case::the_urls_own_host_when_a_host_parameter_lists_several(
        "postgresql://u@db.example.com/x?host=a.example.com,b.example.com&sslmode=prefer&sslaccept=strict",
        "db.example.com",
        5432
    )]
    fn the_server_asked_is_the_one_libpq_connects_to(
        #[case] url: &str,
        #[case] host: &str,
        #[case] port: u16,
    ) {
        let mut asked = None;

        libpq_url(url, |h, p| {
            asked = Some((h.to_owned(), p));
            true
        })
        .unwrap();

        assert_eq!(asked, Some((host.to_owned(), port)));
    }

    #[rstest]
    #[case::required_tls("postgresql://writer/db?sslmode=require&sslaccept=strict")]
    #[case::disabled_tls("postgresql://writer/db?sslmode=disable&sslaccept=strict")]
    #[case::no_check("postgresql://writer/db?sslmode=prefer")]
    #[case::a_socket_directory(
        "postgresql://writer/db?host=/run/postgresql&sslmode=prefer&sslaccept=strict"
    )]
    fn a_url_that_settles_tls_asks_the_server_nothing(#[case] url: &str) {
        libpq_url(url, |_, _| panic!("asked the server for {url}")).unwrap();
    }

    #[rstest]
    #[case::separated_by_a_newline("application_name=check\nsslmode=verify-full")]
    #[case::separated_by_a_tab("host=writer\tsslmode=require")]
    #[case::with_a_question_mark_in_a_value("host=writer options=a?b")]
    #[case::with_a_url_in_a_quoted_value("application_name='https://internal/#tag' host=writer")]
    fn a_keyword_connection_string_is_left_to_libpq(#[case] conninfo: &str) {
        assert_eq!(libpq_url(conninfo, offers_tls).unwrap(), conninfo);
    }
}
