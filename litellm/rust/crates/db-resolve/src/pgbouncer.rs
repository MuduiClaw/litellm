//! The in-container PgBouncer's configuration. PgBouncer is a Postgres client of the database the operator's
//! `DATABASE_URL` names, and a server on loopback for the proxy, which connects to it with the pooled URL.
//!
//! The URL is read with the `url` crate, which Prisma reads it with too, so a URL Prisma cannot connect with is
//! refused here as well. `options` is read the way the Rust pool reads it.

use std::{
    fmt,
    path::{Path, PathBuf},
};

use litellm_python_compat::{pystr, repr::str_repr};
use percent_encoding::{percent_decode_str, utf8_percent_encode};
use url::{Url, form_urlencoded};

use crate::{
    DatabaseUrl, Error, PgBouncerRefusal,
    libpq::NOT_UNRESERVED,
    source::{DEFAULT_PORT, Key, Query, host_name},
    tls::{CaFile, SslAccept},
};

const LISTEN_ADDR: &str = "127.0.0.1";
const POOL_USER: &str = "litellm_pgbouncer";
const USERLIST_NAME: &str = "userlist.txt";
const CA_NAME: &str = "server-ca.pem";

/// The query keys that describe the hop to Postgres, which PgBouncer's ini carries instead. The rest
/// describe Prisma's own pool and stay on the pooled URL.
const POOLED_URL_DROPPED_KEYS: [Key; 9] = [
    Key::Sslmode,
    Key::Sslcert,
    Key::Sslaccept,
    Key::Sslidentity,
    Key::Sslpassword,
    Key::ChannelBinding,
    Key::Gssencmode,
    Key::Options,
    Key::Pgbouncer,
];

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
    fn new(mode: Mode, ca_file: Option<CaFile>) -> Result<Self, PgBouncerRefusal> {
        if matches!(mode, Mode::VerifyCa | Mode::VerifyFull) && ca_file.is_none() {
            return Err(PgBouncerRefusal::CaFile);
        }
        Ok(Self { mode, ca_file })
    }

    /// Preserve the ini that the Python planner writes for an operator URL. A url without `sslmode` prefers TLS.
    fn from_url_settings(
        mode: Option<&str>,
        cert: &str,
        accept: &str,
    ) -> Result<Self, PgBouncerRefusal> {
        let mode = mode.map_or(Ok(Mode::Prefer), |mode| {
            mode.parse()
                .map_err(|_| PgBouncerRefusal::Mode(str_repr(mode)))
        })?;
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

/// `url` with libpq's TLS keys written the way Prisma reads them, each CA left where the URL names it.
fn prisma_spelling(url: &str) -> String {
    let parsed = DatabaseUrl::parse(crate::WRITER_URL, url);
    let Some(unpinned) = crate::quaint::connect_options(&parsed) else {
        return url.to_owned();
    };
    let sslcerts = unpinned
        .root_certs
        .iter()
        .map(|root| root.path.clone())
        .collect();
    unpinned.pin(sslcerts).to_string()
}

/// The `LITELLM_PGBOUNCER_*` settings and where the supervisor keeps PgBouncer's files.
pub struct Settings<'a> {
    pub port: u16,
    pub max_db_connections: u64,
    pub max_client_conn: u64,
    pub runtime_dir: &'a Path,
    pub run_as_user: Option<&'a str>,
}

/// Who the proxy logs in to PgBouncer as.
pub enum Login<'a> {
    /// The pool user, with the password made at startup.
    Pool { password: &'a str },
    /// The database user, whom the auth file also lists, for a container that did not start PgBouncer.
    Upstream,
}

/// The ini PgBouncer runs with and what the proxy needs to connect through it.
pub struct Plan {
    ini: String,
    pooled: Pooled,
    upstream_user: String,
    upstream_password: Option<String>,
    ca_source: Option<PathBuf>,
}

/// The pooled URL without its login, and the database user's login as the url wrote it.
struct Pooled {
    url: Url,
    upstream_username: String,
    upstream_password: Option<String>,
}

impl Plan {
    /// The plan for `url`. The upstream password stays out of the ini, so PgBouncer reads it from the auth
    /// file, which the supervisor can rewrite while PgBouncer runs.
    pub fn new(url: &str, settings: &Settings<'_>) -> Result<Self, Error> {
        let written = Url::parse(&prisma_spelling(url)).map_err(|error| match error {
            url::ParseError::EmptyHost => PgBouncerRefusal::Incomplete,
            error => PgBouncerRefusal::Url(error),
        })?;
        let query = Query::from_url(&written);
        let dbname = percent_decode(written.path().trim_start_matches('/'));
        let username = percent_decode(written.username());
        let password = written.password().map(percent_decode);
        let host = host_name(&written);
        if host.is_empty() || username.is_empty() || dbname.is_empty() {
            return Err(PgBouncerRefusal::Incomplete.into());
        }
        if username == POOL_USER {
            return Err(PgBouncerRefusal::PoolUser.into());
        }
        if query.last(Key::Sslidentity).is_some() {
            return Err(PgBouncerRefusal::ClientIdentity.into());
        }
        let value = |key: Key| query.last(key).unwrap_or_default();
        let tls = ConnectOptions::from_url_settings(
            query.last(Key::Sslmode),
            value(Key::Sslcert),
            value(Key::Sslaccept),
        )?;
        let ca_source = tls.ca_source().map(Path::to_path_buf);
        let tls = tls.with_runtime_ca(&settings.runtime_dir.join(CA_NAME));
        let connect_query = match value(Key::Options) {
            "" => String::new(),
            options => connect_query(options)?,
        };
        let port = written
            .port()
            .filter(|port| *port != 0)
            .unwrap_or(DEFAULT_PORT);
        let upstream = [
            format!("host={}", single_quoted(&host)),
            format!("port={port}"),
            format!("dbname={}", single_quoted(&dbname)),
            format!("user={}", single_quoted(&username)),
        ]
        .into_iter()
        .chain(
            (!connect_query.is_empty())
                .then(|| format!("connect_query={}", single_quoted(&connect_query))),
        )
        .collect::<Vec<_>>()
        .join(" ");
        let ini = Ini {
            dbname: &dbname,
            upstream: &upstream,
            tls: &tls,
            settings,
        }
        .to_string();
        let kept = query.pairs().filter(|(name, _)| {
            !name
                .parse()
                .is_ok_and(|key| POOLED_URL_DROPPED_KEYS.contains(&key))
        });
        let pooled_query = form_urlencoded::Serializer::new(String::new())
            .extend_pairs(kept)
            .append_pair(Key::Pgbouncer.into(), "true")
            .finish();
        Ok(Self {
            ini,
            pooled: Pooled::new(&written, &pooled_query, settings.port),
            upstream_user: username,
            upstream_password: password,
            ca_source,
        })
    }

    pub fn ini(&self) -> &str {
        &self.ini
    }

    /// The loopback URL the proxy connects to PgBouncer with, logged in as `login`.
    pub fn pooled_url(&self, login: &Login<'_>) -> String {
        let (username, password) = match login {
            Login::Pool { password } => (POOL_USER.to_owned(), Some(*password)),
            Login::Upstream => (
                self.pooled.upstream_username.clone(),
                self.pooled.upstream_password.as_deref(),
            ),
        };
        let mut url = self.pooled.url.clone();
        // Setting a login fails only on a url without a host, and the pooled url always names the listener.
        let _ = url.set_username(&username);
        let _ = url.set_password(password);
        url.into()
    }

    pub fn upstream_user(&self) -> &str {
        &self.upstream_user
    }

    pub fn upstream_password(&self) -> Option<&str> {
        self.upstream_password.as_deref()
    }

    /// The operator's CA bundle, which the supervisor copies into the runtime directory for PgBouncer.
    pub fn ca_source(&self) -> Option<&Path> {
        self.ca_source.as_deref()
    }
}

impl Pooled {
    fn new(written: &Url, query: &str, port: u16) -> Self {
        let mut url = written.clone();
        let _ = url.set_username("");
        let _ = url.set_password(None);
        let _ = url.set_host(Some(LISTEN_ADDR));
        let _ = url.set_port(Some(port));
        url.set_query(Some(query));
        Self {
            url,
            upstream_username: utf8_percent_encode(
                &percent_decode(written.username()),
                NOT_UNRESERVED,
            )
            .to_string(),
            upstream_password: written.password().map(str::to_owned),
        }
    }
}

fn percent_decode(text: &str) -> String {
    percent_decode_str(text).decode_utf8_lossy().into_owned()
}

struct Ini<'a> {
    dbname: &'a str,
    upstream: &'a str,
    tls: &'a ConnectOptions,
    settings: &'a Settings<'a>,
}

impl fmt::Display for Ini<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let settings = self.settings;
        let runtime_dir = settings.runtime_dir;
        writeln!(f, "[databases]")?;
        writeln!(f, "{} = {}", self.dbname, self.upstream)?;
        writeln!(f)?;
        writeln!(f, "[pgbouncer]")?;
        writeln!(f, "listen_addr = {LISTEN_ADDR}")?;
        writeln!(f, "listen_port = {}", settings.port)?;
        writeln!(f, "unix_socket_dir = {}", runtime_dir.display())?;
        writeln!(
            f,
            "auth_file = {}",
            runtime_dir.join(USERLIST_NAME).display()
        )?;
        writeln!(f, "auth_type = scram-sha-256")?;
        writeln!(f, "stats_users = {POOL_USER}")?;
        writeln!(f, "pool_mode = transaction")?;
        writeln!(f, "max_client_conn = {}", settings.max_client_conn)?;
        writeln!(f, "default_pool_size = {}", settings.max_db_connections)?;
        writeln!(f, "max_db_connections = {}", settings.max_db_connections)?;
        writeln!(f, "ignore_startup_parameters = extra_float_digits")?;
        writeln!(f, "{}", self.tls)?;
        if let Some(user) = settings.run_as_user.filter(|user| !user.is_empty()) {
            writeln!(f, "user = {user}")?;
        }
        Ok(())
    }
}

/// PgBouncer refuses most `-c` settings in a client's `options`, so each new server connection runs them as
/// `SET` statements instead. Every client shares them, as every client shared the one `DATABASE_URL`.
fn connect_query(options: &str) -> Result<String, PgBouncerRefusal> {
    let settings = shlex::split(options)
        .and_then(|tokens| {
            crate::endpoint::fold(&tokens)
                .iter()
                .map(|token| crate::endpoint::setting(token))
                .collect::<Option<Vec<_>>>()
        })
        .ok_or_else(|| PgBouncerRefusal::Options(str_repr(options)))?;
    Ok(settings
        .iter()
        .map(|(name, value)| {
            format!(
                "SET {} TO {}",
                pystr::strip(name),
                single_quoted(pystr::strip(value))
            )
        })
        .collect::<Vec<_>>()
        .join("; "))
}

/// Quoted for SQL and for PgBouncer's `[databases]` connection string, which both double a literal `'`.
fn single_quoted(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use rstest::rstest;

    use super::{Login, Plan, Settings};

    fn defaults() -> Settings<'static> {
        Settings {
            port: 6432,
            max_db_connections: 20,
            max_client_conn: 1000,
            runtime_dir: Path::new("/run/pgb"),
            run_as_user: None,
        }
    }

    fn plan(query: &str) -> Plan {
        Plan::new(&format!("postgresql://u@db:6543/x{query}"), &defaults()).unwrap()
    }

    #[test]
    fn the_ini_carries_the_upstream_tls_and_the_runtime_paths() {
        let settings = Settings {
            port: 7000,
            max_db_connections: 5,
            max_client_conn: 9,
            runtime_dir: Path::new("/"),
            run_as_user: Some("nobody"),
        };
        let plan = Plan::new(
            "postgresql://u@db:6543/x?sslmode=require&sslaccept=strict&sslcert=/ca.pem",
            &settings,
        )
        .unwrap();

        assert_eq!(
            plan.ini(),
            "[databases]\nx = host='db' port=6543 dbname='x' user='u'\n\n[pgbouncer]\nlisten_addr = 127.0.0.1\n\
             listen_port = 7000\nunix_socket_dir = /\nauth_file = /userlist.txt\nauth_type = scram-sha-256\n\
             stats_users = litellm_pgbouncer\npool_mode = transaction\nmax_client_conn = 9\ndefault_pool_size = 5\n\
             max_db_connections = 5\nignore_startup_parameters = extra_float_digits\n\
             server_tls_sslmode = verify-full\nserver_tls_ca_file = /server-ca.pem\nuser = nobody\n"
        );
        assert_eq!(plan.ca_source(), Some(Path::new("/ca.pem")));
    }

    #[rstest]
    #[case::verify_full("?sslmode=verify-full&sslrootcert=/certs/ca.pem")]
    #[case::verify_ca("?sslmode=verify-ca&sslrootcert=/certs/ca.pem")]
    fn a_libpq_spelled_url_is_planned_like_its_prisma_spelling(#[case] query: &str) {
        let plan = plan(query);

        assert!(plan.ini().contains(
            "server_tls_sslmode = verify-full\nserver_tls_ca_file = /run/pgb/server-ca.pem\n"
        ));
        assert_eq!(plan.ca_source(), Some(Path::new("/certs/ca.pem")));
        assert!(
            plan.pooled_url(&Login::Upstream)
                .ends_with("@127.0.0.1:6432/x?pgbouncer=true")
        );
    }

    #[rstest]
    #[case::two_settings(
        "?options=-cstatement_timeout%3D5000%20--lock_timeout%3D10",
        " connect_query='SET statement_timeout TO ''5000''; SET lock_timeout TO ''10'''"
    )]
    #[case::a_quote_in_a_value(
        "?options=-c%20search_path%3D%22it%27s%22",
        " connect_query='SET search_path TO ''it''''s'''"
    )]
    #[case::an_empty_last_value_wins("?options=-c%20a%3D1&options=", "")]
    fn options_become_the_connect_query(#[case] query: &str, #[case] connect_query: &str) {
        let line = plan(query).ini().lines().nth(1).unwrap().to_owned();

        assert_eq!(
            line,
            format!("x = host='db' port=6543 dbname='x' user='u'{connect_query}")
        );
    }

    #[rstest]
    #[case::repeated_keys_keep_their_order(
        "?schema=a&schema=b&connection_limit=&schema=",
        "/x?schema=a&schema=b&connection_limit=&schema=&pgbouncer=true"
    )]
    #[case::values_keep_what_they_decode_to(
        "?application_name=my%20app&x=a%2Bb&y=%C3%A9&w=a/b&v=a+b",
        "/x?application_name=my+app&x=a%2Bb&y=%C3%A9&w=a%2Fb&v=a+b&pgbouncer=true"
    )]
    #[case::tls_and_options_stay_with_pgbouncer(
        "?sslmode=require&sslcert=/ca.pem&options=-c%20a%3D1&pgbouncer=true&pool_timeout=5",
        "/x?pool_timeout=5&pgbouncer=true"
    )]
    #[case::the_fragment_is_kept("?a=1#frag", "/x?a=1&pgbouncer=true#frag")]
    fn the_pooled_url_keeps_the_pool_settings(#[case] query: &str, #[case] tail: &str) {
        let password = "secret";
        let pooled = plan(query).pooled_url(&Login::Pool { password });
        let login = ["litellm_pgbouncer", password].join(":");

        assert_eq!(pooled, format!("postgresql://{login}@127.0.0.1:6432{tail}"));
    }

    #[test]
    fn the_upstream_login_keeps_the_password_as_written() {
        let password = "p%2Fw+d";
        let written = ["us%40er+x", password].join(":");
        let plan = Plan::new(&format!("postgresql://{written}@db/x"), &defaults()).unwrap();
        let requoted = ["us%40er%2Bx", password].join(":");

        assert_eq!(plan.upstream_user(), "us@er+x");
        assert_eq!(plan.upstream_password(), Some("p/w+d"));
        assert_eq!(
            plan.pooled_url(&Login::Upstream),
            format!("postgresql://{requoted}@127.0.0.1:6432/x?pgbouncer=true")
        );
    }

    #[rstest]
    #[case::no_host("postgresql://u@/x?host=/tmp", "must carry a host")]
    #[case::no_database("postgresql://u@db/", "must carry a host")]
    #[case::no_user("postgresql://db/x", "must carry a host")]
    #[case::the_pool_user("postgresql://litellm_pgbouncer@db/x", "cannot be named")]
    #[case::a_client_identity("postgresql://u@db/x?sslidentity=", "client certificates")]
    #[case::an_unknown_mode("postgresql://u@db/x?sslmode=bogus", "unsupported sslmode")]
    #[case::verification_without_a_ca(
        "postgresql://u@db/x?sslmode=verify-full",
        "names no CA bundle"
    )]
    #[case::an_option_that_is_not_a_setting("postgresql://u@db/x?options=foo", "cannot translate")]
    #[case::an_unclosed_quote("postgresql://u@db/x?options=-c%20a%3D%27x", "cannot translate")]
    #[case::a_bad_port("postgresql://u@db:99999/x", "invalid port number")]
    #[case::a_bad_bracket("postgresql://u@[::1/x", "invalid IPv6 address")]
    fn a_url_pgbouncer_cannot_serve_is_refused(#[case] url: &str, #[case] reason: &str) {
        let refusal = Plan::new(url, &defaults())
            .err()
            .map(|error| error.to_string());

        assert!(
            refusal.as_deref().is_some_and(|text| text.contains(reason)),
            "{refusal:?}"
        );
    }
}
