//! Each URL crosses the same resolver and writer boundaries that the database clients use. A missing
//! rendering or pool mode stands for a refused request, and relative CA paths stand for files beside the
//! client.

use std::path::PathBuf;

use litellm_db::SslMode;
use litellm_db_resolve::{DatabaseUrl, Overlay, WRITER_URL, interpret, libpq, pgbouncer, quaint};
use rstest::rstest;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

#[derive(Default)]
struct Case {
    query: &'static str,
    offered: Option<bool>,
    mode: Option<SslMode>,
    root: Option<&'static str>,
    prisma: Option<&'static str>,
    prisma_mode: Option<SslMode>,
    libpq: &'static str,
    pgbouncer: Option<&'static str>,
}

async fn pool(url: &str) -> Option<(SslMode, Option<PathBuf>)> {
    interpret(WRITER_URL, url, &Overlay::python(1, None))
        .await
        .ok()
        .map(|(pool, _)| (pool.ssl_mode, pool.ssl_root_cert))
}

#[rstest]
#[case::tls_disabled(Case {
    query: "sslmode=disable",
    mode: Some(SslMode::Disable),
    prisma: Some("sslmode=disable"),
    libpq: "sslmode=disable",
    pgbouncer: Some("disable"),
    ..Case::default()
})]
#[case::opportunistic_tls(Case {
    query: "sslmode=prefer",
    mode: Some(SslMode::Prefer),
    prisma: Some("sslmode=prefer"),
    libpq: "sslmode=prefer",
    pgbouncer: Some("prefer"),
    ..Case::default()
})]
#[case::tls_required(Case {
    query: "sslmode=require",
    mode: Some(SslMode::Require),
    prisma: Some("sslmode=require"),
    libpq: "sslmode=require",
    pgbouncer: Some("require"),
    ..Case::default()
})]
#[case::chain_verification_with_a_ca(Case {
    query: "sslmode=verify-ca&sslrootcert=ca.pem",
    mode: Some(SslMode::VerifyCa),
    root: Some("ca.pem"),
    prisma: Some("sslmode=require&sslcert=ca.pem&sslaccept=strict"),
    prisma_mode: Some(SslMode::VerifyFull),
    libpq: "sslrootcert=ca.pem&sslmode=verify-ca",
    pgbouncer: Some("verify-ca"),
    ..Case::default()
})]
#[case::hostname_verification_with_a_ca(Case {
    query: "sslmode=verify-full&sslrootcert=ca.pem",
    mode: Some(SslMode::VerifyFull),
    root: Some("ca.pem"),
    prisma: Some("sslmode=require&sslcert=ca.pem&sslaccept=strict"),
    libpq: "sslrootcert=ca.pem&sslmode=verify-full",
    pgbouncer: Some("verify-full"),
    ..Case::default()
})]
#[case::require_and_a_root_verify_the_hostname(Case {
    query: "sslmode=require&sslrootcert=ca.pem",
    mode: Some(SslMode::VerifyFull),
    root: Some("ca.pem"),
    prisma: Some("sslmode=require&sslcert=ca.pem&sslaccept=strict"),
    libpq: "sslrootcert=ca.pem&sslmode=verify-full",
    pgbouncer: Some("verify-full"),
    ..Case::default()
})]
#[case::legacy_ca_override(Case {
    query: "sslmode=verify-full&sslrootcert=ignored.pem&sslcert=ca.pem",
    mode: Some(SslMode::VerifyFull),
    root: Some("ca.pem"),
    prisma: Some("sslmode=require&sslcert=ca.pem&sslaccept=strict"),
    libpq: "sslrootcert=ca.pem&sslmode=verify-full",
    pgbouncer: Some("verify-full"),
    ..Case::default()
})]
#[case::channel_binding_leaves_a_shared_ca_in_prisma_spelling(Case {
    query: "sslmode=verify-full&sslcert=ca.pem&channel_binding=prefer",
    mode: Some(SslMode::VerifyFull),
    root: Some("ca.pem"),
    prisma: Some("channel_binding=prefer&sslmode=require&sslcert=ca.pem&sslaccept=strict"),
    libpq: "channel_binding=prefer&sslrootcert=ca.pem&sslmode=verify-full",
    pgbouncer: Some("verify-full"),
    ..Case::default()
})]
#[case::system_roots_include_hostname_verification(Case {
    query: "sslmode=verify-ca",
    mode: Some(SslMode::VerifyFull),
    prisma: Some("sslmode=require&sslaccept=strict"),
    libpq: "sslrootcert=system&sslmode=verify-full",
    ..Case::default()
})]
#[case::optional_verification_when_tls_is_offered(Case {
    query: "sslrootcert=ca.pem",
    offered: Some(true),
    mode: Some(SslMode::VerifyFull),
    root: Some("ca.pem"),
    prisma: Some("sslmode=prefer&sslcert=ca.pem&sslaccept=strict"),
    libpq: "sslrootcert=ca.pem&sslmode=verify-full",
    pgbouncer: Some("verify-full"),
    ..Case::default()
})]
#[case::optional_verification_when_tls_is_refused(Case {
    query: "sslmode=prefer&sslaccept=strict&sslcert=ca.pem",
    offered: Some(false),
    mode: Some(SslMode::Disable),
    prisma: Some("sslmode=prefer&sslaccept=strict&sslcert=ca.pem"),
    libpq: "sslmode=disable",
    pgbouncer: Some("disable"),
    ..Case::default()
})]
#[case::libpq_client_certificate_with_its_default_key(Case {
    query: "sslmode=verify-full&sslrootcert=ca.pem&sslcert=client.crt&sslsni=1",
    libpq: "sslmode=verify-full&sslrootcert=ca.pem&sslcert=client.crt&sslsni=1",
    ..Case::default()
})]
#[case::explicit_client_certificate_and_key(Case {
    query: "sslmode=verify-full&sslrootcert=ca.pem&sslcert=client.crt&sslkey=client.key",
    libpq: "sslmode=verify-full&sslrootcert=ca.pem&sslcert=client.crt&sslkey=client.key",
    ..Case::default()
})]
#[case::mandatory_channel_binding(Case {
    query: "sslmode=verify-full&sslrootcert=ca.pem&channel_binding=require",
    prisma: Some("channel_binding=require&sslmode=require&sslcert=ca.pem&sslaccept=strict"),
    libpq: "channel_binding=require&sslrootcert=ca.pem&sslmode=verify-full",
    ..Case::default()
})]
#[tokio::test]
async fn every_tls_contract_case_survives_all_representable_round_trips(#[case] case: Case) {
    let name = case.query;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("postgresql://user@{}/db?", listener.local_addr().unwrap());
    let offered = case.offered;
    let server = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut request = [0; 8];
            stream.read_exact(&mut request).await.unwrap();
            assert_eq!(request, [0, 0, 0, 8, 4, 210, 22, 47]);
            stream
                .write_all(if offered.expect("unexpected probe") {
                    b"S"
                } else {
                    b"N"
                })
                .await
                .unwrap();
        }
    });
    let url = format!("{base}{}", case.query);
    let parsed = DatabaseUrl::parse(WRITER_URL, &url);
    let expected = case.mode.map(|mode| (mode, case.root.map(PathBuf::from)));
    assert_eq!(pool(&url).await, expected, "{name}");

    let libpq = libpq::connect_options(&parsed)
        .unwrap()
        .unwrap()
        .settle()
        .await
        .to_string();
    assert_eq!(libpq, format!("{base}{}", case.libpq), "{name}");
    assert_eq!(pool(&libpq).await, expected, "{name}");

    let prisma = quaint::connect_options(&parsed)
        .ok()
        .map(|options| match options {
            None => url.clone(),
            Some(options) => {
                let ca = options.root_cert.as_ref().map(|ca| ca.path.clone());
                options.pin(ca).to_string()
            }
        });
    assert_eq!(
        prisma,
        case.prisma.map(|query| format!("{base}{query}")),
        "{name}"
    );
    if let Some(prisma) = prisma {
        let mode = case.prisma_mode.or(case.mode);
        assert_eq!(
            pool(&prisma).await,
            mode.map(|m| (m, case.root.map(PathBuf::from))),
            "{name}"
        );
    }

    let ini = pgbouncer::upstream(&parsed, &Overlay::python(1, None))
        .await
        .ok()
        .map(|opts| opts.tls.to_string());
    let expected_ini = case.pgbouncer.map(|mode| {
        let root = case
            .root
            .map(|path| format!("\nserver_tls_ca_file = {path}"))
            .unwrap_or_default();
        format!("server_tls_sslmode = {mode}{root}")
    });
    assert_eq!(ini, expected_ini, "{name}");
    server.abort();
    if let Err(error) = server.await {
        assert!(error.is_cancelled(), "{error}");
    }
}
