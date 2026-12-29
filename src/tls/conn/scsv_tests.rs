use super::*;

fn sends_scsv(options: TlsOptions) -> bool {
    let connector = TlsConnector::builder().build(Cow::Owned(options)).unwrap();
    let mut ssl = connector
        .setup_ssl(Uri::from_static("https://example.com"))
        .unwrap();
    ssl.set_mode(SslMode::empty())
        .contains(SslMode::SEND_RENEGOTIATION_SCSV)
}

#[test]
fn renegotiation_scsv_is_opt_in() {
    assert!(!sends_scsv(TlsOptions::default()));
    assert!(sends_scsv(
        TlsOptions::builder().renegotiation_scsv(true).build()
    ));
}

#[test]
fn disabled_renegotiation_overrides_scsv() {
    for options in [
        TlsOptions::builder()
            .renegotiation(false)
            .renegotiation_scsv(true)
            .build(),
        TlsOptions::builder()
            .renegotiation_scsv(true)
            .renegotiation(false)
            .build(),
    ] {
        assert!(!sends_scsv(options));
    }
}
