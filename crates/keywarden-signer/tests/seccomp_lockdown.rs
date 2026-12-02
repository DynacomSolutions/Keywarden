#[cfg(target_os = "linux")]
#[test]
fn seccomp_blocks_af_inet_and_allows_af_unix() {
    use std::net::TcpListener;
    use std::os::unix::net::UnixListener;

    use keywarden_signer::apply_af_unix_only_filter;
    use tempfile::TempDir;

    apply_af_unix_only_filter().expect("install seccomp AF_UNIX-only filter");

    // Creating an IPv4 TCP socket must now be denied by seccomp (EPERM).
    let tcp_err = TcpListener::bind("127.0.0.1:0").expect_err("AF_INET must be blocked");
    assert_eq!(tcp_err.kind(), std::io::ErrorKind::PermissionDenied);

    // Creating a Unix domain socket must still succeed.
    let tmp = TempDir::new().expect("tempdir");
    let sock = tmp.path().join("ok.sock");
    let _listener = UnixListener::bind(&sock).expect("AF_UNIX must still be allowed");
}
