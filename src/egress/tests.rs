use std::net::IpAddr;

use super::{NetworkSpec, Pattern, Policy, Seen, private, suggest};

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

#[test]
fn lists_name_hosts_wildcards_and_ports() {
    let p = Policy::of(Some(&NetworkSpec::Hosts(vec![
        "api.rappi.com".into(),
        "*.pythonhosted.org".into(),
        "git.example.com:9418".into(),
    ])));
    let public = [ip("93.184.215.14")];
    assert_eq!(p.decide(&[], "api.rappi.com", 443, &public), Ok(()));
    assert_eq!(p.decide(&[], "files.pythonhosted.org", 443, &public), Ok(()));
    assert!(p.decide(&[], "pythonhosted.org", 443, &public).is_err(), "a wildcard covers subdomains only");
    assert!(p.decide(&[], "api.rappi.com", 8443, &public).is_err(), "no port: 80 and 443 only");
    assert_eq!(p.decide(&[], "git.example.com", 9418, &public), Ok(()));
    assert_eq!(
        p.decide(&[], "evil.example", 443, &public).unwrap_err(),
        "evil.example:443 is not in this plugin's network list"
    );
    // A listed name that resolves to a private address is refused: only `lan:` allows those.
    let nas = Policy::of(Some(&NetworkSpec::Hosts(vec!["nas.home".into()])));
    assert!(nas.decide(&[], "nas.home", 443, &[ip("10.0.0.5")]).is_err());
    assert_eq!(nas.decide(&lan(&["nas.home"]), "nas.home", 443, &[ip("10.0.0.5")]), Ok(()));
    let none = Policy::of(Some(&NetworkSpec::Word("none".into())));
    assert_eq!(none.decide(&[], "api.rappi.com", 443, &public).unwrap_err(), "this plugin has no network");
}

#[test]
fn learn_mode_allows_public_hosts_and_never_private_ones() {
    let learn = Policy::of(None);
    assert_eq!(learn, Policy::Learn);
    assert_eq!(learn.decide(&[], "pypi.org", 443, &[ip("151.101.0.223")]), Ok(()));
    for addr in [
        "127.0.0.1",
        "10.42.42.98",
        "192.168.1.1",
        "172.16.0.1",
        "169.254.169.254",
        "100.64.0.1",
        "::1",
        "fd00::1",
        "fe80::1",
        "::ffff:127.0.0.1",
        "0.0.0.0",
    ] {
        assert!(private(ip(addr)), "{addr} is private");
        assert!(learn.decide(&[], "sneaky.example", 80, &[ip("8.8.8.8"), ip(addr)]).is_err(), "{addr}");
    }
    assert!(!private(ip("8.8.8.8")) && !private(ip("2606:4700::1111")));
}

fn lan(hosts: &[&str]) -> Vec<Pattern> {
    hosts.iter().map(|h| Pattern::parse(h).unwrap()).collect()
}

#[test]
fn private_addresses_need_a_lan_entry_and_a_network_entry_never_grants_them() {
    let listed = |h: &str| Policy::of(Some(&NetworkSpec::Hosts(vec![h.into()])));
    // A public-looking name resolving to the LAN, an IP literal, an IPv4-mapped address.
    for (name, addr) in
        [("nomad.example.com", "10.42.42.98"), ("10.42.42.98", "10.42.42.98"), ("m.lab", "::ffff:10.0.0.1")]
    {
        let p = listed(name);
        assert!(p.decide(&[], name, 443, &[ip(addr)]).unwrap_err().contains("lan:"), "{name}");
        assert_eq!(p.decide(&lan(&[name]), name, 443, &[ip(addr)]), Ok(()), "{name}");
        assert!(
            p.decide(&lan(&["other.example.com"]), name, 443, &[ip(addr)]).is_err(),
            "{name}: another host's entry"
        );
    }
    // A public answer mixed with a private one is private.
    let mixed = [ip("8.8.8.8"), ip("100.64.0.1")];
    assert!(listed("x.example").decide(&[], "x.example", 443, &mixed).is_err());
    assert_eq!(listed("x.example").decide(&lan(&["x.example"]), "x.example", 443, &mixed), Ok(()));
    // Learn mode: refused without an entry; the entry alone is the allow, and its port counts.
    let nomad = [ip("10.42.42.98")];
    assert!(Policy::Learn.decide(&[], "nomad.lab", 4646, &nomad).is_err());
    let entry = lan(&["nomad.lab:4646"]);
    assert_eq!(Policy::Learn.decide(&entry, "nomad.lab", 4646, &nomad), Ok(()));
    assert!(Policy::Learn.decide(&entry, "nomad.lab", 4647, &nomad).is_err(), "another port");
    assert!(Policy::Learn.decide(&entry, "nomad.lab", 443, &nomad).is_err(), "the default ports are not 4646");
    // An entry needs no `network:` line, even with no network at all.
    let none = Policy::of(Some(&NetworkSpec::Word("none".into())));
    assert_eq!(none.decide(&lan(&["nas.home"]), "nas.home", 443, &[ip("10.0.0.5")]), Ok(()));
    // Public hosts are as before.
    assert_eq!(listed("api.example.com").decide(&[], "api.example.com", 443, &[ip("93.184.215.14")]), Ok(()));
}

#[test]
fn lan_lists_are_checked_like_network_lists() {
    assert!(super::check_lan(&["nas.home".into(), "*.lab:8443".into()]).is_ok());
    assert!(super::check_lan(&["http://nas".into()]).is_err());
    assert_eq!(super::lan_patterns(&["ok.lab".into(), "bad/x".into()]).len(), 1);
}

#[test]
fn bad_lists_are_refused_at_load() {
    assert!(NetworkSpec::Hosts(vec!["api.example.com".into(), "*.example.com:8443".into()]).check().is_ok());
    assert!(NetworkSpec::Word("learn".into()).check().is_ok());
    assert!(NetworkSpec::Word("all".into()).check().is_err());
    for bad in ["http://x.com", "x.com/path", "*", "a..b", "x.com:99999", ""] {
        assert!(Pattern::parse(bad).is_err(), "{bad}");
    }
}

#[test]
fn suggestions_keep_what_went_through() {
    let seen = |count, denied| Seen { count, denied, last: 0, reason: None };
    let observed = [
        ("pypi.org:443".to_string(), seen(3, 0)),
        ("files.pythonhosted.org:443".to_string(), seen(9, 0)),
        ("github.com:443".to_string(), seen(1, 0)),
        ("example.com:8080".to_string(), seen(2, 0)),
        ("10.0.0.1:443".to_string(), seen(4, 4)),
    ]
    .into_iter()
    .collect();
    assert_eq!(suggest(&observed), ["example.com:8080", "files.pythonhosted.org", "github.com", "pypi.org"]);
}

mod live {
    use std::{ffi::OsString, path::PathBuf};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::super::{Egress, Pattern, Policy, jail::Jail, observed, suggest, suggest_lan};

    /// An origin on 127.0.0.1 that answers every request with `hello`.
    async fn origin() -> u16 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut c, _)) = listener.accept().await else { continue };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = c.read(&mut buf).await;
                    let _ =
                        c.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\nconnection: close\r\n\r\nhello").await;
                });
            }
        });
        port
    }

    fn listed(host_port: &str) -> Policy {
        Policy::Allow(vec![Pattern::parse(host_port).unwrap()])
    }

    fn lan(host_port: &str) -> Vec<Pattern> {
        vec![Pattern::parse(host_port).unwrap()]
    }

    #[tokio::test]
    async fn the_proxy_lets_through_only_what_the_policy_allows_and_records_it() {
        let store = crate::memory::open("memory").unwrap();
        let e = Egress::new(Some(store.clone()), Jail::Off, vec![], vec![]).await.unwrap();
        let port = origin().await;

        // Learning never reaches the Composer's own machine.
        let learner = e.net("proxy-learner", (Policy::Learn, vec![]), None, None, None).unwrap();
        let r = learner.http.get(format!("http://127.0.0.1:{port}/")).send().await.unwrap();
        assert_eq!(r.status(), 403);
        assert!(r.text().await.unwrap().contains("private address"));

        // A listed host goes through, by the name listed only.
        let lister = e
            .net(
                "proxy-lister",
                (listed(&format!("localhost:{port}")), lan(&format!("localhost:{port}"))),
                None,
                None,
                None,
            )
            .unwrap();
        let r = lister.http.get(format!("http://localhost:{port}/x?y=1")).send().await.unwrap();
        assert_eq!((r.status().as_u16(), r.text().await.unwrap()), (200, "hello".to_string()));
        let r = lister.http.get(format!("http://127.0.0.1:{port}/")).send().await.unwrap();
        assert_eq!(r.status(), 403);

        let seen = observed(store.as_ref(), "proxy-lister");
        assert_eq!(seen[&format!("localhost:{port}")].count, 1);
        assert_eq!(seen[&format!("127.0.0.1:{port}")].denied, 1, "{seen:?}");
        assert_eq!(suggest(&seen), [format!("localhost:{port}")]);

        // Without the plugin's password the proxy does not serve.
        let stranger = reqwest::Client::builder()
            .proxy(reqwest::Proxy::all(format!("http://proxy-lister:guess@127.0.0.1:{}", e.port)).unwrap())
            .build()
            .unwrap();
        assert_eq!(stranger.get(format!("http://localhost:{port}/")).send().await.unwrap().status(), 407);
    }

    #[tokio::test]
    async fn only_a_lan_entry_reaches_the_private_network_and_a_change_applies_at_once() {
        let store = crate::memory::open("memory").unwrap();
        let e = Egress::new(Some(store.clone()), Jail::Off, vec![], vec![]).await.unwrap();
        let port = origin().await;
        let by_name = format!("http://localhost:{port}/");
        let by_ip = format!("http://127.0.0.1:{port}/");
        let status = |net: &composer_sdk::Net, url: &str| {
            let (c, url) = (net.http.clone(), url.to_string());
            async move { c.get(url).send().await.unwrap().status().as_u16() }
        };
        let entry = || lan(&format!("localhost:{port}"));
        // A network entry alone grants nothing: a name, an IP literal, learn mode.
        let by_list = e.net("lan-list", (listed(&format!("localhost:{port}")), vec![]), None, None, None).unwrap();
        assert_eq!(status(&by_list, &by_name).await, 403);
        let ip_list = e.net("lan-ip", (listed(&format!("127.0.0.1:{port}")), vec![]), None, None, None).unwrap();
        assert_eq!(status(&ip_list, &by_ip).await, 403);
        let learner = e.net("lan-learner", (Policy::Learn, vec![]), None, None, None).unwrap();
        assert_eq!(status(&learner, &by_name).await, 403);
        // The lan entry is the allow, with or without a network line; other private hosts stay out.
        let learn_lan = e.net("lan-learn", (Policy::Learn, entry()), None, None, None).unwrap();
        assert_eq!(status(&learn_lan, &by_name).await, 200);
        assert_eq!(status(&learn_lan, &by_ip).await, 403, "127.0.0.1 is another host");
        let wrong_port =
            e.net("lan-port", (Policy::Learn, lan(&format!("localhost:{}", port ^ 1))), None, None, None).unwrap();
        assert_eq!(status(&wrong_port, &by_name).await, 403);
        // Taking the entry away from a connected server: the very next connection is refused.
        e.update("lan-learn", (Policy::Learn, vec![]));
        assert_eq!(status(&learn_lan, &by_name).await, 403);
        e.update("lan-learn", (Policy::Learn, entry()));
        assert_eq!(status(&learn_lan, &by_name).await, 200);
        // A full manager reads the private hosts that were refused as suggestions.
        let seen = observed(store.as_ref(), "lan-list");
        assert_eq!(suggest_lan(&seen), [format!("localhost:{port}")]);
        assert!(suggest(&seen).is_empty());
    }

    /// The jails this platform has: Seatbelt on macOS; bubblewrap on Linux, and gVisor where
    /// `COMPOSER_TEST_GVISOR=1` says runsc is installed (CI).
    fn jails() -> Vec<Jail> {
        if cfg!(target_os = "macos") {
            return vec![Jail::Seatbelt];
        }
        let mut out = vec![Jail::Bwrap];
        if std::env::var("COMPOSER_TEST_GVISOR").is_ok_and(|v| v == "1") {
            let runsc = which("runsc").expect("COMPOSER_TEST_GVISOR=1 but runsc is not on PATH");
            out.push(Jail::Gvisor(runsc));
        }
        out
    }

    fn which(program: &str) -> Option<PathBuf> {
        std::env::split_paths(&std::env::var_os("PATH")?).map(|d| d.join(program)).find(|p| p.is_file())
    }

    /// The test binary stands in for `composer egress-shim`.
    fn test_shim() -> Vec<OsString> {
        let exe = std::env::current_exe().unwrap();
        [exe.into_os_string()]
            .into_iter()
            .chain(
                ["egress::tests::live::shim_entry", "--exact", "--nocapture", "--test-threads=1", "-q"]
                    .map(OsString::from),
            )
            .collect()
    }

    /// Not a test: the forwarder inside a jail when tests run one.
    #[test]
    fn shim_entry() {
        if std::env::var_os("COMPOSER_EGRESS_SHIM").is_some() {
            let args: Vec<String> = std::env::args().skip(1).collect();
            super::super::jail::shim_main(&args);
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn plugin_processes_reach_only_the_proxy_and_not_the_composer_data() {
        let port = origin().await;
        for jail in jails() {
            let name = format!("jailed-{}", jail.name());
            let base = std::env::temp_dir().join(format!("composer-jail-test-{}-{}", std::process::id(), jail.name()));
            let (home, data) = (base.join("home"), base.join("data"));
            std::fs::create_dir_all(&home).unwrap();
            std::fs::create_dir_all(&data).unwrap();
            std::fs::write(data.join("composer.db"), "secret").unwrap();
            let e = Egress::new(None, jail.clone(), vec![data.clone()], test_shim()).await.unwrap();
            let mut net = e
                .net(
                    &name,
                    (listed(&format!("localhost:{port}")), lan(&format!("localhost:{port}"))),
                    Some(&home),
                    None,
                    None,
                )
                .unwrap();
            net.env.push(("COMPOSER_EGRESS_SHIM".into(), "1".into()));
            let script = format!(
                "curl -s -m 10 http://localhost:{port}/via-proxy; echo; \
                 curl -s -m 3 --noproxy '*' http://127.0.0.1:{port}/direct >/dev/null && echo DIRECT-OK || echo DIRECT-BLOCKED; \
                 cat {db} >/dev/null 2>&1 && echo DATA-READ || echo DATA-HIDDEN; \
                 echo kept > {home}/note",
                db = data.join("composer.db").display(),
                home = home.display(),
            );
            let out = net
                .command("/bin/sh")
                .args(["-c", &script])
                .env("PATH", std::env::var_os("PATH").unwrap())
                .output()
                .await
                .unwrap();
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(out.status.success(), "{}: {stdout}\n{stderr}", jail.name());
            // The test runner standing in for the forwarder prints its banner first.
            let lines: Vec<&str> = stdout.lines().filter(|l| !l.is_empty() && !l.starts_with("running ")).collect();
            assert_eq!(lines, ["hello", "DIRECT-BLOCKED", "DATA-HIDDEN"], "{}: {stderr}", jail.name());
            assert_eq!(
                std::fs::read_to_string(home.join("note")).unwrap(),
                "kept\n",
                "{}: the home is the plugin's",
                jail.name()
            );
            assert_eq!(std::fs::read_to_string(data.join("composer.db")).unwrap(), "secret");
            let _ = std::fs::remove_dir_all(&base);
        }
    }

    /// A server on its own image: busybox's userland, not the host's, with the network still
    /// only through the proxy and its home still its own. Needs gVisor and crane (CI).
    #[tokio::test(flavor = "multi_thread")]
    async fn a_server_runs_on_its_own_image() {
        let Some(runsc) = jails().into_iter().find_map(|j| match j {
            Jail::Gvisor(r) => Some(r),
            _ => None,
        }) else {
            return;
        };
        let base = std::env::temp_dir().join(format!("composer-image-test-{}", std::process::id()));
        let home = base.join("home");
        std::fs::create_dir_all(&home).unwrap();
        let mut image = crate::images::ensure_in(&base.join("images"), "docker.io/library/busybox:1.36").await.unwrap();
        // A working folder that exists only in the image (as rustfs/mcp's /app does).
        image.workdir = Some("/etc".into());
        let port = origin().await;
        let e = Egress::new(None, Jail::Gvisor(runsc), vec![], test_shim()).await.unwrap();
        let mut net = e
            .net(
                "imaged",
                (listed(&format!("localhost:{port}")), lan(&format!("localhost:{port}"))),
                Some(&home),
                None,
                Some(&image),
            )
            .unwrap();
        net.env.push(("COMPOSER_EGRESS_SHIM".into(), "1".into()));
        let script = format!(
            "pwd; busybox | head -1; wget -qO- http://localhost:{port}/via-proxy; echo; echo kept > {home}/note",
            home = home.display()
        );
        let path = image.env.iter().find(|(k, _)| k == "PATH").map(|(_, v)| v.clone()).unwrap();
        let out = net.command("/bin/sh").args(["-c", &script]).env("PATH", path).output().await.unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let lines: Vec<&str> = stdout.lines().filter(|l| !l.is_empty() && !l.starts_with("running ")).collect();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(lines.first(), Some(&"/etc"), "starts in the image's working folder: {stdout}\n{stderr}");
        assert!(lines.get(1).is_some_and(|l| l.starts_with("BusyBox v1.36")), "{stdout}");
        assert_eq!(lines.get(2), Some(&"hello"), "{stdout}");
        assert_eq!(std::fs::read_to_string(home.join("note")).unwrap(), "kept\n");
        let _ = std::fs::remove_dir_all(&base);
    }
}
