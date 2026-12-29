use std::borrow::Cow;

use super::matcher::Builder;

const LOOPBACK_BYPASS: [&str; 4] = ["localhost", "loopback", "127.0.0.1", "::1"];

#[derive(Default)]
struct WinProxyParser<'a> {
    http: Option<&'a str>,
    https: Option<&'a str>,
    all: Option<&'a str>,
    socks: Option<&'a str>,
}

impl<'a> WinProxyParser<'a> {
    fn parse(proxy_server_setting: &'a str) -> Self {
        let mut parsed = Self::default();
        let proxy_server_setting = proxy_server_setting.trim();

        // Keep list delimiters in a standalone URI or user:password@host.
        if let Some((prefix, rest)) = proxy_server_setting.split_once(':')
            && !prefix.contains([';', '='])
        {
            let has_credentials = rest.split_once('@').is_some_and(|(password, host)| {
                !host.contains(';') && password.split(';').skip(1).all(|part| !part.contains('='))
            });
            if rest.starts_with("//") || has_credentials {
                parsed.all = Some(proxy_server_setting);
                return parsed;
            }
        }

        for proxy in proxy_server_setting
            .split(';')
            .map(str::trim)
            .filter(|p| !p.is_empty())
        {
            let Some((scheme, authority)) = proxy.split_once('=') else {
                parsed.all = Some(proxy);
                continue;
            };

            // The key selects the destination. The matcher parses the proxy URI.
            match scheme {
                "http" => parsed.http = Some(authority),
                "https" => parsed.https = Some(authority),
                "socks" => parsed.socks = Some(authority),
                _ => (),
            }
        }

        parsed
    }
}

fn ipv4_wildcard_to_cidr(value: &str) -> Option<String> {
    let parts = value.split('.').collect::<Vec<_>>();
    let wildcard = parts.iter().position(|part| *part == "*")?;

    if wildcard == 0 || wildcard > 3 || parts[wildcard..].iter().any(|part| *part != "*") {
        return None;
    }

    let mut octets = [0; 4];
    for (index, part) in parts[..wildcard].iter().enumerate() {
        octets[index] = part.parse().ok()?;
    }

    Some(format!(
        "{}.{}.{}.{}/{}",
        octets[0],
        octets[1],
        octets[2],
        octets[3],
        wildcard * 8
    ))
}

pub(super) fn apply_proxy_override(builder: &mut Builder, value: &str) {
    let mut no_local = false;
    let mut disable_loopback_bypass = false;
    let mut no = value
        .split(';')
        .map(str::trim)
        .filter_map(|part| {
            if part.is_empty() {
                None
            } else if part.eq_ignore_ascii_case("<local>") {
                no_local = true;
                None
            } else if part.eq_ignore_ascii_case("<-loopback>") {
                disable_loopback_bypass = true;
                None
            } else {
                Some(ipv4_wildcard_to_cidr(part).map_or(Cow::Borrowed(part), Cow::Owned))
            }
        })
        .collect::<Vec<_>>();

    if !disable_loopback_bypass {
        no.extend(LOOPBACK_BYPASS.map(Cow::Borrowed));
    }

    builder.no = no.join(",").replace("*.", "");
    builder.no_local = no_local;
}

fn set_proxy(slot: &mut String, proxy: &str) {
    if !slot.is_empty() || proxy.is_empty() {
        return;
    }
    if !cfg!(feature = "socks")
        && let Some((scheme, _)) = proxy.split_once("://")
        && !scheme.eq_ignore_ascii_case("http")
        && !scheme.eq_ignore_ascii_case("https")
    {
        return;
    }
    *slot = proxy.trim_end_matches('/').to_owned();
}

fn apply_proxy_server(builder: &mut Builder, value: &str) {
    let parsed = WinProxyParser::parse(value);
    if let Some(proxy) = parsed.http.or(parsed.all) {
        set_proxy(&mut builder.http, proxy);
    }
    if let Some(proxy) = parsed.https.or(parsed.all) {
        set_proxy(&mut builder.https, proxy);
    }
    if cfg!(feature = "socks")
        && builder.all.is_empty()
        && let Some(proxy) = parsed.socks.filter(|s| !s.is_empty())
    {
        // WinINet defaults to SOCKS4 for an unqualified address.
        builder.all = if proxy.contains("://") {
            proxy.to_owned()
        } else {
            format!("socks4://{proxy}")
        };
    }
}

#[cfg(windows)]
pub(super) fn with_system(builder: &mut Builder) {
    let Ok(settings) = windows_registry::CURRENT_USER
        .open("Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings")
    else {
        return;
    };

    if settings.get_u32("ProxyEnable").unwrap_or(0) == 0 {
        return;
    }

    if let Ok(val) = settings.get_string("ProxyServer") {
        apply_proxy_server(builder, &val);
    }

    if builder.no.is_empty() {
        let val = settings.get_string("ProxyOverride").unwrap_or_default();
        apply_proxy_override(builder, &val);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_server() {
        let mut builder = Builder::default();
        apply_proxy_server(
            &mut builder,
            "http=web:80; https=secure:443;ftp=u:p@unused:21;",
        );
        assert_eq!(builder.http, "web:80");
        assert_eq!(builder.https, "secure:443");

        for proxy in [
            "https://user:p;ss@proxy:8443/?mode=local",
            "user:p=ss@proxy:3128",
            "user:p;ss@proxy:3128",
        ] {
            let mut builder = Builder::default().http("env:80").all("fallback:80");
            apply_proxy_server(&mut builder, proxy);
            assert_eq!(builder.http, "env:80");
            assert_eq!(builder.https, proxy);
            assert_eq!(builder.all, "fallback:80");
        }
    }

    #[test]
    fn socks_proxies() {
        let mut builder = Builder::default();
        apply_proxy_server(&mut builder, "http=socks5h://web:1080;socks=local:1080");
        if cfg!(feature = "socks") {
            assert_eq!(builder.http, "socks5h://web:1080");
            assert_eq!(builder.all, "socks4://local:1080");
        } else {
            assert!(builder.http.is_empty());
            assert!(builder.all.is_empty());
        }
    }
}
