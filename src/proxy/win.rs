use super::matcher::Builder;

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

pub(super) fn normalize_proxy_override(value: &str) -> String {
    value
        .split(';')
        .map(|entry| {
            let entry = entry.trim();
            ipv4_wildcard_to_cidr(entry).unwrap_or_else(|| entry.to_string())
        })
        .collect::<Vec<_>>()
        .join(",")
        .replace("*.", "")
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
    let separator = |c: char| c == ';' || c.is_ascii_whitespace();
    let value = value.trim_matches(separator);

    // Read protocol assignments from the right so the last one wins without
    // overwriting environment variables or splitting credentials at ';'.
    let mut end = value.len();
    for (index, _) in value.rmatch_indices('=') {
        let prefix = value[..index].trim_end();
        let key = prefix.rsplit(separator).next().unwrap_or_default();
        if key.contains('=') {
            continue;
        }
        let proxy = value[index + 1..end].trim_matches(separator);

        if key.eq_ignore_ascii_case("http") {
            set_proxy(&mut builder.http, proxy);
        } else if key.eq_ignore_ascii_case("https") {
            set_proxy(&mut builder.https, proxy);
        } else if key.eq_ignore_ascii_case("socks") {
            if cfg!(feature = "socks") && builder.all.is_empty() && !proxy.is_empty() {
                // WinINet defaults to SOCKS4 for an unqualified address.
                builder.all = if proxy.contains("://") {
                    proxy.to_owned()
                } else {
                    format!("socks4://{proxy}")
                };
            }
        } else if proxy.contains('@') {
            // An '=' in the userinfo belongs to the address.
            continue;
        }
        end = prefix.len() - key.len();
    }

    if end == value.len() {
        set_proxy(&mut builder.http, value);
        set_proxy(&mut builder.https, value);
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

    if builder.no.is_empty()
        && let Ok(val) = settings.get_string("ProxyOverride")
    {
        builder.no = normalize_proxy_override(&val);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_server() {
        let mut builder = Builder::default();
        apply_proxy_server(&mut builder, "http=web:80;https=secure:443;ftp=unused:21");
        assert_eq!(builder.http, "web:80");
        assert_eq!(builder.https, "secure:443");

        let mut builder = Builder::default().http("env:80").all("fallback:80");
        let proxy = "https://user:p;ss=word@proxy:8443";
        apply_proxy_server(&mut builder, proxy);
        assert_eq!(builder.http, "env:80");
        assert_eq!(builder.https, proxy);
        assert_eq!(builder.all, "fallback:80");
    }

    #[test]
    fn socks_proxies() {
        let mut builder = Builder::default();
        apply_proxy_server(&mut builder, "http=socks5h://web:1080 socks=local:1080");
        if cfg!(feature = "socks") {
            assert_eq!(builder.http, "socks5h://web:1080");
            assert_eq!(builder.all, "socks4://local:1080");
        } else {
            assert!(builder.http.is_empty());
            assert!(builder.all.is_empty());
        }
    }
}
