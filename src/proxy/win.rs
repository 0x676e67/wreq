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

fn proxy_assignment(input: &str) -> Option<(&str, &str)> {
    let (key, address) = input.split_once('=')?;
    let key = key.trim_ascii_end();
    if key.is_empty()
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return None;
    }
    Some((key, address))
}

// Reserve WinINet protocol names so that '=' in a username remains part of
// the address. FTP and Gopher entries are recognized but never used.
fn windows_protocol(key: &str) -> Option<&'static str> {
    ["http", "https", "socks", "ftp", "gopher"]
        .into_iter()
        .find(|protocol| key.eq_ignore_ascii_case(protocol))
}

// WinINet accepts both semicolons and whitespace between entries.
fn proxy_entries(mut input: &str) -> impl Iterator<Item = (&str, &str)> {
    std::iter::from_fn(move || {
        let entry = input.trim_start_matches(|c: char| c == ';' || c.is_ascii_whitespace());
        let (key, value) = proxy_assignment(entry).unwrap_or(("", entry));
        let address = value.trim_ascii_start();
        if address.len() < value.len()
            && let Some((next, _)) = proxy_assignment(address)
            && windows_protocol(next).is_some()
        {
            // An empty value followed by another entry, e.g. "http= https=proxy".
            input = address;
            return Some((key, ""));
        }
        let token = address.split_ascii_whitespace().next()?;

        // A semicolon before '@' can be part of the credentials. A new
        // protocol assignment starts another entry even if it has credentials.
        let mut host_start = 0;
        if let Some((user, _)) = token.split_once('@')
            && !user
                .split(';')
                .skip(1)
                .filter_map(proxy_assignment)
                .any(|(key, _)| windows_protocol(key).is_some())
        {
            host_start = user.len() + 1;
        }
        let len = token[host_start..]
            .find(';')
            .map_or(token.len(), |i| host_start + i);
        let (proxy, rest) = address.split_at(len);
        input = rest;
        let (protocol, proxy) = match windows_protocol(key) {
            Some(protocol) => (protocol, proxy),
            None if key.is_empty() => ("", proxy),
            None if proxy.contains('@') && !proxy.contains("://") => {
                ("", &entry[..entry.len() - rest.len()])
            }
            None => (key, proxy),
        };
        let proxy = proxy.strip_suffix('/').unwrap_or(proxy);
        Some((protocol, proxy))
    })
}

pub(super) fn apply_proxy_server(builder: &mut Builder, value: &str) {
    let mut http = None;
    let mut https = None;
    let mut shared = None;
    let mut socks = None;

    for (protocol, proxy) in proxy_entries(value) {
        if proxy.is_empty() {
            continue;
        }

        if !cfg!(feature = "socks")
            && let Some((scheme, _)) = proxy.split_once("://")
            && !scheme.eq_ignore_ascii_case("http")
            && !scheme.eq_ignore_ascii_case("https")
        {
            continue;
        }

        // The key selects the destination. The proxy URI determines the transport.
        match protocol {
            "http" => http = Some(proxy),
            "https" => https = Some(proxy),
            "socks" => socks = Some(proxy),
            "" => shared = Some(proxy),
            _ => {}
        }
    }

    // A single Windows proxy still takes precedence over ALL_PROXY.
    if builder.http.is_empty()
        && let Some(proxy) = http.or(shared)
    {
        builder.http = proxy.to_owned();
    }
    if builder.https.is_empty()
        && let Some(proxy) = https.or(shared)
    {
        builder.https = proxy.to_owned();
    }
    if cfg!(feature = "socks")
        && builder.all.is_empty()
        && let Some(proxy) = socks
    {
        builder.all = if proxy.contains("://") {
            proxy.to_owned()
        } else {
            // WinINet uses SOCKS4 for an unqualified SOCKS proxy.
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

    if builder.no.is_empty()
        && let Ok(val) = settings.get_string("ProxyOverride")
    {
        builder.no = normalize_proxy_override(&val);
    }
}
