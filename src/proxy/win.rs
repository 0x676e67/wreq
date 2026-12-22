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

pub(super) fn apply_proxy_server(builder: &mut Builder, value: &str) {
    let mut http = None;
    let mut https = None;
    let mut shared = None;
    let mut socks = None;

    for entry in value.split(';').map(str::trim) {
        let entry = entry.strip_suffix('/').unwrap_or(entry);
        if entry.is_empty() {
            continue;
        }

        // An explicit proxy URI can contain '=' in its credentials.
        let (scheme, proxy) = match entry.split_once('=') {
            Some((scheme, proxy)) if !scheme.contains(':') => (scheme.trim(), proxy.trim()),
            _ => {
                shared = Some(entry);
                continue;
            }
        };
        if proxy.is_empty() {
            continue;
        }

        // The key selects the destination. The proxy URI determines the transport.
        if scheme.eq_ignore_ascii_case("http") {
            http = Some(proxy);
        } else if scheme.eq_ignore_ascii_case("https") {
            https = Some(proxy);
        } else if scheme.eq_ignore_ascii_case("socks") {
            socks = Some(proxy);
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
