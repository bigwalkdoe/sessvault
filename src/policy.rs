use crate::error::{Result, SessvaultError};
use url::Url;

pub fn parse_url(input: &str) -> Result<Url> {
    let u = Url::parse(input).map_err(|e| SessvaultError::InvalidUrl(e.to_string()))?;
    match u.scheme() {
        "http" | "https" => Ok(u),
        other => Err(SessvaultError::InvalidUrl(format!(
            "unsupported scheme '{}'; only http/https allowed",
            other
        ))),
    }
}

/// Normalize a domain pattern into a host pattern (no scheme, lowercased).
pub fn normalize_pattern(pattern: &str) -> String {
    let mut p = pattern.trim().to_lowercase();
    // strip scheme
    if let Some(idx) = p.find("://") {
        p = p[idx + 3..].to_string();
    } else if p.starts_with("//") {
        p = p[2..].to_string();
    }
    // strip trailing slash/path
    if let Some(idx) = p.find('/') {
        p = p[..idx].to_string();
    }
    // strip port
    if let Some(idx) = p.rfind(':') {
        // only if after host
        p = p[..idx].to_string();
    }
    p
}

pub fn host_of(url: &Url) -> String {
    url.host_str().unwrap_or("").to_lowercase()
}

/// Registrable domain (eTLD+1) derived from the Public Suffix List.
///
/// Returns `None` when the host is itself a public suffix (e.g. `co.uk`),
/// so callers can fail closed instead of widening scope to the suffix.
pub fn registrable_domain(host: &str) -> Option<String> {
    let host = host.trim_end_matches('.').to_lowercase();
    if host.is_empty() {
        return None;
    }
    if host.parse::<std::net::IpAddr>().is_ok() {
        return Some(host);
    }
    psl::domain_str(&host).map(str::to_string)
}

pub fn default_allowed_domains(url: &Url) -> Vec<String> {
    let host = host_of(url);
    if host.is_empty() {
        return Vec::new();
    }
    let mut out = vec![host.clone()];
    match registrable_domain(&host) {
        Some(reg) if reg != host => out.push(format!("*.{}", reg)),
        Some(_) => out.push(format!("*.{}", host)),
        // Host is a public suffix itself: never widen scope (fail closed).
        None => {}
    }
    out
}

pub fn domain_matches(pattern: &str, host: &str) -> bool {
    let p = normalize_pattern(pattern);
    let h = host.to_lowercase();
    if p.is_empty() {
        return false;
    }
    if p == h {
        return true;
    }
    if let Some(base) = p.strip_prefix("*.") {
        if h == base {
            return true;
        }
        if h.ends_with(&format!(".{}", base)) {
            // ensure boundary: host label boundary already via dot
            return true;
        }
        return false;
    }
    false
}

pub fn is_allowed(url: &Url, allowed: &[String]) -> bool {
    let host = match url.host_str() {
        Some(h) => h.to_lowercase(),
        None => return false,
    };
    // scheme check
    if !matches!(url.scheme(), "http" | "https") {
        return false;
    }
    allowed.iter().any(|p| domain_matches(p, &host))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_matches() {
        assert!(domain_matches("*.example.com", "example.com"));
        assert!(domain_matches("*.example.com", "sub.example.com"));
        assert!(domain_matches("*.example.com", "a.b.example.com"));
        assert!(!domain_matches("*.example.com", "badexample.com"));
        assert!(!domain_matches("*.example.com", "evil.com"));
    }

    #[test]
    fn exact_matches() {
        assert!(domain_matches("example.com", "example.com"));
        assert!(!domain_matches("example.com", "sub.example.com"));
    }

    #[test]
    fn scheme_stripped() {
        assert!(domain_matches("://stripe.com", "stripe.com"));
        assert!(domain_matches("https://stripe.com", "stripe.com"));
    }

    #[test]
    fn invalid_schemes() {
        let u = parse_url("file:///etc/passwd");
        assert!(u.is_err());
        let u = parse_url("javascript:alert(1)");
        assert!(u.is_err());
    }

    #[test]
    fn registrable_domain_basic() {
        assert_eq!(
            registrable_domain("api.stripe.com").as_deref(),
            Some("stripe.com")
        );
        assert_eq!(
            registrable_domain("example.com").as_deref(),
            Some("example.com")
        );
        assert_eq!(
            registrable_domain("a.b.c.example.com").as_deref(),
            Some("example.com")
        );
        // Single-label hosts have no registrable domain; they stay exact-match only.
        assert_eq!(registrable_domain("localhost"), None);
    }

    #[test]
    fn registrable_domain_respects_public_suffix_list() {
        assert_eq!(
            registrable_domain("portal.example.co.uk").as_deref(),
            Some("example.co.uk")
        );
        assert_eq!(
            registrable_domain("shop.example.com.au").as_deref(),
            Some("example.com.au")
        );
        assert_eq!(
            registrable_domain("www.example.co.jp").as_deref(),
            Some("example.co.jp")
        );
    }

    #[test]
    fn registrable_domain_rejects_public_suffix_hosts() {
        assert_eq!(registrable_domain("co.uk"), None);
        assert_eq!(registrable_domain("com"), None);
    }

    #[test]
    fn default_allowed_domains_never_widens_to_public_suffix() {
        let url = parse_url("https://portal.example.co.uk").unwrap();
        let allowed = default_allowed_domains(&url);
        assert!(allowed.iter().any(|p| p == "portal.example.co.uk"));
        assert!(allowed.iter().any(|p| p == "*.example.co.uk"));
        assert!(!allowed.iter().any(|p| p == "*.co.uk"));
    }

    #[test]
    fn default_allowed_domains_includes_registrable() {
        let url = parse_url("https://api.stripe.com/x").unwrap();
        let allowed = default_allowed_domains(&url);
        assert!(allowed.iter().any(|p| p == "api.stripe.com"));
        assert!(allowed.iter().any(|p| p == "*.stripe.com"));
    }

    #[test]
    fn normalize_strips_port_and_path() {
        assert_eq!(
            normalize_pattern("https://stripe.com:443/foo/bar"),
            "stripe.com"
        );
        assert_eq!(normalize_pattern("stripe.com/path"), "stripe.com");
        assert_eq!(normalize_pattern("  HTTPS://Stripe.COM/  "), "stripe.com");
    }

    #[test]
    fn domain_matches_boundary() {
        // no partial-label match
        assert!(!domain_matches("*.example.com", "notexample.com"));
        assert!(!domain_matches("example.com", "sub.example.com"));
    }
}
