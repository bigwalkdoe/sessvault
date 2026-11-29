use scraper::{Html, Selector};

pub fn html_to_markdown(html: &str, max_chars: usize) -> String {
    // Basic sanitization: remove script/style/svg/nav/footer/iframe/noscript
    let _doc = Html::parse_document(html);
    // Simple approach: use htmd on cleaned html
    let cleaned = strip_tags(html);
    let md = htmd::convert(&cleaned).unwrap_or_else(|_| cleaned.clone());
    truncate_clean(&md, max_chars)
}

pub fn html_to_links(html: &str, base: &str, max_chars: usize) -> String {
    let doc = Html::parse_document(html);
    let sel = Selector::parse("a[href]").unwrap();
    let mut out = String::new();
    let base_url = url::Url::parse(base).ok();
    for el in doc.select(&sel) {
        let href = el.value().attr("href").unwrap_or("");
        let text = el.text().collect::<Vec<_>>().join(" ").trim().to_string();
        if href.is_empty() || text.is_empty() {
            continue;
        }
        let resolved = base_url
            .as_ref()
            .and_then(|b| b.join(href).ok())
            .map(|u| u.to_string())
            .unwrap_or_else(|| href.to_string());
        let line = format!(
            "- [{}]({})\n",
            text.replace('[', "(").replace(']', ")"),
            resolved
        );
        if out.len() + line.len() > max_chars {
            break;
        }
        out.push_str(&line);
    }
    if out.is_empty() {
        "(no links found)".to_string()
    } else {
        out
    }
}

fn strip_tags(html: &str) -> String {
    // crude but effective: remove script/style/svg/nav/footer/iframe/noscript blocks
    let mut s = html.to_string();
    for tag in [
        "script", "style", "svg", "nav", "footer", "iframe", "noscript",
    ] {
        let re_open = format!("<{}", tag);
        let re_close = format!("</{}>", tag);
        loop {
            let lower = s.to_lowercase();
            let Some(start) = lower.find(&re_open) else {
                break;
            };
            let Some(end_rel) = lower[start..].find(&re_close) else {
                s.truncate(start);
                break;
            };
            let end = start + end_rel + re_close.len();
            s.replace_range(start..end, "");
        }
    }
    s
}

fn truncate_clean(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let mut out = String::new();
    for (i, ch) in s.chars().enumerate() {
        if i >= max_chars {
            break;
        }
        out.push(ch);
    }
    out.push_str("\n\n[truncated]");
    out
}
