#[derive(Debug)]
pub(crate) struct Directive {
    pub(crate) words: Vec<String>,
    pub(crate) children: Option<Vec<Directive>>,
}

impl Directive {
    pub(crate) fn is(&self, name: &str) -> bool {
        self.words.first().is_some_and(|word| word == name)
    }

    fn children(&self) -> &[Self] {
        self.children.as_deref().unwrap_or_default()
    }
}

pub(super) fn certbot_tls_options_only(nodes: &[Directive]) -> bool {
    nodes.iter().all(|node| {
        node.children.is_none()
            && node.words.len() >= 2
            && matches!(
                node.words[0].as_str(),
                "ssl_session_cache"
                    | "ssl_session_timeout"
                    | "ssl_session_tickets"
                    | "ssl_protocols"
                    | "ssl_prefer_server_ciphers"
                    | "ssl_ciphers"
            )
    })
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Token {
    Word(String),
    End,
    Open,
    Close,
}

pub(crate) fn tokenize(input: &str) -> Result<Vec<Token>, ()> {
    let mut tokens = Vec::new();
    let mut chars = input.chars().peekable();
    let mut word = String::new();
    let mut quoted = None;
    let mut in_word = false;
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            let next = chars.next().ok_or(())?;
            // Keep escape syntax as an opaque part of the argument. It cannot match a
            // managed include, server name, or any protected directive argument.
            word.push(ch);
            word.push(next);
            in_word = true;
        } else if let Some(quote) = quoted {
            if ch == quote {
                quoted = None;
            } else {
                word.push(ch);
            }
        } else if ch == '\'' || ch == '"' {
            quoted = Some(ch);
            in_word = true;
        } else if ch == '$' && chars.peek() == Some(&'{') {
            word.push_str("${");
            chars.next();
            while chars
                .peek()
                .is_some_and(|ch| ch.is_ascii_alphanumeric() || *ch == '_')
            {
                word.push(chars.next().ok_or(())?);
            }
            if chars.next() != Some('}') {
                return Err(());
            }
            word.push('}');
            in_word = true;
        } else if ch.is_ascii_whitespace()
            || matches!(ch, ';' | '{' | '}')
            || (ch == '#' && !in_word)
        {
            if in_word {
                tokens.push(Token::Word(std::mem::take(&mut word)));
            }
            in_word = false;
            match ch {
                ';' => tokens.push(Token::End),
                '{' => tokens.push(Token::Open),
                '}' => tokens.push(Token::Close),
                '#' => {
                    for rest in chars.by_ref() {
                        if rest == '\n' {
                            break;
                        }
                    }
                }
                _ => {}
            }
        } else {
            word.push(ch);
            in_word = true;
        }
    }
    if quoted.is_some() || in_word || tokens.len() > 8192 {
        return Err(());
    }
    Ok(tokens)
}

pub(crate) fn parse(
    tokens: &mut std::vec::IntoIter<Token>,
    depth: usize,
) -> Result<Vec<Directive>, ()> {
    if depth > 20 {
        return Err(());
    }
    let mut directives = Vec::new();
    let mut words = Vec::new();
    while let Some(token) = tokens.next() {
        match token {
            Token::Word(word) => words.push(word),
            Token::End | Token::Open if !words.is_empty() => directives.push(Directive {
                words: std::mem::take(&mut words),
                children: if token == Token::Open {
                    Some(parse(tokens, depth + 1)?)
                } else {
                    None
                },
            }),
            Token::Close if words.is_empty() && depth > 0 => return Ok(directives),
            _ => return Err(()),
        }
    }
    if depth == 0 && words.is_empty() {
        Ok(directives)
    } else {
        Err(())
    }
}

fn count_include(nodes: &[Directive], path: &str) -> usize {
    nodes
        .iter()
        .map(|node| {
            usize::from(node.is("include") && node.words.get(1).is_some_and(|value| value == path))
                + count_include(node.children(), path)
        })
        .sum()
}

fn nested_header_override(nodes: &[Directive]) -> bool {
    nodes.iter().any(|node| {
        node.is("add_header")
            || node.is("add_header_inherit")
            || nested_header_override(node.children())
    })
}

fn serves_port(server: &Directive, port: u16) -> bool {
    server.children().iter().any(|node| {
        node.is("listen")
            && node.words.get(1).is_some_and(|address| {
                address
                    .rsplit(':')
                    .next()
                    .and_then(|port| port.parse::<u16>().ok())
                    == Some(port)
            })
            && node.words.iter().any(|word| word == "ssl")
    })
}

fn server_name_matches(server: &Directive, host: &str) -> bool {
    server.children().iter().any(|node| {
        node.is("server_name")
            && node.words[1..]
                .iter()
                .any(|word| word.trim_end_matches('.').eq_ignore_ascii_case(host))
    })
}

pub(super) fn safe_vhost(roots: &[Directive], host: &str, port: u16, include: &str) -> bool {
    if count_include(roots, include) != 1 {
        return false;
    }
    let Some(http) = roots.iter().find(|node| node.is("http")) else {
        return false;
    };
    let mut servers = http.children().iter().filter(|server| {
        server.is("server") && serves_port(server, port) && server_name_matches(server, host)
    });
    let Some(server) = servers.next() else {
        return false;
    };
    if servers.next().is_some()
        || !server.children().iter().any(|node| {
            node.is("include") && node.words.get(1).is_some_and(|value| value == include)
        })
    {
        return false;
    }
    let names: Vec<_> = server
        .children()
        .iter()
        .filter(|node| node.is("server_name"))
        .collect();
    if names.len() != 1 || names[0].words.len() != 2 || names[0].words[1] != host {
        return false;
    }
    if http
        .children()
        .iter()
        .chain(server.children())
        .any(|node| node.is("add_header_inherit"))
    {
        return false;
    }
    let own_headers = server.children().iter().any(|node| node.is("add_header"));
    if !own_headers && http.children().iter().any(|node| node.is("add_header")) {
        return false;
    }
    !server.children().iter().any(|node| {
        nested_header_override(node.children())
            || (node.is("add_header")
                && node.words.get(1).is_some_and(|header| {
                    header.eq_ignore_ascii_case("x-frame-options")
                        || (header.eq_ignore_ascii_case("content-security-policy")
                            && node.words.get(2).is_none_or(|value| {
                                value.contains('$') || super::has_frame_policy(value)
                            }))
                }))
    })
}

pub(super) fn managed_include_offsets<'a>(
    input: &'a str,
    host: &'a str,
) -> impl Iterator<Item = (usize, &'a str)> + 'a {
    let mut offset = 0;
    input.split_inclusive('\n').filter_map(move |line| {
        offset += line.len();
        let code = line.split('#').next().unwrap_or("").trim();
        let directive = code.strip_suffix(';')?;
        let mut words = directive.split_ascii_whitespace();
        if !line.ends_with('\n')
            || words.next()? != "server_name"
            || words.next()? != host
            || words.next().is_some()
        {
            return None;
        }
        let padding = line.len() - line.trim_start_matches([' ', '\t']).len();
        Some((offset, &line[..padding]))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    const INCLUDE: &str = "/etc/nginx/kawalops-managed/one.test.conf";

    #[test]
    fn certbot_options_cannot_expand_includes_or_change_header_topology() {
        let validate = |configuration: &str| {
            let tokens = tokenize(configuration).unwrap();
            certbot_tls_options_only(&parse(&mut tokens.into_iter(), 0).unwrap())
        };
        assert!(validate(concat!(
            "ssl_session_cache shared:TestSSL:2m;\n",
            "ssl_session_timeout 20m;\n",
            "ssl_session_tickets off;\n",
            "ssl_protocols TLSv1.2 TLSv1.3;\n",
            "ssl_prefer_server_ciphers on;\n",
            "ssl_ciphers 'ECDHE-RSA-AES128-GCM-SHA256';\n",
        )));
        assert!(!validate("include /etc/nginx/unrelated.conf;"));
        assert!(!validate(
            "ssl_certificate_key /etc/letsencrypt/live/example/privkey.pem;"
        ));
        assert!(!validate("add_header X-Frame-Options DENY;"));
        assert!(!validate("location / { ssl_session_tickets off; }"));
    }

    #[test]
    fn finds_exact_server_name_lines_without_selecting_aliases_or_comments() {
        let raw = "# server_name one.test;\n    server_name one.test alias.test;\n\tserver_name one.test; # production\n";
        let offsets = managed_include_offsets(raw, "one.test").collect::<Vec<_>>();
        assert_eq!(offsets, [(raw.len(), "\t")]);
    }

    fn authorizes(configuration: &str) -> bool {
        let tokens = tokenize(configuration).unwrap();
        let roots = parse(&mut tokens.into_iter(), 0).unwrap();
        safe_vhost(&roots, "one.test", 443, INCLUDE)
    }

    #[test]
    fn requires_one_exact_server_and_preserves_existing_header_scope() {
        let server = format!("server {{ listen 443 ssl; server_name one.test; add_header Content-Security-Policy \"default-src 'self'; object-src 'none'\"; include {INCLUDE}; }}");
        let peer = "server { listen 443 ssl; server_name two.test; }";
        assert!(authorizes(&format!("http {{ {server} {peer} }}")));
        assert!(!authorizes(&format!("http {{ {server} {server} }}")));
        assert!(!authorizes(&format!(
            "http {{ {server} include {INCLUDE}; }}"
        )));
        let inherited =
            format!("server {{ listen 443 ssl; server_name one.test; include {INCLUDE}; }}");
        assert!(!authorizes(&format!(
            "http {{ add_header X-Content-Type-Options nosniff; {inherited} }}"
        )));
        let child = format!("server {{ listen 443 ssl; server_name one.test; include {INCLUDE}; location / {{ add_header Cache-Control private; }} }}");
        assert!(!authorizes(&format!("http {{ {child} }}")));
    }
}
