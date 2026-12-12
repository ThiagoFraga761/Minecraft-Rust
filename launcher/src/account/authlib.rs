//! Sign-in through an authentication server of the authlib-injector kind: Ely.by, LittleSkin or
//! a server of the player's own. These speak Yggdrasil, the login API Mojang used before Microsoft
//! accounts, under one API root (<https://github.com/yushijinhun/authlib-injector/wiki>):
//! `{root}/authserver/{authenticate,refresh,validate,invalidate}` and
//! `{root}/sessionserver/session/minecraft/join`. `GET {root}` answers the server's metadata,
//! which the Java game gets beside the agent (`-Dauthlibinjector.yggdrasil.prefetched`).
//!
//! What the player types needn't be the root: a site answers the header
//! `X-Authlib-Injector-API-Location` (ALI) with where its root is (`ely.by` does), and [`resolve`]
//! follows it once.
//!
//! Such an account names the player, never proves the game was bought: it plays beside a
//! Microsoft account that owns the game (the owner gate, `launch_for_game`), never instead of one.
//! The password goes to `/authserver/authenticate` and nowhere else; only the tokens are kept.

use super::{request_to, send, Account, Body, Secrets};
use serde_json::{json, Value};

/// Short names for the servers players ask for most, as typed in the sign-in form.
const KNOWN: &[(&str, &str)] = &[
    ("ely.by", "https://authserver.ely.by/api/authlib-injector"),
    ("elyby", "https://authserver.ely.by/api/authlib-injector"),
    ("littleskin", "https://littleskin.cn/api/yggdrasil"),
    ("littleskin.cn", "https://littleskin.cn/api/yggdrasil"),
];

const INVALID_CREDENTIALS: &str = "Wrong username or password.";
const RATE_LIMITED: &str = "Too many sign-ins in a short time. Wait a minute and try again.";
pub(super) const TOKEN_EXPIRED: &str =
    "Your sign-in at the authentication server expired. Sign in again.";
const NO_PROFILE: &str =
    "This account has no Minecraft profile on that server yet. Create one there, then sign in again.";
const NOT_A_SERVER: &str =
    "That address is not an authlib-injector authentication server (its API root answered no metadata).";

/// The prefix `send` uses when a transport error swallowed the request (DNS refused, TCP reset,
/// TLS negotiation dropped). Matching on the prefix is enough to tell transient from final: HTTP
/// error paths all go through `yggdrasil_error` and never start with this string.
const UNAVAILABLE_PREFIX: &str = "Could not reach ";

/// True when an authlib call failed because the service gave no answer (as opposed to a
/// definitive "no": invalid credentials, expired token, rate-limited, profile missing). Only
/// transient failures are worth retrying.
pub(super) fn is_transient(err: &str) -> bool {
    err.starts_with(UNAVAILABLE_PREFIX)
}

/// `HORIZON_AUTH_RETRIES` extra tries on top of the first call, clamped `0..=5`; default 1,
/// same name the game crates read so operators set it once. `0` means no retry.
pub(super) fn configured_retries() -> u8 {
    std::env::var("HORIZON_AUTH_RETRIES")
        .ok()
        .as_deref()
        .and_then(|s| s.trim().parse::<u8>().ok().map(|n| n.min(5)))
        .unwrap_or(1)
}

/// `HORIZON_AUTH_RETRY_MS` pause between those tries, default 500.
pub(super) fn configured_retry_pause() -> std::time::Duration {
    std::time::Duration::from_millis(
        std::env::var("HORIZON_AUTH_RETRY_MS")
            .ok()
            .as_deref()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(500),
    )
}

/// Retry `op` up to `retries` more times whenever its error is transient; any other answer
/// stands. Same contract as the client's / server's has_joined retry. `0 retries` = call once.
pub(super) fn with_retries<T>(
    mut op: impl FnMut() -> Result<T, String>,
    retries: u8,
    pause: std::time::Duration,
) -> Result<T, String> {
    let mut left = retries;
    loop {
        match op() {
            Err(e) if is_transient(&e) && left > 0 => {
                left -= 1;
                std::thread::sleep(pause);
            }
            result => return result,
        }
    }
}

/// The server's address as the player typed it, made a URL: `https://` when no scheme is given,
/// no trailing slash. Plain `http://` only for this computer: the password must not cross a
/// network in clear.
pub fn normalize(input: &str) -> Result<String, String> {
    let input = input.trim().trim_end_matches('/');
    if input.is_empty() {
        return Err("Type the authentication server's address.".into());
    }
    if let Some((_, root)) = KNOWN.iter().find(|(k, _)| k.eq_ignore_ascii_case(input)) {
        return Ok((*root).to_owned());
    }
    let url = if input.contains("://") {
        input.to_owned()
    } else {
        format!("https://{input}")
    };
    let lower = url.to_ascii_lowercase();
    if lower.starts_with("https://") {
        return Ok(url);
    }
    if lower.starts_with("http://") {
        let host = host_of(&url);
        let local = host == "localhost"
            || host.starts_with("127.")
            || host == "[::1]"
            || host.ends_with(".localhost");
        if local {
            return Ok(url);
        }
        return Err("Use an https:// address: the password must not travel unencrypted.".into());
    }
    Err("The address must start with https://.".into())
}

/// `host` of `scheme://host[:port]/path`, lowercase, without the port.
fn host_of(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let authority = rest.split('/').next().unwrap_or("");
    let host = if authority.starts_with('[') {
        authority
            .split(']')
            .next()
            .map(|h| format!("{h}]"))
            .unwrap_or_default()
    } else {
        authority.split(':').next().unwrap_or("").to_owned()
    };
    host.to_ascii_lowercase()
}

/// `scheme://authority` of a URL.
fn origin_of(url: &str) -> &str {
    let Some(scheme_end) = url.find("://") else {
        return url;
    };
    let after = scheme_end + 3;
    match url[after..].find('/') {
        Some(slash) => &url[..after + slash],
        None => url,
    }
}

/// Where an ALI header points, from the page that sent it: an absolute URL, a path from the
/// origin, or a path beside the page.
pub(crate) fn follow_ali(from: &str, location: &str) -> String {
    let location = location.trim();
    let lower = location.to_ascii_lowercase();
    let joined = if lower.starts_with("https://") || lower.starts_with("http://") {
        location.to_owned()
    } else if location.starts_with('/') {
        format!("{}{location}", origin_of(from))
    } else {
        let base = from.rsplit_once('/').map_or(from, |(b, _)| b);
        let base = if base.len() < origin_of(from).len() {
            from
        } else {
            base
        };
        format!("{base}/{location}")
    };
    joined.trim_end_matches('/').to_owned()
}

/// GET `url`: status, the ALI header and the body.
fn get(url: &str) -> Result<(u16, Option<String>, String), String> {
    let response = match request_to("GET", url)
        .set("Accept", "application/json")
        .call()
    {
        Ok(r) => r,
        Err(ureq::Error::Status(_, r)) => r,
        Err(ureq::Error::Transport(_)) => {
            return Err(
                "Could not reach the authentication server. Check the address and your internet connection."
                    .into(),
            )
        }
    };
    let status = response.status();
    let ali = response
        .header("X-Authlib-Injector-API-Location")
        .map(str::to_owned);
    let body = response.into_string().unwrap_or_default();
    Ok((status, ali, body))
}

/// Whether `body` is an API root's metadata (`{"meta": {…}, …}`).
fn is_metadata(body: &str) -> bool {
    serde_json::from_str::<Value>(body).is_ok_and(|v| v.get("meta").is_some_and(Value::is_object))
}

/// The API root for what the player typed, and its metadata: the address itself when it answers
/// metadata, else where its ALI header points (followed once, the way authlib-injector does).
pub fn resolve(input: &str) -> Result<(String, String), String> {
    let url = normalize(input)?;
    let (status, ali, body) = get(&url)?;
    if let Some(location) = ali {
        let root = follow_ali(&url, &location);
        if root != url {
            // The pointed-to root is the server's word; it is checked like a typed one.
            normalize(&root)?;
            return metadata(&root).map(|m| (root, m));
        }
    }
    if (200..=299).contains(&status) && is_metadata(&body) {
        return Ok((url, body));
    }
    Err(NOT_A_SERVER.into())
}

/// The server's metadata, the JSON `GET {root}` answers.
pub fn metadata(root: &str) -> Result<String, String> {
    let (status, _, body) = get(root)?;
    if (200..=299).contains(&status) && is_metadata(&body) {
        Ok(body)
    } else {
        Err(NOT_A_SERVER.into())
    }
}

/// The name the server gives itself (`meta.serverName`), for the account's row.
pub fn server_name(metadata: &str) -> Option<String> {
    serde_json::from_str::<Value>(metadata)
        .ok()?
        .pointer("/meta/serverName")?
        .as_str()
        .map(str::to_owned)
}

/// A client token names this launcher's sign-in to the server across refreshes.
pub fn fresh_client_token() -> String {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).expect("getrandom");
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `/authserver/authenticate`: the email or player name and the password, for tokens and the
/// profile. An account with several profiles and none selected plays the one named like the
/// login, else its only one; otherwise the player is told to pick on the server's site.
pub fn authenticate(
    root: &str,
    username: &str,
    password: &str,
    client_token: &str,
) -> Result<(Account, Secrets), String> {
    let (status, v) = send(
        request_to("POST", &format!("{root}/authserver/authenticate")),
        Some(Body::Json(json!({
            "username": username,
            "password": password,
            "clientToken": client_token,
            "requestUser": false,
            "agent": {"name": "Minecraft", "version": 1},
        }))),
        "the authentication server",
    )?;
    if status != 200 {
        return Err(yggdrasil_error(&v));
    }
    if v.get("selectedProfile").is_some_and(Value::is_object) {
        return tokens_from(root, &v, client_token);
    }
    // No profile chosen yet: pick one, then a refresh binds the token to it.
    let profiles = v
        .get("availableProfiles")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let named = |p: &&Value| {
        p.get("name")
            .and_then(Value::as_str)
            .is_some_and(|n| n.eq_ignore_ascii_case(username))
    };
    let profile = match profiles.as_slice() {
        [] => return Err(NO_PROFILE.into()),
        [only] => only.clone(),
        many => match many.iter().find(named) {
            Some(p) => p.clone(),
            None => {
                let names: Vec<&str> = many
                    .iter()
                    .filter_map(|p| p.get("name").and_then(Value::as_str))
                    .collect();
                return Err(format!(
                    "This account has several profiles ({}). Sign in with the profile's name instead of the email.",
                    names.join(", ")
                ));
            }
        },
    };
    let access = v
        .get("accessToken")
        .and_then(Value::as_str)
        .ok_or_else(|| yggdrasil_error(&v))?;
    let client = v
        .get("clientToken")
        .and_then(Value::as_str)
        .unwrap_or(client_token);
    refresh_as(root, access, client, Some(&profile))
}

/// `/authserver/refresh`: a fresh access token for the pair; the profile comes back too, so a
/// new name shows at the next refresh.
pub fn refresh(
    root: &str,
    access_token: &str,
    client_token: &str,
) -> Result<(Account, Secrets), String> {
    refresh_as(root, access_token, client_token, None)
}

fn refresh_as(
    root: &str,
    access_token: &str,
    client_token: &str,
    profile: Option<&Value>,
) -> Result<(Account, Secrets), String> {
    let mut body = json!({
        "accessToken": access_token,
        "clientToken": client_token,
        "requestUser": false,
    });
    if let Some(profile) = profile {
        body["selectedProfile"] = json!({ "id": profile["id"], "name": profile["name"] });
    }
    let (status, v) = send(
        request_to("POST", &format!("{root}/authserver/refresh")),
        Some(Body::Json(body)),
        "the authentication server",
    )?;
    if status != 200 {
        return Err(yggdrasil_error(&v));
    }
    tokens_from(root, &v, client_token)
}

/// `/authserver/validate`: `Ok(true)` while the pair holds (204), `Ok(false)` when the server
/// refuses it (403), `Err` for no answer.
pub fn validate(root: &str, access_token: &str, client_token: &str) -> Result<bool, String> {
    let (status, v) = send(
        request_to("POST", &format!("{root}/authserver/validate")),
        Some(Body::Json(json!({
            "accessToken": access_token,
            "clientToken": client_token,
        }))),
        "the authentication server",
    )?;
    match status {
        200..=299 => Ok(true),
        403 => Ok(false),
        _ => Err(yggdrasil_error(&v)),
    }
}

/// `/authserver/invalidate`: the server forgets this access token (sign out).
pub fn invalidate(root: &str, access_token: &str, client_token: &str) -> Result<(), String> {
    let (status, v) = send(
        request_to("POST", &format!("{root}/authserver/invalidate")),
        Some(Body::Json(json!({
            "accessToken": access_token,
            "clientToken": client_token,
        }))),
        "the authentication server",
    )?;
    if (200..=299).contains(&status) {
        Ok(())
    } else {
        Err(yggdrasil_error(&v))
    }
}

/// `/sessionserver/session/minecraft/join`: what the client says before an online-mode server
/// that trusts this authentication server asks it `hasJoined`.
pub fn join_server(
    root: &str,
    access_token: &str,
    profile_uuid: &str,
    server_id: &str,
) -> Result<(), String> {
    let (status, v) = send(
        request_to(
            "POST",
            &format!("{root}/sessionserver/session/minecraft/join"),
        ),
        Some(Body::Json(json!({
            "accessToken": access_token,
            "selectedProfile": profile_uuid,
            "serverId": server_id,
        }))),
        "the authentication server",
    )?;
    match status {
        200..=299 => Ok(()),
        403 => Err("The authentication server refused the join: sign in again and retry.".into()),
        _ => Err(yggdrasil_error(&v)),
    }
}

/// An authenticate or refresh answer: the profile and the tokens. The access token goes where a
/// Microsoft sign-in keeps the Minecraft token, the client token where it keeps the refresh token.
fn tokens_from(root: &str, v: &Value, client_token: &str) -> Result<(Account, Secrets), String> {
    let access = v
        .get("accessToken")
        .and_then(Value::as_str)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| yggdrasil_error(v))?;
    let client = v
        .get("clientToken")
        .and_then(Value::as_str)
        .unwrap_or(client_token);
    let profile = v.get("selectedProfile").ok_or(NO_PROFILE)?;
    let uuid = profile
        .get("id")
        .and_then(Value::as_str)
        .ok_or(NO_PROFILE)?;
    let name = profile
        .get("name")
        .and_then(Value::as_str)
        .ok_or(NO_PROFILE)?;
    let uuid = uuid.replace('-', "").to_ascii_lowercase();
    if uuid.len() != 32 || !uuid.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("The authentication server sent a profile with an invalid UUID.".into());
    }
    if name.is_empty() || name.chars().count() > 16 {
        return Err("The authentication server sent a profile with an invalid name.".into());
    }
    let account = Account {
        uuid,
        name: name.to_owned(),
        skin: None,
        cape: None,
    };
    Ok((account, Secrets::authlib_from(root, access, client)))
}

/// What the player reads for a Yggdrasil error body (`{"error", "errorMessage"}`).
fn yggdrasil_error(v: &Value) -> String {
    let error = v.get("error").and_then(Value::as_str);
    let message = v.get("errorMessage").and_then(Value::as_str).unwrap_or("");
    let lower = message.to_ascii_lowercase();
    match error {
        Some("ForbiddenOperationException") if lower.contains("token") => TOKEN_EXPIRED.into(),
        Some("ForbiddenOperationException")
            if lower.contains("credentials") || message.is_empty() =>
        {
            INVALID_CREDENTIALS.into()
        }
        Some("ForbiddenOperationException") => {
            format!("The authentication server refused: {message}")
        }
        Some("TooManyRequestsException") | Some("RateLimitException") => RATE_LIMITED.into(),
        Some(other) if !message.is_empty() => format!("Sign-in failed ({other}): {message}"),
        Some(other) => format!("Sign-in failed ({other})."),
        None => "The authentication server gave no usable answer.".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    /// A local HTTP server: each request gets the first route whose path matches, and is kept
    /// (path, body) for the test to read.
    struct Mock {
        url: String,
        seen: Arc<Mutex<Vec<(String, String)>>>,
    }

    type Route = (&'static str, u16, &'static str, Option<&'static str>);

    impl Mock {
        fn start(routes: Vec<Route>) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let seen = Arc::new(Mutex::new(Vec::new()));
            let log = seen.clone();
            std::thread::spawn(move || {
                for mut stream in listener.incoming().flatten() {
                    let mut raw = Vec::new();
                    let mut buf = [0u8; 4096];
                    let (path, body) = loop {
                        let n = stream.read(&mut buf).unwrap_or(0);
                        if n == 0 {
                            break (String::new(), String::new());
                        }
                        raw.extend_from_slice(&buf[..n]);
                        let Some(end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
                            continue;
                        };
                        let head = String::from_utf8_lossy(&raw[..end]).to_string();
                        let length = head
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                            })
                            .unwrap_or(0);
                        while raw.len() < end + 4 + length {
                            let n = stream.read(&mut buf).unwrap_or(0);
                            if n == 0 {
                                break;
                            }
                            raw.extend_from_slice(&buf[..n]);
                        }
                        let path = head.split_whitespace().nth(1).unwrap_or("").to_owned();
                        let body = String::from_utf8_lossy(&raw[end + 4..]).to_string();
                        break (path, body);
                    };
                    log.lock().unwrap().push((path.clone(), body));
                    let (status, answer, ali) = routes
                        .iter()
                        .find(|(p, ..)| *p == path)
                        .map_or((404, "", None), |(_, s, b, a)| (*s, *b, *a));
                    let ali = ali
                        .map(|a| format!("X-Authlib-Injector-API-Location: {a}\r\n"))
                        .unwrap_or_default();
                    let response = format!(
                        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\n{ali}Content-Length: {}\r\nConnection: close\r\n\r\n{answer}",
                        answer.len()
                    );
                    let _ = stream.write_all(response.as_bytes());
                }
            });
            Self { url, seen }
        }
        fn last(&self) -> (String, Value) {
            let (path, body) = self.seen.lock().unwrap().last().cloned().unwrap();
            (path, serde_json::from_str(&body).unwrap_or(Value::Null))
        }
    }

    const META: &str = r#"{"meta":{"serverName":"Test Yggdrasil"},"skinDomains":["example.org"]}"#;
    const SIGNED_IN: &str = r#"{"accessToken":"access-1","clientToken":"client-1","selectedProfile":{"id":"deadbeefdeadbeefdeadbeefdeadbeef","name":"spud"}}"#;

    #[test]
    fn addresses_are_normalized() {
        assert_eq!(
            normalize("ely.by").unwrap(),
            "https://authserver.ely.by/api/authlib-injector"
        );
        assert_eq!(
            normalize("example.org/api/").unwrap(),
            "https://example.org/api"
        );
        assert_eq!(
            normalize("http://127.0.0.1:8080").unwrap(),
            "http://127.0.0.1:8080"
        );
        assert!(normalize("http://example.org").is_err());
        assert!(normalize("ftp://example.org").is_err());
        assert!(normalize("  ").is_err());
    }

    #[test]
    fn ali_headers_resolve_like_urls() {
        assert_eq!(
            follow_ali(
                "https://ely.by",
                "https://account.ely.by/api/authlib-injector"
            ),
            "https://account.ely.by/api/authlib-injector"
        );
        assert_eq!(
            follow_ali("https://authserver.ely.by", "/api/authlib-injector"),
            "https://authserver.ely.by/api/authlib-injector"
        );
        assert_eq!(
            follow_ali("https://example.org/skins/index", "api/yggdrasil/"),
            "https://example.org/skins/api/yggdrasil"
        );
        assert_eq!(
            follow_ali("https://example.org", "api"),
            "https://example.org/api"
        );
    }

    #[test]
    fn a_site_points_at_its_api_root() {
        let mock = Mock::start(vec![
            ("/", 200, "<html></html>", Some("/api/yggdrasil")),
            ("/api/yggdrasil", 200, META, None),
        ]);
        let (root, meta) = resolve(&mock.url).unwrap();
        assert_eq!(root, format!("{}/api/yggdrasil", mock.url));
        assert_eq!(server_name(&meta).as_deref(), Some("Test Yggdrasil"));
    }

    #[test]
    fn an_api_root_typed_as_is_resolves_to_itself() {
        let mock = Mock::start(vec![("/", 200, META, Some("/"))]);
        let (root, _) = resolve(&mock.url).unwrap();
        assert_eq!(root, mock.url);
    }

    #[test]
    fn a_site_without_metadata_is_refused() {
        let mock = Mock::start(vec![("/", 200, "<html></html>", None)]);
        assert_eq!(resolve(&mock.url).unwrap_err(), NOT_A_SERVER);
    }

    #[test]
    fn authenticate_keeps_tokens_not_the_password() {
        let mock = Mock::start(vec![("/authserver/authenticate", 200, SIGNED_IN, None)]);
        let (account, secrets) =
            authenticate(&mock.url, "spud@example.org", "hunter2", "client-1").unwrap();
        assert_eq!(account.name, "spud");
        assert_eq!(account.uuid, "deadbeefdeadbeefdeadbeefdeadbeef");
        let (path, body) = mock.last();
        assert_eq!(path, "/authserver/authenticate");
        assert_eq!(body["password"], "hunter2");
        assert_eq!(body["agent"]["name"], "Minecraft");
        let kept = serde_json::to_string(&secrets).unwrap();
        assert!(!kept.contains("hunter2"));
        assert!(kept.contains("access-1"));
        assert_eq!(secrets.auth_server(), Some(mock.url.as_str()));
        assert!(
            !secrets.owns,
            "an authlib-injector account never counts as owning the game"
        );
    }

    #[test]
    fn a_profile_is_picked_when_none_is_selected() {
        let mock = Mock::start(vec![
            (
                "/authserver/authenticate",
                200,
                r#"{"accessToken":"a0","clientToken":"c","availableProfiles":[{"id":"00000000000000000000000000000001","name":"Alt"},{"id":"00000000000000000000000000000002","name":"Spud"}]}"#,
                None,
            ),
            (
                "/authserver/refresh",
                200,
                r#"{"accessToken":"a1","clientToken":"c","selectedProfile":{"id":"00000000000000000000000000000002","name":"Spud"}}"#,
                None,
            ),
        ]);
        let (account, _) = authenticate(&mock.url, "spud", "pw", "c").unwrap();
        assert_eq!(account.name, "Spud");
        let (path, body) = mock.last();
        assert_eq!(path, "/authserver/refresh");
        assert_eq!(body["selectedProfile"]["name"], "Spud");
    }

    #[test]
    fn errors_read_as_the_player_needs() {
        let mock = Mock::start(vec![(
            "/authserver/authenticate",
            403,
            r#"{"error":"ForbiddenOperationException","errorMessage":"Invalid credentials. Invalid username or password."}"#,
            None,
        )]);
        assert_eq!(
            authenticate(&mock.url, "spud", "wrong", "c").unwrap_err(),
            INVALID_CREDENTIALS
        );
        let mock = Mock::start(vec![(
            "/authserver/refresh",
            403,
            r#"{"error":"ForbiddenOperationException","errorMessage":"Invalid token."}"#,
            None,
        )]);
        assert_eq!(refresh(&mock.url, "a", "c").unwrap_err(), TOKEN_EXPIRED);
    }

    #[test]
    fn validate_join_and_invalidate_use_the_api_root() {
        let mock = Mock::start(vec![
            ("/authserver/validate", 204, "", None),
            ("/sessionserver/session/minecraft/join", 204, "", None),
            ("/authserver/invalidate", 204, "", None),
        ]);
        assert!(validate(&mock.url, "a", "c").unwrap());
        join_server(&mock.url, "a", "deadbeefdeadbeefdeadbeefdeadbeef", "abc").unwrap();
        let (path, body) = mock.last();
        assert_eq!(path, "/sessionserver/session/minecraft/join");
        assert_eq!(body["serverId"], "abc");
        invalidate(&mock.url, "a", "c").unwrap();
        let refused = Mock::start(vec![("/authserver/validate", 403, "{}", None)]);
        assert!(!validate(&refused.url, "a", "c").unwrap());
    }

    #[test]
    fn transient_errors_retry_final_ones_do_not() {
        use std::time::Duration;
        // A fail-closed port: ureq returns a Transport error, `send` folds it into the
        // "Could not reach …" sentinel that is_transient keys on. Any other authlib error
        // (TOKEN_EXPIRED, INVALID_CREDENTIALS, NO_PROFILE, NOT_A_SERVER…) is final.
        assert!(is_transient("Could not reach the authentication server. Check your internet connection."));
        assert!(!is_transient(TOKEN_EXPIRED));
        assert!(!is_transient(INVALID_CREDENTIALS));
        assert!(!is_transient(NOT_A_SERVER));
        assert!(!is_transient(RATE_LIMITED));

        // retries = 0 → one call even on a transient error.
        let mut asked = 0;
        let r0 = with_retries(
            || {
                asked += 1;
                Err::<(), _>("Could not reach foo. Check your internet connection.".into())
            },
            0,
            Duration::ZERO,
        );
        assert_eq!(asked, 1);
        assert!(r0.is_err());

        // retries = 2 → up to three calls; a late Ok wins.
        let mut asked = 0;
        let r2 = with_retries(
            || {
                asked += 1;
                if asked < 3 {
                    Err::<u32, _>("Could not reach foo. Check your internet connection.".into())
                } else {
                    Ok(42)
                }
            },
            2,
            Duration::ZERO,
        );
        assert_eq!(r2, Ok(42));
        assert_eq!(asked, 3);

        // A final error on the first call is not retried, even with retries > 0.
        let mut asked = 0;
        let r_final = with_retries(
            || {
                asked += 1;
                Err::<(), _>(TOKEN_EXPIRED.into())
            },
            3,
            Duration::ZERO,
        );
        assert_eq!(asked, 1, "a final error stops the loop");
        assert_eq!(r_final.unwrap_err(), TOKEN_EXPIRED);
    }
}
