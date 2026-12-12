//! Signing a client in for the game: the proxy does the login the game would do in online mode, since only
//! the side that ran it knows the connection's encryption key (the same exchange as the game's
//! lan/conn.rs, without a connection to the account service's other endpoints).

use super::wire::{
    Connection, RsaPrivateKey, login, offline_uuid, random_bytes, server_hash, translated_json,
};
use std::time::Duration;

/// The account service's discovery document; `HORIZON_API_DISCOVERY` names another one, as the game's does.
const DISCOVERY: &str = "https://discovery.minecraftservices.com/minecraft/client";

/// `HORIZON_AUTH_SERVER` points verify at an authlib-injector API root (ely.by,
/// LittleSkin, or one of the operator's own) instead of Mojang's session server.
/// The equivalent of running authlib-injector's `-javaagent=…` on a vanilla
/// server. Empty is treated as unset.
fn auth_server_override() -> Option<String> {
    normalize_auth_server(std::env::var("HORIZON_AUTH_SERVER").ok().as_deref())
}

/// Trim and refuse empty, kept pure so the test can exercise it without touching env.
fn normalize_auth_server(raw: Option<&str>) -> Option<String> {
    raw.map(|s| s.trim_end_matches('/').trim().to_owned())
        .filter(|s| !s.is_empty())
}

/// Who is joining, as the account service (or the offline name) says.
pub struct Profile {
    pub uuid: u128,
    pub name: String,
    pub properties: Vec<login::Property>,
}

/// Online mode's key pair, made once.
pub struct Keys {
    key: RsaPrivateKey,
    public_der: Vec<u8>,
}

impl Keys {
    pub fn generate() -> Result<Self, String> {
        let key = RsaPrivateKey::generate(1024)
            .map_err(|e| format!("Failed to generate key pair: {e}"))?;
        Ok(Self {
            public_der: key.public_der(),
            key,
        })
    }
}

/// A name the login accepts: what `ServerLoginPacketListenerImpl.isValidUsername` does.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 16 && name.chars().all(|c| c > ' ' && c < '\u{7f}')
}

/// The profile of `name`: offline, or after the encryption request and the account service's answer.
/// `Ok(Err(json))` is a refusal to show the client.
pub fn profile(
    c: &mut Connection,
    keys: Option<&Keys>,
    name: &str,
) -> Result<Result<Profile, String>, String> {
    let e = |e: super::wire::Error| e.to_string();
    let Some(keys) = keys else {
        return Ok(Ok(Profile {
            uuid: offline_uuid(name),
            name: name.to_owned(),
            properties: Vec::new(),
        }));
    };
    let mut challenge = [0u8; 4];
    random_bytes(&mut challenge).map_err(e)?;
    c.send(
        &login::Clientbound::Hello(login::Hello {
            server_id: String::new(),
            public_key: keys.public_der.clone(),
            challenge: challenge.to_vec(),
            should_authenticate: true,
        })
        .encode(),
    )
    .map_err(e)?;
    let (id, payload) = c.recv().map_err(e)?;
    let key = match login::Serverbound::decode(id, &payload).map_err(e)? {
        login::Serverbound::Key(k) => k,
        _ => return Err("Unexpected packet during login".into()),
    };
    if keys.key.decrypt(&key.challenge).ok().as_deref() != Some(&challenge[..]) {
        return Err("Protocol error".into());
    }
    let secret: [u8; 16] = keys
        .key
        .decrypt(&key.key)
        .ok()
        .and_then(|s| s.try_into().ok())
        .ok_or("Protocol error")?;
    let digest = server_hash("", &secret, &keys.public_der);
    c.enable_encryption(&secret);
    Ok(match has_joined(name, &digest) {
        Ok(Some(p)) => Ok(p),
        Ok(None) => Err(translated_json(
            "multiplayer.disconnect.unverified_username",
            "Failed to verify username!",
        )),
        Err(_) => Err(translated_json(
            "multiplayer.disconnect.authservers_down",
            "Authentication servers are down. Please try again later, sorry!",
        )),
    })
}

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(15))
        .build()
}

fn discovery_url() -> String {
    std::env::var("HORIZON_API_DISCOVERY")
        .ok()
        .filter(|u| !u.is_empty())
        .unwrap_or_else(|| DISCOVERY.to_owned())
}

/// HasJoinedMinecraftServer: `Ok(None)` when the player did not join with this hash.
/// Discovery (when not overridden) runs once outside the retry; the verify call
/// itself is tried once more when the service gave no answer, as the client's
/// own join is. Any definitive answer (204 / 403 / 404 / parsed body) stands.
fn has_joined(name: &str, hash: &str) -> Result<Option<Profile>, String> {
    let verify_url = match auth_server_override() {
        // authlib-injector's yggdrasil layout: {root}/sessionserver/session/minecraft/hasJoined.
        Some(root) => format!("{root}/sessionserver/session/minecraft/hasJoined"),
        None => {
            let doc: serde_json::Value = agent()
                .get(&discovery_url())
                .call()
                .map_err(|e| e.to_string())?
                .into_string()
                .map_err(|e| e.to_string())
                .and_then(|t| serde_json::from_str(&t).map_err(|e| e.to_string()))?;
            doc.pointer("/discovery/session/endpoints/verify/uri")
                .and_then(|u| u.as_str())
                .ok_or("no session verify endpoint")?
                .to_owned()
        }
    };
    let separator = if verify_url.contains('?') { '&' } else { '?' };
    let query = format!("username={}&serverId={}", encode(name), encode(hash));
    let request = format!("{verify_url}{separator}{query}");
    with_retries(
        || has_joined_once(&request),
        configured_retries(),
        configured_retry_pause(),
    )
}

/// `HORIZON_AUTH_RETRIES` names how many extra tries a verify gets on top of
/// the first call. Clamped `0..=5`; default 1 — matches the client. `0` =
/// single call.
fn configured_retries() -> u8 {
    std::env::var("HORIZON_AUTH_RETRIES")
        .ok()
        .as_deref()
        .and_then(parse_retries)
        .unwrap_or(1)
}

/// `HORIZON_AUTH_RETRY_MS` names the pause between those extra tries. Default 500.
fn configured_retry_pause() -> Duration {
    Duration::from_millis(
        std::env::var("HORIZON_AUTH_RETRY_MS")
            .ok()
            .as_deref()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(500),
    )
}

/// `None` for unparseable, else clamped to `0..=5`.
fn parse_retries(raw: &str) -> Option<u8> {
    raw.trim().parse::<u8>().ok().map(|n| n.min(5))
}

/// One call to the verify endpoint: `Err(VerifyError::Unavailable)` only when the service
/// answered nothing (so [`with_retries`] knows it is worth another try). A `204 / 403 / 404`
/// is the service saying no, kept as `Ok(None)` and not retried.
fn has_joined_once(request: &str) -> Result<Option<Profile>, VerifyError> {
    match agent().get(request).call() {
        Ok(response) => Ok(parse_joined(&response.into_string().unwrap_or_default())),
        Err(ureq::Error::Status(204 | 403 | 404, _)) => Ok(None),
        Err(e @ ureq::Error::Status(500.., _)) => Err(VerifyError::Unavailable(e.to_string())),
        Err(ureq::Error::Transport(e)) => Err(VerifyError::Unavailable(e.to_string())),
        Err(e) => Err(VerifyError::Final(e.to_string())),
    }
}

/// Retry only when the service answered nothing. A definitive error stands.
#[derive(Debug, Clone, PartialEq, Eq)]
enum VerifyError {
    Unavailable(String),
    Final(String),
}

impl std::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unavailable(s) | Self::Final(s) => f.write_str(s),
        }
    }
}

impl From<VerifyError> for String {
    fn from(e: VerifyError) -> Self {
        e.to_string()
    }
}

/// A verify that got no answer is worth `retries` more tries — same contract as the
/// client's own join. `0` means one call; the last call's answer is final.
fn with_retries<T>(
    mut op: impl FnMut() -> Result<T, VerifyError>,
    retries: u8,
    pause: Duration,
) -> Result<T, String> {
    let mut left = retries;
    loop {
        match op() {
            Err(VerifyError::Unavailable(_)) if left > 0 => {
                left -= 1;
                std::thread::sleep(pause);
            }
            Ok(v) => return Ok(v),
            Err(e) => return Err(e.into()),
        }
    }
}

fn encode(text: &str) -> String {
    let mut out = String::new();
    for b in text.bytes() {
        match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'-' | b'*' | b'_' => {
                out.push(char::from(b))
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// The answer: `id` (a UUID without dashes), `name` and `properties`. The name is the account's.
pub fn parse_joined(body: &str) -> Option<Profile> {
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    let id = v.get("id")?.as_str()?;
    let uuid = u128::from_str_radix(&id.replace('-', ""), 16).ok()?;
    let properties = v
        .get("properties")
        .and_then(|p| p.as_array())
        .into_iter()
        .flatten()
        .filter_map(|p| {
            Some(login::Property {
                name: p.get("name")?.as_str()?.to_owned(),
                value: p.get("value")?.as_str()?.to_owned(),
                signature: p
                    .get("signature")
                    .and_then(|s| s.as_str())
                    .map(str::to_owned),
            })
        })
        .collect();
    Some(Profile {
        uuid,
        name: v.get("name")?.as_str()?.to_owned(),
        properties,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_account_service_answer_gives_the_real_uuid_name_and_skin() {
        let body = r#"{"id":"069a79f444e94726a5befca90e38aaf5","name":"Notch","properties":[{"name":"textures","value":"e30=","signature":"s"}]}"#;
        let p = parse_joined(body).unwrap();
        assert_eq!(p.uuid, 0x069a79f444e94726a5befca90e38aaf5);
        assert_eq!(p.name, "Notch");
        assert_eq!(p.properties.len(), 1);
        assert_eq!(p.properties[0].signature.as_deref(), Some("s"));
        assert!(parse_joined("{}").is_none());
    }

    #[test]
    fn names_are_what_the_game_accepts() {
        assert!(valid_name("Steve_01"));
        assert!(!valid_name(""));
        assert!(!valid_name("a name"));
        assert!(!valid_name("seventeen_chars_xx"));
    }

    #[test]
    fn verify_with_no_answer_is_tried_once_more() {
        // Shape mirrors the client's a_join_with_no_answer_is_tried_once_more: Unavailable on
        // the first call yields a second try, which stands.
        let mut answers = vec![
            Err::<Option<Profile>, VerifyError>(VerifyError::Unavailable("down".into())),
            Ok(None),
        ]
        .into_iter();
        let got = with_retries(|| answers.next().unwrap(), 1, Duration::ZERO)
            .expect("the second try's Ok(None) wins");
        assert!(got.is_none());
        // Two no-answers with 1 retry: the second is final (an error reaches the caller).
        let mut asked = 0;
        let twice = with_retries(
            || {
                asked += 1;
                Err::<Option<Profile>, VerifyError>(VerifyError::Unavailable("still down".into()))
            },
            1,
            Duration::ZERO,
        );
        assert_eq!(asked, 2);
        assert!(twice.is_err());
        // A Final error is not retried.
        let mut asked = 0;
        let final_err = with_retries(
            || {
                asked += 1;
                Err::<Option<Profile>, VerifyError>(VerifyError::Final("bad request".into()))
            },
            1,
            Duration::ZERO,
        );
        assert_eq!(asked, 1, "a final answer is not retried");
        assert!(final_err.is_err());
    }

    #[test]
    fn retries_count_is_configurable_and_clamped() {
        // Parser trims and clamps 0..=5; a broken env can't stall a login forever.
        assert_eq!(parse_retries("0"), Some(0));
        assert_eq!(parse_retries("5"), Some(5));
        assert_eq!(parse_retries(" 99 "), Some(5));
        assert_eq!(parse_retries(""), None);
        assert_eq!(parse_retries("-2"), None);
        // retries = 0: only the first call runs, Unavailable reaches the caller.
        let mut asked = 0;
        let r0 = with_retries(
            || {
                asked += 1;
                Err::<Option<Profile>, VerifyError>(VerifyError::Unavailable("down".into()))
            },
            0,
            Duration::ZERO,
        );
        assert_eq!(asked, 1);
        assert!(r0.is_err());
        // retries = 3: four calls max, the standing Ok wins.
        let mut asked = 0;
        let r3 = with_retries(
            || {
                asked += 1;
                if asked < 4 {
                    Err::<Option<Profile>, VerifyError>(VerifyError::Unavailable(
                        format!("down #{asked}"),
                    ))
                } else {
                    Ok(None)
                }
            },
            3,
            Duration::ZERO,
        );
        assert_eq!(asked, 4);
        assert!(r3.unwrap().is_none());
    }

    #[test]
    fn normalize_auth_server_trims_and_refuses_empty() {
        assert_eq!(normalize_auth_server(None), None);
        assert_eq!(normalize_auth_server(Some("")), None, "unset is empty");
        assert_eq!(normalize_auth_server(Some("   ")), None);
        assert_eq!(
            normalize_auth_server(Some("https://authserver.ely.by/api/authlib-injector/"))
                .as_deref(),
            Some("https://authserver.ely.by/api/authlib-injector"),
        );
    }
}
