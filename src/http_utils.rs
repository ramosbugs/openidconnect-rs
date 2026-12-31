use crate::AccessToken;

use http::header::{HeaderMap, HeaderName, HeaderValue, AUTHORIZATION, CONTENT_TYPE};
use zeroize::Zeroizing;

pub const MIME_TYPE_JSON: &str = "application/json";
pub const MIME_TYPE_JWKS: &str = "application/jwk-set+json";
// `Accept` header value for JWK Set requests. No spec mandates a response type, so servers may
// offer only plain JSON or only the media type registered by Section 8.5.1 of RFC 7517. The order
// has no formal meaning, but plain JSON comes first for compatibility with servers that prefer (or
// only parse) the first entry.
pub const ACCEPT_JWKS: &str = "application/json, application/jwk-set+json";
pub const MIME_TYPE_JWT: &str = "application/jwt";

pub const BEARER: &str = "Bearer";

// The [essence](https://mimesniff.spec.whatwg.org/#mime-type-essence) is the <type>/<subtype>
// representation.
pub fn content_type_has_essence(content_type: &HeaderValue, expected_essence: &str) -> bool {
    #[allow(clippy::or_fun_call)]
    content_type
        .to_str()
        .ok()
        .filter(|ct| {
            ct[..ct.find(';').unwrap_or(ct.len())].to_lowercase() == expected_essence.to_lowercase()
        })
        .is_some()
}

pub fn check_content_type(headers: &HeaderMap, expected_content_type: &str) -> Result<(), String> {
    headers
        .get(CONTENT_TYPE)
        .map_or(Ok(()), |content_type|
            // Section 3.1.1.1 of RFC 7231 indicates that media types are case insensitive and
            // may be followed by optional whitespace and/or a parameter (e.g., charset).
            // See https://tools.ietf.org/html/rfc7231#section-3.1.1.1.
            if !content_type_has_essence(content_type, expected_content_type) {
                Err(
                    format!(
                        "Unexpected response Content-Type: {content_type:?}, should be `{expected_content_type}`"
                    )
                )
            } else {
                Ok(())
            }
        )
}

pub fn auth_bearer(access_token: &AccessToken) -> (HeaderName, HeaderValue) {
    // Allocate sufficient capacity upfront since growing the buffer would leave behind copies of
    // the secret that aren't zeroized.
    let mut header_value = Zeroizing::new(String::with_capacity(
        BEARER.len() + " ".len() + access_token.secret().len(),
    ));
    header_value.push_str(BEARER);
    header_value.push(' ');
    header_value.push_str(access_token.secret());

    (
        AUTHORIZATION,
        HeaderValue::from_str(&header_value).expect("invalid access token"),
    )
}

#[cfg(test)]
mod tests {
    use super::auth_bearer;
    use crate::AccessToken;

    use http::header::AUTHORIZATION;

    #[test]
    fn test_auth_bearer() {
        let (name, value) = auth_bearer(&AccessToken::new("top_secret".to_string()));
        assert_eq!(name, AUTHORIZATION);
        assert_eq!(value, "Bearer top_secret");
    }
}
