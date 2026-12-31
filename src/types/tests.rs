use crate::core::CoreJsonWebKeySet;
use crate::http_utils::{MIME_TYPE_JSON, MIME_TYPE_JWKS};
use crate::{
    DiscoveryError, HttpRequest, HttpResponse, IssuerUrl, JsonWebKeySetUrl, LoginHint, LogoutHint,
    Nonce, RegistrationAccessToken,
};

use http::header::{ACCEPT, CONTENT_TYPE};
use http::StatusCode;
use zeroize::ZeroizeOnDrop;

use std::convert::Infallible;

#[test]
fn test_issuer_url_append() {
    assert_eq!(
        "http://example.com/.well-known/openid-configuration",
        IssuerUrl::new("http://example.com".to_string())
            .unwrap()
            .join(".well-known/openid-configuration")
            .unwrap()
            .to_string()
    );
    assert_eq!(
        "http://example.com/.well-known/openid-configuration",
        IssuerUrl::new("http://example.com/".to_string())
            .unwrap()
            .join(".well-known/openid-configuration")
            .unwrap()
            .to_string()
    );
    assert_eq!(
        "http://example.com/x/.well-known/openid-configuration",
        IssuerUrl::new("http://example.com/x".to_string())
            .unwrap()
            .join(".well-known/openid-configuration")
            .unwrap()
            .to_string()
    );
    assert_eq!(
        "http://example.com/x/.well-known/openid-configuration",
        IssuerUrl::new("http://example.com/x/".to_string())
            .unwrap()
            .join(".well-known/openid-configuration")
            .unwrap()
            .to_string()
    );
}

#[test]
fn test_url_serialize() {
    let issuer_url =
        IssuerUrl::new("http://example.com/.well-known/openid-configuration".to_string()).unwrap();
    let serialized_url = serde_json::to_string(&issuer_url).unwrap();

    assert_eq!(
        "\"http://example.com/.well-known/openid-configuration\"",
        serialized_url
    );

    let deserialized_url = serde_json::from_str(&serialized_url).unwrap();
    assert_eq!(issuer_url, deserialized_url);

    assert_eq!(
        serde_json::to_string(&IssuerUrl::new("http://example.com".to_string()).unwrap()).unwrap(),
        "\"http://example.com\"",
    );
}

#[cfg(feature = "accept-string-booleans")]
#[test]
fn test_string_bool_parse() {
    use crate::helpers::Boolean;

    fn test_case(input: &str, expect: bool) {
        let value: Boolean = serde_json::from_str(input).unwrap();
        assert_eq!(value.0, expect);
    }
    test_case("true", true);
    test_case("false", false);
    test_case("\"true\"", true);
    test_case("\"false\"", false);
    assert!(serde_json::from_str::<Boolean>("\"maybe\"").is_err());
}

#[test]
fn test_secrets_zeroize_on_drop() {
    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

    assert_zeroize_on_drop::<LoginHint>();
    assert_zeroize_on_drop::<LogoutHint>();
    assert_zeroize_on_drop::<Nonce>();
    assert_zeroize_on_drop::<RegistrationAccessToken>();
}

#[test]
fn test_secret_serde() {
    let nonce: Nonce = serde_json::from_str("\"top_secret\"").unwrap();
    assert_eq!(nonce.secret(), "top_secret");
    assert_eq!(serde_json::to_string(&nonce).unwrap(), "\"top_secret\"");
}

#[test]
fn test_secret_conversion() {
    let nonce = Nonce::new("top_secret".to_string());
    assert_eq!(nonce.into_secret(), "top_secret");
}

#[test]
fn test_secret_redaction() {
    let nonce = Nonce::new("top_secret".to_string());
    assert_eq!(format!("{nonce:?}"), "Nonce([redacted])");
}

#[test]
fn test_nonce_new_random_len() {
    // Base64 encodes each 3 bytes as 4 characters.
    assert_eq!(Nonce::new_random_len(0).secret(), "");
    assert_eq!(Nonce::new_random_len(48).secret().len(), 64);
    assert_ne!(Nonce::new_random().secret(), Nonce::new_random().secret());
}

// Some servers (e.g., Kubernetes) offer only one of these media types and reject requests that
// don't accept it.
#[test]
fn test_jwks_fetch_content_negotiation() {
    let url = JsonWebKeySetUrl::new("https://example.com/jwks".to_string()).unwrap();

    let fetch = |offered_type: &'static str| {
        let http_client = |request: HttpRequest| -> Result<HttpResponse, Infallible> {
            let is_acceptable = request.headers()[ACCEPT]
                .to_str()
                .unwrap()
                .split(',')
                .any(|accepted_type| accepted_type.trim() == offered_type);
            let status = if is_acceptable {
                StatusCode::OK
            } else {
                StatusCode::NOT_ACCEPTABLE
            };
            Ok(http::Response::builder()
                .status(status)
                .header(CONTENT_TYPE, offered_type)
                .body(br#"{"keys":[]}"#.to_vec())
                .unwrap())
        };

        CoreJsonWebKeySet::fetch(&url, &http_client)
    };

    for offered_type in [MIME_TYPE_JSON, MIME_TYPE_JWKS] {
        let jwks = fetch(offered_type)
            .unwrap_or_else(|err| panic!("failed to fetch {offered_type}: {err}"));
        assert!(jwks.keys().is_empty());
    }

    // Control: make sure the mock server rejects requests that don't accept the type it offers.
    match fetch("text/html") {
        Err(DiscoveryError::Response(status, _, _)) => {
            assert_eq!(status, StatusCode::NOT_ACCEPTABLE)
        }
        other => panic!("unexpected result: {other:?}"),
    }
}
