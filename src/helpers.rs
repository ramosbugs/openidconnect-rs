use crate::types::localized::join_language_tag_key;
use crate::{LanguageTag, LocalizedClaim};

use jiff::Timestamp;
#[cfg(feature = "accept-rfc3339-timestamps")]
use rfc3339_jiff::{ParseErrorKind, Rfc3339Timestamp};
use serde::de::value::MapDeserializer;
use serde::de::{DeserializeOwned, Deserializer, Error, MapAccess, Visitor};
use serde::{Deserialize, Serialize, Serializer};
use serde_json::from_value;
use serde_value::ValueDeserializer;
use serde_with::{DeserializeAs, SerializeAs};
use zeroize::Zeroize;

use std::cmp::PartialEq;
use std::fmt::{Debug, Display, Formatter, Result as FormatterResult};
use std::marker::PhantomData;

pub(crate) fn deserialize_string_or_vec<'de, T, D>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    T: DeserializeOwned,
    D: Deserializer<'de>,
{
    let value: serde_json::Value = Deserialize::deserialize(deserializer)?;
    match from_value::<Vec<T>>(value.clone()) {
        Ok(val) => Ok(val),
        Err(_) => {
            let single_val: T = from_value(value).map_err(Error::custom)?;
            Ok(vec![single_val])
        }
    }
}

pub(crate) fn deserialize_string_or_vec_opt<'de, T, D>(
    deserializer: D,
) -> Result<Option<Vec<T>>, D::Error>
where
    T: DeserializeOwned,
    D: Deserializer<'de>,
{
    let value: serde_json::Value = Deserialize::deserialize(deserializer)?;
    match from_value::<Option<Vec<T>>>(value.clone()) {
        Ok(val) => Ok(val),
        Err(_) => {
            let single_val: T = from_value(value).map_err(Error::custom)?;
            Ok(Some(vec![single_val]))
        }
    }
}

// Attempt to deserialize the value; if the value is null or an error occurs, return None.
// This is useful when deserializing fields that may mean different things in different
// contexts, and where we would rather ignore the result than fail to deserialize. For example,
// the fields in JWKs are not well defined; extensions could theoretically define their own
// field names that overload field names used by other JWK types.
pub(crate) fn deserialize_option_or_none<'de, T, D>(deserializer: D) -> Result<Option<T>, D::Error>
where
    T: DeserializeOwned,
    D: Deserializer<'de>,
{
    let value: serde_json::Value = Deserialize::deserialize(deserializer)?;
    match from_value::<Option<T>>(value) {
        Ok(val) => Ok(val),
        Err(_) => Ok(None),
    }
}

pub trait DeserializeMapField: Sized {
    fn deserialize_map_field<'de, V>(
        map: &mut V,
        field_name: &'static str,
        language_tag: Option<LanguageTag>,
        field_value: Option<Self>,
    ) -> Result<Self, V::Error>
    where
        V: MapAccess<'de>;
}

impl<T> DeserializeMapField for T
where
    T: DeserializeOwned,
{
    fn deserialize_map_field<'de, V>(
        map: &mut V,
        field_name: &'static str,
        language_tag: Option<LanguageTag>,
        field_value: Option<Self>,
    ) -> Result<Self, V::Error>
    where
        V: MapAccess<'de>,
    {
        if field_value.is_some() {
            return Err(serde::de::Error::duplicate_field(field_name));
        } else if let Some(language_tag) = language_tag {
            return Err(serde::de::Error::custom(format!(
                "unexpected language tag `{language_tag}` for key `{field_name}`"
            )));
        }
        map.next_value().map_err(|err| {
            V::Error::custom(format!(
                "{}: {err}",
                join_language_tag_key(field_name, language_tag.as_ref())
            ))
        })
    }
}

impl<T> DeserializeMapField for LocalizedClaim<T>
where
    T: DeserializeOwned,
{
    fn deserialize_map_field<'de, V>(
        map: &mut V,
        field_name: &'static str,
        language_tag: Option<LanguageTag>,
        field_value: Option<Self>,
    ) -> Result<Self, V::Error>
    where
        V: MapAccess<'de>,
    {
        let mut localized_claim = field_value.unwrap_or_default();
        if localized_claim.contains_key(language_tag.as_ref()) {
            return Err(serde::de::Error::custom(format!(
                "duplicate field `{}`",
                join_language_tag_key(field_name, language_tag.as_ref())
            )));
        }

        let localized_value = map.next_value().map_err(|err| {
            V::Error::custom(format!(
                "{}: {err}",
                join_language_tag_key(field_name, language_tag.as_ref())
            ))
        })?;
        localized_claim.insert(language_tag, localized_value);

        Ok(localized_claim)
    }
}

// Some providers return boolean values as strings. Provide support for
// parsing using stdlib.
#[cfg(feature = "accept-string-booleans")]
pub(crate) mod serde_string_bool {
    use serde::{de, Deserializer};

    use std::fmt;

    pub fn deserialize<'de, D>(deserializer: D) -> Result<bool, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct BooleanLikeVisitor;

        impl<'de> de::Visitor<'de> for BooleanLikeVisitor {
            type Value = bool;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("A boolean-like value")
            }

            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(v)
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                v.parse().map_err(E::custom)
            }
        }
        deserializer.deserialize_any(BooleanLikeVisitor)
    }
}

/// Serde space-delimited string serializer for an `Option<Vec<String>>`.
///
/// This function serializes a string vector into a single space-delimited string.
/// If `string_vec_opt` is `None`, the function serializes it as `None` (e.g., `null`
/// in the case of JSON serialization).
pub(crate) fn serialize_space_delimited_vec<T, S>(
    vec: &[T],
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    T: AsRef<str>,
    S: Serializer,
{
    let space_delimited = vec
        .iter()
        .map(AsRef::<str>::as_ref)
        .collect::<Vec<_>>()
        .join(" ");

    serializer.serialize_str(&space_delimited)
}

pub(crate) trait FlattenFilter {
    fn should_include(field_name: &str) -> bool;
}

/// Helper container for filtering map keys out of serde(flatten). This is needed because
/// [`crate::StandardClaims`] doesn't have a fixed set of field names due to its support for
/// localized claims. Consequently, serde by default passes all of the claims to the deserializer
/// for `AC` (additional claims), leading to duplicate claims. [`FilteredFlatten`] is used for
/// eliminating the duplicate claims.
#[derive(Serialize)]
pub(crate) struct FilteredFlatten<F, T>
where
    F: FlattenFilter,
    T: DeserializeOwned + Serialize,
{
    // We include another level of flattening here because the derived flatten
    // ([`serde::private::de::FlatMapDeserializer`]) seems to support a wider set of types
    // (e.g., various forms of enum tagging) than [`serde_value::ValueDeserializer`].
    #[serde(flatten)]
    inner: Flatten<T>,
    #[serde(skip)]
    _phantom: PhantomData<F>,
}
impl<F, T> From<T> for FilteredFlatten<F, T>
where
    F: FlattenFilter,
    T: DeserializeOwned + Serialize,
{
    fn from(value: T) -> Self {
        Self {
            inner: Flatten { inner: value },
            _phantom: PhantomData,
        }
    }
}
impl<F, T> AsRef<T> for FilteredFlatten<F, T>
where
    F: FlattenFilter,
    T: DeserializeOwned + Serialize,
{
    fn as_ref(&self) -> &T {
        self.inner.as_ref()
    }
}
impl<F, T> AsMut<T> for FilteredFlatten<F, T>
where
    F: FlattenFilter,
    T: DeserializeOwned + Serialize,
{
    fn as_mut(&mut self) -> &mut T {
        self.inner.as_mut()
    }
}
impl<F, T> PartialEq for FilteredFlatten<F, T>
where
    F: FlattenFilter,
    T: DeserializeOwned + PartialEq + Serialize,
{
    fn eq(&self, other: &Self) -> bool {
        self.inner == other.inner
    }
}
impl<F, T> Clone for FilteredFlatten<F, T>
where
    F: FlattenFilter,
    T: Clone + DeserializeOwned + Serialize,
{
    fn clone(&self) -> Self {
        Self {
            inner: Flatten {
                inner: self.inner.inner.clone(),
            },
            _phantom: PhantomData,
        }
    }
}
impl<F, T> Debug for FilteredFlatten<F, T>
where
    F: FlattenFilter,
    T: Debug + DeserializeOwned + Serialize,
{
    // Transparent Debug since we don't care about this struct.
    fn fmt(&self, f: &mut Formatter) -> FormatterResult {
        Debug::fmt(&self.inner, f)
    }
}

impl<'de, F, T> Deserialize<'de> for FilteredFlatten<F, T>
where
    F: FlattenFilter,
    T: DeserializeOwned + Serialize,
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct MapVisitor<F: FlattenFilter, T: DeserializeOwned + Serialize>(PhantomData<(F, T)>);

        impl<'de, F, T> Visitor<'de> for MapVisitor<F, T>
        where
            F: FlattenFilter,
            T: DeserializeOwned + Serialize,
        {
            type Value = Flatten<T>;

            fn expecting(&self, formatter: &mut Formatter) -> FormatterResult {
                formatter.write_str("map type T")
            }

            fn visit_map<V>(self, mut map: V) -> Result<Self::Value, V::Error>
            where
                V: MapAccess<'de>,
            {
                let mut entries = Vec::<(serde_value::Value, serde_value::Value)>::new();
                // JSON only supports String keys, and we really only need to support JSON input.
                while let Some(key) = map.next_key::<serde_value::Value>()? {
                    let key_str = String::deserialize(ValueDeserializer::new(key.clone()))?;
                    if F::should_include(&key_str) {
                        entries.push((key, map.next_value()?));
                    }
                }

                Deserialize::deserialize(MapDeserializer::new(entries.into_iter()))
                    .map_err(serde_value::DeserializerError::into_error)
            }
        }

        Ok(FilteredFlatten {
            inner: deserializer.deserialize_map(MapVisitor(PhantomData::<(F, T)>))?,
            _phantom: PhantomData,
        })
    }
}

#[derive(Deserialize, Serialize)]
struct Flatten<T>
where
    T: DeserializeOwned + Serialize,
{
    #[serde(flatten, bound = "T: DeserializeOwned + Serialize")]
    inner: T,
}
impl<T> AsRef<T> for Flatten<T>
where
    T: DeserializeOwned + Serialize,
{
    fn as_ref(&self) -> &T {
        &self.inner
    }
}
impl<T> AsMut<T> for Flatten<T>
where
    T: DeserializeOwned + Serialize,
{
    fn as_mut(&mut self) -> &mut T {
        &mut self.inner
    }
}
impl<T> PartialEq for Flatten<T>
where
    T: DeserializeOwned + PartialEq + Serialize,
{
    fn eq(&self, other: &Self) -> bool {
        self.inner == other.inner
    }
}
impl<T> Debug for Flatten<T>
where
    T: Debug + DeserializeOwned + Serialize,
{
    // Transparent Debug since we don't care about this struct.
    fn fmt(&self, f: &mut Formatter) -> FormatterResult {
        Debug::fmt(&self.inner, f)
    }
}

pub(crate) fn join_vec<T>(entries: &[T]) -> String
where
    T: AsRef<str>,
{
    entries
        .iter()
        .map(AsRef::as_ref)
        .collect::<Vec<_>>()
        .join(" ")
}

/// Newtype around a bool, optionally supporting string values.
#[derive(Debug, Deserialize, Serialize)]
#[serde(transparent)]
pub(crate) struct Boolean(
    #[cfg_attr(
        feature = "accept-string-booleans",
        serde(deserialize_with = "crate::helpers::serde_string_bool::deserialize")
    )]
    pub bool,
);
impl Boolean {
    pub(crate) fn into_inner(self) -> bool {
        self.0
    }
}
impl Display for Boolean {
    fn fmt(&self, f: &mut Formatter) -> Result<(), std::fmt::Error> {
        Display::fmt(&self.0, f)
    }
}

/// Timestamp as seconds since the unix epoch, or optionally an ISO 8601 string.
#[derive(Debug, Deserialize, Serialize)]
#[serde(untagged)]
pub(crate) enum SerdeTimestamp {
    Seconds(serde_json::Number),
    #[cfg(feature = "accept-rfc3339-timestamps")]
    Rfc3339(String),
}
impl SerdeTimestamp {
    // The spec is ambiguous about whether seconds should be expressed as integers, or
    // whether floating-point values are allowed. For compatibility with a wide range of
    // clients, we round down to the nearest second.
    pub(crate) fn from_timestamp(timestamp: &Timestamp) -> Self {
        // For timestamps before the Unix epoch, `as_second()` rounds up and `subsec_nanosecond()`
        // is negative.
        let seconds = if timestamp.subsec_nanosecond() < 0 {
            timestamp.as_second() - 1
        } else {
            timestamp.as_second()
        };
        SerdeTimestamp::Seconds(seconds.into())
    }

    // The specs don't limit the range of these timestamps, so an out-of-range value (e.g.,
    // 9999-12-31T23:59:59Z, which is slightly greater than `Timestamp::MAX`) is clamped to the
    // nearest supported timestamp rather than causing the whole message to be rejected.
    pub(crate) fn to_timestamp(&self) -> Result<Timestamp, ()> {
        match self {
            SerdeTimestamp::Seconds(seconds) => {
                let (secs, nsecs) = if seconds.is_i64() {
                    (seconds.as_i64().ok_or(())?, 0i32)
                } else {
                    let secs_f64 = seconds.as_f64().ok_or(())?;
                    // Rounding toward negative infinity ensures that the fraction isn't negative.
                    let secs = secs_f64.floor();
                    let nsecs = ((secs_f64 - secs) * 1_000_000_000.).floor();
                    // For negative numbers very close to zero, the fraction is rounded up to 1.
                    (secs as i64, nsecs.min(999_999_999.) as i32)
                };
                let clamped_secs =
                    secs.clamp(Timestamp::MIN.as_second(), Timestamp::MAX.as_second());
                let nsecs = if clamped_secs == secs { nsecs } else { 0 };
                Timestamp::new(clamped_secs, nsecs).map_err(|_| ())
            }
            #[cfg(feature = "accept-rfc3339-timestamps")]
            // `Timestamp::from_str()` also accepts formats that RFC 3339 doesn't allow.
            SerdeTimestamp::Rfc3339(iso) => match iso.parse::<Rfc3339Timestamp>() {
                Ok(timestamp) => Ok(timestamp.timestamp()),
                Err(err) if matches!(err.kind(), ParseErrorKind::AfterMaximum) => {
                    // Discard the fractional seconds for consistency with numeric timestamps.
                    Ok(Timestamp::constant(Timestamp::MAX.as_second(), 0))
                }
                Err(_) => Err(()),
            },
        }
    }
}

impl Display for SerdeTimestamp {
    fn fmt(&self, f: &mut Formatter) -> Result<(), std::fmt::Error> {
        match self {
            SerdeTimestamp::Seconds(seconds) => Display::fmt(seconds, f),
            #[cfg(feature = "accept-rfc3339-timestamps")]
            SerdeTimestamp::Rfc3339(iso) => Display::fmt(iso, f),
        }
    }
}

impl<'de> DeserializeAs<'de, Timestamp> for SerdeTimestamp {
    fn deserialize_as<D>(deserializer: D) -> Result<Timestamp, D::Error>
    where
        D: Deserializer<'de>,
    {
        let seconds: SerdeTimestamp = Deserialize::deserialize(deserializer)?;
        seconds.to_timestamp().map_err(|_| {
            serde::de::Error::custom(format!(
                "failed to parse `{seconds}` as UTC datetime (in seconds)"
            ))
        })
    }
}

impl SerializeAs<Timestamp> for SerdeTimestamp {
    fn serialize_as<S>(source: &Timestamp, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        SerdeTimestamp::from_timestamp(source).serialize(serializer)
    }
}

new_type![
    #[derive(Deserialize, Hash, Serialize)]
    pub(crate) Base64UrlEncodedBytes(
        #[serde(with = "serde_base64url_byte_array")]
        Vec<u8>
    )
];
// Allows secret keys to be wrapped in `Zeroizing`.
impl Zeroize for Base64UrlEncodedBytes {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

mod serde_base64url_byte_array {
    use crate::core::base64_url_safe_no_pad;

    use base64::prelude::BASE64_URL_SAFE_NO_PAD;
    use base64::Engine;
    use serde::de::Error;
    use serde::{Deserialize, Deserializer, Serializer};
    use serde_json::{from_value, Value};
    use zeroize::Zeroizing;

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value: Value = Deserialize::deserialize(deserializer)?;
        // This may be a secret (e.g., a symmetric key).
        let base64_encoded: Zeroizing<String> = from_value(value).map_err(D::Error::custom)?;

        base64_url_safe_no_pad()
            .decode(base64_encoded.as_bytes())
            .map_err(|err| {
                D::Error::custom(format!(
                    "invalid base64url encoding `{}`: {err:?}",
                    *base64_encoded
                ))
            })
    }

    pub fn serialize<S>(v: &[u8], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let base64_encoded = Zeroizing::new(BASE64_URL_SAFE_NO_PAD.encode(v));
        serializer.serialize_str(&base64_encoded)
    }
}

#[cfg(test)]
mod tests {
    use super::SerdeTimestamp;

    use jiff::Timestamp;

    fn parse(json: &str) -> Result<Timestamp, ()> {
        serde_json::from_str::<SerdeTimestamp>(json)
            .map_err(|_| ())?
            .to_timestamp()
    }

    fn serialize(timestamp: Timestamp) -> String {
        serde_json::to_string(&SerdeTimestamp::from_timestamp(&timestamp)).unwrap()
    }

    #[test]
    fn test_timestamp_seconds() {
        assert_eq!(parse("0"), Ok(Timestamp::UNIX_EPOCH));
        assert_eq!(
            parse("1311281970"),
            Ok(Timestamp::from_second(1311281970).unwrap())
        );
        assert_eq!(
            parse("1311281970.5"),
            Ok(Timestamp::new(1311281970, 500_000_000).unwrap())
        );
        assert_eq!(parse("true"), Err(()));
    }

    #[test]
    fn test_timestamp_negative_seconds() {
        for (json, seconds, nanoseconds) in [
            ("-1", -1, 0),
            ("-1.0", -1, 0),
            ("-0.0", 0, 0),
            ("-0.25", 0, -250_000_000),
            ("-1.5", -1, -500_000_000),
            ("-1311281970.75", -1311281970, -750_000_000),
            // Fractional nanoseconds are rounded down.
            ("-1e-10", 0, -1),
            ("-1e-20", 0, -1),
        ] {
            assert_eq!(
                parse(json),
                Ok(Timestamp::new(seconds, nanoseconds).unwrap()),
                "{json}"
            );
        }
    }

    #[test]
    fn test_timestamp_out_of_range() {
        // 9999-12-30T22:00:00Z
        let max = Ok(Timestamp::from_second(253402207200).unwrap());
        // 9999-12-31T23:59:59Z
        assert_eq!(parse("253402300799"), max);
        assert_eq!(parse("253402300799.5"), max);
        // Milliseconds instead of seconds.
        assert_eq!(parse("1311281970000"), max);
        assert_eq!(parse("18446744073709551615"), max);
        assert_eq!(parse("1e300"), max);
        assert_eq!(parse("-1e300"), Ok(Timestamp::MIN));
        // 0001-01-01T00:00:00Z
        assert_eq!(
            parse("-62135596800"),
            Ok(Timestamp::from_second(-62135596800).unwrap())
        );
    }

    #[test]
    fn test_timestamp_serialize_rounds_down() {
        assert_eq!(serialize(Timestamp::new(5, 999_999_999).unwrap()), "5");
        assert_eq!(serialize(Timestamp::new(-5, 0).unwrap()), "-5");
        assert_eq!(serialize(Timestamp::new(-5, -1).unwrap()), "-6");
        assert_eq!(serialize(Timestamp::MAX), "253402207200");
        assert_eq!(serialize(Timestamp::MIN), "-377705023201");
    }

    #[test]
    #[cfg(feature = "accept-rfc3339-timestamps")]
    fn test_timestamp_rfc3339() {
        let expected = Ok(Timestamp::from_second(1640139037).unwrap());
        assert_eq!(parse("\"2021-12-22T02:10:37Z\""), expected);
        assert_eq!(parse("\"2021-12-22T02:10:37.000+00:00\""), expected);
        assert_eq!(parse("\"2021-12-21T18:10:37-08:00\""), expected);
        assert_eq!(
            parse("\"9999-12-31T23:59:59Z\""),
            Ok(Timestamp::from_second(253402207200).unwrap())
        );

        // Digits beyond nanoseconds are discarded.
        let expected = Ok(Timestamp::new(1640139037, 123_456_789).unwrap());
        assert_eq!(parse("\"2021-12-22T02:10:37.123456789Z\""), expected);
        assert_eq!(parse("\"2021-12-22T02:10:37.1234567899Z\""), expected);
        assert_eq!(
            parse("\"2021-12-21T18:10:37.123456789999-08:00\""),
            expected
        );
        assert_eq!(parse("\"2021-12-22T02:10:37.1234567899\u{e9}\""), Err(()));

        assert_eq!(
            parse("\"0001-01-01T00:00:00Z\"").unwrap().as_second(),
            -62135596800
        );

        for invalid in [
            "invalid",
            "2021-13-22T02:10:37Z",
            // The time and offset are both required.
            "2021-12-22",
            "2021-12-22T02:10:37",
            // Formats that are accepted by `jiff` but not allowed by RFC 3339.
            "2021-12-22T02:10Z",
            "2021-12-22T02:10:37,5Z",
            "2021-12-22T02:10:37+00",
            "2021-12-22T02:10:37+0000",
            "2021-12-22T02:10:37+24:00",
            "2021-12-22T02:10:37Z[UTC]",
            "20211222T021037Z",
            "+002021-12-22T02:10:37Z",
        ] {
            assert_eq!(parse(&format!("\"{invalid}\"")), Err(()), "{invalid}");
        }
    }
}
