use crate::types::localized::join_language_tag_key;
use crate::{LanguageTag, LocalizedClaim};

use serde::de::value::MapDeserializer;
use serde::de::{DeserializeOwned, Deserializer, Error, MapAccess, Visitor};
use serde::{Deserialize, Serialize, Serializer};
use serde_json::from_value;
use serde_value::ValueDeserializer;
use serde_with::{DeserializeAs, SerializeAs};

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

/// JWT `NumericDate` (seconds since the unix epoch), or optionally an RFC 3339 string.
#[derive(Debug, Deserialize, Serialize)]
#[serde(untagged)]
pub(crate) enum NumericDate {
    Seconds(serde_json::Number),
    #[cfg(feature = "accept-rfc3339-timestamps")]
    Rfc3339(String),
}
impl NumericDate {
    // The spec is ambiguous about whether seconds should be expressed as integers, or
    // whether floating-point values are allowed. For compatibility with a wide range of
    // clients, we round down to the nearest second.
    pub(crate) fn from_utc(utc: &jiff::Timestamp) -> Self {
        // `Timestamp::as_second` truncates toward zero, so round pre-epoch timestamps with a
        // fractional second down to the previous second.
        let secs = utc.as_second();
        let secs = if utc.subsec_nanosecond() < 0 {
            secs - 1
        } else {
            secs
        };
        NumericDate::Seconds(secs.into())
    }

    pub(crate) fn to_utc(&self) -> Result<jiff::Timestamp, ()> {
        match self {
            NumericDate::Seconds(seconds) => {
                let (secs, nsecs) = if seconds.is_i64() {
                    (seconds.as_i64().ok_or(())?, 0i32)
                } else {
                    let secs_f64 = seconds.as_f64().ok_or(())?;
                    let secs = secs_f64.floor();
                    (
                        secs as i64,
                        ((secs_f64 - secs) * 1_000_000_000.).floor() as i32,
                    )
                };
                jiff::Timestamp::new(secs, nsecs).map_err(|_| ())
            }
            #[cfg(feature = "accept-rfc3339-timestamps")]
            NumericDate::Rfc3339(iso) => parse_rfc3339(iso),
        }
    }
}

/// Parses an RFC 3339 timestamp using the same grammar accepted by earlier releases of this crate:
/// `YYYY-MM-DD(T|t| )HH:MM:SS[.fraction](Z|z|+HH:MM|-HH:MM)`, where fractional digits beyond
/// nanosecond precision are ignored and offsets are limited to +/-23:59. This is stricter than
/// `jiff`'s own parser, which also accepts other ISO 8601 and RFC 9557 forms.
#[cfg(feature = "accept-rfc3339-timestamps")]
fn parse_rfc3339(iso: &str) -> Result<jiff::Timestamp, ()> {
    let bytes = iso.as_bytes();
    let date_time = bytes.get(..19).ok_or(())?;
    let date_time_valid = date_time.iter().enumerate().all(|(i, b)| match i {
        4 | 7 => *b == b'-',
        10 => matches!(b, b'T' | b't' | b' '),
        13 | 16 => *b == b':',
        _ => b.is_ascii_digit(),
    });
    if !date_time_valid {
        return Err(());
    }

    let (fraction, offset) = match &iso[19..].split_once('.') {
        Some(("", after_dot)) => {
            let digits = after_dot.bytes().take_while(u8::is_ascii_digit).count();
            if digits == 0 {
                return Err(());
            }
            (&after_dot[..digits.min(9)], &after_dot[digits..])
        }
        _ => ("", &iso[19..]),
    };
    let offset_valid = match offset.as_bytes() {
        [b'Z' | b'z'] => true,
        [b'+' | b'-', h1, h2, b':', m1, m2] => {
            [h1, h2, m1, m2].iter().all(|b| b.is_ascii_digit())
                && (h1 - b'0') * 10 + (h2 - b'0') <= 23
                && (m1 - b'0') * 10 + (m2 - b'0') <= 59
        }
        _ => false,
    };
    if !offset_valid {
        return Err(());
    }

    // Normalize to a form jiff parses identically, then let jiff validate the field ranges.
    let fraction = if fraction.is_empty() {
        String::new()
    } else {
        format!(".{fraction}")
    };
    format!(
        "{}T{}{fraction}{}",
        &iso[..10],
        &iso[11..19],
        offset.to_ascii_uppercase()
    )
    .parse::<jiff::Timestamp>()
    .map_err(|_| ())
}

impl Display for NumericDate {
    fn fmt(&self, f: &mut Formatter) -> Result<(), std::fmt::Error> {
        match self {
            NumericDate::Seconds(seconds) => Display::fmt(seconds, f),
            #[cfg(feature = "accept-rfc3339-timestamps")]
            NumericDate::Rfc3339(iso) => Display::fmt(iso, f),
        }
    }
}

impl<'de> DeserializeAs<'de, jiff::Timestamp> for NumericDate {
    fn deserialize_as<D>(deserializer: D) -> Result<jiff::Timestamp, D::Error>
    where
        D: Deserializer<'de>,
    {
        let seconds: NumericDate = Deserialize::deserialize(deserializer)?;
        seconds.to_utc().map_err(|_| {
            serde::de::Error::custom(format!(
                "failed to parse `{seconds}` as UTC datetime (in seconds)"
            ))
        })
    }
}

impl SerializeAs<jiff::Timestamp> for NumericDate {
    fn serialize_as<S>(source: &jiff::Timestamp, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        NumericDate::from_utc(source).serialize(serializer)
    }
}

new_type![
    #[derive(Deserialize, Hash, Serialize)]
    pub(crate) Base64UrlEncodedBytes(
        #[serde(with = "serde_base64url_byte_array")]
        Vec<u8>
    )
];

mod serde_base64url_byte_array {
    use crate::core::base64_url_safe_no_pad;

    use base64::prelude::BASE64_URL_SAFE_NO_PAD;
    use base64::Engine;
    use serde::de::Error;
    use serde::{Deserialize, Deserializer, Serializer};
    use serde_json::{from_value, Value};

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value: Value = Deserialize::deserialize(deserializer)?;
        let base64_encoded: String = from_value(value).map_err(D::Error::custom)?;

        base64_url_safe_no_pad()
            .decode(&base64_encoded)
            .map_err(|err| {
                D::Error::custom(format!(
                    "invalid base64url encoding `{base64_encoded}`: {err:?}"
                ))
            })
    }

    pub fn serialize<S>(v: &[u8], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let base64_encoded = BASE64_URL_SAFE_NO_PAD.encode(v);
        serializer.serialize_str(&base64_encoded)
    }
}

#[cfg(test)]
mod tests {
    use super::NumericDate;

    use jiff::Timestamp;

    fn parse(json: &str) -> Result<Timestamp, ()> {
        serde_json::from_str::<NumericDate>(json)
            .map_err(|_| ())?
            .to_utc()
    }

    fn serialize(timestamp: Timestamp) -> String {
        serde_json::to_string(&NumericDate::from_utc(&timestamp)).unwrap()
    }

    #[test]
    fn test_numeric_date_integer_round_trip() {
        for secs in [1311281970, 0, -1, -1311281970] {
            let timestamp = parse(&secs.to_string()).unwrap();
            assert_eq!(Timestamp::from_second(secs).unwrap(), timestamp);
            assert_eq!(secs.to_string(), serialize(timestamp));
        }
    }

    #[test]
    fn test_numeric_date_fractional_seconds() {
        assert_eq!(
            Timestamp::new(1311281970, 500_000_000).unwrap(),
            parse("1311281970.5").unwrap()
        );
        assert_eq!(
            Timestamp::new(-2, 500_000_000).unwrap(),
            parse("-1.5").unwrap()
        );
        assert_eq!(Timestamp::from_second(1000).unwrap(), parse("1e3").unwrap());

        // Fractional seconds are rounded down (not truncated toward zero) when serializing.
        assert_eq!("1311281970", serialize(parse("1311281970.5").unwrap()));
        assert_eq!("1311281970", serialize(parse("1311281970.999").unwrap()));
        assert_eq!("-2", serialize(parse("-1.5").unwrap()));
        assert_eq!("-1", serialize(Timestamp::new(0, -1).unwrap()));
    }

    #[test]
    fn test_numeric_date_range() {
        let max = Timestamp::MAX.as_second();
        let min = Timestamp::MIN.as_second();
        assert_eq!(
            Timestamp::from_second(max).unwrap(),
            parse(&max.to_string()).unwrap()
        );
        assert_eq!(
            Timestamp::from_second(min).unwrap(),
            parse(&min.to_string()).unwrap()
        );
        assert_eq!(max.to_string(), serialize(Timestamp::MAX));
        assert_eq!(min.to_string(), serialize(Timestamp::MIN));

        // Values outside the range of `jiff::Timestamp` (approximately years -9999 to 9999) are
        // rejected.
        assert_eq!(Err(()), parse(&(max + 1).to_string()));
        assert_eq!(Err(()), parse(&(min - 1).to_string()));
        // 9999-12-31T23:59:59Z is past `Timestamp::MAX` (9999-12-30T22:00:00.999999999Z).
        assert_eq!(Err(()), parse("253402300799"));
        assert_eq!(Err(()), parse(&u64::MAX.to_string()));
        assert_eq!(Err(()), parse(&i64::MIN.to_string()));
        assert_eq!(Err(()), parse("1e300"));
        assert_eq!(Err(()), parse("-1e300"));
    }

    #[test]
    fn test_numeric_date_rejects_non_numeric_strings() {
        assert_eq!(Err(()), parse("\"1311281970\""));
        assert_eq!(Err(()), parse("\"not a timestamp\""));
        assert_eq!(Err(()), parse("true"));
        assert_eq!(Err(()), parse("null"));
    }

    #[test]
    #[cfg(not(feature = "accept-rfc3339-timestamps"))]
    fn test_numeric_date_rejects_rfc3339_without_feature() {
        assert_eq!(Err(()), parse("\"2021-12-22T02:10:37Z\""));
    }

    #[test]
    #[cfg(feature = "accept-rfc3339-timestamps")]
    fn test_numeric_date_rfc3339() {
        let expected = Timestamp::from_second(1640139037).unwrap();
        for accepted in [
            "2021-12-22T02:10:37Z",
            "2021-12-22T02:10:37.000Z",
            "2021-12-22t02:10:37z",
            "2021-12-22 02:10:37Z",
            "2021-12-22T04:10:37+02:00",
            "2021-12-21T21:10:37-05:00",
            "2021-12-22T02:10:37+00:00",
            "2021-12-22T02:10:37-00:00",
        ] {
            assert_eq!(
                Ok(expected),
                parse(&format!("\"{accepted}\"")),
                "{accepted}"
            );
        }

        assert_eq!(
            Timestamp::new(1640139037, 123_456_789).unwrap(),
            parse("\"2021-12-22T02:10:37.123456789Z\"").unwrap()
        );
        // RFC 3339 timestamps are serialized as integer seconds.
        assert_eq!(
            "1640139037",
            serialize(parse("\"2021-12-22T02:10:37.999Z\"").unwrap())
        );
        // A leap second is represented as the preceding second.
        assert_eq!(
            1483228799,
            parse("\"2016-12-31T23:59:60Z\"").unwrap().as_second()
        );

        // Fractional digits beyond nanosecond precision are ignored, as before.
        assert_eq!(
            Timestamp::new(1640139037, 123_456_789).unwrap(),
            parse("\"2021-12-22T02:10:37.1234567891Z\"").unwrap()
        );
        assert_eq!(
            Timestamp::from_second(1640052697).unwrap(),
            parse("\"2021-12-22T02:10:37+23:59\"").unwrap()
        );

        // Forms outside the RFC 3339 grammar accepted by earlier releases are rejected, even
        // where `jiff`'s own parser would accept them.
        for rejected in [
            "2021-12-22T02:10Z",
            "2021-12-22T02Z",
            "2021-12-22T02:10:37+02",
            "2021-12-22T02:10:37+0200",
            "20211222T021037Z",
            "2021-12-22T02:10:37,5Z",
            "2021-12-22T02:10:37.Z",
            "2021-12-22T02:10:37+24:00",
            "2021-12-22T02:10:37+02:60",
            "2021-12-22T02:10:37Z[UTC]",
            "2021-12-22T04:10:37+02:00[Europe/Paris]",
            "+002021-12-22T02:10:37Z",
            "2021-12-22T02:10:37 Z",
            "2021-12-22T02:10:37",
            "2021-12-22",
            "2021-13-22T02:10:37Z",
            "2021-02-30T02:10:37Z",
            "2021-12-22T24:10:37Z",
            "not a timestamp",
            "",
        ] {
            assert_eq!(Err(()), parse(&format!("\"{rejected}\"")), "{rejected}");
        }
    }
}
