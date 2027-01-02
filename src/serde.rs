pub(crate) mod option_non_nil_uuid_simple {
    #![allow(dead_code, reason = "can't hurt to have both if only one is used")]

    use serde::Deserialize as _;

    #[expect(
        clippy::ref_option,
        reason = "this is how serde works, idiom doesn't matter"
    )]
    pub fn serialize<S>(u: &Option<uuid::NonNilUuid>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serde::Serialize::serialize(&u.map(|u| u.get().simple()), serializer)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<uuid::NonNilUuid>, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        Ok(Option::<uuid::fmt::Simple>::deserialize(deserializer)?
            .and_then(|u| uuid::NonNilUuid::try_from(u.into_uuid()).ok()))
    }
}

pub(crate) mod time_timestamp_seconds {
    #![allow(dead_code, reason = "can't hurt to have both if only one is used")]

    use serde::Deserialize as _;

    pub fn serialize<S>(ts: &time::Timestamp, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serde::Serialize::serialize(&ts.as_seconds(), serializer)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<time::Timestamp, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        time::Timestamp::new(i64::deserialize(deserializer)?, 0).map_err(serde::de::Error::custom)
    }
}

pub(crate) mod time_timestamp_seconds_opt {
    #![allow(dead_code, reason = "can't hurt to have both if only one is used")]

    use serde::Deserialize as _;

    #[expect(
        clippy::ref_option,
        reason = "this is how serde works, idiom doesn't matter"
    )]
    pub fn serialize<S>(ts: &Option<time::Timestamp>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serde::Serialize::serialize(&ts.map(time::Timestamp::as_seconds), serializer)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<time::Timestamp>, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        Ok(Option::<i64>::deserialize(deserializer)?
            .and_then(|ts| time::Timestamp::new(ts, 0).ok()))
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) struct Rfc3339(#[serde(with = "time::serde::rfc3339")] pub time::OffsetDateTime);
