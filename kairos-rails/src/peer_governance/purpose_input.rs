//! Object-only input adapter for the newly introduced delegation field.
//!
//! Existing governance v1/v2 parsing is unchanged. The original public A1 types
//! still supply validation and serialization; these private input shapes only
//! refuse positional struct aliases and non-string fixed enum spellings.
use crate::{
    peer_governance::{Digest, PublicKey},
    peer_purpose_delegation::{
        DelegationAuthorityCore, DelegationBaseScope, DelegationExtension, IssuerAuthority,
        IssuerLimits, PurposeCommitment,
    },
};
use serde::{
    de::{self, DeserializeOwned, MapAccess, Visitor},
    Deserialize, Deserializer,
};
use std::{fmt, marker::PhantomData};

struct MapObject<T>(T);
impl<'de, T: Deserialize<'de>> Deserialize<'de> for MapObject<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ObjectVisitor<T>(PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectVisitor<T> {
            type Value = MapObject<T>;
            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a complete delegation JSON object")
            }
            fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<Self::Value, M::Error> {
                T::deserialize(de::value::MapAccessDeserializer::new(map)).map(MapObject)
            }
        }
        // No visit_seq/null handler: maps retain duplicate-field detection in
        // the typed visitors rather than collapsing them through a JSON Value.
        deserializer.deserialize_map(ObjectVisitor(PhantomData))
    }
}

fn fixed_enum<T: DeserializeOwned, E: de::Error>(text: String) -> Result<T, E> {
    serde_json::from_value(serde_json::Value::String(text)).map_err(E::custom)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExtensionInput {
    version: u8,
    base_scope: MapObject<ScopeInput>,
    authority_core: MapObject<CoreInput>,
    purpose_commitments: Vec<MapObject<CommitmentInput>>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScopeInput {
    version: u8,
    genesis: Digest,
    room: String,
    parent: Digest,
    parent_policy: Digest,
    next_epoch: u64,
    resulting_policy: Digest,
    root_commitment: Digest,
    derivation_suite: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CoreInput {
    version: u8,
    base_scope_id: Digest,
    issuers: Vec<MapObject<IssuerInput>>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IssuerInput {
    version: u8,
    issuer: PublicKey,
    purposes: Vec<String>,
    eligibility_scheme: String,
    eligibility_root: Digest,
    eligibility_count: u32,
    not_before_ms: u64,
    expires_at_ms: u64,
    limits: MapObject<IssuerLimits>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CommitmentInput {
    version: u8,
    purpose: String,
    commitment: Digest,
}

impl ScopeInput {
    fn into_scope<E: de::Error>(self) -> Result<DelegationBaseScope, E> {
        Ok(DelegationBaseScope {
            version: self.version,
            genesis: self.genesis,
            room: self.room,
            parent: self.parent,
            parent_policy: self.parent_policy,
            next_epoch: self.next_epoch,
            resulting_policy: self.resulting_policy,
            root_commitment: self.root_commitment,
            derivation_suite: fixed_enum(self.derivation_suite)?,
        })
    }
}
impl IssuerInput {
    fn into_authority<E: de::Error>(self) -> Result<IssuerAuthority, E> {
        Ok(IssuerAuthority {
            version: self.version,
            issuer: self.issuer,
            purposes: self
                .purposes
                .into_iter()
                .map(fixed_enum)
                .collect::<Result<Vec<_>, E>>()?,
            eligibility_scheme: fixed_enum(self.eligibility_scheme)?,
            eligibility_root: self.eligibility_root,
            eligibility_count: self.eligibility_count,
            not_before_ms: self.not_before_ms,
            expires_at_ms: self.expires_at_ms,
            limits: self.limits.0,
        })
    }
}
impl ExtensionInput {
    fn into_extension<E: de::Error>(self) -> Result<DelegationExtension, E> {
        let core = self.authority_core.0;
        Ok(DelegationExtension {
            version: self.version,
            base_scope: self.base_scope.0.into_scope()?,
            authority_core: DelegationAuthorityCore {
                version: core.version,
                base_scope_id: core.base_scope_id,
                issuers: core
                    .issuers
                    .into_iter()
                    .map(|MapObject(issuer)| issuer.into_authority())
                    .collect::<Result<Vec<_>, E>>()?,
            },
            purpose_commitments: self
                .purpose_commitments
                .into_iter()
                .map(|MapObject(commitment)| {
                    Ok(PurposeCommitment {
                        version: commitment.version,
                        purpose: fixed_enum(commitment.purpose)?,
                        commitment: commitment.commitment,
                    })
                })
                .collect::<Result<Vec<_>, E>>()?,
        })
    }
}

pub(super) fn deserialize<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<DelegationExtension>, D::Error> {
    let MapObject(input) = MapObject::<ExtensionInput>::deserialize(deserializer)?;
    input.into_extension().map(Some)
}
