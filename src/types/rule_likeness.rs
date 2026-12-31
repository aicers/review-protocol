//! Rule outlines and analyst-facing word likeness, rather than rule matches.

use std::fmt;

use serde::{Deserialize, Serialize};

use super::{RawEventKind, SignatureSource, raw_event::OsFamily};

/// The maximum number of candidates in a result.
pub const MAX_RULE_CANDIDATES: usize = 10;
/// The maximum number of members in a candidate (at least one is required).
pub const MAX_RULE_MEMBERS: usize = 8;
/// The maximum number of matched words in a candidate.
pub const MAX_RULE_MATCHED_WORDS: usize = 16;
/// The maximum byte length of a matched word.
pub const MAX_RULE_WORD_BYTES: usize = 64;
/// The maximum byte length of a member's title.
pub const MAX_RULE_TITLE_BYTES: usize = 256;
/// The maximum number of techniques in a member.
pub const MAX_RULE_TECHNIQUES: usize = 16;
/// The maximum byte length of one member's author.
pub const MAX_RULE_AUTHOR_BYTES: usize = 1_024;
/// The maximum sum of author bytes, counted once per member in a result.
pub const MAX_RULE_AUTHORS_BYTES: usize = 16_384;

/// A complete snapshot of the text conditions of public signature rules.
///
/// The manager computes `rules_digest`, one hash over every outline and every
/// field, including titles and authors. It changes when any outline changes and
/// stays the same when none does, regardless of revision. It does not cover
/// `rules_left_out`; this crate neither computes nor checks it.
/// The manager omits every rule whose author exceeds [`MAX_RULE_AUTHOR_BYTES`]
/// and counts these in `rules_left_out`. They are absent from `outlines` and are
/// never compared. These types themselves impose no author length limit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleOutlines {
    /// The manager's revision of this snapshot.
    pub revision: u64,
    /// The manager's digest of all outlines.
    pub rules_digest: [u8; 32],
    /// The number of rules omitted for an author over the limit.
    pub rules_left_out: u32,
    /// The complete outlines retained by the manager.
    pub outlines: Vec<RuleOutline>,
}

/// A rule with only its text conditions retained.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleOutline {
    /// The rule's source.
    pub source: SignatureSource,
    /// The rule's identifier.
    pub rule_id: String,
    /// The rule's title.
    pub title: String,
    /// The rule's own author text, whole and never cut; `None` if unnamed.
    /// This field carries even an author longer than the producer's limit.
    pub author: Option<String>,
    /// The rule's classification, if any.
    pub classification: Option<String>,
    /// The rule's techniques.
    pub techniques: Vec<String>,
    /// The rule's own severity value; `None` if absent.
    pub severity: Option<String>,
    /// The rule's OS family; `None` if unnamed.
    pub os: Option<OsFamily>,
    /// The raw event kind the rule concerns.
    pub raw_event_kind: RawEventKind,
    /// The retained condition tree.
    pub condition: OutlineCondition,
}

/// A retained condition, an unknown condition, or a condition that never holds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum OutlineCondition {
    /// All of the conditions.
    And(Vec<OutlineCondition>),
    /// Any of the conditions.
    Or(Vec<OutlineCondition>),
    /// The exclusion of a condition.
    Not(Box<OutlineCondition>),
    /// A condition that exists but is not carried; whether it holds is unknown.
    Unread,
    /// A condition that never holds, distinct from `Unread`.
    /// It remains false inside `Not`: as an exclusion it excludes nothing and
    /// does not set `exclusion_unread`.
    Never,
    /// A retained text condition.
    Text(OutlineText),
}

/// A text condition with the compiler's field name, such as `uri.normalized`.
///
/// `open_start` and `open_end` allow the field value to continue before and
/// after `text`: both for contains, only `open_end` for starts with, only
/// `open_start` for ends with, neither for equals.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutlineText {
    /// The field name as written by the rule compiler.
    pub field: String,
    /// The rule's text.
    pub text: String,
    /// Whether the value may continue before the text.
    pub open_start: bool,
    /// Whether the value may continue after the text.
    pub open_end: bool,
    /// Whether the comparison is case sensitive.
    pub case_sensitive: bool,
}

/// An informational comparison with rule words, not a rule match.
///
/// The producer owns the following contract; validation checks only the public
/// limits and finite numbers. Candidates are in engine order, best first. A
/// candidate groups rules matching exactly the same words; its first member
/// names it and each member has its own values. `total` and `members_total`
/// include unlisted entries. Empty candidates with `total` zero mean no similar
/// rule was found; with a positive total, some existed but none could be listed.
///
/// For clusters, `source_samples` and `record_samples` are sizes of raw-event
/// samples taken by source and by record. A member's corresponding matched counts
/// count samples similar to its rule. For a detection on one raw event all four
/// counts are 1.
///
/// A detection keeps `members_total` and `members_max_severity` as recorded.
/// For a stored cluster result, if all members are listed, readers derive both
/// the group count and highest severity from members still enabled. If some are
/// unlisted and the digest is current, readers use the recorded totals and
/// maximum severity. If some are unlisted and the digest is stale, neither is
/// known and neither is shown. This crate does not rank severities.
///
/// Authors are never cut. To meet the aggregate author limit the producer omits
/// only further members, working backwards from the last candidate, still
/// counting them in `members_total`. The first member always stays: authors
/// never cause a candidate to be dropped or named after another rule.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum RuleLikeness {
    /// A comparison that was not performed or could not be carried.
    NotCompared {
        /// Why no result is available.
        reason: NotComparedReason,
    },
    /// A completed comparison, including a possibly empty candidate list.
    Compared {
        /// The digest of the outlines used.
        rules_digest: [u8; 32],
        /// The measurement time in nanoseconds since the Unix epoch, UTC.
        measured_at: i64,
        /// The number of rules compared with.
        rules: u32,
        /// All rules that could not be compared: too complex and outlines left out.
        rules_skipped: u32,
        /// The size of the sample taken by source.
        source_samples: u32,
        /// The size of the sample taken by record.
        record_samples: u32,
        /// The number of candidates, including those unlisted.
        total: u32,
        /// Whether only part of a value was compared.
        value_truncated: bool,
        /// The number of rules left unchecked by the limit for one record.
        rules_unchecked: u32,
        /// Whether the engine knew which words are common at the site.
        site_words_known: bool,
        /// The listed candidates in engine order, best first.
        candidates: Vec<RuleCandidate>,
    },
}

/// The reason a comparison result is unavailable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum NotComparedReason {
    /// The feature is off.
    Disabled,
    /// There are no rules or too few.
    TooFewRules,
    /// There are too few samples.
    TooFewSamples,
    /// The time for the round ran out.
    OutOfTime,
    /// The result could not be carried.
    NotCarried,
}

/// A group of rules matching exactly the same words.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RuleCandidate {
    /// Words of the rule, never raw event text.
    pub matched_words: Vec<String>,
    /// The number of matched words, including those unlisted.
    pub matched_total: u32,
    /// The listed rules; the first names this candidate.
    pub members: Vec<RuleMember>,
    /// The number of rules, including those unlisted.
    pub members_total: u32,
    /// The highest severity of all rules when compared, in the rules' own words.
    /// `None` if no rule has one; it may exceed every listed member's severity.
    pub members_max_severity: Option<String>,
}

/// One rule and its individual comparison values.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RuleMember {
    /// The rule's source.
    pub source: SignatureSource,
    /// The rule's identifier.
    pub rule_id: String,
    /// The rule's title.
    pub title: String,
    /// The rule's whole author text, never cut; `None` if unnamed.
    pub author: Option<String>,
    /// The rule's classification.
    pub classification: Option<String>,
    /// The rule's techniques.
    pub techniques: Vec<String>,
    /// The rule's own severity, if any.
    pub severity: Option<String>,
    /// The similarity measured by the engine.
    pub similarity: f64,
    /// The evidence measured by the engine.
    pub evidence: f64,
    /// The number of similar samples taken by source.
    pub matched_source_samples: u32,
    /// The number of similar samples taken by record.
    pub matched_record_samples: u32,
    /// The rule's compared words that did not match.
    pub missing_words: u32,
    /// The rule's words in fields the clustering type does not compare.
    pub other_words: u32,
    /// Whether a rule condition could not be evaluated.
    pub conditions_unread: bool,
    /// Whether a rule exclusion could not be evaluated.
    pub exclusion_unread: bool,
}

/// A violated rule likeness limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleLikenessError {
    /// Too many candidates.
    Candidates,
    /// A candidate has zero or too many members.
    Members,
    /// Too many matched words.
    MatchedWords,
    /// A matched word exceeds its byte limit.
    WordBytes,
    /// A title exceeds its byte limit.
    TitleBytes,
    /// Too many techniques.
    Techniques,
    /// An author exceeds its byte limit.
    AuthorBytes,
    /// The sum of author bytes exceeds its limit.
    AuthorsBytes,
    /// A similarity or evidence value is not finite.
    NonFinite,
}

impl fmt::Display for RuleLikenessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "rule likeness limit violated: {self:?}")
    }
}

impl std::error::Error for RuleLikenessError {}

impl RuleLikeness {
    /// Checks collection and byte limits and finite comparison values.
    ///
    /// Does not check producer semantics or compare maximum severity to members.
    ///
    /// # Errors
    /// Returns the violated limit if a result exceeds it or has an empty group.
    pub fn validate(&self) -> Result<(), RuleLikenessError> {
        let Self::Compared { candidates, .. } = self else {
            return Ok(());
        };
        if candidates.len() > MAX_RULE_CANDIDATES {
            return Err(RuleLikenessError::Candidates);
        }
        let mut authors = 0;
        for candidate in candidates {
            if candidate.members.is_empty() || candidate.members.len() > MAX_RULE_MEMBERS {
                return Err(RuleLikenessError::Members);
            }
            if candidate.matched_words.len() > MAX_RULE_MATCHED_WORDS {
                return Err(RuleLikenessError::MatchedWords);
            }
            if candidate
                .matched_words
                .iter()
                .any(|word| word.len() > MAX_RULE_WORD_BYTES)
            {
                return Err(RuleLikenessError::WordBytes);
            }
            for member in &candidate.members {
                if member.title.len() > MAX_RULE_TITLE_BYTES {
                    return Err(RuleLikenessError::TitleBytes);
                }
                if member.techniques.len() > MAX_RULE_TECHNIQUES {
                    return Err(RuleLikenessError::Techniques);
                }
                let author = member.author.as_ref().map_or(0, String::len);
                if author > MAX_RULE_AUTHOR_BYTES {
                    return Err(RuleLikenessError::AuthorBytes);
                }
                authors += author;
                if authors > MAX_RULE_AUTHORS_BYTES {
                    return Err(RuleLikenessError::AuthorsBytes);
                }
                if !member.similarity.is_finite() || !member.evidence.is_finite() {
                    return Err(RuleLikenessError::NonFinite);
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[cfg(any(feature = "client", feature = "server"))]
    fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>, bincode::error::EncodeError> {
        bincode::serde::encode_to_vec(value, bincode::config::standard())
    }
    #[cfg(any(feature = "client", feature = "server"))]
    fn decode<T: serde::de::DeserializeOwned>(
        bytes: &[u8],
    ) -> Result<T, bincode::error::DecodeError> {
        bincode::serde::decode_from_slice(bytes, bincode::config::standard())
            .map(|(value, _)| value)
    }

    pub(crate) fn member() -> RuleMember {
        RuleMember {
            source: SignatureSource::SnortCommunity,
            rule_id: "id".into(),
            title: "title".into(),
            author: Some("author".into()),
            classification: None,
            techniques: vec!["T1".into()],
            severity: Some("low".into()),
            similarity: 0.5,
            evidence: 0.7,
            matched_source_samples: 1,
            matched_record_samples: 1,
            missing_words: 2,
            other_words: 3,
            conditions_unread: true,
            exclusion_unread: false,
        }
    }

    fn candidate() -> RuleCandidate {
        RuleCandidate {
            matched_words: vec!["word".into()],
            matched_total: 2,
            members: vec![member()],
            members_total: 4,
            members_max_severity: Some("high".into()),
        }
    }

    pub(crate) fn compared(candidates: Vec<RuleCandidate>) -> RuleLikeness {
        RuleLikeness::Compared {
            rules_digest: [7; 32],
            measured_at: 100,
            rules: 7,
            rules_skipped: 2,
            source_samples: 1,
            record_samples: 1,
            total: 5,
            value_truncated: true,
            rules_unchecked: 2,
            site_words_known: true,
            candidates,
        }
    }

    fn round_trip<T>(value: &T)
    where
        T: Serialize + serde::de::DeserializeOwned + PartialEq + fmt::Debug,
    {
        let json = serde_json::to_string(value).unwrap();
        assert_eq!(&serde_json::from_str::<T>(&json).unwrap(), value);
    }

    #[test]
    fn outlines_preserve_conditions_and_unlimited_authors() {
        for author_bytes in [1024, 1025] {
            for rules_left_out in [0, 3] {
                let outline = RuleOutline {
                    source: SignatureSource::SnortCommunity,
                    rule_id: "id".into(),
                    title: "title".into(),
                    author: Some("a".repeat(author_bytes)),
                    classification: Some("class".into()),
                    techniques: vec!["T1".into()],
                    severity: Some("severity".into()),
                    os: None,
                    raw_event_kind: RawEventKind::Conn,
                    condition: OutlineCondition::And(vec![
                        OutlineCondition::Or(vec![
                            OutlineCondition::Unread,
                            OutlineCondition::Not(Box::new(OutlineCondition::Never)),
                        ]),
                        OutlineCondition::Text(OutlineText {
                            field: "uri.normalized".into(),
                            text: "text".into(),
                            open_start: true,
                            open_end: false,
                            case_sensitive: true,
                        }),
                    ]),
                };
                let outlines = RuleOutlines {
                    revision: 17,
                    rules_digest: [3; 32],
                    rules_left_out,
                    outlines: vec![outline],
                };
                round_trip(&outlines);
                #[cfg(any(feature = "client", feature = "server"))]
                {
                    let bytes = encode(&outlines).unwrap();
                    assert_eq!(decode::<RuleOutlines>(&bytes).unwrap(), outlines);
                    assert_eq!(
                        bytes,
                        encode(&(
                            outlines.revision,
                            outlines.rules_digest,
                            outlines.rules_left_out,
                            &outlines.outlines
                        ))
                        .unwrap()
                    );
                }
            }
        }
    }

    #[test]
    fn likeness_round_trips_and_preserves_max_severity() {
        for reason in [
            NotComparedReason::Disabled,
            NotComparedReason::TooFewRules,
            NotComparedReason::TooFewSamples,
            NotComparedReason::OutOfTime,
            NotComparedReason::NotCarried,
        ] {
            let value = RuleLikeness::NotCompared { reason };
            assert_eq!(value.validate(), Ok(()));
            round_trip(&value);
            #[cfg(any(feature = "client", feature = "server"))]
            assert_eq!(
                decode::<RuleLikeness>(&encode(&value).unwrap()).unwrap(),
                value
            );
        }
        for severity in [None, Some("low".into()), Some("high".into())] {
            let mut group = candidate();
            group.members_max_severity = severity;
            let value = compared(vec![group.clone()]);
            assert_eq!(value.validate(), Ok(()));
            round_trip(&value);
            #[cfg(any(feature = "client", feature = "server"))]
            {
                assert_eq!(
                    decode::<RuleLikeness>(&encode(&value).unwrap()).unwrap(),
                    value
                );
                assert_eq!(
                    encode(&group).unwrap(),
                    encode(&(
                        &group.matched_words,
                        group.matched_total,
                        &group.members,
                        group.members_total,
                        &group.members_max_severity
                    ))
                    .unwrap()
                );
            }
        }
        for total in [0, 1] {
            let mut value = compared(vec![]);
            if let RuleLikeness::Compared { total: count, .. } = &mut value {
                *count = total;
            }
            assert_eq!(value.validate(), Ok(()));
        }
    }

    pub(crate) fn limit_cases() -> Vec<(RuleLikeness, Result<(), RuleLikenessError>)> {
        let mut cases = vec![];
        for total in [0, 1] {
            let mut value = compared(vec![]);
            if let RuleLikeness::Compared { total: count, .. } = &mut value {
                *count = total;
            }
            cases.push((value, Ok(())));
        }
        for reason in [
            NotComparedReason::Disabled,
            NotComparedReason::TooFewRules,
            NotComparedReason::TooFewSamples,
            NotComparedReason::OutOfTime,
            NotComparedReason::NotCarried,
        ] {
            cases.push((RuleLikeness::NotCompared { reason }, Ok(())));
        }
        for extra in [0, 1] {
            let expected = |error| if extra == 0 { Ok(()) } else { Err(error) };
            cases.push((
                compared(vec![candidate(); MAX_RULE_CANDIDATES + extra]),
                expected(RuleLikenessError::Candidates),
            ));
            let mut c = candidate();
            c.members = vec![member(); MAX_RULE_MEMBERS + extra];
            cases.push((compared(vec![c]), expected(RuleLikenessError::Members)));
            let mut c = candidate();
            c.matched_words = vec!["x".into(); MAX_RULE_MATCHED_WORDS + extra];
            cases.push((compared(vec![c]), expected(RuleLikenessError::MatchedWords)));
            let mut c = candidate();
            c.matched_words = vec!["x".repeat(MAX_RULE_WORD_BYTES + extra)];
            cases.push((compared(vec![c]), expected(RuleLikenessError::WordBytes)));
            let mut c = candidate();
            c.members[0].title = "x".repeat(MAX_RULE_TITLE_BYTES + extra);
            cases.push((compared(vec![c]), expected(RuleLikenessError::TitleBytes)));
            let mut c = candidate();
            c.members[0].techniques = vec!["T".into(); MAX_RULE_TECHNIQUES + extra];
            cases.push((compared(vec![c]), expected(RuleLikenessError::Techniques)));
            let mut c = candidate();
            c.members[0].author = Some("é".repeat(512) + &"x".repeat(extra));
            cases.push((compared(vec![c]), expected(RuleLikenessError::AuthorBytes)));
            let mut c = candidate();
            let mut m = member();
            m.author = Some("x".repeat(1024));
            c.members = vec![m; 8];
            let mut groups = vec![c.clone(), c];
            let mut last = candidate();
            last.members[0].author = Some("x".repeat(extra));
            groups.push(last);
            cases.push((compared(groups), expected(RuleLikenessError::AuthorsBytes)));
        }
        let mut c = candidate();
        c.members.clear();
        cases.push((compared(vec![c]), Err(RuleLikenessError::Members)));
        for number in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let mut c = candidate();
            c.members[0].similarity = number;
            cases.push((compared(vec![c]), Err(RuleLikenessError::NonFinite)));
            let mut c = candidate();
            c.members[0].evidence = number;
            cases.push((compared(vec![c]), Err(RuleLikenessError::NonFinite)));
        }
        cases
    }

    #[cfg(any(feature = "client", feature = "server"))]
    #[test]
    fn cluster_update_appends_likeness() {
        for likeness in [None, Some(compared(vec![candidate()]))] {
            let request = super::super::UpdateClusterRequest {
                cluster_id: 1,
                detector_id: 2,
                signature: "signature".into(),
                score: Some(0.5),
                size: 3,
                event_ids: vec![(4, "sensor".into())],
                status_id: 5,
                labels: Some(vec!["label".into()]),
                rule_likeness: likeness.clone(),
                first_seen: super::super::ClusterFirstSeen::Unknown,
                column_values: vec![],
            };
            let mut expected = encode(&(
                request.cluster_id,
                request.detector_id,
                &request.signature,
                request.score,
                request.size,
                &request.event_ids,
                request.status_id,
                &request.labels,
            ))
            .unwrap();
            expected.extend(encode(&likeness).unwrap());
            expected.extend([2, 0]); // Unknown, empty column values.
            assert_eq!(encode(&request).unwrap(), expected);
            let decoded: super::super::UpdateClusterRequest = decode(&expected).unwrap();
            assert_eq!(decoded.rule_likeness, likeness);
            assert_eq!(encode(&decoded).unwrap(), expected);
        }
    }

    #[test]
    fn validates_every_boundary() {
        for (value, expected) in limit_cases() {
            assert_eq!(value.validate(), expected);
        }
    }
}
