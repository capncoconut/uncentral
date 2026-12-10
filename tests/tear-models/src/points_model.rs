//! Model 3: `uncentral-points` epoch finalization, streaks, badges, duplicate models/receipts,
//! and retroactive Base claim bundle verification.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tear_host::{Choice, Failure, Host, HostCtx, Hosts, Sent, Test, TestInfo, World, expect_eq};
use uncentral_crypto::{LocalIdentity, PeerMicroReceipt, SignedContributionProof};
use uncentral_points::{
    Badge, LocalPointsState, ModelEpochSample, export_retroactive_claim_bundle,
    finalize_epoch_and_sign,
};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum PointsAction {
    /// Finalize an hourly/daily epoch advancing virtual time by `dt_hours` (can also simulate clock skew).
    FinalizeEpoch {
        dt_hours: i64,
        rare: bool,
        duplicate_model: bool,
        duplicate_receipt: bool,
        next_month: bool,
    },
    ExportClaim,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PointsReply {
    pub ok: bool,
    pub error: Option<String>,
    pub unique_models_in_proof: Option<u16>,
    pub attested_bytes: Option<u64>,
    pub claim_bytes: Option<u64>,
    pub claim_points_milli: Option<u64>,
    pub streak_days: u32,
    pub rare_model_days: u32,
    pub has_archivist: bool,
    pub month_bytes: u64,
    pub total_bytes: u64,
    pub total_points_milli: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct PointsSnap {
    pub epoch_seq: u64,
    pub streak_days: u32,
    pub rare_model_days: u32,
    pub has_archivist: bool,
    pub month_bytes: u64,
    pub total_bytes: u64,
}

pub struct PointsApp {
    identity: LocalIdentity,
    peer_id: LocalIdentity,
    state: LocalPointsState,
    proofs: Vec<SignedContributionProof>,
    clock_unix: i64,
    month_ym: u32,
    distinct_rare_days: BTreeSet<i64>,
}

impl PointsApp {
    fn apply(&mut self, action: &PointsAction) -> PointsReply {
        match action {
            PointsAction::FinalizeEpoch {
                dt_hours,
                rare,
                duplicate_model,
                duplicate_receipt,
                next_month,
            } => {
                let start = self.clock_unix;
                self.clock_unix += dt_hours * 3600;
                let end = self.clock_unix;
                if *next_month {
                    self.month_ym = if self.month_ym % 100 == 12 {
                        (self.month_ym / 100 + 1) * 100 + 1
                    } else {
                        self.month_ym + 1
                    };
                }
                let seeders = if *rare { 1 } else { 20 };
                let mut samples = vec![ModelEpochSample {
                    infohash_canonical: String::from("btmh:1220aaaa"),
                    bytes_uploaded: 500_000_000,
                    night_bytes_uploaded: 0,
                    lan_bytes_uploaded: 0,
                    available_ms: 3_600_000,
                    estimated_seeders: seeders,
                }];
                if *duplicate_model {
                    // Same model listed twice in the epoch sample vector
                    samples.push(samples[0].clone());
                }
                let receipt = PeerMicroReceipt::sign(
                    &self.peer_id,
                    String::from("btmh:1220aaaa"),
                    200_000_000,
                    self.identity.public_key_bytes(),
                    end / 86_400 * 86_400,
                );
                let receipts = if *duplicate_receipt {
                    vec![receipt.clone(), receipt]
                } else {
                    vec![receipt]
                };

                if *rare {
                    self.distinct_rare_days.insert(end / 86_400);
                }

                match finalize_epoch_and_sign(
                    &mut self.state,
                    &self.identity,
                    start,
                    end,
                    self.month_ym,
                    &samples,
                    &receipts,
                ) {
                    Ok(signed) => {
                        let decoded = signed.verify_and_decode().expect("fresh proof verifies");
                        self.proofs.push(signed);
                        PointsReply {
                            ok: true,
                            error: None,
                            unique_models_in_proof: Some(decoded.unique_models_kept_alive),
                            attested_bytes: Some(decoded.peer_attested_bytes),
                            claim_bytes: None,
                            claim_points_milli: None,
                            streak_days: self.state.streak_days,
                            rare_model_days: self.state.rare_model_days,
                            has_archivist: self.state.badges.contains(&Badge::Archivist),
                            month_bytes: self.state.month_bytes_uploaded,
                            total_bytes: self.state.total_bytes_uploaded,
                            total_points_milli: self.state.total_points_milli,
                        }
                    }
                    Err(err) => PointsReply {
                        ok: false,
                        error: Some(err.to_string()),
                        unique_models_in_proof: None,
                        attested_bytes: None,
                        claim_bytes: None,
                        claim_points_milli: None,
                        streak_days: self.state.streak_days,
                        rare_model_days: self.state.rare_model_days,
                        has_archivist: self.state.badges.contains(&Badge::Archivist),
                        month_bytes: self.state.month_bytes_uploaded,
                        total_bytes: self.state.total_bytes_uploaded,
                        total_points_milli: self.state.total_points_milli,
                    },
                }
            }
            PointsAction::ExportClaim => {
                match export_retroactive_claim_bundle(
                    &self.identity,
                    "0x1111111111111111111111111111111111111111",
                    self.proofs.clone(),
                ) {
                    Ok(bundle) => PointsReply {
                        ok: true,
                        error: None,
                        unique_models_in_proof: None,
                        attested_bytes: None,
                        claim_bytes: Some(bundle.total_verified_bytes),
                        claim_points_milli: Some(bundle.total_rarity_points_milli),
                        streak_days: self.state.streak_days,
                        rare_model_days: self.state.rare_model_days,
                        has_archivist: self.state.badges.contains(&Badge::Archivist),
                        month_bytes: self.state.month_bytes_uploaded,
                        total_bytes: self.state.total_bytes_uploaded,
                        total_points_milli: self.state.total_points_milli,
                    },
                    Err(err) => PointsReply {
                        ok: false,
                        error: Some(err.to_string()),
                        unique_models_in_proof: None,
                        attested_bytes: None,
                        claim_bytes: None,
                        claim_points_milli: None,
                        streak_days: self.state.streak_days,
                        rare_model_days: self.state.rare_model_days,
                        has_archivist: self.state.badges.contains(&Badge::Archivist),
                        month_bytes: self.state.month_bytes_uploaded,
                        total_bytes: self.state.total_bytes_uploaded,
                        total_points_milli: self.state.total_points_milli,
                    },
                }
            }
        }
    }
}

pub struct PointsHost;

impl Host for PointsHost {
    type App = PointsApp;
    type Action = PointsAction;
    type Reply = PointsReply;
    type Snap = PointsSnap;

    fn open(&self, _ctx: &HostCtx) -> Result<Self::App, Failure> {
        Ok(PointsApp {
            identity: LocalIdentity::generate(),
            peer_id: LocalIdentity::generate(),
            state: LocalPointsState::default(),
            proofs: Vec::new(),
            clock_unix: 1_760_000_000,
            month_ym: 202_612,
            distinct_rare_days: BTreeSet::new(),
        })
    }

    fn act(
        &self,
        app: &mut Self::App,
        action: Self::Action,
        _ctx: &HostCtx,
    ) -> Result<Self::Reply, Failure> {
        Ok(app.apply(&action))
    }

    fn observe(&self, app: &Self::App, _ctx: &HostCtx) -> Option<Self::Snap> {
        Some(PointsSnap {
            epoch_seq: app.state.last_epoch_seq,
            streak_days: app.state.streak_days,
            rare_model_days: app.state.rare_model_days,
            has_archivist: app.state.badges.contains(&Badge::Archivist),
            month_bytes: app.state.month_bytes_uploaded,
            total_bytes: app.state.total_bytes_uploaded,
        })
    }
}

pub struct PointsEpochsTest;

impl Test for PointsEpochsTest {
    type State = ();
    type Action = PointsAction;

    fn info(&self) -> TestInfo {
        TestInfo {
            id: "points-epochs".to_owned(),
            description: Some(
                "Contribution epochs, streaks, Archivist badge, receipt/model dedup, and claim bundle totals"
                    .to_owned(),
            ),
            max_steps: Some(14),
            bug: None,
            services: None,
            hosts: vec!["points".to_owned()],
            concurrency: None,
            allow_pending: None,
            processes: None,
        }
    }

    fn hosts(&self) -> Hosts {
        Hosts::new().host("points", PointsHost)
    }

    fn state(&self) {}

    fn choices(&self, w: &World<'_, ()>) -> Vec<Choice<PointsAction>> {
        let app = w.app::<PointsApp>("points");
        let mut out = vec![
            Choice::exact(PointsAction::FinalizeEpoch {
                dt_hours: 1,
                rare: true,
                duplicate_model: false,
                duplicate_receipt: false,
                next_month: false,
            })
            .weight(3),
            Choice::exact(PointsAction::FinalizeEpoch {
                dt_hours: 1,
                rare: false,
                duplicate_model: true,
                duplicate_receipt: false,
                next_month: false,
            }),
            Choice::exact(PointsAction::FinalizeEpoch {
                dt_hours: 1,
                rare: false,
                duplicate_model: false,
                duplicate_receipt: true,
                next_month: false,
            }),
            Choice::exact(PointsAction::FinalizeEpoch {
                dt_hours: 24,
                rare: true,
                duplicate_model: false,
                duplicate_receipt: false,
                next_month: true,
            }),
            Choice::exact(PointsAction::FinalizeEpoch {
                dt_hours: -2,
                rare: false,
                duplicate_model: false,
                duplicate_receipt: false,
                next_month: false,
            }),
        ];
        if !app.proofs.is_empty() {
            out.push(Choice::exact(PointsAction::ExportClaim).weight(2));
        }
        out
    }

    fn act(&self, w: &mut World<'_, ()>, action: PointsAction) -> Result<(), Failure> {
        w.send("points", action);
        Ok(())
    }

    fn reply(&self, w: &mut World<'_, ()>, sent: &Sent, reply: Value) -> Result<(), Failure> {
        let rep: PointsReply = serde_json::from_value(reply)
            .map_err(|e| Failure::assert("decode-reply", e.to_string()))?;
        let action: PointsAction = serde_json::from_value(sent.action.clone())
            .map_err(|e| Failure::assert("decode-action", e.to_string()))?;

        match action {
            PointsAction::FinalizeEpoch {
                duplicate_model,
                duplicate_receipt,
                ..
            } => {
                if duplicate_model && rep.unique_models_in_proof != Some(1) {
                    return Err(Failure::assert(
                        "unique-models-deduped",
                        format!(
                            "duplicate infohash in samples counted as {:?} unique models instead of 1",
                            rep.unique_models_in_proof
                        ),
                    ));
                }
                if duplicate_receipt && rep.attested_bytes.unwrap_or(0) > 200_000_000 {
                    return Err(Failure::assert(
                        "receipts-no-double-count",
                        format!(
                            "identical peer receipt replayed twice inflated peer_attested_bytes to {:?}",
                            rep.attested_bytes
                        ),
                    ));
                }
                let app = w.app::<PointsApp>("points");
                if rep.has_archivist && app.distinct_rare_days.len() < 7 {
                    return Err(Failure::assert(
                        "archivist-requires-7-days",
                        format!(
                            "Archivist badge granted after only {} distinct calendar day(s) (rare_model_days={})",
                            app.distinct_rare_days.len(),
                            rep.rare_model_days
                        ),
                    ));
                }
            }
            PointsAction::ExportClaim => {
                if !rep.ok {
                    return Err(Failure::assert(
                        "claim-export-succeeds",
                        format!("export failed: {:?}", rep.error),
                    ));
                }
                expect_eq!(
                    "claim-bytes-match",
                    rep.claim_bytes.unwrap_or(0),
                    rep.total_bytes
                );
                expect_eq!(
                    "claim-points-match",
                    rep.claim_points_milli.unwrap_or(0),
                    rep.total_points_milli
                );
            }
        }

        if rep.month_bytes > rep.total_bytes {
            return Err(Failure::assert(
                "month-le-total",
                format!(
                    "month_bytes {} > total_bytes {}",
                    rep.month_bytes, rep.total_bytes
                ),
            ));
        }

        Ok(())
    }
}

/// Focused Tear model testing hourly epoch finalization (as `controller.rs` runs every 3600s)
/// against streak, `rare_model_days` / Archivist badge, and clock-skew invariants.
pub struct PointsArchivistTest;

impl Test for PointsArchivistTest {
    type State = ();
    type Action = PointsAction;

    fn info(&self) -> TestInfo {
        TestInfo {
            id: "points-archivist".to_owned(),
            description: Some(
                "Hourly epoch finalization vs 7-day Archivist badge and streak monotonicity"
                    .to_owned(),
            ),
            max_steps: Some(12),
            bug: None,
            services: None,
            hosts: vec!["points".to_owned()],
            concurrency: None,
            allow_pending: None,
            processes: None,
        }
    }

    fn hosts(&self) -> Hosts {
        Hosts::new().host("points", PointsHost)
    }

    fn state(&self) {}

    fn choices(&self, _w: &World<'_, ()>) -> Vec<Choice<PointsAction>> {
        vec![
            Choice::exact(PointsAction::FinalizeEpoch {
                dt_hours: 1,
                rare: true,
                duplicate_model: false,
                duplicate_receipt: false,
                next_month: false,
            })
            .weight(5),
            Choice::exact(PointsAction::FinalizeEpoch {
                dt_hours: 2,
                rare: false,
                duplicate_model: false,
                duplicate_receipt: false,
                next_month: false,
            }),
        ]
    }

    fn act(&self, w: &mut World<'_, ()>, action: PointsAction) -> Result<(), Failure> {
        PointsEpochsTest.act(w, action)
    }

    fn reply(&self, w: &mut World<'_, ()>, sent: &Sent, reply: Value) -> Result<(), Failure> {
        PointsEpochsTest.reply(w, sent, reply)
    }
}
