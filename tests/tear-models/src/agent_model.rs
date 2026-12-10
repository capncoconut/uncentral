//! Model 2: Stateful multi-turn `AgentSession` delta protocol & safety-gated Panic/Configure.
//!
//! Tracks only the minimal prior persisted config needed to verify atomicity of failed calls,
//! read-only `plan_only`, and that `receipt: "changed"` with a stale `revision` never hides
//! state changes that happened since the caller's last observed revision.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tear_host::{Choice, Failure, Host, HostCtx, Hosts, Sent, Test, TestInfo, World, expect_eq};
use tempfile::TempDir;
use tokio::runtime::Runtime;
use uncentral_agent::planner::{
    AchieveRequest, AgentSession, ConfigureSpec, GoalKind, ReceiptMode, StrengthParam,
};
use uncentral_crypto::{LocalIdentity, MasterKey};
use uncentral_platform::AppPaths;
use uncentral_storage::EncryptedStore;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum AgentAction {
    Configure {
        sharing: bool,
        strength: u8,
        stealth: bool,
        plan_only: bool,
    },
    /// Multi-goal request combining Configure + unconfirmed Panic (`confirm_panic: false`).
    ConfigureAndUnconfirmedPanic { sharing: bool },
    /// Query status using `receipt: "changed"` with either current or stale (`0`) revision.
    Status {
        receipt_changed: bool,
        use_stale_rev: bool,
    },
    Panic {
        confirm: bool,
        rotate_identity: bool,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AgentReply {
    pub ok: bool,
    pub revision: u64,
    pub unchanged_status: bool,
    pub has_status_result: bool,
    pub persisted_sharing: bool,
    pub persisted_stealth: bool,
    pub persisted_strength: String,
    pub identity_changed: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct AgentSnap {
    pub revision: u64,
    pub persisted_sharing: bool,
    pub persisted_stealth: bool,
    pub persisted_strength: String,
}

pub struct AgentApp {
    _dir: TempDir,
    rt: Runtime,
    paths: AppPaths,
    store: EncryptedStore,
    identity: LocalIdentity,
    session: AgentSession,
}

impl AgentApp {
    fn persisted_tuple(&self) -> (bool, bool, String) {
        let cfg = self.store.load_config().expect("load_config");
        (
            cfg.master_seeding_enabled,
            cfg.network_mode.is_stealth(),
            cfg.strength.to_string().to_ascii_lowercase(),
        )
    }

    fn apply(&mut self, action: &AgentAction) -> AgentReply {
        let before_pk = self.identity.public_key_bytes();
        let req = match action {
            AgentAction::Configure {
                sharing,
                strength,
                stealth,
                plan_only,
            } => AchieveRequest {
                goals: vec![GoalKind::Configure],
                configure: Some(ConfigureSpec {
                    sharing: Some(*sharing),
                    strength: Some(match strength % 3 {
                        0 => StrengthParam::Gentle,
                        1 => StrengthParam::Balanced,
                        _ => StrengthParam::Helpful,
                    }),
                    stealth: Some(*stealth),
                    socks5_proxy: None,
                    model_seeding: BTreeMap::new(),
                }),
                plan_only: *plan_only,
                ..Default::default()
            },
            AgentAction::ConfigureAndUnconfirmedPanic { sharing } => AchieveRequest {
                goals: vec![GoalKind::Configure, GoalKind::Panic],
                configure: Some(ConfigureSpec {
                    sharing: Some(*sharing),
                    ..Default::default()
                }),
                confirm_panic: false,
                ..Default::default()
            },
            AgentAction::Status {
                receipt_changed,
                use_stale_rev,
            } => AchieveRequest {
                goals: vec![GoalKind::Status],
                revision: if *use_stale_rev {
                    Some(0)
                } else {
                    Some(self.session.revision())
                },
                receipt: if *receipt_changed {
                    ReceiptMode::Changed
                } else {
                    ReceiptMode::All
                },
                ..Default::default()
            },
            AgentAction::Panic {
                confirm,
                rotate_identity,
            } => AchieveRequest {
                goals: vec![GoalKind::Panic],
                confirm_panic: *confirm,
                rotate_identity: *rotate_identity,
                ..Default::default()
            },
        };

        let res = self.rt.block_on(self.session.execute(
            &req,
            &self.paths,
            &self.store,
            &mut self.identity,
        ));
        let (persisted_sharing, persisted_stealth, persisted_strength) = self.persisted_tuple();
        let identity_changed = self.identity.public_key_bytes() != before_pk;

        match res {
            Ok(receipt) => AgentReply {
                ok: true,
                revision: receipt.revision,
                unchanged_status: receipt.unchanged.iter().any(|k| k == "status"),
                has_status_result: receipt.results.contains_key("status"),
                persisted_sharing,
                persisted_stealth,
                persisted_strength,
                identity_changed,
            },
            Err(_) => AgentReply {
                ok: false,
                revision: self.session.revision(),
                unchanged_status: false,
                has_status_result: false,
                persisted_sharing,
                persisted_stealth,
                persisted_strength,
                identity_changed,
            },
        }
    }
}

pub struct AgentHost;

impl Host for AgentHost {
    type App = AgentApp;
    type Action = AgentAction;
    type Reply = AgentReply;
    type Snap = AgentSnap;

    fn open(&self, _ctx: &HostCtx) -> Result<Self::App, Failure> {
        let dir = tempfile::tempdir().map_err(|e| Failure::assert("open-tmp", e.to_string()))?;
        let paths = AppPaths {
            data_dir: dir.path().join("data"),
            cache_dir: dir.path().join("cache"),
            runtime_dir: dir.path().join("run"),
            staging_dir: dir.path().join("staging"),
            db_path: dir.path().join("data/uncentral.db"),
        };
        paths
            .ensure_dirs()
            .map_err(|e| Failure::assert("open-dirs", e.to_string()))?;
        let master = MasterKey::from_bytes([0x55u8; 32]);
        let store = EncryptedStore::open_in_memory(
            master.derive_db_key().unwrap(),
            master.derive_identity_wrap_key().unwrap(),
        )
        .map_err(|e| Failure::assert("open-store", e.to_string()))?;
        let identity = store
            .load_or_create_identity()
            .map_err(|e| Failure::assert("open-id", e.to_string()))?;
        let rt = Runtime::new().map_err(|e| Failure::assert("open-rt", e.to_string()))?;
        Ok(AgentApp {
            _dir: dir,
            rt,
            paths,
            store,
            identity,
            session: AgentSession::new(),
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
        let (persisted_sharing, persisted_stealth, persisted_strength) = app.persisted_tuple();
        Some(AgentSnap {
            revision: app.session.revision(),
            persisted_sharing,
            persisted_stealth,
            persisted_strength,
        })
    }
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct AgentModelState {
    pub prev_sharing: bool,
    pub prev_stealth: bool,
    pub prev_strength: String,
    pub prev_revision: u64,
    pub rev0_sharing: bool,
    pub rev0_stealth: bool,
    pub rev0_strength: String,
    pub initialized: bool,
}

pub struct AgentSessionTest;

impl Test for AgentSessionTest {
    type State = AgentModelState;
    type Action = AgentAction;

    fn info(&self) -> TestInfo {
        TestInfo {
            id: "agent-session".to_owned(),
            description: Some(
                "AgentSession multi-goal atomicity, plan_only immutability, and revision delta protocol"
                    .to_owned(),
            ),
            max_steps: Some(12),
            bug: None,
            services: None,
            hosts: vec!["agent".to_owned()],
            concurrency: None,
            allow_pending: None,
            processes: None,
        }
    }

    fn hosts(&self) -> Hosts {
        Hosts::new().host("agent", AgentHost)
    }

    fn state(&self) -> AgentModelState {
        AgentModelState {
            prev_sharing: true,
            prev_stealth: false,
            prev_strength: String::from("balanced"),
            prev_revision: 0,
            rev0_sharing: true,
            rev0_stealth: false,
            rev0_strength: String::from("balanced"),
            initialized: false,
        }
    }

    fn choices(&self, _w: &World<'_, AgentModelState>) -> Vec<Choice<AgentAction>> {
        vec![
            Choice::exact(AgentAction::Configure {
                sharing: false,
                strength: 0,
                stealth: true,
                plan_only: false,
            })
            .weight(2),
            Choice::exact(AgentAction::Configure {
                sharing: true,
                strength: 2,
                stealth: false,
                plan_only: false,
            })
            .weight(2),
            Choice::exact(AgentAction::Configure {
                sharing: false,
                strength: 2,
                stealth: true,
                plan_only: true,
            }),
            Choice::exact(AgentAction::ConfigureAndUnconfirmedPanic { sharing: false }).weight(2),
            Choice::exact(AgentAction::Status {
                receipt_changed: true,
                use_stale_rev: false,
            })
            .weight(2),
            Choice::exact(AgentAction::Status {
                receipt_changed: true,
                use_stale_rev: true,
            })
            .weight(2),
            Choice::exact(AgentAction::Panic {
                confirm: false,
                rotate_identity: true,
            }),
            Choice::exact(AgentAction::Panic {
                confirm: true,
                rotate_identity: true,
            }),
        ]
    }

    fn act(&self, w: &mut World<'_, AgentModelState>, action: AgentAction) -> Result<(), Failure> {
        let (sh, st, strg, rev) = {
            let app = w.app::<AgentApp>("agent");
            let (sh, st, strg) = app.persisted_tuple();
            (sh, st, strg, app.session.revision())
        };
        w.state.prev_sharing = sh;
        w.state.prev_stealth = st;
        w.state.prev_strength = strg;
        w.state.prev_revision = rev;
        if !w.state.initialized {
            w.state.rev0_sharing = sh;
            w.state.rev0_stealth = st;
            w.state.rev0_strength = w.state.prev_strength.clone();
            w.state.initialized = true;
        }
        w.send("agent", action);
        Ok(())
    }

    fn reply(
        &self,
        w: &mut World<'_, AgentModelState>,
        sent: &Sent,
        reply: Value,
    ) -> Result<(), Failure> {
        let rep: AgentReply = serde_json::from_value(reply)
            .map_err(|e| Failure::assert("decode-reply", e.to_string()))?;
        let action: AgentAction = serde_json::from_value(sent.action.clone())
            .map_err(|e| Failure::assert("decode-action", e.to_string()))?;

        // 1. Any failed request must leave persisted state and identity completely untouched!
        if !rep.ok {
            expect_eq!(
                "failed-call-atomic-sharing",
                rep.persisted_sharing,
                w.state.prev_sharing
            );
            expect_eq!(
                "failed-call-atomic-stealth",
                rep.persisted_stealth,
                w.state.prev_stealth
            );
            expect_eq!(
                "failed-call-atomic-strength",
                rep.persisted_strength.as_str(),
                w.state.prev_strength.as_str()
            );
            if rep.identity_changed {
                return Err(Failure::assert(
                    "failed-call-atomic-identity",
                    "failed request mutated local identity",
                ));
            }
        }

        // 2. plan_only must never mutate persisted state or bump revision
        if matches!(
            action,
            AgentAction::Configure {
                plan_only: true,
                ..
            }
        ) {
            expect_eq!(
                "plan-only-sharing",
                rep.persisted_sharing,
                w.state.prev_sharing
            );
            expect_eq!(
                "plan-only-stealth",
                rep.persisted_stealth,
                w.state.prev_stealth
            );
            expect_eq!("plan-only-revision", rep.revision, w.state.prev_revision);
        }

        // 3. Stale revision passed with receipt: "changed" must not suppress status when state differs from rev 0
        if matches!(
            action,
            AgentAction::Status {
                receipt_changed: true,
                use_stale_rev: true
            }
        ) && w.state.prev_revision > 0
        {
            let differs_from_rev0 = rep.persisted_sharing != w.state.rev0_sharing
                || rep.persisted_stealth != w.state.rev0_stealth
                || rep.persisted_strength != w.state.rev0_strength;
            if differs_from_rev0 && rep.unchanged_status && !rep.has_status_result {
                return Err(Failure::assert(
                    "stale-revision-delta-honored",
                    "caller requested delta from revision 0 after state changed, but server marked status unchanged and omitted results",
                ));
            }
        }

        // 4. Confirmed Panic must always disable sharing
        if matches!(action, AgentAction::Panic { confirm: true, .. }) && rep.persisted_sharing {
            return Err(Failure::assert(
                "panic-disables-sharing",
                "sharing remained enabled after confirmed panic",
            ));
        }

        Ok(())
    }
}

/// Focused Tear model isolating `AgentSession`'s `revision` + `receipt: "changed"` delta protocol
/// (without unconfirmed multi-goal panic, so Tear explores stale-revision deltas directly).
pub struct AgentDeltaTest;

impl Test for AgentDeltaTest {
    type State = AgentModelState;
    type Action = AgentAction;

    fn info(&self) -> TestInfo {
        TestInfo {
            id: "agent-delta".to_owned(),
            description: Some(
                "AgentSession stale-revision delta protocol with receipt: changed".to_owned(),
            ),
            max_steps: Some(10),
            bug: None,
            services: None,
            hosts: vec!["agent".to_owned()],
            concurrency: None,
            allow_pending: None,
            processes: None,
        }
    }

    fn hosts(&self) -> Hosts {
        Hosts::new().host("agent", AgentHost)
    }

    fn state(&self) -> AgentModelState {
        AgentSessionTest.state()
    }

    fn choices(&self, _w: &World<'_, AgentModelState>) -> Vec<Choice<AgentAction>> {
        vec![
            Choice::exact(AgentAction::Configure {
                sharing: false,
                strength: 0,
                stealth: true,
                plan_only: false,
            })
            .weight(2),
            Choice::exact(AgentAction::Configure {
                sharing: true,
                strength: 2,
                stealth: false,
                plan_only: false,
            }),
            Choice::exact(AgentAction::Status {
                receipt_changed: true,
                use_stale_rev: false,
            })
            .weight(2),
            Choice::exact(AgentAction::Status {
                receipt_changed: true,
                use_stale_rev: true,
            })
            .weight(3),
        ]
    }

    fn act(&self, w: &mut World<'_, AgentModelState>, action: AgentAction) -> Result<(), Failure> {
        AgentSessionTest.act(w, action)
    }

    fn reply(
        &self,
        w: &mut World<'_, AgentModelState>,
        sent: &Sent,
        reply: Value,
    ) -> Result<(), Failure> {
        AgentSessionTest.reply(w, sent, reply)
    }
}
