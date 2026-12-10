/-
  Uncentral Formal Safety & Protocol Invariants (Lean 4)

  Machine-checked proofs of core invariants mirrored 1:1 from the Rust workspace:
    1. BEP-47 padding alignment (`crates/uncentral-hasher/src/lib.rs`)
    2. Pirate Face v0.2.44 & UncentralFast piece-length ladders (`crates/uncentral-hasher/src/lib.rs`)
    3. License auto-seed & SHA-256 verification safety (`crates/uncentral-core`, `crates/uncentral-hasher`)
    4. Adaptive seeding hard stops & Stealth fail-closed transport (`crates/uncentral-adaptive`, `crates/uncentral-discovery`)
    5. Agent MCP safety gates (`crates/uncentral-agent/src/planner.rs`)
    6. 2-of-3 Ed25519 updater quorum & anti-rollback (`crates/uncentral-updater/src/lib.rs`)

  Zero `sorry`, zero extra axioms, zero external dependencies (pure Lean 4 Core).
-/

namespace UncentralInvariants

/-! ## 1. BEP-47 Padding Alignment -/

/-- Exact BEP-47 pad length appended after a file of `fileSize` bytes for `pieceLength`. -/
def padLen (fileSize pieceLength : Nat) : Nat :=
  let rem := fileSize % pieceLength
  if rem == 0 then 0 else pieceLength - rem

theorem padLen_lt_piece (s p : Nat) (hp : 0 < p) : padLen s p < p := by
  unfold padLen
  have hmod : s % p < p := Nat.mod_lt s hp
  by_cases h0 : s % p = 0
  · simp [h0, hp]
  · have hpos : 0 < s % p := Nat.pos_of_ne_zero h0
    have hbeq : (s % p == 0) = false := beq_false_of_ne h0
    simp only [hbeq, Bool.false_eq_true, ↓reduceIte]
    omega

theorem padLen_aligns_piece (s p : Nat) (hp : 0 < p) : (s + padLen s p) % p = 0 := by
  unfold padLen
  have hmod : s % p < p := Nat.mod_lt s hp
  by_cases h0 : s % p = 0
  · simp [h0]
  · have hbeq : (s % p == 0) = false := beq_false_of_ne h0
    simp only [hbeq, Bool.false_eq_true, ↓reduceIte]
    have hdiv : s = p * (s / p) + s % p := (Nat.div_add_mod s p).symm
    have hsum : s + (p - s % p) = p * (s / p + 1) := by
      have hmul : p * (s / p + 1) = p * (s / p) + p := Nat.mul_succ p (s / p)
      omega
    rw [hsum, Nat.mul_mod_right]

theorem padLen_zero_when_aligned (s p : Nat) (h : s % p = 0) : padLen s p = 0 := by
  unfold padLen
  simp [h]

/-! ## 2. Pirate Face v0.2.44 & UncentralFast Piece-Length Ladders -/

def isPowerOfTwo (n : Nat) : Prop := ∃ k : Nat, n = 2 ^ k

/-- Mirrors `pirateface_piece_length` exponent loop (`crates/uncentral-hasher/src/lib.rs`). -/
def piratefaceTargetStep (totalBytes exp : Nat) : Nat :=
  if exp < 26 ∧ totalBytes > 2000 * 2 ^ exp then
    piratefaceTargetStep totalBytes (exp + 1)
  else
    exp
termination_by 26 - exp

def piratefaceMaxStep (totalBytes exp : Nat) : Nat :=
  if exp < 28 ∧ totalBytes > 57000 * 2 ^ exp then
    piratefaceMaxStep totalBytes (exp + 1)
  else
    exp
termination_by 28 - exp

def piratefaceExp (totalBytes : Nat) : Nat :=
  piratefaceMaxStep totalBytes (piratefaceTargetStep totalBytes 18)

def piratefacePieceLength (totalBytes : Nat) : Nat :=
  2 ^ piratefaceExp totalBytes

private theorem piratefaceTargetStep_bounds (totalBytes exp : Nat) (hlo : 18 ≤ exp) (hhi : exp ≤ 26) :
    18 ≤ piratefaceTargetStep totalBytes exp ∧ piratefaceTargetStep totalBytes exp ≤ 26 := by
  unfold piratefaceTargetStep
  split
  · next h =>
    exact piratefaceTargetStep_bounds totalBytes (exp + 1) (by omega) (by omega)
  · exact ⟨hlo, hhi⟩
termination_by 26 - exp

private theorem piratefaceMaxStep_bounds (totalBytes exp : Nat) (hlo : 18 ≤ exp) (hhi : exp ≤ 28) :
    18 ≤ piratefaceMaxStep totalBytes exp ∧ piratefaceMaxStep totalBytes exp ≤ 28 := by
  unfold piratefaceMaxStep
  split
  · next h =>
    exact piratefaceMaxStep_bounds totalBytes (exp + 1) (by omega) (by omega)
  · exact ⟨hlo, hhi⟩
termination_by 28 - exp

theorem piratefaceExp_bounds (n : Nat) : 18 ≤ piratefaceExp n ∧ piratefaceExp n ≤ 28 := by
  unfold piratefaceExp
  have h1 := piratefaceTargetStep_bounds n 18 (by omega) (by omega)
  exact piratefaceMaxStep_bounds n (piratefaceTargetStep n 18) h1.1 (by omega)

theorem piratefacePieceLength_is_pow2 (n : Nat) : isPowerOfTwo (piratefacePieceLength n) :=
  ⟨piratefaceExp n, rfl⟩

theorem piratefacePieceLength_bounds (n : Nat) :
    262144 ≤ piratefacePieceLength n ∧ piratefacePieceLength n ≤ 268435456 := by
  have hb := piratefaceExp_bounds n
  unfold piratefacePieceLength
  constructor
  · have hpow : 2 ^ 18 ≤ 2 ^ piratefaceExp n := Nat.pow_le_pow_right (by omega) hb.1
    simpa using hpow
  · have hpow : 2 ^ piratefaceExp n ≤ 2 ^ 28 := Nat.pow_le_pow_right (by omega) hb.2
    simpa using hpow

theorem piratefacePieceLength_divisible_by_bep52_block (n : Nat) :
    piratefacePieceLength n % 16384 = 0 := by
  have hb := piratefaceExp_bounds n
  unfold piratefacePieceLength
  have hsplit : piratefaceExp n = 14 + (piratefaceExp n - 14) := by omega
  rw [hsplit, Nat.pow_add]
  change (16384 * 2 ^ (piratefaceExp n - 14)) % 16384 = 0
  exact Nat.mul_mod_right 16384 _

def MiB : Nat := 1048576
def GiB : Nat := 1073741824

/-- Mirrors `fast_piece_length` (`crates/uncentral-hasher/src/lib.rs`). -/
def fastPieceLength (totalBytes : Nat) : Nat :=
  if totalBytes < 256 * MiB then MiB
  else if totalBytes < 4 * GiB then 4 * MiB
  else if totalBytes < 16 * GiB then 8 * MiB
  else if totalBytes < 64 * GiB then 16 * MiB
  else 32 * MiB

theorem fastPieceLength_is_pow2 (n : Nat) : isPowerOfTwo (fastPieceLength n) := by
  unfold fastPieceLength MiB GiB
  split
  · exact ⟨20, by decide⟩
  · split
    · exact ⟨22, by decide⟩
    · split
      · exact ⟨23, by decide⟩
      · split
        · exact ⟨24, by decide⟩
        · exact ⟨25, by decide⟩

theorem fastPieceLength_monotone {a b : Nat} (h : a ≤ b) :
    fastPieceLength a ≤ fastPieceLength b := by
  unfold fastPieceLength MiB GiB
  repeat (first | split | omega)

theorem fastPieceLength_bounds (n : Nat) :
    1048576 ≤ fastPieceLength n ∧ fastPieceLength n ≤ 33554432 := by
  unfold fastPieceLength MiB GiB
  repeat (first | split | omega)

theorem fastPieceLength_divisible_by_bep52_block (n : Nat) :
    fastPieceLength n % 16384 = 0 := by
  unfold fastPieceLength MiB GiB
  repeat (first | split | decide)

/-! ## 3. License Auto-Seed & SHA-256 Verification Safety -/

inductive LicensePolicy where
  | autoSeedPermissive
  | manualOnly
  | unknown
  deriving DecidableEq

inductive VerificationStatus where
  | verifiedOfficial
  | unverifiedNoOfficialHash
  | mismatch
  | pending
  deriving DecidableEq

/-- Mirrors `LicensePolicy::allows_auto_seed` + corruption kill-switch in `uncentral-hasher`. -/
def canSeed (lic : LicensePolicy) (manualUserOptIn : Bool) (ver : VerificationStatus) : Bool :=
  if ver == .mismatch then
    false
  else
    match lic with
    | .autoSeedPermissive => true
    | .manualOnly => manualUserOptIn
    | .unknown => manualUserOptIn

theorem manual_only_never_auto_seeds (ver : VerificationStatus) :
    canSeed .manualOnly false ver = false := by
  cases ver <;> rfl

theorem unknown_license_never_auto_seeds (ver : VerificationStatus) :
    canSeed .unknown false ver = false := by
  cases ver <;> rfl

theorem corrupted_weights_never_seed (lic : LicensePolicy) (optIn : Bool) :
    canSeed lic optIn .mismatch = false := by
  cases lic <;> cases optIn <;> rfl

/-! ## 4. Adaptive Budget Hard Stops & Stealth Fail-Closed -/

inductive SeedingStrength where
  | gentle
  | balanced
  | helpful
  deriving DecidableEq

inductive PowerSource where
  | acPower
  | battery
  | unknown
  deriving DecidableEq

inductive ThermalPressure where
  | nominal
  | fair
  | serious
  | critical
  deriving DecidableEq

structure AdaptiveInput where
  panicActive : Bool
  masterEnabled : Bool
  isOnline : Bool
  isStealth : Bool
  stealthTunnelReady : Bool
  isMetered : Bool
  thermalPressure : ThermalPressure
  lowPowerMode : Bool
  powerSource : PowerSource
  hasBatteryPct : Bool
  batteryPct : Nat
  strength : SeedingStrength
  uplinkBps : Nat

structure Budget where
  paused : Bool
  maxUploadBps : Nat
  maxConnections : Nat

/-- Mirrors the hard-stop precedence in `uncentral_adaptive::evaluate_budget`. -/
def evaluateBudget (s : AdaptiveInput) : Budget :=
  let zero : Budget := { paused := true, maxUploadBps := 0, maxConnections := 0 }
  if s.panicActive then zero
  else if !s.masterEnabled then zero
  else if !s.isOnline then zero
  else if s.isStealth && !s.stealthTunnelReady then zero
  else if s.isMetered then zero
  else if s.thermalPressure == .critical then zero
  else if s.lowPowerMode || (s.powerSource == .battery && s.hasBatteryPct && decide (s.batteryPct < 20)) then zero
  else if s.powerSource == .battery && s.strength == .gentle then zero
  else
    let uplink := max s.uplinkBps 256000
    let (pct, conns) := match s.strength with
      | .gentle => (15, 24)
      | .balanced => (35, 60)
      | .helpful => (65, 120)
    { paused := false, maxUploadBps := (uplink * pct) / 100, maxConnections := conns }

theorem panic_forces_zero_budget (s : AdaptiveInput) (h : s.panicActive = true) :
    (evaluateBudget s).paused = true ∧
    (evaluateBudget s).maxUploadBps = 0 ∧
    (evaluateBudget s).maxConnections = 0 := by
  simp [evaluateBudget, h]

theorem master_disabled_forces_pause (s : AdaptiveInput) (h : s.masterEnabled = false) :
    (evaluateBudget s).paused = true ∧ (evaluateBudget s).maxUploadBps = 0 := by
  unfold evaluateBudget
  cases hp : s.panicActive <;> simp [h]

theorem stealth_disconnected_fails_closed (s : AdaptiveInput)
    (hs : s.isStealth = true) (hr : s.stealthTunnelReady = false) :
    (evaluateBudget s).paused = true ∧
    (evaluateBudget s).maxUploadBps = 0 ∧
    (evaluateBudget s).maxConnections = 0 := by
  unfold evaluateBudget
  cases s.panicActive <;> cases s.masterEnabled <;> cases s.isOnline <;> simp [hs, hr]

theorem metered_network_forces_pause (s : AdaptiveInput) (hm : s.isMetered = true) :
    (evaluateBudget s).paused = true ∧ (evaluateBudget s).maxUploadBps = 0 := by
  unfold evaluateBudget
  cases s.panicActive <;> cases s.masterEnabled <;> cases s.isOnline <;>
    cases s.isStealth <;> cases s.stealthTunnelReady <;> simp [hm]

theorem thermal_critical_forces_pause (s : AdaptiveInput)
    (ht : s.thermalPressure = .critical) :
    (evaluateBudget s).paused = true ∧ (evaluateBudget s).maxUploadBps = 0 := by
  unfold evaluateBudget
  cases s.panicActive <;> cases s.masterEnabled <;> cases s.isOnline <;>
    cases s.isStealth <;> cases s.stealthTunnelReady <;> cases s.isMetered <;> simp [ht]

theorem low_battery_forces_pause (s : AdaptiveInput)
    (hb : s.powerSource = .battery) (hp : s.hasBatteryPct = true) (hlt : s.batteryPct < 20) :
    (evaluateBudget s).paused = true ∧ (evaluateBudget s).maxUploadBps = 0 := by
  unfold evaluateBudget
  cases s.panicActive <;> cases s.masterEnabled <;> cases s.isOnline <;>
    cases s.isStealth <;> cases s.stealthTunnelReady <;> cases s.isMetered <;>
    cases s.thermalPressure <;> cases s.lowPowerMode <;> simp [hb, hp, hlt]

theorem battery_gentle_forces_pause (s : AdaptiveInput)
    (hb : s.powerSource = .battery) (hg : s.strength = .gentle) :
    (evaluateBudget s).paused = true ∧ (evaluateBudget s).maxUploadBps = 0 := by
  unfold evaluateBudget
  cases s.panicActive <;> cases s.masterEnabled <;> cases s.isOnline <;>
    cases s.isStealth <;> cases s.stealthTunnelReady <;> cases s.isMetered <;>
    cases s.thermalPressure <;> cases s.lowPowerMode <;> cases s.hasBatteryPct <;>
    by_cases hlt : s.batteryPct < 20 <;> simp [hb, hg, hlt]

/-- Stealth HTTP transport policy: clearnet requests are impossible when Stealth is active. -/
def httpRequestAllowed (isStealth hasSocks5Proxy : Bool) : Bool :=
  if isStealth then hasSocks5Proxy else true

theorem stealth_http_never_leaks_without_proxy :
    httpRequestAllowed true false = false := rfl

/-! ## 5. Agent MCP Safety Gate & 2-of-3 Updater Anti-Rollback -/

/-- Mirrors `uncentral_agent::planner` panic safety gate. -/
def panicExecutionAllowed (confirmPanic planOnly : Bool) : Bool :=
  confirmPanic && !planOnly

theorem panic_requires_explicit_confirm (planOnly : Bool) :
    panicExecutionAllowed false planOnly = false := by
  cases planOnly <;> rfl

theorem panic_blocked_in_plan_only (confirmPanic : Bool) :
    panicExecutionAllowed confirmPanic true = false := by
  cases confirmPanic <;> rfl

/-- Mirrors `uncentral_updater::verify_manifest`: >= 2 distinct trusted signers + strictly higher build_id. -/
def updateManifestAccepted (validDistinctSigs currentBuildId manifestBuildId : Nat) : Bool :=
  decide (validDistinctSigs ≥ 2 ∧ manifestBuildId > currentBuildId)

theorem update_blocks_rollback_and_replay (sigs cur cand : Nat) (h : cand ≤ cur) :
    updateManifestAccepted sigs cur cand = false := by
  unfold updateManifestAccepted
  simp only [decide_eq_false_iff_not, not_and]
  intro _
  omega

theorem update_requires_quorum_two_of_three (sigs cur cand : Nat) (h : sigs < 2) :
    updateManifestAccepted sigs cur cand = false := by
  unfold updateManifestAccepted
  simp only [decide_eq_false_iff_not, not_and]
  omega

end UncentralInvariants
