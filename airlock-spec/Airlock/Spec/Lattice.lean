/-!
# 2D Information-Flow Control (IFC) Security Lattice

Models a product security lattice `SecurityLabel = Conf × Integ`:
- Confidentiality (`Conf`): `Public ⊑ Internal ⊑ Secret` (joins via `Conf.join`)
- Integrity (`Integ`): `Untrusted ⊑ Verified ⊑ Trusted` (meets via `Integ.meet`)

Reading a resource updates the session label via `taintCombine`, raising
confidentiality and lowering integrity. Writing to a sink requires
`session.conf ⊑ sink.conf` (no exfiltration) and `sink.integ ⊑ session.integ`
(no prompt-injection hijack into high-integrity sinks).
-/

namespace Airlock

inductive Conf where
  | Public
  | Internal
  | Secret
  deriving Repr, BEq, DecidableEq

inductive Integ where
  | Untrusted
  | Verified
  | Trusted
  deriving Repr, BEq, DecidableEq

namespace Conf

def toNat : Conf → Nat
  | .Public => 0
  | .Internal => 1
  | .Secret => 2

def leq (a b : Conf) : Bool :=
  decide (a.toNat ≤ b.toNat)

def join (a b : Conf) : Conf :=
  match a, b with
  | .Secret, _ => .Secret
  | _, .Secret => .Secret
  | .Internal, _ => .Internal
  | _, .Internal => .Internal
  | .Public, .Public => .Public

def meet (a b : Conf) : Conf :=
  match a, b with
  | .Public, _ => .Public
  | _, .Public => .Public
  | .Internal, _ => .Internal
  | _, .Internal => .Internal
  | .Secret, .Secret => .Secret

theorem leq_refl (a : Conf) : leq a a = true := by
  cases a <;> rfl

theorem leq_trans {a b c : Conf} (hab : leq a b = true) (hbc : leq b c = true) :
    leq a c = true := by
  cases a <;> cases b <;> cases c <;> simp [leq, toNat] at hab hbc ⊢

theorem leq_antisymm {a b : Conf} (hab : leq a b = true) (hba : leq b a = true) :
    a = b := by
  cases a <;> cases b <;> simp [leq, toNat] at hab hba ⊢

theorem join_comm (a b : Conf) : join a b = join b a := by
  cases a <;> cases b <;> rfl

theorem join_assoc (a b c : Conf) : join (join a b) c = join a (join b c) := by
  cases a <;> cases b <;> cases c <;> rfl

theorem join_idem (a : Conf) : join a a = a := by
  cases a <;> rfl

theorem leq_join_left (a b : Conf) : leq a (join a b) = true := by
  cases a <;> cases b <;> rfl

theorem leq_join_right (a b : Conf) : leq b (join a b) = true := by
  cases a <;> cases b <;> rfl

theorem join_le_of_le {a b c : Conf} (ha : leq a c = true) (hb : leq b c = true) :
    leq (join a b) c = true := by
  cases a <;> cases b <;> cases c <;> simp [leq, join, toNat] at ha hb ⊢

theorem meet_comm (a b : Conf) : meet a b = meet b a := by
  cases a <;> cases b <;> rfl

theorem meet_assoc (a b c : Conf) : meet (meet a b) c = meet a (meet b c) := by
  cases a <;> cases b <;> cases c <;> rfl

theorem meet_idem (a : Conf) : meet a a = a := by
  cases a <;> rfl

theorem meet_leq_left (a b : Conf) : leq (meet a b) a = true := by
  cases a <;> cases b <;> rfl

theorem meet_leq_right (a b : Conf) : leq (meet a b) b = true := by
  cases a <;> cases b <;> rfl

theorem secret_top (a : Conf) : leq a .Secret = true := by
  cases a <;> rfl

theorem public_bot (a : Conf) : leq .Public a = true := by
  cases a <;> rfl

theorem secret_leq_eq {a : Conf} (h : leq .Secret a = true) : a = .Secret := by
  cases a <;> simp [leq, toNat] at h ⊢

end Conf

namespace Integ

def toNat : Integ → Nat
  | .Untrusted => 0
  | .Verified => 1
  | .Trusted => 2

def leq (a b : Integ) : Bool :=
  decide (a.toNat ≤ b.toNat)

def join (a b : Integ) : Integ :=
  match a, b with
  | .Trusted, _ => .Trusted
  | _, .Trusted => .Trusted
  | .Verified, _ => .Verified
  | _, .Verified => .Verified
  | .Untrusted, .Untrusted => .Untrusted

def meet (a b : Integ) : Integ :=
  match a, b with
  | .Untrusted, _ => .Untrusted
  | _, .Untrusted => .Untrusted
  | .Verified, _ => .Verified
  | _, .Verified => .Verified
  | .Trusted, .Trusted => .Trusted

theorem leq_refl (a : Integ) : leq a a = true := by
  cases a <;> rfl

theorem leq_trans {a b c : Integ} (hab : leq a b = true) (hbc : leq b c = true) :
    leq a c = true := by
  cases a <;> cases b <;> cases c <;> simp [leq, toNat] at hab hbc ⊢

theorem leq_antisymm {a b : Integ} (hab : leq a b = true) (hba : leq b a = true) :
    a = b := by
  cases a <;> cases b <;> simp [leq, toNat] at hab hba ⊢

theorem meet_comm (a b : Integ) : meet a b = meet b a := by
  cases a <;> cases b <;> rfl

theorem meet_assoc (a b c : Integ) : meet (meet a b) c = meet a (meet b c) := by
  cases a <;> cases b <;> cases c <;> rfl

theorem meet_idem (a : Integ) : meet a a = a := by
  cases a <;> rfl

theorem meet_leq_left (a b : Integ) : leq (meet a b) a = true := by
  cases a <;> cases b <;> rfl

theorem meet_leq_right (a b : Integ) : leq (meet a b) b = true := by
  cases a <;> cases b <;> rfl

theorem le_meet_of_le {a b c : Integ} (ha : leq c a = true) (hb : leq c b = true) :
    leq c (meet a b) = true := by
  cases a <;> cases b <;> cases c <;> simp [leq, meet, toNat] at ha hb ⊢

theorem join_comm (a b : Integ) : join a b = join b a := by
  cases a <;> cases b <;> rfl

theorem join_assoc (a b c : Integ) : join (join a b) c = join a (join b c) := by
  cases a <;> cases b <;> cases c <;> rfl

theorem join_idem (a : Integ) : join a a = a := by
  cases a <;> rfl

theorem leq_join_left (a b : Integ) : leq a (join a b) = true := by
  cases a <;> cases b <;> rfl

theorem leq_join_right (a b : Integ) : leq b (join a b) = true := by
  cases a <;> cases b <;> rfl

theorem untrusted_bot (a : Integ) : leq .Untrusted a = true := by
  cases a <;> rfl

theorem trusted_top (a : Integ) : leq a .Trusted = true := by
  cases a <;> rfl

theorem leq_untrusted_eq {a : Integ} (h : leq a .Untrusted = true) : a = .Untrusted := by
  cases a <;> simp [leq, toNat] at h ⊢

end Integ

structure SecurityLabel where
  conf : Conf
  integ : Integ
  deriving Repr, BEq, DecidableEq

namespace SecurityLabel

/-- Initial clean session label: public confidentiality, trusted integrity. -/
def clean : SecurityLabel :=
  { conf := .Public, integ := .Trusted }

/-- Propagate taint when reading a source resource into the session context. -/
def taintCombine (session source : SecurityLabel) : SecurityLabel :=
  { conf := Conf.join session.conf source.conf
    integ := Integ.meet session.integ source.integ }

/-- Confidentiality sink check: session confidentiality must not exceed sink clearance. -/
def confAllowsSink (session sink : SecurityLabel) : Bool :=
  Conf.leq session.conf sink.conf

/-- Integrity sink check: session integrity must meet or exceed sink requirement. -/
def integAllowsSink (session sink : SecurityLabel) : Bool :=
  Integ.leq sink.integ session.integ

/-- Combined 2D IFC sink check. -/
def canFlowToSink (session sink : SecurityLabel) : Bool :=
  confAllowsSink session sink && integAllowsSink session sink

theorem taintCombine_conf_monotone (s r : SecurityLabel) :
    Conf.leq s.conf (taintCombine s r).conf = true :=
  Conf.leq_join_left s.conf r.conf

theorem taintCombine_integ_antitone (s r : SecurityLabel) :
    Integ.leq (taintCombine s r).integ s.integ = true :=
  Integ.meet_leq_left s.integ r.integ

theorem taintCombine_comm (a b : SecurityLabel) :
    taintCombine a b = taintCombine b a := by
  simp [taintCombine, Conf.join_comm, Integ.meet_comm]

theorem taintCombine_assoc (a b c : SecurityLabel) :
    taintCombine (taintCombine a b) c = taintCombine a (taintCombine b c) := by
  simp [taintCombine, Conf.join_assoc, Integ.meet_assoc]

theorem taintCombine_idem (a : SecurityLabel) :
    taintCombine a a = a := by
  simp [taintCombine, Conf.join_idem, Integ.meet_idem]

end SecurityLabel

end Airlock
