/-!
# NullgVerify.PolicyAudit — Pure Lean 4 Static Release Gatekeeper (v0.1)

Formal, dependency-free policy auditors for NullG v3.2 (`CNL-20261207-A518`):
1. SoC allowlist (hard-blocking M3 Max `T6031` / `T6034`; admitting qualified `T6030` / `j516s`),
2. Zero-`NOPASSWD` `sudo-rs` policy audit,
3. `pacman.conf` repository precedence (`[nullg]` -> `[aurora]` -> `[core]` / `[extra]`),
4. `aurora-btrfs-v1` root subvolume contract (`root_subvolume=root`),
5. Frozen v0.1 systemd enabled-unit whitelist (rejecting `sshd`, `tailscaled`, `NetworkManager`, etc.),
6. `spec-pins.sha256` manifest parser & path-safety validator.

All proofs use standard axioms only (`⊆ {propext, Classical.choice, Quot.sound}`),
with **0 `sorryAx`** and **0 `Lean.ofReduceBool`**.
-/

namespace NullgVerify.PolicyAudit

/-! ## Pure `List Char` String Utilities (Kernel-Reducible) -/

def asciiLowerChar (c : Char) : Char :=
  if 'A' ≤ c ∧ c ≤ 'Z' then Char.ofNat (c.toNat + 32) else c

def asciiUpperChar (c : Char) : Char :=
  if 'a' ≤ c ∧ c ≤ 'z' then Char.ofNat (c.toNat - 32) else c

def toLowerChars (cs : List Char) : List Char :=
  cs.map asciiLowerChar

def toUpperChars (cs : List Char) : List Char :=
  cs.map asciiUpperChar

def isAsciiSpace (c : Char) : Bool :=
  c == ' ' || c == '\t' || c == '\r' || c == '\n'

def dropLeadingSpace : List Char → List Char
  | [] => []
  | c :: rest => if isAsciiSpace c then dropLeadingSpace rest else c :: rest

def trimChars (cs : List Char) : List Char :=
  (dropLeadingSpace (dropLeadingSpace cs).reverse).reverse

def startsWithChars : List Char → List Char → Bool
  | _, [] => true
  | [], _ :: _ => false
  | h :: hs, n :: ns => if h == n then startsWithChars hs ns else false

def containsChars : List Char → List Char → Bool
  | _, [] => true
  | [], _ :: _ => false
  | h :: hs, needle => startsWithChars (h :: hs) needle || containsChars hs needle

def splitLinesAux (acc : List Char) : List Char → List (List Char)
  | [] => [acc.reverse]
  | '\n' :: rest => acc.reverse :: splitLinesAux [] rest
  | c :: rest => splitLinesAux (c :: acc) rest

def splitLinesChars (cs : List Char) : List (List Char) :=
  splitLinesAux [] cs

def takeUntilSpace : List Char → List Char
  | [] => []
  | c :: rest => if isAsciiSpace c then [] else c :: takeUntilSpace rest

def firstTokenChars (cs : List Char) : List Char :=
  takeUntilSpace (dropLeadingSpace cs)

def listCharEq (a b : List Char) : Bool :=
  a == b

/-! ## 1. SoC Allowlist (Hard-Blocking M3 Max `T6031` & `T6034`) -/

def t6031Needle : List Char := ['t', '6', '0', '3', '1']
def t6034Needle : List Char := ['t', '6', '0', '3', '4']
def m3MaxNeedle1 : List Char := ['m', '3', '-', 'm', 'a', 'x']
def m3MaxNeedle2 : List Char := ['m', '3', ' ', 'm', 'a', 'x']
def m3MaxNeedle3 : List Char := ['m', '3', 'm', 'a', 'x']

/-- Explicit hard-blocked M3 Max identifiers (never permitted in v0.1). -/
def isHardBlockedSocChars (norm : List Char) : Bool :=
  containsChars norm t6031Needle ||
  containsChars norm t6034Needle ||
  containsChars norm m3MaxNeedle1 ||
  containsChars norm m3MaxNeedle2 ||
  containsChars norm m3MaxNeedle3 ||
  norm == "j514c".toList ||
  norm == "j516c".toList ||
  norm == "j514d".toList ||
  norm == "j516d".toList

/-- Explicit v0.1 qualified Apple Silicon SoC / board allowlist (never includes M3 Max). -/
def allowedSocList : List (List Char) :=
  [ "t6030", "apple,t6030", "j516s", "apple,j516s", "j514s", "apple,j514s",
    "mac15,7", "m3-pro",
    "t8103", "apple,t8103",
    "t6000", "apple,t6000", "t6001", "apple,t6001", "t6002", "apple,t6002",
    "t8112", "apple,t8112",
    "t6020", "apple,t6020", "t6021", "apple,t6021", "t6022", "apple,t6022",
    "t8122", "apple,t8122"
  ].map String.toList

def checkSocChars (cs : List Char) : Bool :=
  let norm := toLowerChars (trimChars cs)
  if isHardBlockedSocChars norm then
    false
  else
    allowedSocList.any (fun a => a == norm)

def checkSoc (soc : String) : Bool :=
  checkSocChars soc.toList

/-! ## 2. Zero-`NOPASSWD` `sudo-rs` Policy Audit -/

def nopasswdNeedle : List Char := ['N', 'O', 'P', 'A', 'S', 'S', 'W', 'D']
def noAuthNeedle : List Char := ['!', 'A', 'U', 'T', 'H', 'E', 'N', 'T', 'I', 'C', 'A', 'T', 'E']
def hashIncludeNeedle : List Char := ['#', 'I', 'N', 'C', 'L', 'U', 'D', 'E']

/-- A line is a pure comment/blank line iff trimmed it is empty or starts with `#`
    (excluding `#include` / `#includedir` directives). -/
def isSudoersCommentOrBlank (line : List Char) : Bool :=
  let t := trimChars line
  match t with
  | [] => true
  | '#' :: _ => !(startsWithChars (toUpperChars t) hashIncludeNeedle)
  | _ => false

/-- Returns `true` iff a single sudoers line contains neither `NOPASSWD` nor `!authenticate`
    outside pure comments. -/
def sudoersLineSafeChars (line : List Char) : Bool :=
  if isSudoersCommentOrBlank line then
    true
  else
    let upper := toUpperChars (trimChars line)
    !(containsChars upper nopasswdNeedle) && !(containsChars upper noAuthNeedle)

def checkSudoersChars (content : List Char) : Bool :=
  (splitLinesChars content).all sudoersLineSafeChars

def checkSudoersContent (content : String) : Bool :=
  checkSudoersChars content.toList

/-! ## 3. `pacman.conf` Repository Precedence (`[nullg]` -> `[aurora]` -> `[core]` / `[extra]`) -/

def parsePacmanSectionHeader (line : List Char) : Option (List Char) :=
  let t := trimChars line
  match t with
  | '[' :: rest =>
    match rest.reverse with
    | ']' :: innerRev =>
      let inner := trimChars innerRev.reverse
      if inner.isEmpty then none else some inner
    | _ => none
  | _ => none

def extractPacmanRepos (content : List Char) : List (List Char) :=
  let lines := splitLinesChars content
  let headers := lines.filterMap parsePacmanSectionHeader
  headers.filter (fun h => h != "options".toList)

def indexOfCharsAux (idx : Nat) (target : List Char) : List (List Char) → Option Nat
  | [] => none
  | h :: rest => if h == target then some idx else indexOfCharsAux (idx + 1) target rest

def indexOfChars (target : List Char) (xs : List (List Char)) : Option Nat :=
  indexOfCharsAux 0 target xs

def hasDuplicatesChars : List (List Char) → Bool
  | [] => false
  | x :: xs => xs.any (fun y => y == x) || hasDuplicatesChars xs

def checkPacmanChars (content : List Char) : Bool :=
  let repos := extractPacmanRepos content
  if hasDuplicatesChars repos then
    false
  else
    match indexOfChars "nullg".toList repos,
          indexOfChars "aurora".toList repos,
          indexOfChars "core".toList repos,
          indexOfChars "extra".toList repos with
    | some iNullg, some iAurora, some iCore, some iExtra =>
      iNullg == 0 && iNullg < iAurora && iAurora < iCore && iAurora < iExtra
    | _, _, _, _ => false

def checkPacmanContent (content : String) : Bool :=
  checkPacmanChars content.toList

/-! ## 4. `aurora-btrfs-v1` Layout Audit (`root_subvolume=root`) -/

def splitFirstEqAux (lhsRev : List Char) : List Char → Option (List Char × List Char)
  | [] => none
  | '=' :: rhs => some (trimChars lhsRev.reverse, trimChars rhs)
  | c :: rest => splitFirstEqAux (c :: lhsRev) rest

def splitFirstEq (cs : List Char) : Option (List Char × List Char) :=
  splitFirstEqAux [] cs

def isHashCommentOrBlank (line : List Char) : Bool :=
  match trimChars line with
  | [] => true
  | '#' :: _ => true
  | _ => false

def checkBtrfsLayoutChars (content : List Char) : Bool :=
  let lines := (splitLinesChars content).filter (fun l => !isHashCommentOrBlank l)
  let rootEntries := lines.filterMap fun l =>
    match splitFirstEq l with
    | some (k, v) =>
      if toLowerChars k == "root_subvolume".toList then some v else none
    | none => none
  !rootEntries.isEmpty && rootEntries.all (fun v => v == "root".toList)

def checkBtrfsLayoutContent (content : String) : Bool :=
  checkBtrfsLayoutChars content.toList

/-! ## 5. Frozen v0.1 Systemd Enabled-Unit Whitelist -/

def v01SystemdUnitWhitelist : List (List Char) :=
  [ "greetd.service",
    "iwd.service",
    "systemd-networkd.service",
    "systemd-networkd-wait-online.service",
    "systemd-resolved.service",
    "systemd-oomd.service",
    "systemd-timesyncd.service",
    "ntpd-rs.service",
    "nftables.service",
    "speakerguardd.service",
    "speakerguardd-v2.service",
    "speakerguardd-v2-seat.path",
    "nullg-opbroker.socket",
    "nullg-opbroker.service",
    "nullg-boot-confirm.service",
    "snapper-timeline.timer",
    "snapper-cleanup.timer",
    "btrfs-scrub@-.timer",
    "fstrim.timer",
    "systemd-zram-setup@zram0.service",
    "dbus-broker.service",
    "dbus.socket",
    "systemd-journald.service",
    "systemd-udevd.service",
    "systemd-logind.service",
    "polkit.service"
  ].map String.toList

def isAllowedSystemdUnitChars (unit : List Char) : Bool :=
  v01SystemdUnitWhitelist.any (fun u => u == unit)

def isAllowedSystemdUnit (unit : String) : Bool :=
  isAllowedSystemdUnitChars (trimChars unit.toList)

def parseSystemdUnitLines (content : List Char) : List (List Char) :=
  let active := (splitLinesChars content).filter (fun l => !isHashCommentOrBlank l)
  active.map firstTokenChars

def checkSystemdUnitsChars (content : List Char) : Bool :=
  let units := parseSystemdUnitLines content
  !units.isEmpty && units.all isAllowedSystemdUnitChars

def checkSystemdUnitsContent (content : String) : Bool :=
  checkSystemdUnitsChars content.toList

def disallowedSystemdUnits (content : String) : List String :=
  let units := parseSystemdUnitLines content.toList
  (units.filter (fun u => !isAllowedSystemdUnitChars u)).map String.ofList

/-! ## 6. `spec-pins.sha256` Manifest Parser & Path-Safety Validator -/

def isHexLowerChar (c : Char) : Bool :=
  ('0' ≤ c ∧ c ≤ '9') || ('a' ≤ c ∧ c ≤ 'f')

def isValidSha256HexChars (cs : List Char) : Bool :=
  cs.length == 64 && cs.all isHexLowerChar

def isSafeRelativePathChars (cs : List Char) : Bool :=
  match cs with
  | [] => false
  | '/' :: _ => false
  | '\\' :: _ => false
  | _ =>
    !(containsChars cs ['.', '.']) &&
    !(containsChars cs ['\\']) &&
    !(containsChars cs [':'])

def parseSpecPinLine (line : List Char) : Option (Except String (String × String)) :=
  let t := trimChars line
  if isHashCommentOrBlank t then
    none
  else
    let hexChars := toLowerChars (takeUntilSpace t)
    let rest := dropLeadingSpace (t.drop hexChars.length)
    let pathChars :=
      match rest with
      | '*' :: p => trimChars p
      | p => trimChars p
    if !isValidSha256HexChars hexChars then
      some (Except.error s!"invalid SHA-256 digest: '{String.ofList hexChars}'")
    else if !isSafeRelativePathChars pathChars then
      some (Except.error s!"unsafe or invalid relative path: '{String.ofList pathChars}'")
    else
      some (Except.ok (String.ofList hexChars, String.ofList pathChars))

def parseSpecPins (content : String) : Except String (List (String × String)) := do
  let mut entries : List (String × String) := []
  for line in splitLinesChars content.toList do
    match parseSpecPinLine line with
    | none => pure ()
    | some (Except.error e) => throw e
    | some (Except.ok entry) => entries := entries ++ [entry]
  if entries.isEmpty then
    throw "spec-pins manifest contains zero pinned entries"
  return entries

/-! ## Formal Audit Soundness Theorems (0 `sorryAx`, 0 `Lean.ofReduceBool`) -/

/-- Universally quantified soundness: ANY SoC token containing `t6031` (case-insensitive)
    is unconditionally rejected. -/
theorem soc_blocks_any_t6031_substring (cs : List Char)
    (h : containsChars (toLowerChars (trimChars cs)) t6031Needle = true) :
    checkSocChars cs = false := by
  unfold checkSocChars isHardBlockedSocChars
  simp [h]

/-- Universally quantified soundness: ANY SoC token containing `t6034` (case-insensitive)
    is unconditionally rejected. -/
theorem soc_blocks_any_t6034_substring (cs : List Char)
    (h : containsChars (toLowerChars (trimChars cs)) t6034Needle = true) :
    checkSocChars cs = false := by
  unfold checkSocChars isHardBlockedSocChars
  simp [h]

theorem soc_blocks_t6031 :
    checkSocChars "T6031".toList = false ∧
    checkSocChars "t6031".toList = false ∧
    checkSocChars "apple,t6031".toList = false := by
  decide

theorem soc_blocks_t6034 :
    checkSocChars "T6034".toList = false ∧
    checkSocChars "t6034".toList = false ∧
    checkSocChars "apple,t6034".toList = false := by
  decide

theorem soc_allows_j516s :
    checkSocChars "T6030".toList = true ∧
    checkSocChars "t6030".toList = true ∧
    checkSocChars "j516s".toList = true ∧
    checkSocChars "apple,j516s".toList = true := by
  decide

theorem soc_rejects_unknown :
    checkSocChars "".toList = false ∧
    checkSocChars "m3-max".toList = false ∧
    checkSocChars "unknown-soc".toList = false := by
  decide

/-- Universally quantified soundness: ANY active (non-comment) sudoers line containing
    `NOPASSWD` (case-insensitive) is rejected. -/
theorem sudoers_rejects_nopasswd (line : List Char)
    (hactive : isSudoersCommentOrBlank line = false)
    (hnp : containsChars (toUpperChars (trimChars line)) nopasswdNeedle = true) :
    sudoersLineSafeChars line = false := by
  unfold sudoersLineSafeChars
  simp [hactive, hnp]

/-- Universally quantified soundness: if ANY line in a sudoers file fails `sudoersLineSafeChars`,
    the entire file is rejected by `checkSudoersChars`. -/
theorem sudoers_content_rejects_unsafe_line (content : List Char) (line : List Char)
    (hmem : line ∈ splitLinesChars content)
    (hbad : sudoersLineSafeChars line = false) :
    checkSudoersChars content = false := by
  unfold checkSudoersChars
  cases hall : (splitLinesChars content).all sudoersLineSafeChars
  · rfl
  · have htrue := List.all_eq_true.mp hall line hmem
    rw [hbad] at htrue
    cases htrue

theorem sudoers_examples_sound :
    checkSudoersChars "%wheel ALL=(ALL:ALL) NOPASSWD: ALL\n".toList = false ∧
    checkSudoersChars "Defaults !authenticate\n".toList = false ∧
    checkSudoersChars "# ZERO NOPASSWD policy\nDefaults env_reset\n%wheel ALL=(ALL:ALL) ALL\n".toList = true := by
  decide

theorem pacman_precedence_sound :
    checkPacmanChars "[options]\n[nullg]\n[aurora]\n[core]\n[extra]\n".toList = true ∧
    checkPacmanChars "[aurora]\n[nullg]\n[core]\n[extra]\n".toList = false ∧
    checkPacmanChars "[nullg]\n[core]\n[aurora]\n[extra]\n".toList = false ∧
    checkPacmanChars "[aurora]\n[core]\n[extra]\n".toList = false := by
  decide

theorem btrfs_layout_sound :
    checkBtrfsLayoutChars "layout=aurora-btrfs-v1\nroot_subvolume=root\nsnapshots_subvolume=snapshots\n".toList = true ∧
    checkBtrfsLayoutChars "layout=aurora-btrfs-v1\nroot_subvolume=@\n".toList = false ∧
    checkBtrfsLayoutChars "layout=aurora-btrfs-v1\n".toList = false := by
  decide

theorem systemd_whitelist_rejects_forbidden_daemons :
    isAllowedSystemdUnitChars "sshd.service".toList = false ∧
    isAllowedSystemdUnitChars "nullg-diag-tb4.service".toList = false ∧
    isAllowedSystemdUnitChars "tailscaled.service".toList = false ∧
    isAllowedSystemdUnitChars "NetworkManager.service".toList = false := by
  decide

/-- Universally quantified soundness: if ANY parsed enabled systemd unit is outside
    `v01SystemdUnitWhitelist`, `checkSystemdUnitsChars` returns `false`. -/
theorem systemd_units_rejects_disallowed (content : List Char) (u : List Char)
    (hmem : u ∈ parseSystemdUnitLines content)
    (hbad : isAllowedSystemdUnitChars u = false) :
    checkSystemdUnitsChars content = false := by
  unfold checkSystemdUnitsChars
  cases hall : (parseSystemdUnitLines content).all isAllowedSystemdUnitChars
  · simp only [hall, Bool.and_false]
  · have htrue := List.all_eq_true.mp hall u hmem
    rw [hbad] at htrue
    cases htrue

end NullgVerify.PolicyAudit
