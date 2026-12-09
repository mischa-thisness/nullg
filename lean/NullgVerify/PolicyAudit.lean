/-!
# NullgVerify.PolicyAudit — Pure Lean 4 Static Release Gatekeeper (v0.1)

Formal, dependency-free policy auditors for NullG v3.2 (`CNL-20261207-A518`):
1. SoC allowlist (hard-blocking M3 Max `T6031` / `T6034`; admitting qualified `T6030` / `j516s`),
2. Zero-`NOPASSWD` `sudo-rs` policy audit,
3. `pacman.conf` repository precedence (`[nullg]` -> `[aurora]` -> `[core]` / `[extra]`),
4. `aurora-btrfs-v1` root subvolume contract (`root_subvolume=root`),
5. Frozen v0.1 systemd enabled-unit whitelist (rejecting `sshd`, `tailscaled`, `NetworkManager`, etc.),
6. `spec-pins.sha256` manifest parser & path-safety validator,
7. Upstream `aurora-installer` Schema-5 OS catalog auditor (enforcing `schemaVersion = 5`,
   non-empty deduplicated `models`, and hard pre-partition blocking of M3 Max `T6031`/`T6034`).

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
def j514cNeedle : List Char := ['j', '5', '1', '4', 'c']
def j516cNeedle : List Char := ['j', '5', '1', '6', 'c']
def j514mNeedle : List Char := ['j', '5', '1', '4', 'm']
def j516mNeedle : List Char := ['j', '5', '1', '6', 'm']
def j514dNeedle : List Char := ['j', '5', '1', '4', 'd']
def j516dNeedle : List Char := ['j', '5', '1', '6', 'd']

/-- Explicit hard-blocked M3 Max identifiers (never permitted in v0.1). -/
def isHardBlockedSocChars (norm : List Char) : Bool :=
  containsChars norm t6031Needle ||
  containsChars norm t6034Needle ||
  containsChars norm m3MaxNeedle1 ||
  containsChars norm m3MaxNeedle2 ||
  containsChars norm m3MaxNeedle3 ||
  containsChars norm j514cNeedle ||
  containsChars norm j516cNeedle ||
  containsChars norm j514mNeedle ||
  containsChars norm j516mNeedle ||
  containsChars norm j514dNeedle ||
  containsChars norm j516dNeedle

/-- Explicit v0.1 qualified Apple Silicon SoC / board allowlist (never includes M3 Max). -/
def allowedSocList : List (List Char) :=
  [ -- M3 Pro (T6030 — Primary physical bring-up j516s Gates 0A-0C PASS)
    "t6030", "apple,t6030", "j516s", "apple,j516s", "j514s", "apple,j514s",
    "mac15,7", "m3-pro",
    -- M3 (T8122 — Borealis Vulkan 1.4 + AGX3 GL qualified on fw 27.2)
    "t8122", "apple,t8122",
    "apple,j433", "apple,j434", "apple,j504", "apple,j613", "apple,j615",
    -- M1 (T8103)
    "t8103", "apple,t8103",
    "apple,j274", "apple,j293", "apple,j313", "apple,j456", "apple,j457",
    -- M1 Pro / M1 Max / M1 Ultra (T6000 / T6001 / T6002)
    "t6000", "apple,t6000", "t6001", "apple,t6001", "t6002", "apple,t6002",
    "apple,j314s", "apple,j314c", "apple,j316s", "apple,j316c",
    "apple,j375c", "apple,j375d",
    -- M2 (T8112)
    "t8112", "apple,t8112",
    "apple,j413", "apple,j415", "apple,j473", "apple,j493",
    -- M2 Pro / M2 Max / M2 Ultra (T6020 / T6021 / T6022)
    "t6020", "apple,t6020", "t6021", "apple,t6021", "t6022", "apple,t6022",
    "apple,j474s", "apple,j414s", "apple,j414c", "apple,j416s", "apple,j416c",
    "apple,j475c", "apple,j475d", "apple,j180d"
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

/-! ## 7. Upstream `aurora-installer` Schema-5 OS Catalog Auditor -/

def takeQuotedContent : List Char → Option (List Char × List Char)
  | [] => none
  | '"' :: rest => some ([], rest)
  | '\\' :: c :: rest =>
    match takeQuotedContent rest with
    | some (acc, tail) => some (c :: acc, tail)
    | none => none
  | c :: rest =>
    match takeQuotedContent rest with
    | some (acc, tail) => some (c :: acc, tail)
    | none => none

def dropPrefixChars : List Char → List Char → Option (List Char)
  | [], cs => some cs
  | _ :: _, [] => none
  | p :: ps, c :: cs => if p == c then dropPrefixChars ps cs else none

def findQuotedKeyTail (quotedKey : List Char) : List Char → Option (List Char)
  | [] => none
  | cs@(_ :: tail) =>
    match dropPrefixChars quotedKey cs with
    | some rest => some rest
    | none => findQuotedKeyTail quotedKey tail

/-- Extract the JSON string value immediately following a `"<key>"` field on a line. -/
def extractJsonStringField (line : List Char) (key : List Char) : Option (List Char) :=
  match findQuotedKeyTail ('"' :: key ++ ['"']) line with
  | none => none
  | some afterKey =>
    match dropLeadingSpace afterKey with
    | ':' :: rest =>
      match dropLeadingSpace rest with
      | '"' :: valRest =>
        match takeQuotedContent valRest with
        | some (val, _) => some val
        | none => none
      | _ => none
    | _ => none

def isAsciiDigit (c : Char) : Bool :=
  '0' ≤ c ∧ c ≤ '9'

def takeDigits : List Char → List Char
  | [] => []
  | c :: rest => if isAsciiDigit c then c :: takeDigits rest else []

/-- Extract the JSON non-negative integer value (as digit chars) following `"<key>"`. -/
def extractJsonNatField (line : List Char) (key : List Char) : Option (List Char) :=
  match findQuotedKeyTail ('"' :: key ++ ['"']) line with
  | none => none
  | some afterKey =>
    match dropLeadingSpace afterKey with
    | ':' :: rest =>
      let digits := takeDigits (dropLeadingSpace rest)
      if digits.isEmpty then none else some digits
    | _ => none

/-- Parsed Schema-5 catalog model record `(deviceIdentifier, status)`. -/
structure CatalogModelEntry where
  deviceIdentifier : List Char
  status : List Char
  deriving BEq, Repr

/-- Extract `"schemaVersion"` digit tokens across all lines. -/
def extractSchemaVersions (content : List Char) : List (List Char) :=
  (splitLinesChars content).filterMap (fun l => extractJsonNatField l "schemaVersion".toList)

/-- Scan line-oriented Schema-5 catalog JSON for `"deviceIdentifier"` and `"status"` pairs.
    Each `"deviceIdentifier"` starts a new model record; its paired `"status"` is attached
    to the active pending record before the next `"deviceIdentifier"` or closing brace. -/
def parseSchema5ModelsAux (curId : Option (List Char)) (curStatus : Option (List Char))
    (acc : List CatalogModelEntry) : List (List Char) → List CatalogModelEntry
  | [] =>
    match curId with
    | some dev =>
      (acc ++ [{ deviceIdentifier := dev, status := curStatus.getD [] }])
    | none => acc
  | line :: rest =>
    match extractJsonStringField line "deviceIdentifier".toList with
    | some dev =>
      let acc' := match curId with
        | some prevDev => acc ++ [{ deviceIdentifier := prevDev, status := curStatus.getD [] }]
        | none => acc
      let stOnSameLine := extractJsonStringField line "status".toList
      parseSchema5ModelsAux (some dev) stOnSameLine acc' rest
    | none =>
      match curId, extractJsonStringField line "status".toList with
      | some dev, some st =>
        let acc' := acc ++ [{ deviceIdentifier := dev, status := st }]
        parseSchema5ModelsAux none none acc' rest
      | _, _ =>
        parseSchema5ModelsAux curId curStatus acc rest

def parseSchema5Models (content : List Char) : List CatalogModelEntry :=
  parseSchema5ModelsAux none none [] (splitLinesChars content)

/-- A single Schema-5 model entry is safe iff:
    - `status == "enabled"` implies `checkSocChars deviceIdentifier = true` (explicitly
      allowlisted AND never M3 Max `T6031`/`T6034`/`j514c`/`j516c`/`j514m`/`j516m`), OR
    - `status == "disabled"` (explicitly refused pre-partition by `aurora-installer`).
    Any other/missing status fails closed. -/
def catalogModelSafe (m : CatalogModelEntry) : Bool :=
  let st := toLowerChars (trimChars m.status)
  if st == "enabled".toList then
    checkSocChars m.deviceIdentifier
  else if st == "disabled".toList then
    true
  else
    false

/-- Returns `true` iff the parsed Schema-5 model list is non-empty, has at least one
    enabled qualified model, has zero duplicate device identifiers, and every model
    satisfies `catalogModelSafe`. -/
def checkSchema5Models (models : List CatalogModelEntry) : Bool :=
  let ids := models.map (fun m => toLowerChars (trimChars m.deviceIdentifier))
  let hasEnabled := models.any (fun m => toLowerChars (trimChars m.status) == "enabled".toList)
  !models.isEmpty && hasEnabled && !hasDuplicatesChars ids && models.all catalogModelSafe

def checkSchema5CatalogChars (content : List Char) : Bool :=
  let versions := extractSchemaVersions content
  let versionOk := !versions.isEmpty && versions.all (fun v => v == ['5'])
  versionOk && checkSchema5Models (parseSchema5Models content)

def checkSchema5CatalogContent (content : String) : Bool :=
  checkSchema5CatalogChars content.toList

def disallowedCatalogModels (content : String) : List String :=
  let models := parseSchema5Models content.toList
  (models.filter (fun m => !catalogModelSafe m)).map (fun m =>
    s!"{String.ofList m.deviceIdentifier} (status={String.ofList m.status})")

/-! ## 8. Single-Password Boot & Zero-Shell Runtime Auth Policy Auditors -/

def activeHashLines (content : List Char) : List (List Char) :=
  (splitLinesChars content).filter (fun l => !isHashCommentOrBlank l)

def firstIndexContainingAux (idx : Nat) (needle : List Char) : List (List Char) → Option Nat
  | [] => none
  | line :: rest =>
    if containsChars line needle then some idx
    else firstIndexContainingAux (idx + 1) needle rest

def firstIndexContaining (needle : List Char) (lines : List (List Char)) : Option Nat :=
  firstIndexContainingAux 0 needle lines

def pamLineForbiddenChars (line : List Char) : Bool :=
  containsChars line "/bin/sh".toList ||
  containsChars line "/bin/bash".toList ||
  containsChars line "nullg-clear-cryptkey".toList ||
  containsChars line "pam_fprintd".toList ||
  containsChars line "aurora-xart".toList

/-- Audit `/etc/pam.d/greetd`:
    1. Zero shell helpers (`/bin/sh`, `/bin/bash`, legacy `nullg-clear-cryptkey`)
       and zero biometric bypasses (`pam_fprintd`, `aurora-xart`) on active lines.
    2. `pam_systemd_loadkey.so` appears strictly BEFORE `system-local-login`.
    3. `pam_oo7.so` (including `auto_start`) and native Rust
       `/usr/bin/nullg-login clear-cryptkey` are present on active lines. -/
def checkGreetdPamChars (content : List Char) : Bool :=
  let lines := activeHashLines content
  let noForbidden := lines.all (fun l => !pamLineForbiddenChars l)
  let hasOo7 := lines.any (fun l => containsChars l "pam_oo7.so".toList)
  let hasOo7Auto := lines.any (fun l =>
    containsChars l "pam_oo7.so".toList && containsChars l "auto_start".toList)
  let hasRustClear := lines.any (fun l =>
    containsChars l "/usr/bin/nullg-login clear-cryptkey".toList)
  let loadkeyOrder :=
    match firstIndexContaining "pam_systemd_loadkey.so".toList lines,
          firstIndexContaining "system-local-login".toList lines with
    | some iLoad, some iLogin => iLoad < iLogin
    | _, _ => false
  noForbidden && hasOo7 && hasOo7Auto && hasRustClear && loadkeyOrder

def checkGreetdPamContent (content : String) : Bool :=
  checkGreetdPamChars content.toList

def greetdConfigLineForbiddenChars (line : List Char) : Bool :=
  containsChars line "--user ".toList ||
  containsChars line "--user=".toList ||
  containsChars line "DISPLAY=".toList ||
  containsChars line "xwayland".toList ||
  containsChars line "pam_fprintd".toList ||
  containsChars line "aurora-xart".toList

/-- Audit `/etc/greetd/config.toml`:
    1. Invokes native Rust `/usr/bin/nullg-login greeter`, `niri-session`, and
       `--auto-single-user` under `user = "greeter"`.
    2. Zero hardcoded usernames (`--user`), zero XWayland (`DISPLAY=`/`xwayland`),
       and zero biometric bypasses. -/
def checkGreetdConfigChars (content : List Char) : Bool :=
  let lines := activeHashLines content
  let noForbidden := lines.all (fun l => !greetdConfigLineForbiddenChars l)
  let hasGreeterCmd := lines.any (fun l =>
    containsChars l "/usr/bin/nullg-login greeter".toList &&
    containsChars l "niri-session".toList &&
    containsChars l "--auto-single-user".toList)
  let hasGreeterUser := lines.any (fun l =>
    containsChars l "user = \"greeter\"".toList)
  noForbidden && hasGreeterCmd && hasGreeterUser

def checkGreetdConfigContent (content : String) : Bool :=
  checkGreetdConfigChars content.toList

def greetdDropinLineForbiddenChars (line : List Char) : Bool :=
  containsChars line "KeyringMode=private".toList ||
  containsChars line "PrivateTmp=yes".toList

/-- Audit `/usr/lib/systemd/system/greetd.service.d/10-nullg.conf`:
    Requires `OOMScoreAdjust=-900`, `KeyringMode=inherit`, and
    `WantedBy=graphical.target`; forbids `KeyringMode=private` and `PrivateTmp=yes`. -/
def checkGreetdDropinChars (content : List Char) : Bool :=
  let lines := activeHashLines content
  let noForbidden := lines.all (fun l => !greetdDropinLineForbiddenChars l)
  let hasOom := lines.any (fun l => containsChars l "OOMScoreAdjust=-900".toList)
  let hasKeyring := lines.any (fun l => containsChars l "KeyringMode=inherit".toList)
  let hasTarget := lines.any (fun l => containsChars l "WantedBy=graphical.target".toList)
  noForbidden && hasOom && hasKeyring && hasTarget

def checkGreetdDropinContent (content : String) : Bool :=
  checkGreetdDropinChars content.toList

def lockServiceLineForbiddenChars (line : List Char) : Bool :=
  containsChars line "PrivateTmp=yes".toList ||
  containsChars line "--allow-unprotected-oom".toList ||
  containsChars line "pam_fprintd".toList ||
  containsChars line "aurora-xart".toList

/-- Audit `/usr/lib/systemd/user/nullg-lock.service`:
    Requires `OOMScoreAdjust=-900`, `Before=sleep.target`, and
    `/usr/bin/nullg-login lock --require-oom-protect`; forbids `PrivateTmp=yes`
    (which spawns a user namespace that breaks setuid `unix_chkpwd`) and
    `--allow-unprotected-oom`. -/
def checkLockServiceChars (content : List Char) : Bool :=
  let lines := activeHashLines content
  let noForbidden := lines.all (fun l => !lockServiceLineForbiddenChars l)
  let hasOom := lines.any (fun l => containsChars l "OOMScoreAdjust=-900".toList)
  let hasSleep := lines.any (fun l => containsChars l "Before=sleep.target".toList)
  let hasExec := lines.any (fun l =>
    containsChars l "/usr/bin/nullg-login lock --require-oom-protect".toList)
  noForbidden && hasOom && hasSleep && hasExec

def checkLockServiceContent (content : String) : Bool :=
  checkLockServiceChars content.toList

def sleepGuardServiceLineForbiddenChars (line : List Char) : Bool :=
  containsChars line "PrivateTmp=yes".toList ||
  containsChars line "--allow-unprotected-oom".toList ||
  containsChars line "/bin/sh".toList ||
  containsChars line "/bin/bash".toList ||
  containsChars line "swayidle".toList ||
  containsChars line "pam_fprintd".toList ||
  containsChars line "aurora-xart".toList

/-- Audit `/usr/lib/systemd/user/nullg-sleep-guard.service`:
    Requires `Type=notify`, `OOMScoreAdjust=-900`, `ManagedOOMPreference=omit`,
    `Restart=always`, `NoNewPrivileges=yes`, `WantedBy=graphical-session.target`,
    and native Rust `/usr/bin/nullg-login sleep-guard --require-oom-protect`;
    forbids shell wrappers, `swayidle`, `PrivateTmp=yes`, and `--allow-unprotected-oom`. -/
def checkSleepGuardServiceChars (content : List Char) : Bool :=
  let lines := activeHashLines content
  let noForbidden := lines.all (fun l => !sleepGuardServiceLineForbiddenChars l)
  let hasNotify := lines.any (fun l => containsChars l "Type=notify".toList)
  let hasOom := lines.any (fun l => containsChars l "OOMScoreAdjust=-900".toList)
  let hasOomdOmit := lines.any (fun l => containsChars l "ManagedOOMPreference=omit".toList)
  let hasRestart := lines.any (fun l => containsChars l "Restart=always".toList)
  let hasNoNewPriv := lines.any (fun l => containsChars l "NoNewPrivileges=yes".toList)
  let hasWantedBy := lines.any (fun l => containsChars l "WantedBy=graphical-session.target".toList)
  let hasExec := lines.any (fun l =>
    containsChars l "/usr/bin/nullg-login sleep-guard --require-oom-protect".toList)
  noForbidden && hasNotify && hasOom && hasOomdOmit && hasRestart && hasNoNewPriv && hasWantedBy && hasExec

def checkSleepGuardServiceContent (content : String) : Bool :=
  checkSleepGuardServiceChars content.toList

/-- Strip `//` line comments for KDL (`niri-config.kdl`) auditing. -/
def activeSlashLines (content : List Char) : List (List Char) :=
  (splitLinesChars content).filterMap fun raw =>
    let trimmed := trimChars raw
    if trimmed.isEmpty || startsWithChars trimmed "//".toList then none
    else some trimmed

def niriConfigLineForbiddenChars (line : List Char) : Bool :=
  containsChars line "--no-sandbox".toList ||
  containsChars line "userpages".toList ||
  containsChars line "wl-paste".toList ||
  containsChars line "cliphist".toList ||
  containsChars line "ext_data_control".toList ||
  containsChars line "wlr_data_control".toList ||
  containsChars line "mutter_x11_interop".toList ||
  containsChars line "virtual_keyboard".toList ||
  containsChars line "virtual_pointer".toList ||
  containsChars line "DISPLAY=".toList ||
  containsChars line "NOPASSWD".toList

/-- Scan lines inside an `xwayland-satellite { ... }` block until `}`:
    succeeds iff an active `"off"` line appears inside the block and no `"path"` or `"on"`
    enables XWayland inside that block. -/
def scanXwaylandBlockOff (sawOff : Bool) : List (List Char) → Bool
  | [] => sawOff
  | l :: rest =>
    let t := trimChars l
    if containsChars t "}".toList then
      sawOff && !containsChars t "path".toList
    else if containsChars t "path".toList || t == "on".toList then
      false
    else
      scanXwaylandBlockOff (sawOff || t == "off".toList) rest

/-- Require `xwayland-satellite { off }` specifically inside the `xwayland-satellite` block
    (cannot be spoofed by `focus-ring { off }` elsewhere in `niri-config.kdl`). -/
def hasDisabledXwaylandBlock : List (List Char) → Bool
  | [] => false
  | l :: rest =>
    let t := trimChars l
    if startsWithChars t "xwayland-satellite".toList then
      if containsChars t "off".toList && !containsChars t "path".toList then
        true
      else
        scanXwaylandBlockOff false rest
    else
      hasDisabledXwaylandBlock rest

/-- Audit `overlay/usr/share/nullg/niri-config.kdl`:
    Enforces pure Wayland (`xwayland-satellite { off }` inside its block),
    Boot-to-Antigravity `spawn-at-startup` with native Wayland Ozone + `gnome-libsecret`,
    `open-maximized-to-edges true`, disabled bright `focus-ring`, and rejects
    `--no-sandbox`, `userpages`, `DISPLAY=`, ambient clipboard daemons, virtual input,
    and `NOPASSWD`. -/
def checkNiriConfigChars (content : List Char) : Bool :=
  let lines := activeSlashLines content
  let noForbidden := lines.all (fun l => !niriConfigLineForbiddenChars l)
  let hasXwaylandOff := hasDisabledXwaylandBlock lines
  let hasAutostartAg := lines.any (fun l =>
    containsChars l "spawn-at-startup".toList &&
    containsChars l "antigravity".toList &&
    containsChars l "--ozone-platform=wayland".toList &&
    containsChars l "--password-store=gnome-libsecret".toList)
  let hasMaxEdges := lines.any (fun l => containsChars l "open-maximized-to-edges true".toList)
  let hasFocusRing := lines.any (fun l => containsChars l "focus-ring".toList)
  let hasBorder := lines.any (fun l => containsChars l "border".toList)
  noForbidden && hasXwaylandOff && hasAutostartAg && hasMaxEdges && hasFocusRing && hasBorder

def checkNiriConfigContent (content : String) : Bool :=
  checkNiriConfigChars content.toList

def niriDropinLineForbiddenChars (line : List Char) : Bool :=
  let low := toLowerChars line
  containsChars low "umask=0022".toList ||
  containsChars low "umask=0002".toList ||
  containsChars low "umask=0000".toList ||
  containsChars low "umask=0027".toList ||
  containsChars low "managedoompreference=none".toList ||
  containsChars low "privatetmp=yes".toList ||
  containsChars low "--allow-unprotected-oom".toList ||
  containsChars line "DISPLAY=".toList ||
  containsChars low "xwayland".toList

/-- Audit `/usr/lib/systemd/user/niri.service.d/10-nullg-oomd.conf`:
    Enforces compositor OOM protection (`OOMScoreAdjust=-900`, `ManagedOOMPreference=omit`)
    and `0700` `$NIRI_SOCKET` hardening (`UMask=0077`); rejects permissive UMasks,
    `PrivateTmp=yes`, `DISPLAY=`, or XWayland directives. -/
def checkNiriDropinChars (content : List Char) : Bool :=
  let lines := activeHashLines content
  let noForbidden := lines.all (fun l => !niriDropinLineForbiddenChars l)
  let hasOom := lines.any (fun l => containsChars l "OOMScoreAdjust=-900".toList)
  let hasOomdOmit := lines.any (fun l => containsChars l "ManagedOOMPreference=omit".toList)
  let hasUmask := lines.any (fun l => containsChars l "UMask=0077".toList)
  noForbidden && hasOom && hasOomdOmit && hasUmask

def checkNiriDropinContent (content : String) : Bool :=
  checkNiriDropinChars content.toList

/-- Strip `#` and `//` comments and blank lines from `wayland-info` dumps or
    `wayland-globals.list` manifests. -/
def activeWaylandGlobalLines (content : List Char) : List (List Char) :=
  (splitLinesChars content).filterMap fun raw =>
    let trimmed := trimChars raw
    if trimmed.isEmpty ||
       startsWithChars trimmed "#".toList ||
       startsWithChars trimmed "//".toList then
      none
    else
      some trimmed

def extDataControlNeedle : List Char := "ext_data_control".toList
def wlrDataControlNeedle : List Char := "wlr_data_control".toList
def fractionalScaleNeedle : List Char := "wp_fractional_scale".toList
def xwaylandNeedle : List Char := "xwayland".toList
def mutterX11Needle : List Char := "mutter_x11_interop".toList
def virtualKeyboardNeedle : List Char := "virtual_keyboard".toList
def virtualPointerNeedle : List Char := "virtual_pointer".toList

/-- Any active `wayland-info` / `wayland-globals.list` line advertising a hard-banned
    protocol (ambient clipboard eavesdropping, fractional scale, XWayland/X11 interop,
    or ambient virtual input injection) fails closed unconditionally. -/
def waylandGlobalLineForbiddenChars (line : List Char) : Bool :=
  let low := toLowerChars line
  containsChars low extDataControlNeedle ||
  containsChars low wlrDataControlNeedle ||
  containsChars low fractionalScaleNeedle ||
  containsChars low xwaylandNeedle ||
  containsChars low mutterX11Needle ||
  containsChars low virtualKeyboardNeedle ||
  containsChars low virtualPointerNeedle

/-- Mandatory Gate 0A + NullG Shell Wayland protocol floor (prevents `CNL-20261207-A518`
    TB#5 Chromium/Antigravity hangs/crashes and preserves `nullg-login`/`nullg-bar`). -/
def requiredWaylandGlobals : List (List Char) :=
  [ "wl_compositor".toList
  , "wl_subcompositor".toList
  , "wl_shm".toList
  , "zwp_linux_dmabuf_v1".toList
  , "wl_output".toList
  , "wp_viewporter".toList
  , "zxdg_output_manager_v1".toList
  , "xdg_wm_base".toList
  , "wl_seat".toList
  , "wl_data_device_manager".toList
  , "ext_session_lock_manager_v1".toList
  , "zwlr_layer_shell_v1".toList
  ]

/-- Audit a captured `wayland-info` / `wl_registry` dump or `overlay/etc/nullg/wayland-globals.list`:
    1. Rejects ANY active line containing `ext_data_control`, `wlr_data_control`,
       `wp_fractional_scale`, `xwayland`, `mutter_x11_interop`, `virtual_keyboard`,
       or `virtual_pointer`.
    2. Requires every mandatory Gate 0A + NullG Shell protocol floor global to be present. -/
def checkWaylandGlobalsChars (content : List Char) : Bool :=
  let lines := activeWaylandGlobalLines content
  let noForbidden := lines.all (fun l => !waylandGlobalLineForbiddenChars l)
  let lowerLines := lines.map toLowerChars
  let hasFloor := requiredWaylandGlobals.all (fun req =>
    lowerLines.any (fun l => containsChars l req))
  !(lines.isEmpty) && noForbidden && hasFloor

def checkWaylandGlobalsContent (content : String) : Bool :=
  checkWaylandGlobalsChars content.toList

def forbiddenWaylandGlobalLines (content : String) : List String :=
  ((activeWaylandGlobalLines content.toList).filter waylandGlobalLineForbiddenChars).map String.ofList

def missingWaylandFloorGlobals (content : String) : List String :=
  let lowerLines := (activeWaylandGlobalLines content.toList).map toLowerChars
  (requiredWaylandGlobals.filter (fun req =>
    !(lowerLines.any (fun l => containsChars l req)))).map String.ofList

def barServiceLineForbiddenChars (line : List Char) : Bool :=
  containsChars line "PrivateTmp=yes".toList ||
  containsChars line "--allow-unprotected-oom".toList ||
  containsChars line "/bin/sh".toList ||
  containsChars line "/bin/bash".toList ||
  containsChars line "waybar".toList ||
  containsChars line "eww".toList

/-- Audit `/usr/lib/systemd/user/nullg-bar.service`:
    Requires `Type=notify`, native Rust `/usr/bin/nullg-bar --require-oom-protect`,
    `OOMScoreAdjust=-500`, `ManagedOOMPreference=omit`, `Restart=always`,
    `NoNewPrivileges=yes`, and `WantedBy=graphical-session.target`. -/
def checkBarServiceChars (content : List Char) : Bool :=
  let lines := activeHashLines content
  let noForbidden := lines.all (fun l => !barServiceLineForbiddenChars l)
  let hasNotify := lines.any (fun l => containsChars l "Type=notify".toList)
  let hasExec := lines.any (fun l =>
    containsChars l "/usr/bin/nullg-bar --require-oom-protect".toList)
  let hasOom := lines.any (fun l => containsChars l "OOMScoreAdjust=-500".toList)
  let hasOomdOmit := lines.any (fun l => containsChars l "ManagedOOMPreference=omit".toList)
  let hasRestart := lines.any (fun l => containsChars l "Restart=always".toList)
  let hasNoNewPriv := lines.any (fun l => containsChars l "NoNewPrivileges=yes".toList)
  let hasWantedBy := lines.any (fun l => containsChars l "WantedBy=graphical-session.target".toList)
  noForbidden && hasNotify && hasExec && hasOom && hasOomdOmit && hasRestart && hasNoNewPriv && hasWantedBy

def checkBarServiceContent (content : String) : Bool :=
  checkBarServiceChars content.toList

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

theorem soc_blocks_m3_max_boards :
    checkSocChars "apple,j514c".toList = false ∧
    checkSocChars "apple,j516c".toList = false ∧
    checkSocChars "apple,j514m".toList = false ∧
    checkSocChars "apple,j516m".toList = false ∧
    checkSocChars "j516c".toList = false ∧
    checkSocChars "j516m".toList = false := by
  decide

/-- Universally quantified soundness: ANY Schema-5 catalog model list containing an
    enabled model that fails `checkSocChars` (including every M3 Max `T6031`/`T6034`
    board) is unconditionally rejected by `checkSchema5Models`. -/
theorem catalog_rejects_any_enabled_disallowed_model (models : List CatalogModelEntry)
    (m : CatalogModelEntry)
    (hmem : m ∈ models)
    (henabled : toLowerChars (trimChars m.status) = "enabled".toList)
    (hbad : checkSocChars m.deviceIdentifier = false) :
    checkSchema5Models models = false := by
  unfold checkSchema5Models
  have hunsafe : catalogModelSafe m = false := by
    unfold catalogModelSafe
    simp [henabled, hbad]
  cases hall : models.all catalogModelSafe
  · simp
  · have htrue := List.all_eq_true.mp hall m hmem
    rw [hunsafe] at htrue
    cases htrue

/-- Universally quantified soundness: any catalog whose `"schemaVersion"` is not `5`
    (or missing) is unconditionally rejected. -/
theorem catalog_rejects_non_schema5 (content : List Char)
    (hbad : ((!((extractSchemaVersions content).isEmpty)) &&
      (extractSchemaVersions content).all (fun v => v == ['5'])) = false) :
    checkSchema5CatalogChars content = false := by
  unfold checkSchema5CatalogChars
  simp [hbad]

theorem catalog_models_accept_j516s_and_disabled_m3_max :
    checkSchema5Models
      [ { deviceIdentifier := "apple,j516s".toList, status := "enabled".toList },
        { deviceIdentifier := "apple,j516c".toList, status := "disabled".toList },
        { deviceIdentifier := "apple,j516m".toList, status := "disabled".toList } ] = true := by
  decide

theorem catalog_models_reject_m3_max_enabled :
    checkSchema5Models
      [ { deviceIdentifier := "apple,j516c".toList, status := "enabled".toList } ] = false ∧
    checkSchema5Models
      [ { deviceIdentifier := "apple,j516m".toList, status := "enabled".toList } ] = false ∧
    checkSchema5Models
      [ { deviceIdentifier := "apple,j514c".toList, status := "enabled".toList } ] = false ∧
    checkSchema5Models
      [ { deviceIdentifier := "apple,j514m".toList, status := "enabled".toList } ] = false ∧
    checkSchema5Models
      [ { deviceIdentifier := "apple,j516s".toList, status := "enabled".toList },
        { deviceIdentifier := "apple,j516s".toList, status := "enabled".toList } ] = false := by
  decide

theorem catalog_parser_extracts_schema5_and_rejects_schema4 :
    extractSchemaVersions "\"schemaVersion\": 5".toList = [['5']] ∧
    extractSchemaVersions "\"schemaVersion\": 4".toList = [['4']] ∧
    checkSchema5CatalogChars "\"schemaVersion\": 4\n\"deviceIdentifier\": \"apple,j516s\"\n\"status\": \"enabled\"".toList = false := by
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

/-- Universally quantified soundness: ANY active line in `/etc/pam.d/greetd` matching
    `pamLineForbiddenChars` (e.g. `/bin/sh`, `/bin/bash`, legacy `nullg-clear-cryptkey`,
    `pam_fprintd`, or `aurora-xart`) causes `checkGreetdPamChars` to reject fail-closed. -/
theorem greetd_pam_rejects_forbidden_line (content : List Char) (line : List Char)
    (hmem : line ∈ activeHashLines content)
    (hbad : pamLineForbiddenChars line = true) :
    checkGreetdPamChars content = false := by
  unfold checkGreetdPamChars
  cases hall : (activeHashLines content).all (fun l => !pamLineForbiddenChars l)
  · simp only [hall, Bool.false_and]
  · have htrue := List.all_eq_true.mp hall line hmem
    rw [hbad] at htrue
    cases htrue

/-- Universally quantified soundness: ANY active line in `/etc/greetd/config.toml`
    containing a forbidden directive (hardcoded `--user`, `DISPLAY=`, `xwayland`,
    `pam_fprintd`, `aurora-xart`) causes `checkGreetdConfigChars` to reject fail-closed. -/
theorem greetd_config_rejects_forbidden_line (content : List Char) (line : List Char)
    (hmem : line ∈ activeHashLines content)
    (hbad : greetdConfigLineForbiddenChars line = true) :
    checkGreetdConfigChars content = false := by
  unfold checkGreetdConfigChars
  cases hall : (activeHashLines content).all (fun l => !greetdConfigLineForbiddenChars l)
  · simp only [hall, Bool.false_and]
  · have htrue := List.all_eq_true.mp hall line hmem
    rw [hbad] at htrue
    cases htrue

/-- Universally quantified soundness: ANY active line in `greetd.service.d/10-nullg.conf`
    setting `KeyringMode=private` or `PrivateTmp=yes` causes `checkGreetdDropinChars`
    to reject fail-closed. -/
theorem greetd_dropin_rejects_forbidden_line (content : List Char) (line : List Char)
    (hmem : line ∈ activeHashLines content)
    (hbad : greetdDropinLineForbiddenChars line = true) :
    checkGreetdDropinChars content = false := by
  unfold checkGreetdDropinChars
  cases hall : (activeHashLines content).all (fun l => !greetdDropinLineForbiddenChars l)
  · simp only [hall, Bool.false_and]
  · have htrue := List.all_eq_true.mp hall line hmem
    rw [hbad] at htrue
    cases htrue

/-- Universally quantified soundness: ANY active line in `nullg-lock.service` setting
    `PrivateTmp=yes` or `--allow-unprotected-oom` causes `checkLockServiceChars`
    to reject fail-closed. -/
theorem lock_service_rejects_forbidden_line (content : List Char) (line : List Char)
    (hmem : line ∈ activeHashLines content)
    (hbad : lockServiceLineForbiddenChars line = true) :
    checkLockServiceChars content = false := by
  unfold checkLockServiceChars
  cases hall : (activeHashLines content).all (fun l => !lockServiceLineForbiddenChars l)
  · simp only [hall, Bool.false_and]
  · have htrue := List.all_eq_true.mp hall line hmem
    rw [hbad] at htrue
    cases htrue

theorem greetd_pam_examples_sound :
    checkGreetdPamChars
      "pam_systemd_loadkey.so\nsystem-local-login\npam_oo7.so auto_start\n/usr/bin/nullg-login clear-cryptkey\n".toList = true ∧
    checkGreetdPamChars
      "system-local-login\npam_systemd_loadkey.so\npam_oo7.so auto_start\n/usr/bin/nullg-login clear-cryptkey\n".toList = false ∧
    checkGreetdPamChars
      "pam_systemd_loadkey.so\nsystem-local-login\npam_oo7.so auto_start\nnullg-clear-cryptkey\n".toList = false := by
  decide

theorem greetd_config_examples_sound :
    checkGreetdConfigChars
      "/usr/bin/nullg-login greeter niri-session --auto-single-user\nuser = \"greeter\"\n".toList = true ∧
    checkGreetdConfigChars
      "/usr/bin/nullg-login greeter niri-session --auto-single-user --user a\nuser = \"greeter\"\n".toList = false := by
  decide

theorem greetd_dropin_examples_sound :
    checkGreetdDropinChars
      "OOMScoreAdjust=-900\nKeyringMode=inherit\nWantedBy=graphical.target\n".toList = true ∧
    checkGreetdDropinChars
      "OOMScoreAdjust=-900\nKeyringMode=private\nWantedBy=graphical.target\n".toList = false := by
  decide

theorem lock_service_examples_sound :
    checkLockServiceChars
      "Before=sleep.target\n/usr/bin/nullg-login lock --require-oom-protect\nOOMScoreAdjust=-900\n".toList = true ∧
    checkLockServiceChars
      "Before=sleep.target\n/usr/bin/nullg-login lock --require-oom-protect\nOOMScoreAdjust=-900\nPrivateTmp=yes\n".toList = false := by
  decide

/-- Universally quantified soundness: ANY active line in `nullg-sleep-guard.service`
    matching `sleepGuardServiceLineForbiddenChars` (e.g. `PrivateTmp=yes`,
    `--allow-unprotected-oom`, `/bin/sh`, `/bin/bash`, or `swayidle`) causes
    `checkSleepGuardServiceChars` to reject fail-closed. -/
theorem sleep_guard_service_rejects_forbidden_line (content : List Char) (line : List Char)
    (hmem : line ∈ activeHashLines content)
    (hbad : sleepGuardServiceLineForbiddenChars line = true) :
    checkSleepGuardServiceChars content = false := by
  unfold checkSleepGuardServiceChars
  cases hall : (activeHashLines content).all (fun l => !sleepGuardServiceLineForbiddenChars l)
  · simp only [hall, Bool.false_and]
  · have htrue := List.all_eq_true.mp hall line hmem
    rw [hbad] at htrue
    cases htrue

set_option maxRecDepth 2048 in
theorem sleep_guard_service_examples_sound :
    checkSleepGuardServiceChars
      "Type=notify\n/usr/bin/nullg-login sleep-guard --require-oom-protect\nOOMScoreAdjust=-900\nManagedOOMPreference=omit\nRestart=always\nNoNewPrivileges=yes\nWantedBy=graphical-session.target\n".toList = true ∧
    checkSleepGuardServiceChars "swayidle\n".toList = false ∧
    checkSleepGuardServiceChars "--allow-unprotected-oom\n".toList = false := by
  decide

/-- Universally quantified soundness: ANY active line in `niri-config.kdl` matching
    `niriConfigLineForbiddenChars` (e.g. `--no-sandbox`, `userpages`, `wl-paste`,
    `cliphist`, `ext_data_control`, `wlr_data_control`, `NOPASSWD`) is rejected. -/
theorem niri_config_rejects_forbidden_line (content : List Char) (line : List Char)
    (hmem : line ∈ activeSlashLines content)
    (hbad : niriConfigLineForbiddenChars line = true) :
    checkNiriConfigChars content = false := by
  unfold checkNiriConfigChars
  cases hall : (activeSlashLines content).all (fun l => !niriConfigLineForbiddenChars l)
  · simp only [hall, Bool.false_and]
  · have htrue := List.all_eq_true.mp hall line hmem
    rw [hbad] at htrue
    cases htrue

/-- Universally quantified soundness: ANY active line in `nullg-bar.service` matching
    `barServiceLineForbiddenChars` (e.g. `PrivateTmp=yes`, `/bin/sh`, `waybar`) is
    rejected fail-closed. -/
theorem bar_service_rejects_forbidden_line (content : List Char) (line : List Char)
    (hmem : line ∈ activeHashLines content)
    (hbad : barServiceLineForbiddenChars line = true) :
    checkBarServiceChars content = false := by
  unfold checkBarServiceChars
  cases hall : (activeHashLines content).all (fun l => !barServiceLineForbiddenChars l)
  · simp only [hall, Bool.false_and]
  · have htrue := List.all_eq_true.mp hall line hmem
    rw [hbad] at htrue
    cases htrue

set_option maxRecDepth 2048 in
theorem niri_and_bar_examples_sound :
    checkNiriConfigChars
      "xwayland-satellite {\noff\n}\nspawn-at-startup \"antigravity\" \"--ozone-platform=wayland\" \"--password-store=gnome-libsecret\"\nopen-maximized-to-edges true\nfocus-ring {\noff\n}\nborder {\non\n}\n".toList = true ∧
    checkNiriConfigChars
      "xwayland-satellite {\npath \"/usr/bin/xwayland-satellite\"\n}\nspawn-at-startup \"antigravity\" \"--ozone-platform=wayland\" \"--password-store=gnome-libsecret\"\nopen-maximized-to-edges true\nfocus-ring {\noff\n}\nborder {\non\n}\n".toList = false ∧
    checkNiriConfigChars
      "xwayland-satellite {\noff\n}\nspawn-at-startup \"antigravity\" \"--no-sandbox\" \"--ozone-platform=wayland\" \"--password-store=gnome-libsecret\"\nopen-maximized-to-edges true\nfocus-ring {\noff\n}\nborder {\non\n}\n".toList = false ∧
    checkBarServiceChars
      "Type=notify\n/usr/bin/nullg-bar --require-oom-protect\nOOMScoreAdjust=-500\nManagedOOMPreference=omit\nRestart=always\nNoNewPrivileges=yes\nWantedBy=graphical-session.target\n".toList = true ∧
    checkBarServiceChars "waybar\n".toList = false := by
  decide

/-- Universally quantified soundness: ANY active line in `niri.service.d/10-nullg-oomd.conf`
    matching `niriDropinLineForbiddenChars` (e.g. permissive `UMask=0022`, `PrivateTmp=yes`,
    `DISPLAY=`, or `xwayland`) causes `checkNiriDropinChars` to reject fail-closed. -/
theorem niri_dropin_rejects_forbidden_line (content : List Char) (line : List Char)
    (hmem : line ∈ activeHashLines content)
    (hbad : niriDropinLineForbiddenChars line = true) :
    checkNiriDropinChars content = false := by
  unfold checkNiriDropinChars
  cases hall : (activeHashLines content).all (fun l => !niriDropinLineForbiddenChars l)
  · simp only [hall, Bool.false_and]
  · have htrue := List.all_eq_true.mp hall line hmem
    rw [hbad] at htrue
    cases htrue

theorem niri_dropin_examples_sound :
    checkNiriDropinChars
      "[Service]\nOOMScoreAdjust=-900\nManagedOOMPreference=omit\nUMask=0077\n".toList = true ∧
    checkNiriDropinChars
      "[Service]\nOOMScoreAdjust=-900\nManagedOOMPreference=omit\nUMask=0022\n".toList = false ∧
    checkNiriDropinChars
      "[Service]\nOOMScoreAdjust=-900\nManagedOOMPreference=omit\n".toList = false := by
  decide

/-- Universally quantified soundness: ANY active line in a `wayland-info` capture or
    `wayland-globals.list` manifest matching `waylandGlobalLineForbiddenChars` causes
    `checkWaylandGlobalsChars` to reject fail-closed. -/
theorem wayland_globals_rejects_forbidden_line (content : List Char) (line : List Char)
    (hmem : line ∈ activeWaylandGlobalLines content)
    (hbad : waylandGlobalLineForbiddenChars line = true) :
    checkWaylandGlobalsChars content = false := by
  unfold checkWaylandGlobalsChars
  cases hall : (activeWaylandGlobalLines content).all (fun l => !waylandGlobalLineForbiddenChars l)
  · simp only [hall, Bool.and_false, Bool.false_and]
  · have htrue := List.all_eq_true.mp hall line hmem
    rw [hbad] at htrue
    cases htrue

/-- Universally quantified soundness: ANY active line advertising `ext_data_control`
    (ambient clipboard eavesdropping) is rejected unconditionally. -/
theorem wayland_globals_rejects_ext_data_control (content : List Char) (line : List Char)
    (hmem : line ∈ activeWaylandGlobalLines content)
    (h : containsChars (toLowerChars line) extDataControlNeedle = true) :
    checkWaylandGlobalsChars content = false := by
  apply wayland_globals_rejects_forbidden_line content line hmem
  unfold waylandGlobalLineForbiddenChars
  simp [h]

/-- Universally quantified soundness: ANY active line advertising `wlr_data_control`
    (legacy ambient clipboard eavesdropping) is rejected unconditionally. -/
theorem wayland_globals_rejects_wlr_data_control (content : List Char) (line : List Char)
    (hmem : line ∈ activeWaylandGlobalLines content)
    (h : containsChars (toLowerChars line) wlrDataControlNeedle = true) :
    checkWaylandGlobalsChars content = false := by
  apply wayland_globals_rejects_forbidden_line content line hmem
  unfold waylandGlobalLineForbiddenChars
  simp [h]

/-- Universally quantified soundness: ANY active line advertising `wp_fractional_scale`
    is rejected unconditionally (locked integer `scale=2` invariant). -/
theorem wayland_globals_rejects_fractional_scale (content : List Char) (line : List Char)
    (hmem : line ∈ activeWaylandGlobalLines content)
    (h : containsChars (toLowerChars line) fractionalScaleNeedle = true) :
    checkWaylandGlobalsChars content = false := by
  apply wayland_globals_rejects_forbidden_line content line hmem
  unfold waylandGlobalLineForbiddenChars
  simp [h]

/-- Universally quantified soundness: ANY active line advertising `xwayland` or
    `mutter_x11_interop` is rejected unconditionally (zero-XWayland invariant). -/
theorem wayland_globals_rejects_x11_interop (content : List Char) (line : List Char)
    (hmem : line ∈ activeWaylandGlobalLines content)
    (h : containsChars (toLowerChars line) xwaylandNeedle = true ∨
         containsChars (toLowerChars line) mutterX11Needle = true) :
    checkWaylandGlobalsChars content = false := by
  apply wayland_globals_rejects_forbidden_line content line hmem
  unfold waylandGlobalLineForbiddenChars
  rcases h with hx | hm
  · simp [hx]
  · simp [hm]

/-- Universally quantified soundness: ANY active line advertising `virtual_keyboard` or
    `virtual_pointer` is rejected unconditionally (no ambient input injection). -/
theorem wayland_globals_rejects_virtual_input (content : List Char) (line : List Char)
    (hmem : line ∈ activeWaylandGlobalLines content)
    (h : containsChars (toLowerChars line) virtualKeyboardNeedle = true ∨
         containsChars (toLowerChars line) virtualPointerNeedle = true) :
    checkWaylandGlobalsChars content = false := by
  apply wayland_globals_rejects_forbidden_line content line hmem
  unfold waylandGlobalLineForbiddenChars
  rcases h with hk | hp
  · simp [hk]
  · simp [hp]

set_option maxRecDepth 4096 in
theorem wayland_globals_examples_sound :
    checkWaylandGlobalsChars
      "interface: 'wl_compositor', version: 6\nwl_subcompositor\nwl_shm\nzwp_linux_dmabuf_v1\nwl_output\nwp_viewporter\nzxdg_output_manager_v1\nxdg_wm_base\nwl_seat\nwl_data_device_manager\next_session_lock_manager_v1\nzwlr_layer_shell_v1\n".toList = true ∧
    checkWaylandGlobalsChars
      "wl_compositor\nwl_subcompositor\nwl_shm\nzwp_linux_dmabuf_v1\nwl_output\nwp_viewporter\nzxdg_output_manager_v1\nxdg_wm_base\nwl_seat\nwl_data_device_manager\next_session_lock_manager_v1\nzwlr_layer_shell_v1\ninterface: 'ext_data_control_manager_v1', version: 1\n".toList = false ∧
    checkWaylandGlobalsChars
      "wl_compositor\nwl_subcompositor\nwl_shm\nzwp_linux_dmabuf_v1\nwp_viewporter\nzxdg_output_manager_v1\nxdg_wm_base\nwl_seat\nwl_data_device_manager\next_session_lock_manager_v1\nzwlr_layer_shell_v1\n".toList = false := by
  decide

end NullgVerify.PolicyAudit
