import NullgVerify.PolicyAudit

/-!
# NullgVerify.Main — `nullg-verify` Frozen Lean 4 Static Gatekeeper CLI

Pure Lean 4 executable (zero external tools required; includes pure FIPS 180-4 SHA-256).

Usage:
  nullg-verify --check-soc <soc>
  nullg-verify --check-sudoers <file>
  nullg-verify --check-pacman <file>
  nullg-verify --check-btrfs-layout <file>
  nullg-verify --check-systemd-units <file>
  nullg-verify --check-greetd-pam <file>
  nullg-verify --check-greetd-config <file>
  nullg-verify --check-greetd-dropin <file>
  nullg-verify --check-lock-service <file>
  nullg-verify --check-sleep-guard <file>
  nullg-verify --check-niri-config <file>
  nullg-verify --check-niri-dropin <file>
  nullg-verify --check-wayland-globals <file>
  nullg-verify --check-bar-service <file>
  nullg-verify --check-catalog <schema5-json-file>
  nullg-verify --check-spec-pins <pins-file> --root <repo-root>
  nullg-verify --self-test
-/

open NullgVerify.PolicyAudit

/-! ## Pure Lean 4 FIPS 180-4 SHA-256 -/

private def sha256K : Array UInt32 := #[
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]

private def rotr32 (x : UInt32) (n : UInt32) : UInt32 :=
  (x >>> n) ||| (x <<< (32 - n))

private def padSha256Message (msg : ByteArray) : ByteArray := Id.run do
  let bitLen : UInt64 := msg.size.toUInt64 * 8
  let rem := (msg.size + 1) % 64
  let zeroCount := if rem <= 56 then 56 - rem else 120 - rem
  let mut out := ByteArray.emptyWithCapacity (msg.size + 1 + zeroCount + 8)
  out := out.append msg
  out := out.push 0x80
  for _ in [0:zeroCount] do
    out := out.push 0x00
  for i in [0:8] do
    let shift : UInt64 := ((7 - i) * 8).toUInt64
    out := out.push ((bitLen >>> shift).toUInt8)
  return out

private def readBE32 (bs : ByteArray) (off : Nat) : UInt32 :=
  let b0 := (bs.get! off).toUInt32
  let b1 := (bs.get! (off + 1)).toUInt32
  let b2 := (bs.get! (off + 2)).toUInt32
  let b3 := (bs.get! (off + 3)).toUInt32
  (b0 <<< 24) ||| (b1 <<< 16) ||| (b2 <<< 8) ||| b3

private def hexNibble (n : UInt32) : Char :=
  let v := n &&& 0xF
  if v < 10 then Char.ofNat ('0'.toNat + v.toNat)
  else Char.ofNat ('a'.toNat + (v.toNat - 10))

private def wordToHex (w : UInt32) : String := Id.run do
  let mut chars : List Char := []
  for i in [0:8] do
    let shift : UInt32 := ((7 - i) * 4).toUInt32
    chars := chars ++ [hexNibble (w >>> shift)]
  return String.ofList chars

def sha256Hex (msg : ByteArray) : String := Id.run do
  let padded := padSha256Message msg
  let mut h0 : UInt32 := 0x6a09e667
  let mut h1 : UInt32 := 0xbb67ae85
  let mut h2 : UInt32 := 0x3c6ef372
  let mut h3 : UInt32 := 0xa54ff53a
  let mut h4 : UInt32 := 0x510e527f
  let mut h5 : UInt32 := 0x9b05688c
  let mut h6 : UInt32 := 0x1f83d9ab
  let mut h7 : UInt32 := 0x5be0cd19

  let numBlocks := padded.size / 64
  for blk in [0:numBlocks] do
    let base := blk * 64
    let mut w : Array UInt32 := Array.replicate 64 0
    for i in [0:16] do
      w := w.set! i (readBE32 padded (base + i * 4))
    for i in [16:64] do
      let w15 := w[i - 15]!
      let w2 := w[i - 2]!
      let s0 := (rotr32 w15 7) ^^^ (rotr32 w15 18) ^^^ (w15 >>> 3)
      let s1 := (rotr32 w2 17) ^^^ (rotr32 w2 19) ^^^ (w2 >>> 10)
      w := w.set! i (w[i - 16]! + s0 + w[i - 7]! + s1)

    let mut a := h0
    let mut b := h1
    let mut c := h2
    let mut d := h3
    let mut e := h4
    let mut f := h5
    let mut g := h6
    let mut h := h7

    for i in [0:64] do
      let s1 := (rotr32 e 6) ^^^ (rotr32 e 11) ^^^ (rotr32 e 25)
      let ch := (e &&& f) ^^^ ((~~~e) &&& g)
      let temp1 := h + s1 + ch + sha256K[i]! + w[i]!
      let s0 := (rotr32 a 2) ^^^ (rotr32 a 13) ^^^ (rotr32 a 22)
      let maj := (a &&& b) ^^^ (a &&& c) ^^^ (b &&& c)
      let temp2 := s0 + maj

      h := g
      g := f
      f := e
      e := d + temp1
      d := c
      c := b
      b := a
      a := temp1 + temp2

    h0 := h0 + a
    h1 := h1 + b
    h2 := h2 + c
    h3 := h3 + d
    h4 := h4 + e
    h5 := h5 + f
    h6 := h6 + g
    h7 := h7 + h

  return wordToHex h0 ++ wordToHex h1 ++ wordToHex h2 ++ wordToHex h3 ++
         wordToHex h4 ++ wordToHex h5 ++ wordToHex h6 ++ wordToHex h7

private def sha256StringHex (s : String) : String :=
  sha256Hex s.toUTF8

/-! ## CLI Entry Point -/

private def printUsage : IO Unit := do
  IO.eprintln "nullg-verify — NullG v3.2 frozen Lean 4 static policy gatekeeper"
  IO.eprintln "Usage:"
  IO.eprintln "  nullg-verify --check-soc <soc>"
  IO.eprintln "  nullg-verify --check-sudoers <file>"
  IO.eprintln "  nullg-verify --check-pacman <file>"
  IO.eprintln "  nullg-verify --check-btrfs-layout <file>"
  IO.eprintln "  nullg-verify --check-systemd-units <file>"
  IO.eprintln "  nullg-verify --check-greetd-pam <file>"
  IO.eprintln "  nullg-verify --check-greetd-config <file>"
  IO.eprintln "  nullg-verify --check-greetd-dropin <file>"
  IO.eprintln "  nullg-verify --check-lock-service <file>"
  IO.eprintln "  nullg-verify --check-sleep-guard <file>"
  IO.eprintln "  nullg-verify --check-niri-config <file>"
  IO.eprintln "  nullg-verify --check-niri-dropin <file>"
  IO.eprintln "  nullg-verify --check-wayland-globals <file>"
  IO.eprintln "  nullg-verify --check-bar-service <file>"
  IO.eprintln "  nullg-verify --check-catalog <schema5-json-file>"
  IO.eprintln "  nullg-verify --check-spec-pins <pins-file> --root <repo-root>"
  IO.eprintln "  nullg-verify --self-test"

private def assertCase (label : String) (cond : Bool) : IO Bool := do
  if cond then
    IO.println s!"  [PASS] {label}"
    return true
  else
    IO.eprintln s!"  [FAIL] {label}"
    return false

private def runSelfTest : IO UInt32 := do
  IO.println "nullg-verify --self-test:"
  let mut ok := true
  ok := (← assertCase "soc allows T6030 / j516s" (checkSoc "T6030" && checkSoc "j516s" && checkSoc "apple,j516s")) && ok
  ok := (← assertCase "soc hard-blocks M3 Max T6031 / t6031" (!checkSoc "T6031" && !checkSoc "t6031" && !checkSoc "apple,t6031")) && ok
  ok := (← assertCase "soc hard-blocks M3 Max T6034 / t6034" (!checkSoc "T6034" && !checkSoc "t6034" && !checkSoc "apple,t6034")) && ok
  ok := (← assertCase "soc hard-blocks M3 Max boards apple,j514c/j516c/j514m/j516m"
    (!checkSoc "apple,j514c" && !checkSoc "apple,j516c" && !checkSoc "apple,j514m" && !checkSoc "apple,j516m")) && ok
  ok := (← assertCase "soc fails closed on unknown target" (!checkSoc "" && !checkSoc "unknown-soc")) && ok

  let goodSudo := "# ZERO NOPASSWD\nDefaults env_reset\n%wheel ALL=(ALL:ALL) ALL\n"
  let badSudo := "Defaults env_reset\n%wheel ALL=(ALL:ALL) NOPASSWD: ALL\n"
  let badNoAuth := "Defaults !authenticate\n%wheel ALL=(ALL:ALL) ALL\n"
  ok := (← assertCase "sudoers accepts zero-NOPASSWD NullG policy" (checkSudoersContent goodSudo)) && ok
  ok := (← assertCase "sudoers rejects active NOPASSWD rule" (!checkSudoersContent badSudo)) && ok
  ok := (← assertCase "sudoers rejects !authenticate directive" (!checkSudoersContent badNoAuth)) && ok

  let goodPacman := "[options]\nArchitecture = aarch64\n[nullg]\n[aurora]\n[core]\n[extra]\n"
  let badPacman1 := "[options]\n[aurora]\n[nullg]\n[core]\n[extra]\n"
  let badPacman2 := "[options]\n[nullg]\n[core]\n[aurora]\n[extra]\n"
  ok := (← assertCase "pacman accepts [nullg]->[aurora]->[core]/[extra]" (checkPacmanContent goodPacman)) && ok
  ok := (← assertCase "pacman rejects [aurora] before [nullg]" (!checkPacmanContent badPacman1)) && ok
  ok := (← assertCase "pacman rejects [core] before [aurora]" (!checkPacmanContent badPacman2)) && ok

  let goodBtrfs := "# aurora-btrfs-v1\nroot_subvolume=root\nsnapshots_subvolume=snapshots\n"
  let badBtrfs := "root_subvolume=@\n"
  ok := (← assertCase "btrfs layout accepts root_subvolume=root" (checkBtrfsLayoutContent goodBtrfs)) && ok
  ok := (← assertCase "btrfs layout rejects root_subvolume=@" (!checkBtrfsLayoutContent badBtrfs)) && ok

  let goodUnits := "greetd.service enabled\niwd.service enabled\nnftables.service enabled\nnullg-opbroker.socket enabled\nspeakerguardd-v2-seat.path enabled\n"
  let badUnits := "greetd.service enabled\nsshd.service enabled\n"
  let badUnitsDiag := "greetd.service enabled\nnullg-diag-tb4.service enabled\n"
  ok := (← assertCase "systemd whitelist accepts v0.1 core units" (checkSystemdUnitsContent goodUnits)) && ok
  ok := (← assertCase "systemd whitelist rejects sshd.service" (!checkSystemdUnitsContent badUnits)) && ok
  ok := (← assertCase "systemd whitelist rejects dev-only nullg-diag-tb4.service" (!checkSystemdUnitsContent badUnitsDiag)) && ok

  let goodCatalog := "{\n  \"schemaVersion\": 5,\n  \"models\": [\n    {\n      \"deviceIdentifier\": \"apple,j516s\",\n      \"status\": \"enabled\"\n    },\n    {\n      \"deviceIdentifier\": \"apple,j516c\",\n      \"status\": \"disabled\"\n    }\n  ]\n}\n"
  let badCatalogMax := "{\n  \"schemaVersion\": 5,\n  \"models\": [\n    {\n      \"deviceIdentifier\": \"apple,j516s\",\n      \"status\": \"enabled\"\n    },\n    {\n      \"deviceIdentifier\": \"apple,j516c\",\n      \"status\": \"enabled\"\n    }\n  ]\n}\n"
  let badCatalogSchema4 := "{\n  \"schemaVersion\": 4,\n  \"models\": [\n    {\n      \"deviceIdentifier\": \"apple,j516s\",\n      \"status\": \"enabled\"\n    }\n  ]\n}\n"
  ok := (← assertCase "schema-5 catalog accepts qualified j516s & disabled M3 Max" (checkSchema5CatalogContent goodCatalog)) && ok
  ok := (← assertCase "schema-5 catalog rejects enabled M3 Max apple,j516c" (!checkSchema5CatalogContent badCatalogMax)) && ok
  ok := (← assertCase "schema-5 catalog rejects non-Schema-5 catalog" (!checkSchema5CatalogContent badCatalogSchema4)) && ok

  let goodPam := "auth requisite pam_nologin.so\n-auth optional pam_systemd_loadkey.so\nauth include system-local-login\n-auth optional pam_oo7.so\n-session optional pam_oo7.so auto_start\n-session optional pam_exec.so quiet /usr/bin/nullg-login clear-cryptkey\n"
  let badPamShell := "-auth optional pam_systemd_loadkey.so\nauth include system-local-login\n-session optional pam_oo7.so auto_start\n-session optional pam_exec.so quiet /usr/lib/nullg/nullg-clear-cryptkey\n"
  let badPamOrder := "auth include system-local-login\n-auth optional pam_systemd_loadkey.so\n-session optional pam_oo7.so auto_start\n-session optional pam_exec.so quiet /usr/bin/nullg-login clear-cryptkey\n"
  ok := (← assertCase "greetd PAM accepts zero-shell Rust clear-cryptkey + loadkey ordering" (checkGreetdPamContent goodPam)) && ok
  ok := (← assertCase "greetd PAM rejects legacy shell nullg-clear-cryptkey" (!checkGreetdPamContent badPamShell)) && ok
  ok := (← assertCase "greetd PAM rejects loadkey after system-local-login" (!checkGreetdPamContent badPamOrder)) && ok

  let goodGreetdCfg := "[default_session]\ncommand = \"/usr/bin/nullg-login greeter --cmd niri-session --auto-single-user\"\nuser = \"greeter\"\n"
  let badGreetdCfg := "[default_session]\ncommand = \"/usr/bin/nullg-login greeter --cmd niri-session --auto-single-user --user alice\"\nuser = \"greeter\"\n"
  ok := (← assertCase "greetd config accepts --auto-single-user with zero hardcoded usernames" (checkGreetdConfigContent goodGreetdCfg)) && ok
  ok := (← assertCase "greetd config rejects hardcoded --user flag" (!checkGreetdConfigContent badGreetdCfg)) && ok

  let goodDropin := "[Service]\nOOMScoreAdjust=-900\nKeyringMode=inherit\n[Install]\nWantedBy=graphical.target\n"
  let badDropin := "[Service]\nOOMScoreAdjust=-900\nKeyringMode=private\n[Install]\nWantedBy=graphical.target\n"
  ok := (← assertCase "greetd drop-in accepts OOMScoreAdjust=-900 + KeyringMode=inherit" (checkGreetdDropinContent goodDropin)) && ok
  ok := (← assertCase "greetd drop-in rejects KeyringMode=private" (!checkGreetdDropinContent badDropin)) && ok

  let goodLockSvc := "[Unit]\nBefore=sleep.target suspend.target\n[Service]\nExecStart=/usr/bin/nullg-login lock --require-oom-protect\nOOMScoreAdjust=-900\n"
  let badLockSvc := "[Unit]\nBefore=sleep.target suspend.target\n[Service]\nExecStart=/usr/bin/nullg-login lock --require-oom-protect\nOOMScoreAdjust=-900\nPrivateTmp=yes\n"
  ok := (← assertCase "lock service accepts OOMScoreAdjust=-900 + Before=sleep.target without PrivateTmp" (checkLockServiceContent goodLockSvc)) && ok
  ok := (← assertCase "lock service rejects PrivateTmp=yes userns hazard" (!checkLockServiceContent badLockSvc)) && ok

  let goodSleepGuard := "[Service]\nType=notify\nExecStart=/usr/bin/nullg-login sleep-guard --require-oom-protect --timeout-secs 10\nOOMScoreAdjust=-900\nManagedOOMPreference=omit\nRestart=always\nNoNewPrivileges=yes\n[Install]\nWantedBy=graphical-session.target\n"
  let badSleepGuardShell := "[Service]\nType=notify\nExecStart=/bin/sh -c swayidle\nOOMScoreAdjust=-900\nManagedOOMPreference=omit\nRestart=always\nNoNewPrivileges=yes\n[Install]\nWantedBy=graphical-session.target\n"
  ok := (← assertCase "sleep-guard service accepts pure-Rust notify + OOMScoreAdjust=-900 + ManagedOOMPreference=omit" (checkSleepGuardServiceContent goodSleepGuard)) && ok
  ok := (← assertCase "sleep-guard service rejects shell/swayidle wrappers" (!checkSleepGuardServiceContent badSleepGuardShell)) && ok

  let goodNiri := "xwayland-satellite {\noff\n}\nspawn-at-startup \"antigravity\" \"--ozone-platform=wayland\" \"--password-store=gnome-libsecret\"\nopen-maximized-to-edges true\nfocus-ring {\noff\n}\nborder {\non\n}\n"
  let badNiriXway := "xwayland-satellite {\npath \"/usr/bin/xwayland-satellite\"\n}\nspawn-at-startup \"antigravity\" \"--ozone-platform=wayland\" \"--password-store=gnome-libsecret\"\nopen-maximized-to-edges true\nfocus-ring {\noff\n}\nborder {\non\n}\n"
  let badNiriNoSandbox := goodNiri ++ "\nspawn \"chromium\" \"--no-sandbox\"\n"
  let badNiriClip := goodNiri ++ "\nspawn-at-startup \"wl-paste\" \"--watch\" \"cliphist\" \"store\"\n"
  ok := (← assertCase "niri config accepts Boot-to-Antigravity pure-Wayland maximized-to-edges policy" (checkNiriConfigContent goodNiri)) && ok
  ok := (← assertCase "niri config rejects enabled xwayland-satellite even when focus-ring is off" (!checkNiriConfigContent badNiriXway)) && ok
  ok := (← assertCase "niri config rejects --no-sandbox flag" (!checkNiriConfigContent badNiriNoSandbox)) && ok
  ok := (← assertCase "niri config rejects ambient clipboard daemon (wl-paste/cliphist)" (!checkNiriConfigContent badNiriClip)) && ok

  let goodNiriDropin := "[Service]\nOOMScoreAdjust=-900\nManagedOOMPreference=omit\nUMask=0077\n"
  let badNiriDropinUmask := "[Service]\nOOMScoreAdjust=-900\nManagedOOMPreference=omit\nUMask=0022\n"
  let badNiriDropinNoUmask := "[Service]\nOOMScoreAdjust=-900\nManagedOOMPreference=omit\n"
  ok := (← assertCase "niri drop-in accepts OOMScoreAdjust=-900 + ManagedOOMPreference=omit + UMask=0077" (checkNiriDropinContent goodNiriDropin)) && ok
  ok := (← assertCase "niri drop-in rejects permissive UMask=0022" (!checkNiriDropinContent badNiriDropinUmask)) && ok
  ok := (← assertCase "niri drop-in rejects missing UMask=0077" (!checkNiriDropinContent badNiriDropinNoUmask)) && ok

  let goodWayland := "interface: 'wl_compositor', version: 6, name: 1\ninterface: 'wl_subcompositor', version: 1, name: 2\ninterface: 'wl_shm', version: 2, name: 8\ninterface: 'zwp_linux_dmabuf_v1', version: 5, name: 42\ninterface: 'wl_output', version: 4, name: 44\ninterface: 'wp_viewporter', version: 1, name: 33\ninterface: 'zxdg_output_manager_v1', version: 3, name: 9\ninterface: 'xdg_wm_base', version: 7, name: 3\ninterface: 'wl_seat', version: 9, name: 40\ninterface: 'wl_data_device_manager', version: 3, name: 17\ninterface: 'ext_session_lock_manager_v1', version: 1, name: 7\ninterface: 'zwlr_layer_shell_v1', version: 5, name: 6\n"
  let badWaylandExtClip := goodWayland ++ "interface: 'ext_data_control_manager_v1', version: 1, name: 20\n"
  let badWaylandWlrClip := goodWayland ++ "interface: 'zwlr_data_control_manager_v1', version: 2, name: 19\n"
  let badWaylandFrac := goodWayland ++ "interface: 'wp_fractional_scale_manager_v1', version: 1, name: 10\n"
  let badWaylandX11 := goodWayland ++ "interface: 'mutter_x11_interop', version: 1, name: 39\n"
  let badWaylandVirtKbd := goodWayland ++ "interface: 'zwp_virtual_keyboard_manager_v1', version: 1, name: 26\n"
  let badWaylandNoOut := "wl_compositor\nwl_subcompositor\nwl_shm\nzwp_linux_dmabuf_v1\nwp_viewporter\nzxdg_output_manager_v1\nxdg_wm_base\nwl_seat\nwl_data_device_manager\next_session_lock_manager_v1\nzwlr_layer_shell_v1\n"
  ok := (← assertCase "wayland globals accepts hardened Gate 0A + shell protocol floor" (checkWaylandGlobalsContent goodWayland)) && ok
  ok := (← assertCase "wayland globals rejects ext_data_control_manager_v1" (!checkWaylandGlobalsContent badWaylandExtClip)) && ok
  ok := (← assertCase "wayland globals rejects zwlr_data_control_manager_v1" (!checkWaylandGlobalsContent badWaylandWlrClip)) && ok
  ok := (← assertCase "wayland globals rejects wp_fractional_scale_manager_v1" (!checkWaylandGlobalsContent badWaylandFrac)) && ok
  ok := (← assertCase "wayland globals rejects mutter_x11_interop" (!checkWaylandGlobalsContent badWaylandX11)) && ok
  ok := (← assertCase "wayland globals rejects zwp_virtual_keyboard_manager_v1" (!checkWaylandGlobalsContent badWaylandVirtKbd)) && ok
  ok := (← assertCase "wayland globals rejects missing wl_output (TB#5 Chromium hang guard)" (!checkWaylandGlobalsContent badWaylandNoOut)) && ok

  let goodBarSvc := "[Service]\nType=notify\nExecStart=/usr/bin/nullg-bar --require-oom-protect\nOOMScoreAdjust=-500\nManagedOOMPreference=omit\nRestart=always\nNoNewPrivileges=yes\n[Install]\nWantedBy=graphical-session.target\n"
  let badBarSvc := "[Service]\nType=notify\nExecStart=/usr/bin/waybar\nOOMScoreAdjust=-500\nManagedOOMPreference=omit\nRestart=always\nNoNewPrivileges=yes\n[Install]\nWantedBy=graphical-session.target\n"
  ok := (← assertCase "bar service accepts pure-Rust nullg-bar + OOMScoreAdjust=-500 + NoNewPrivileges" (checkBarServiceContent goodBarSvc)) && ok
  ok := (← assertCase "bar service rejects waybar/shell wrappers" (!checkBarServiceContent badBarSvc)) && ok

  let shaEmpty := sha256StringHex ""
  let shaAbc := sha256StringHex "abc"
  let shaLong := sha256StringHex "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
  ok := (← assertCase "sha256(\"\") matches FIPS 180-4"
    (shaEmpty == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")) && ok
  ok := (← assertCase "sha256(\"abc\") matches FIPS 180-4"
    (shaAbc == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")) && ok
  ok := (← assertCase "sha256(448-bit vector) matches FIPS 180-4"
    (shaLong == "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")) && ok

  if ok then
    IO.println "PASS: all nullg-verify self-tests passed"
    return 0
  else
    IO.eprintln "FAIL: one or more nullg-verify self-tests failed"
    return 1

private def verifySpecPins (pinsFile : System.FilePath) (rootDir : System.FilePath) : IO UInt32 := do
  let content ← IO.FS.readFile pinsFile
  match parseSpecPins content with
  | Except.error err =>
    IO.eprintln s!"FAIL: malformed spec-pins file '{pinsFile}': {err}"
    return 1
  | Except.ok entries =>
    let mut mismatches := 0
    for (expectedHex, relPath) in entries do
      let fullPath := rootDir / relPath
      if !(← fullPath.pathExists) then
        IO.eprintln s!"FAIL: missing pinned file '{relPath}' (resolved '{fullPath}')"
        mismatches := mismatches + 1
      else
        let bytes ← IO.FS.readBinFile fullPath
        let actualHex := sha256Hex bytes
        if actualHex != expectedHex then
          IO.eprintln s!"FAIL: SHA-256 mismatch for '{relPath}': expected {expectedHex}, got {actualHex}"
          mismatches := mismatches + 1
    if mismatches == 0 then
      IO.println s!"PASS: verified {entries.length} SHA-256 spec pins in '{pinsFile}'"
      return 0
    else
      IO.eprintln s!"FAIL: {mismatches} spec-pin verification failure(s)"
      return 1

def main (args : List String) : IO UInt32 := do
  match args with
  | ["--self-test"] =>
    runSelfTest
  | ["--check-soc", soc] =>
    if checkSoc soc then
      IO.println s!"PASS: SoC '{soc}' is on the NullG v0.1 qualified allowlist"
      return 0
    else
      IO.eprintln s!"FAIL: SoC '{soc}' is rejected (M3 Max T6031/T6034 hard-blocked or not allowlisted)"
      return 1
  | ["--check-sudoers", path] =>
    let content ← IO.FS.readFile path
    if checkSudoersContent content then
      IO.println s!"PASS: sudoers policy '{path}' enforces zero-NOPASSWD"
      return 0
    else
      IO.eprintln s!"FAIL: sudoers policy '{path}' contains forbidden NOPASSWD or !authenticate rule"
      return 1
  | ["--check-pacman", path] =>
    let content ← IO.FS.readFile path
    if checkPacmanContent content then
      IO.println s!"PASS: pacman.conf '{path}' satisfies [nullg] -> [aurora] -> [core]/[extra] precedence"
      return 0
    else
      IO.eprintln s!"FAIL: pacman.conf '{path}' violates NullG repository precedence contract"
      return 1
  | ["--check-btrfs-layout", path] =>
    let content ← IO.FS.readFile path
    if checkBtrfsLayoutContent content then
      IO.println s!"PASS: Btrfs layout '{path}' enforces aurora-btrfs-v1 root_subvolume=root"
      return 0
    else
      IO.eprintln s!"FAIL: Btrfs layout '{path}' does not enforce root_subvolume=root"
      return 1
  | ["--check-systemd-units", path] =>
    let content ← IO.FS.readFile path
    if checkSystemdUnitsContent content then
      IO.println s!"PASS: systemd units '{path}' are strictly within the frozen v0.1 whitelist"
      return 0
    else
      let bad := disallowedSystemdUnits content
      IO.eprintln s!"FAIL: systemd units '{path}' contain non-whitelisted or empty unit list: {bad}"
      return 1
  | ["--check-greetd-pam", path] =>
    let content ← IO.FS.readFile path
    if checkGreetdPamContent content then
      IO.println s!"PASS: greetd PAM '{path}' enforces loadkey ordering, pam_oo7.so, and zero-shell Rust clear-cryptkey"
      return 0
    else
      IO.eprintln s!"FAIL: greetd PAM '{path}' violates NullG single-password zero-shell PAM contract"
      return 1
  | ["--check-greetd-config", path] =>
    let content ← IO.FS.readFile path
    if checkGreetdConfigContent content then
      IO.println s!"PASS: greetd config '{path}' enforces --auto-single-user pure-Wayland niri-session"
      return 0
    else
      IO.eprintln s!"FAIL: greetd config '{path}' violates NullG greeter contract"
      return 1
  | ["--check-greetd-dropin", path] =>
    let content ← IO.FS.readFile path
    if checkGreetdDropinContent content then
      IO.println s!"PASS: greetd drop-in '{path}' enforces OOMScoreAdjust=-900, KeyringMode=inherit, graphical.target"
      return 0
    else
      IO.eprintln s!"FAIL: greetd drop-in '{path}' violates NullG greetd systemd contract"
      return 1
  | ["--check-lock-service", path] =>
    let content ← IO.FS.readFile path
    if checkLockServiceContent content then
      IO.println s!"PASS: lock service '{path}' enforces OOMScoreAdjust=-900, Before=sleep.target, no PrivateTmp=yes"
      return 0
    else
      IO.eprintln s!"FAIL: lock service '{path}' violates NullG fail-closed lockscreen service contract"
      return 1
  | ["--check-sleep-guard", path] =>
    let content ← IO.FS.readFile path
    if checkSleepGuardServiceContent content then
      IO.println s!"PASS: sleep-guard service '{path}' enforces pure-Rust Type=notify, OOMScoreAdjust=-900, ManagedOOMPreference=omit"
      return 0
    else
      IO.eprintln s!"FAIL: sleep-guard service '{path}' violates NullG fail-closed sleep-guard service contract"
      return 1
  | ["--check-niri-config", path] =>
    let content ← IO.FS.readFile path
    if checkNiriConfigContent content then
      IO.println s!"PASS: niri config '{path}' enforces pure-Wayland Boot-to-Antigravity maximized-to-edges UX"
      return 0
    else
      IO.eprintln s!"FAIL: niri config '{path}' violates NullG desktop security/UX contract"
      return 1
  | ["--check-niri-dropin", path] =>
    let content ← IO.FS.readFile path
    if checkNiriDropinContent content then
      IO.println s!"PASS: niri drop-in '{path}' enforces OOMScoreAdjust=-900, ManagedOOMPreference=omit, UMask=0077"
      return 0
    else
      IO.eprintln s!"FAIL: niri drop-in '{path}' violates NullG compositor OOM/UMask contract"
      return 1
  | ["--check-wayland-globals", path] =>
    let content ← IO.FS.readFile path
    if checkWaylandGlobalsContent content then
      IO.println s!"PASS: Wayland globals '{path}' satisfy Gate 0A floor with zero banned clipboard/X11/fractional/virtual-input globals"
      return 0
    else
      let bad := forbiddenWaylandGlobalLines content
      let missing := missingWaylandFloorGlobals content
      IO.eprintln s!"FAIL: Wayland globals '{path}' rejected (forbidden={bad}, missing_floor={missing})"
      return 1
  | ["--check-bar-service", path] =>
    let content ← IO.FS.readFile path
    if checkBarServiceContent content then
      IO.println s!"PASS: bar service '{path}' enforces pure-Rust Type=notify, OOMScoreAdjust=-500, NoNewPrivileges=yes"
      return 0
    else
      IO.eprintln s!"FAIL: bar service '{path}' violates NullG Action Bar service contract"
      return 1
  | ["--check-catalog", path] =>
    let content ← IO.FS.readFile path
    if checkSchema5CatalogContent content then
      IO.println s!"PASS: Schema-5 catalog '{path}' satisfies schemaVersion=5 and hard-blocks M3 Max T6031/T6034"
      return 0
    else
      let bad := disallowedCatalogModels content
      IO.eprintln s!"FAIL: Schema-5 catalog '{path}' rejected (non-schema5, empty/duplicate, or disallowed models: {bad})"
      return 1
  | ["--check-spec-pins", pinsFile, "--root", rootDir] =>
    verifySpecPins pinsFile rootDir
  | ["--root", rootDir, "--check-spec-pins", pinsFile] =>
    verifySpecPins pinsFile rootDir
  | ["-h"] | ["--help"] =>
    printUsage
    return 0
  | _ =>
    printUsage
    return 2
