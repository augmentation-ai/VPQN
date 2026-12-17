#!/usr/bin/env bash
# Pre-ship gate: every class of bug found so far is a check here, so it cannot come back unseen.
#   scripts/preship.sh BASE_REF    BASE_REF = the last published commit, or --root for a first
#                                  publish (every commit reachable from HEAD is scanned)
# Required: PUBLIC_SCAN_DENY and PRODUCT_DENY (private files outside the repo), a clean work tree,
# and AAR=<.aar built by android-aar.sh from this HEAD> (its .source record must match).
# Exit 0: PASS, a ship result. 1: FAIL. 3: NO_AAR=1 dev run, never a ship result.
# Needs Go 1.27+ and python3. Any missing input is a FAIL.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2
BASE="${1:-}"; fail=0
REV="$(git rev-parse --verify "HEAD^{commit}")" || { echo "cannot resolve HEAD commit"; echo "PRESHIP: FAIL"; exit 1; }
step() { printf '%-60s' "$1"; shift; if out=$("$@" 2>&1); then echo PASS; else echo FAIL; echo "$out" | tail -15 | sed 's/^/    /'; fail=1; return 1; fi; }
need() { # inputs: missing or unreadable means the gate cannot vouch for anything
  [ -n "$BASE" ] || { echo "usage: preship.sh BASE_REF|--root"; return 1; }
  if [ "$BASE" != --root ]; then
    git rev-parse -q --verify "$BASE^{commit}" >/dev/null || { echo "BASE_REF $BASE is not a commit"; return 1; }
    git merge-base --is-ancestor "$BASE" "$REV" || { echo "BASE_REF $BASE is not an ancestor of $REV"; return 1; }
  fi
  for v in PUBLIC_SCAN_DENY PRODUCT_DENY; do [ -r "${!v:-/nonexistent}" ] && [ -s "${!v}" ] || { echo "$v must name a readable, non-empty file"; return 1; }; done
  [ -z "$(git status --porcelain)" ] || { echo "work tree not clean: the gate checks commits, commit or remove changes first"; return 1; }
  [ "${NO_AAR:-0}" = 1 ] || { [ -r "${AAR:-/nonexistent}" ] && [ -r "$AAR.source" ]; } || { echo "AAR must name a library built by android-aar.sh, with its .source record (or NO_AAR=1 for a dev run)"; return 1; }
}
gotest() { (cd go && go vet ./... && go test ./... -count=1); }
# Android-like process (found: Tailscale log-state panic) and restart rules (found: half state never recovered).
android() { (cd go && go test ./vpqn -count=1 -run 'TestStartWithoutHomeOrTemp|TestLogsDirFollowsLiveDir|TestKeylessRestartRejoins|TestInterruptedJoinNeedsKey|TestRemovedNodeKeepsIdentity|TestRemovedNodeWithCachedMap|TestCachedRestartThroughOutageStaysUp|TestNeverJoinedNeedsProof|TestLoginWatcherScope|TestUnreadableStateNeverEnrols|TestUnreadableControlStops|TestForgetStateRefusesRoot|TestReview|TestRestartRefusesOtherCoordinator|TestOutageKeepsIdentity|TestForgetState|TestLeaveCompletesHTTPBodyBeforeLeft|TestSavedIdentity') && (cd go && go test ./mobile -count=1 -race -run 'TestStopThenStartDoesNotOverlap|TestMobileRecoversInterruptedJoin|TestForgetRefusesWhileBusy|TestForgetRefusesBadDir|TestCrashLogPath|TestReview') && (cd go && go test ./cmd/vpqn -count=1 -race); }
# Finding 10 (unlink/leave recovery): each named regression must actually run and pass; a renamed or deleted test fails the gate.
# Includes the no-record path: cleanup stays reachable and idempotent when link.json is gone (revoke ok, receipt lost, wipe failed, or the record deleted by hand).
unlink() {
  local n out
  out=$(cd go && go test ./vpqn -count=1 -v -run '^TestReviewLeaveAfterRelativeStart$' 2>&1) || { echo "$out" | tail -15; return 1; }
  [ "$(printf '%s\n' "$out" | grep -c '^--- PASS: TestReviewLeaveAfterRelativeStart ')" = 1 ] || { echo "TestReviewLeaveAfterRelativeStart did not run"; return 1; }
  out=$(cd go && go test ./cmd/vpqn -count=1 -race -v -run '^(TestReviewUnlinkStaleAPIAddr|TestReviewUnlinkLiveAPIAddrIsNotStale|TestReviewUnlinkReceiptWriteFailureNeverReusesRevokedCredential|TestReviewUnlink401IsNeverSuccess|TestReviewUnlinkReceiptLostThenWipeFailureCompletes|TestReviewUnlinkAfterLinkRecordDeletedCompletes|TestReviewUnlinkCorruptLinkRecordIsAnError)$' 2>&1) || { echo "$out" | tail -15; return 1; }
  n=$(printf '%s\n' "$out" | grep -c '^--- PASS: TestReviewUnlink')
  [ "$n" = 7 ] || { echo "expected 7 unlink regressions to pass, saw $n"; return 1; }
}
# Found: a LAN IP in a test, host paths in logs, a product name in help text. Same rules for tree and history.
tree() { python3 -I scripts/scan.py tree "$REV"; }
history() { python3 -I scripts/scan.py history "$BASE" "$REV"; }
# Found: gomobile replace path inside libgojni.so; an AAR from another commit could be vouched for.
aar() {
  local t want got; t=$(mktemp -d) || return 1; trap 'rm -rf "$t"' RETURN
  want="go-tree $(git rev-parse --verify "${REV}:go")"; got=$(sed -n 1p "$AAR.source")
  [ "$got" = "$want" ] || { echo "AAR was not built from commit ${REV:0:7}'s go/ tree"; return 1; }
  [ "$(sed -n 2p "$AAR.source")" = "sha256 $(sha256sum "$AAR" | cut -d' ' -f1)" ] || { echo "AAR does not match its .source record"; return 1; }
  for abi in arm64-v8a x86_64; do
    unzip -p "$AAR" "jni/$abi/libgojni.so" > "$t/$abi.so" && [ -s "$t/$abi.so" ] || { echo "missing jni/$abi/libgojni.so"; return 1; }
    strings "$t/$abi.so" > "$t/$abi.txt" || return 1
    if grep -qE '/srv/|/home/|/Users/|[A-Za-z]:\\Users' "$t/$abi.txt"; then echo "build host path in jni/$abi/libgojni.so"; return 1; fi
  done
  unzip -p "$AAR" AndroidManifest.xml | grep -q 'android.permission.INTERNET' || { echo "AAR AndroidManifest.xml missing android.permission.INTERNET"; return 1; }
  unzip -q "$AAR" classes.jar -d "$t" && [ -s "$t/classes.jar" ] || { echo "missing classes.jar in AAR"; return 1; }
  if command -v javac >/dev/null 2>&1; then
    cat > "$t/AarApiSmoke.java" <<'EOF'
import java.io.File;
import vpqn.mobile.Mobile;
public final class AarApiSmoke {
  public static void check(File noBackupFilesDir, String joinKeyOrEmpty) throws Exception {
    File dir = new File(noBackupFilesDir, "vpqn");
    dir.mkdirs();
    String stateDir = dir.getAbsolutePath();
    Mobile.start(stateDir, "https://coord.example.com", joinKeyOrEmpty, "android-phone", "");
    String h = Mobile.healthJSON();
    String d = Mobile.devicesJSON(true);
    String doc = Mobile.doctorJSON();
    Mobile.stop();
    Mobile.leave();
    Mobile.forget(stateDir);
    if (h == null || d == null || doc == null) throw new IllegalStateException();
  }
}
EOF
    javac -cp "$t/classes.jar" -d "$t" "$t/AarApiSmoke.java" || { echo "AAR API compile check failed"; return 1; }
  fi
}
same_rev() {
  [ "$(git rev-parse --verify "HEAD^{commit}")" = "$REV" ] || { echo "HEAD moved during preship (was ${REV:0:7})"; return 1; }
  [ -z "$(git status --porcelain)" ] || { echo "work tree changed during preship"; return 1; }
}
step "inputs (base ref, deny files, clean tree, AAR)"          need || { echo "PRESHIP: FAIL"; exit 1; }
step "unit tests + vet"                                       gotest
step "android-like env + restart rules + start/stop race"     android
step "unlink/leave recovery regressions (finding 10)"          unlink
step "fresh clone builds (.gitignore cannot hide code)"       bash scripts/clone-check.sh "$REV"
step "scanner self-test (each rule red and green)"               python3 -I scripts/scan_test.py
step "committed tree: no keys, addresses, private/product names" tree
step "every new commit: blobs, binaries, messages, authors"     history
if [ "${NO_AAR:-0}" = 1 ]; then printf '%-60s%s\n' "Android library: no build-host paths, built from HEAD" "NOT CHECKED (NO_AAR=1)"
else step "Android library: no build-host paths, built from HEAD"  aar; fi
step "HEAD unchanged throughout preship (${REV:0:7})"         same_rev
if [ $fail != 0 ]; then echo "PRESHIP: FAIL"; exit 1; fi
if [ "${NO_AAR:-0}" = 1 ]; then echo "PRESHIP: DEV-ONLY (AAR not checked; not a ship result)"; exit 3; fi
echo "PRESHIP: PASS"
