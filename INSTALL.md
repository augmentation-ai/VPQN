# Installing VPQN & AugShell (`v0.2.1`)

## VPQN and AugShell installer preview

**AGPL-3.0-or-later, pre-external-audit**.
The v0.2.1 native archives are released. AugShell uses its own archive on Linux and macOS. The new name augshell invokes the augsh client. Windows supports only vpqn.
PyPI, npm and Homebrew instructions below are for review until published.
Use only verified project packages. The launchers require Python 3.9+
with no third-party runtime dependencies. npm also requires Node 18+.

From a reviewed checkout containing these installers, install once into
a fresh user directory, without administrator privileges.

```bash
PREFIX="$HOME/.local/vpqn-0.2.1/bin" bash scripts/install.sh
export PATH="$HOME/.local/vpqn-0.2.1/bin:$PATH"
vpqn --help
augshell version
```

Windows x64 requires the Python launcher. Run in PowerShell.

```powershell
.\scripts\install.ps1
& "$env:LOCALAPPDATA\vpqn\bin\vpqn.exe" --help
```

Offline, put SHA256SUMS and the matching archives from a trusted source
together. Use `bash scripts/install.sh --local-dir ./downloads` or
`.\scripts\install.ps1 -LocalDir .\downloads`. The online path uses
HTTPS and pins the upstream checksum list. Local mode verifies a supplied list and trusts
its origin. An archive and its checksums from the same untrusted party
cannot establish authenticity. Mismatch, duplicate entries or unsafe
members abort the install. Existing binaries are preserved. Remove only
the dedicated installation directory to uninstall.

For package review in a new virtual environment, build from this checkout.

```bash
python -m pip install ./python
vpqn --wrapper-version
vpqn --local-dir ./downloads --help
node packaging/npm/vpqn/bin/vpqn.js --wrapper-version
```

Future distribution names are `vpqn==0.2.1`, npm `vpqn@0.2.1`,
and `packaging/homebrew/vpqn.rb` for a reviewed tap. The formula requires
the matching PyPI source archive. Wrappers fetch and check the archive
each time, except for `--wrapper-version` or offline use.


This guide gives copy-pasteable download, SHA-256 verification, install, and first-run commands for **VPQN** (`vpqn`, `vpqn-admit`, `vpqn-enroll`), **AugShell** (`augsh`, `augshelld`, `augsh-ops`), and the **standalone Android client**. Replace `https://coord.example.com` with your own VPQN coordinator URL (see [SELFHOST.md](SELFHOST.md) if you have not set up a coordinator yet).

All release archives are published at `https://github.com/augmentation-ai/VPQN/releases/tag/v0.2.1` with a combined
`SHA256SUMS` file (current guide: `https://github.com/augmentation-ai/VPQN/blob/main/INSTALL.md`).

---

## Linux (`x86_64` & `arm64`)

1. Download the archive for your architecture (`x86_64-unknown-linux-gnu` or `aarch64-unknown-linux-gnu`) and `SHA256SUMS`, verify, and unpack:

```bash
set -euo pipefail
case "$(uname -m)" in
  aarch64) ARCH=aarch64-unknown-linux-gnu ;;
  x86_64) ARCH=x86_64-unknown-linux-gnu ;;
  *) exit 2 ;;
esac
mkdir -p ~/vpqn-v0.2.1 && cd ~/vpqn-v0.2.1
curl -fLO "https://github.com/augmentation-ai/VPQN/releases/download/v0.2.1/vpqn-v0.2.1-${ARCH}.tar.gz"
curl -fLO "https://github.com/augmentation-ai/VPQN/releases/download/v0.2.1/augshell-v0.2.1-${ARCH}.tar.gz"
curl -fLO https://github.com/augmentation-ai/VPQN/releases/download/v0.2.1/SHA256SUMS
echo "e15e663955bd6281198e7004d308672835ea81492b75c525f0b22b3f7950094b  SHA256SUMS" | sha256sum -c -
for tool in vpqn augshell; do
  grep -F "  $tool-v0.2.1-${ARCH}.tar.gz" SHA256SUMS | sha256sum -c -
done
tar -xzf "vpqn-v0.2.1-${ARCH}.tar.gz"
tar -xzf "augshell-v0.2.1-${ARCH}.tar.gz"
```

2. Install the CLIs for the commands below. The bundled `augsh info` reports component version 0.2.0 in the v0.2.1 release.

```bash
mkdir -p "$HOME/.local/bin"
export PATH="$HOME/.local/bin:$PATH"
install -m 0755 "vpqn-v0.2.1-${ARCH}/vpqn" ~/.local/bin/vpqn
install -m 0755 "augshell-v0.2.1-${ARCH}/augsh" ~/.local/bin/augsh
install -m 0755 "augshell-v0.2.1-${ARCH}/augshelld" ~/.local/bin/augshelld
vpqn --help
augsh info
```

3. Join your coordinator with post-quantum TLS enforced (`--pq require`):

```bash
mkdir -p ~/.local/share/vpqn && chmod 700 ~/.local/share/vpqn
# Place your single-use join key in join-key.txt (chmod 600)
"$HOME/.local/bin/vpqn" up --dir ~/.local/share/vpqn \
        --control https://coord.example.com \
        --authkey-file ./join-key.txt \
        --hostname linux-workstation \
        --pq require
```

4. In a second terminal, check peers and diagnostics:

```bash
"$HOME/.local/bin/vpqn" devices --dir ~/.local/share/vpqn
"$HOME/.local/bin/vpqn" health  --dir ~/.local/share/vpqn
"$HOME/.local/bin/vpqn" doctor  --dir ~/.local/share/vpqn
```

---

## Windows PC (`x86_64`, PowerShell)

1. Download the `.zip` archive and `SHA256SUMS` in PowerShell:

```powershell
$ErrorActionPreference = 'Stop'
$Dir = "$HOME\vpqn-v0.2.1"
New-Item -ItemType Directory -Force -Path $Dir | Out-Null
Set-Location $Dir

$Base = "https://github.com/augmentation-ai/VPQN/releases/download/v0.2.1"
Invoke-WebRequest "$Base/vpqn-v0.2.1-x86_64-pc-windows-msvc.zip" -OutFile "vpqn-v0.2.1-x86_64-pc-windows-msvc.zip"
Invoke-WebRequest "$Base/SHA256SUMS" -OutFile "SHA256SUMS"
# Note: AugShell (`augsh` / `augshelld`) targets Linux & macOS (POSIX O_NOFOLLOW + process-group sandbox).
```

2. Verify the SHA-256 hash against `SHA256SUMS` before extracting:

```powershell
if ((Get-FileHash .\SHA256SUMS -Algorithm SHA256).Hash -ne "e15e663955bd6281198e7004d308672835ea81492b75c525f0b22b3f7950094b") { throw "Checksum list changed" }
$Actual = (Get-FileHash ".\vpqn-v0.2.1-x86_64-pc-windows-msvc.zip" -Algorithm SHA256).Hash.ToLower()
$Expected = (Select-String -Path ".\SHA256SUMS" -Pattern "vpqn-v0.2.1-x86_64-pc-windows-msvc.zip").Line.Split()[0].ToLower()
if ($Actual -ne $Expected) { throw "SHA-256 mismatch: got $Actual expected $Expected" }
"SHA-256 OK: $Actual"

Expand-Archive -Force ".\vpqn-v0.2.1-x86_64-pc-windows-msvc.zip" -DestinationPath "."
Set-Location ".\vpqn-v0.2.1-x86_64-pc-windows-msvc"
.\vpqn.exe --help
```

3. Join your coordinator and verify health:

```powershell
$StateDir = "$env:LOCALAPPDATA\vpqn"
New-Item -ItemType Directory -Force -Path $StateDir | Out-Null

.\vpqn.exe up --dir $StateDir `
              --control https://coord.example.com `
              --authkey-file .\join-key.txt `
              --hostname windows-pc `
              --pq require
```

In a second PowerShell window:

```powershell
.\vpqn.exe devices --dir "$env:LOCALAPPDATA\vpqn"
.\vpqn.exe health  --dir "$env:LOCALAPPDATA\vpqn"
.\vpqn.exe doctor  --dir "$env:LOCALAPPDATA\vpqn"
```

---

## macOS (Apple Silicon `arm64` & Intel `x86_64`)

1. Pick the archive for your Mac (`aarch64-apple-darwin` for M1/M2/M3/M4, or `x86_64-apple-darwin` for Intel):

```bash
set -euo pipefail
case "$(uname -m)" in
  arm64) ARCH=aarch64-apple-darwin ;;
  x86_64) ARCH=x86_64-apple-darwin ;;
  *) exit 2 ;;
esac
TAR="vpqn-v0.2.1-${ARCH}.tar.gz"
ASTAR="augshell-v0.2.1-${ARCH}.tar.gz"
mkdir -p ~/vpqn-v0.2.1 && cd ~/vpqn-v0.2.1
curl -fLO "https://github.com/augmentation-ai/VPQN/releases/download/v0.2.1/${TAR}"
curl -fLO "https://github.com/augmentation-ai/VPQN/releases/download/v0.2.1/${ASTAR}"
curl -fLO "https://github.com/augmentation-ai/VPQN/releases/download/v0.2.1/SHA256SUMS"
echo "e15e663955bd6281198e7004d308672835ea81492b75c525f0b22b3f7950094b  SHA256SUMS" | shasum -a 256 -c -
for file in "$TAR" "$ASTAR"; do
  grep -F "  $file" SHA256SUMS | shasum -a 256 -c -
done
tar -xzf "${TAR}"
tar -xzf "${ASTAR}"
cd "vpqn-v0.2.1-${ARCH}"
```

2. Keep Gatekeeper enabled. If macOS blocks a binary, stop and use a trusted source build instead.

```bash
./vpqn --help
"../augshell-v0.2.1-${ARCH}/augsh" info
```

3. Join your coordinator:

```bash
mkdir -p "$HOME/Library/Application Support/vpqn"
./vpqn up --dir "$HOME/Library/Application Support/vpqn" \
          --control https://coord.example.com \
          --authkey-file ./join-key.txt \
          --hostname macbook \
          --pq require
```

---

## Android (`vpqn.aar` & Standalone App)

The [standalone Android app](android/README.md) uses the bundled `android/app/libs/vpqn.aar.gz` for both supported ABIs. Build the client from this checkout to include the updated Go core and VPN service bindings. This desktop release provides no APK.

1. Extract and verify the bundled library (Android API 26+, Java package `vpqn.mobile`).

```bash
gzip -dc android/app/libs/vpqn.aar.gz > vpqn.aar
sha256sum -c android/app/libs/vpqn.aar.sha256
```

2. Copy `vpqn.aar` into your Android module's `app/libs/` directory and add it to `app/build.gradle.kts`:

```kotlin
dependencies {
    implementation(files("libs/vpqn.aar"))
}
```

3. Ensure `android.permission.INTERNET` is present in your app manifest. `vpqn.aar` declares
   `<uses-permission android:name="android.permission.INTERNET" />` inside its own `AndroidManifest.xml` (so Android
   Gradle Plugin merges it automatically); if you link resources manually with `aapt2` or want it explicit in your host
   `app/src/main/AndroidManifest.xml`, add:

```xml
<uses-permission android:name="android.permission.INTERNET" />
```

4. Start, inspect, and cleanly stop or forget the node from Kotlin or Java (run off the main UI thread):

Kotlin:

```kotlin
import java.io.File
import vpqn.mobile.Mobile

val stateDir = File(context.noBackupFilesDir, "vpqn").apply { mkdirs() }.absolutePath

// Start with a single-use join key on first run; pass "" on subsequent restarts.
// The 5th argument is comma-separated tags (or "" for none).
Mobile.start(stateDir, "https://coord.example.com", joinKeyOrEmpty, "android-phone", "")

val healthJson = Mobile.healthJSON()
val devicesJson = Mobile.devicesJSON(true)
val doctorJson = Mobile.doctorJSON()

// Stop cleanly on shutdown, or leave and forget local state when unlinking the device
Mobile.stop()
// Mobile.leave()
// Mobile.forget(stateDir)
```

Java:

```java
import java.io.File;
import vpqn.mobile.Mobile;

File dir = new File(context.getNoBackupFilesDir(), "vpqn");
dir.mkdirs();
String stateDir = dir.getAbsolutePath();

Mobile.start(stateDir, "https://coord.example.com", joinKeyOrEmpty, "android-phone", "");

String healthJson = Mobile.healthJSON();
String devicesJson = Mobile.devicesJSON(true);
String doctorJson = Mobile.doctorJSON();

Mobile.stop();
// Mobile.leave();
// Mobile.forget(stateDir);
```

---

## Stock Tailscale Clients (Phones, TVs, Laptops)

Any device running the stock Tailscale client can join a VPQN coordinator directly as a custom control server and get
system-wide WireGuard (hybrid post-quantum key exchange on current clients):

```bash
# Linux / macOS / Windows CLI
tailscale up --login-server=https://coord.example.com
```

On iOS, Android, or Apple TV, open the stock Tailscale app -> **Settings** -> **Alternate Server** (or **Use an
alternate server** during sign-in) -> enter `https://coord.example.com`.

---

## Building From Source

Requires **Go 1.27.5+** (VPQN `go/`) and **Go 1.27.5+** (AugShell `augshell/`):

```bash
set -eu
git clone https://github.com/augmentation-ai/VPQN.git
cd VPQN/go
mkdir -p ../dist
go vet ./...
go test ./... -count=1
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -buildid=" -o ../dist/vpqn ./cmd/vpqn
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -buildid=" -o ../dist/vpqn-admit ./cmd/vpqn-admit
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -buildid=" -o ../dist/vpqn-enroll ./cmd/vpqn-enroll

cd ../augshell
go vet ./...
go test -race -count=1 ./...
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -buildid=" -o ../dist/ ./cmd/augsh ./cmd/augshelld ./cmd/augsh-ops
```

To build the Android `.aar` from source (requires JDK 17 + Android SDK/NDK 28.1.13356709):

```bash
cd ..  # from VPQN/augshell back to the repository root
ANDROID_HOME=/path/to/android-sdk JAVA_HOME=/path/to/jdk17 ./android-aar.sh ./vpqn.aar
```
