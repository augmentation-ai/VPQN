# Installing VPQN & AugShell (`v0.2.0`)

This guide gives copy-pasteable download, SHA-256 verification, install, and first-run commands for **VPQN** (`vpqn`, `vpqn-admit`, `vpqn-enroll`), **AugShell** (`augsh`, `augshelld`, `augsh-ops`), and the **standalone Android client**. Replace `https://coord.example.com` with your own VPQN coordinator URL (see [SELFHOST.md](SELFHOST.md) if you have not set up a coordinator yet).

All release archives are published at `https://github.com/augmentation-ai/VPQN/releases/tag/v0.2.0` with a combined
`SHA256SUMS` file (tagged guide: `https://github.com/augmentation-ai/VPQN/blob/v0.2.0/INSTALL.md`).

---

## Linux (`x86_64` & `arm64`)

1. Download the archive for your architecture (`x86_64-unknown-linux-gnu` or `aarch64-unknown-linux-gnu`) and `SHA256SUMS`, verify, and unpack:

```bash
ARCH=$([ "$(uname -m)" = "aarch64" ] && echo "aarch64-unknown-linux-gnu" || echo "x86_64-unknown-linux-gnu")
mkdir -p ~/vpqn-v0.2.0 && cd ~/vpqn-v0.2.0
curl -fLO "https://github.com/augmentation-ai/VPQN/releases/download/v0.2.0/vpqn-v0.2.0-${ARCH}.tar.gz"
curl -fLO "https://github.com/augmentation-ai/VPQN/releases/download/v0.2.0/augshell-v0.2.0-${ARCH}.tar.gz"
curl -fLO https://github.com/augmentation-ai/VPQN/releases/download/v0.2.0/SHA256SUMS
grep -F "v0.2.0-${ARCH}.tar.gz" SHA256SUMS | sha256sum -c -
tar -xzf "vpqn-v0.2.0-${ARCH}.tar.gz"
tar -xzf "augshell-v0.2.0-${ARCH}.tar.gz"
```

2. Install the CLIs for the commands below:

```bash
mkdir -p "$HOME/.local/bin"
export PATH="$HOME/.local/bin:$PATH"
install -m 0755 "vpqn-v0.2.0-${ARCH}/vpqn" ~/.local/bin/vpqn
install -m 0755 "augshell-v0.2.0-${ARCH}/augsh" ~/.local/bin/augsh
install -m 0755 "augshell-v0.2.0-${ARCH}/augshelld" ~/.local/bin/augshelld
vpqn --help
augsh info
```

3. Join your coordinator with post-quantum TLS enforced (`--pq require`):

```bash
mkdir -p ~/.local/share/vpqn && chmod 700 ~/.local/share/vpqn
# Place your single-use join key in join-key.txt (chmod 600)
vpqn up --dir ~/.local/share/vpqn \
        --control https://coord.example.com \
        --authkey-file ./join-key.txt \
        --hostname linux-workstation \
        --pq require
```

4. In a second terminal, check peers and diagnostics:

```bash
vpqn devices --dir ~/.local/share/vpqn
vpqn health  --dir ~/.local/share/vpqn
vpqn doctor  --dir ~/.local/share/vpqn
```

---

## Windows PC (`x86_64`, PowerShell)

1. Download the `.zip` archive and `SHA256SUMS` in PowerShell:

```powershell
$Dir = "$HOME\vpqn-v0.2.0"
New-Item -ItemType Directory -Force -Path $Dir | Out-Null
Set-Location $Dir

$Base = "https://github.com/augmentation-ai/VPQN/releases/download/v0.2.0"
Invoke-WebRequest "$Base/vpqn-v0.2.0-x86_64-pc-windows-msvc.zip" -OutFile "vpqn-v0.2.0-x86_64-pc-windows-msvc.zip"
Invoke-WebRequest "$Base/SHA256SUMS" -OutFile "SHA256SUMS"
# Note: AugShell (`augsh` / `augshelld`) targets Linux & macOS (POSIX O_NOFOLLOW + process-group sandbox).
```

2. Verify the SHA-256 hash against `SHA256SUMS` before extracting:

```powershell
$Actual = (Get-FileHash ".\vpqn-v0.2.0-x86_64-pc-windows-msvc.zip" -Algorithm SHA256).Hash.ToLower()
$Expected = (Select-String -Path ".\SHA256SUMS" -Pattern "vpqn-v0.2.0-x86_64-pc-windows-msvc.zip").Line.Split()[0].ToLower()
if ($Actual -ne $Expected) { throw "SHA-256 mismatch: got $Actual expected $Expected" }
"SHA-256 OK: $Actual"

Expand-Archive -Force ".\vpqn-v0.2.0-x86_64-pc-windows-msvc.zip" -DestinationPath "."
Set-Location ".\vpqn-v0.2.0-x86_64-pc-windows-msvc"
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
ARCH=$([ "$(uname -m)" = "arm64" ] && echo "aarch64-apple-darwin" || echo "x86_64-apple-darwin")
TAR="vpqn-v0.2.0-${ARCH}.tar.gz"
ASTAR="augshell-v0.2.0-${ARCH}.tar.gz"
mkdir -p ~/vpqn-v0.2.0 && cd ~/vpqn-v0.2.0
curl -fLO "https://github.com/augmentation-ai/VPQN/releases/download/v0.2.0/${TAR}"
curl -fLO "https://github.com/augmentation-ai/VPQN/releases/download/v0.2.0/${ASTAR}"
curl -fLO "https://github.com/augmentation-ai/VPQN/releases/download/v0.2.0/SHA256SUMS"
grep -E "${TAR}|${ASTAR}" SHA256SUMS | shasum -a 256 -c -
tar -xzf "${TAR}"
tar -xzf "${ASTAR}"
cd "vpqn-v0.2.0-${ARCH}"
```

2. **macOS Gatekeeper quarantine note:** unsigned GitHub release binaries downloaded by a browser or `curl` may carry
   `com.apple.quarantine`. After verifying the SHA-256 checksum above, clear the quarantine attribute before running:

```bash
xattr -dr com.apple.quarantine ./vpqn ./vpqn-admit ./vpqn-enroll
xattr -dr com.apple.quarantine "../augshell-v0.2.0-${ARCH}"/{augsh,augshelld,augsh-ops}
./vpqn --help
"../augshell-v0.2.0-${ARCH}/augsh" info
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

`vpqn-v0.2.0.aar` (`android/app/libs/vpqn.aar.gz`) is a `gomobile` library (`arm64-v8a` and `x86_64`, `minSdk 26`, Java package `vpqn.mobile`) bound to the exact released `go/` tree. You can also build the standalone zero-WebView Android VPN APK directly from **[android/](https://github.com/augmentation-ai/VPQN/blob/v0.2.0/android/README.md)** via `./android/app/test.sh` and `./android/app/build.sh`.

1. Download and verify `vpqn-v0.2.0.aar` (or build it yourself from this repo via `./android-aar.sh`):

```bash
curl -fLO https://github.com/augmentation-ai/VPQN/releases/download/v0.2.0/vpqn-v0.2.0.aar
curl -fLO https://github.com/augmentation-ai/VPQN/releases/download/v0.2.0/SHA256SUMS
grep "vpqn-v0.2.0.aar" SHA256SUMS | sha256sum -c -
```

2. Copy `vpqn-v0.2.0.aar` into your Android module's `app/libs/` directory and add it to `app/build.gradle.kts`:

```kotlin
dependencies {
    implementation(files("libs/vpqn-v0.2.0.aar"))
}
```

3. Ensure `android.permission.INTERNET` is present in your app manifest. `vpqn-v0.2.0.aar` declares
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

Requires **Go 1.27.5+** (VPQN `go/`) and **Go 1.27.4+** (AugShell `augshell/`):

```bash
git clone https://github.com/augmentation-ai/VPQN.git
cd VPQN/go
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
ANDROID_HOME=/path/to/android-sdk JAVA_HOME=/path/to/jdk17 ./android-aar.sh ./vpqn.aar
```
