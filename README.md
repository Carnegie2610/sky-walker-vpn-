# Sky Walker VPN

A self-hosted WireGuard VPN: an Android client, a provisioning backend, and a
one-command server deploy.

## Layout
- `android/`  — Android app (Kotlin). Each phone auto-provisions its own profile
  on first launch; can also import a `.conf`. Optional LAN proxy sharing.
- `backend/`  — dependency-free Python service. `POST /provision` mints a new
  WireGuard peer and returns a ready `client.conf`.
- `server/`   — WireGuard server config and local up/down scripts.
- `deploy/`   — systemd units + `install.sh` to start wg0 + backend on boot.

## Secrets (never committed)
Real keys and configs are git-ignored. Start from the templates:
- `server/wg0.conf.example`     → `server/wg0.conf`
- `server/client.conf.example`  → `server/client.conf`
- `android/local.properties.example` → `android/local.properties`

Generate keys with `wg genkey` / `wg pubkey`.

## Build the app
System Java is often too old for Android Gradle; use Android Studio's JDK:

    cd android
    JAVA_HOME=/opt/android-studio/jbr ./gradlew assembleDebug

## Run the server
    sudo ./deploy/install.sh     # one-time: wg0 + backend start on boot

## Status
Milestones 1–4 complete (basic tunnel, config import, provisioning backend,
LAN sharing). See `architecture.html`.
