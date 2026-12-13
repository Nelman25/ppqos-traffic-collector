# Contributor Traffic Capture Manual

Follow these 4 steps to set up, collect your share of captures, upload your folder, and clean up your laptop. Raw captures never leave your computer and are deleted automatically after every run.

---

## 0. Your Assigned Info & Upload Link

| Machine | `contributor_alias` |   OS    | `isp_tag`        | `network_group_tag`                        |
| :-----: | :-----------------: | :-----: | :--------------- | :----------------------------------------- |
|    1    |    `contrib_01`     |  Linux  | `pldt_fiber`     | `home_01_pldt`                             |
|    2    |    `contrib_02`     | Windows | `pldt_fiber`     | `home_01_pldt` _(same Wi-Fi as Machine 1)_ |
|    3    |    `contrib_03`     |  Linux  | `converge_fiber` | `home_02_converge`                         |
|    4    |    `contrib_04`     | Windows | `globe_fiber`    | `home_03_globe`                            |
|    5    |    `contrib_05`     |  Linux  | `pldt_fiber`     | `home_04_pldt`                             |
|    6    |    `contrib_06`     | Windows | `converge_fiber` | `home_05_converge`                         |

_(Two machines on the same Wi-Fi must use the exact same `network_group_tag`. Never use your real name as `contributor_alias`.)_

---

## Step 1 — One-Time Setup

`cd` into this repository folder, then run:

**Windows (Administrator PowerShell):**

```powershell
powershell -ExecutionPolicy Bypass -File .\setup.ps1
```

**Linux (Normal terminal — do NOT use `sudo`):**

```bash
./setup.sh
```

During setup:

1. **Windows Npcap wizard (if shown):** Click **I Agree → Install**. Do **NOT** check _"Restrict Npcap driver's access to Administrators only"_.
2. Enter your assigned `contributor_alias`, `isp_tag`, `network_group_tag`, `link_type`, and Netflix (`y/n`).
3. **Isolated Firefox opens:** Sign in once to Google (Meet/Drive), Discord, MS Teams, Zoom, Spotify, and Netflix (if applicable). Wait ~15s on Spotify for DRM, then **close** that Firefox window.
4. **Isolated Chrome opens:** Sign in once to Facebook Messages, then **close** that Chrome window.

---

## Step 2 — Check Your Progress Anytime

Run this anytime to see which apps are done and how many flows you still need:

**Windows:**

```powershell
~\.ppqos_collector\venv\Scripts\ppqos-status.exe
```

**Linux:**

```bash
~/.ppqos_collector/venv/bin/ppqos-status
```

Keep capturing until `ppqos-status` prints **`ALL CLASSES DONE! Ready for Google Drive upload.`**

---

## Step 3 — Run Captures

Before starting: **disconnect any VPN** and **pause big background downloads/updates**.

Open a **normal (non-Admin / non-root)** terminal in this repo folder and run:

**Windows (Normal PowerShell — NOT Admin):**

```powershell
~\.ppqos_collector\venv\Scripts\ppqos-collect.exe
```

_(Approve the UAC prompt on start/quit — used only to toggle NIC offloads.)_

**Linux (Normal terminal — NOT root):**

```bash
~/.ppqos_collector/venv/bin/ppqos-collect
```

_(Enter your `sudo` password once — used only for `ethtool` and `tcpdump`.)_

> First run on a new network records a 60-second idle baseline (cached automatically afterward). You can press `q` to quit between runs and resume anytime.

### What To Do For Each App

- **Google Meet / MS Teams / Discord (Firefox):**
  - Call a groupmate or a 2nd phone on **4G/5G mobile data (phone Wi-Fi OFF)**.
  - **Never mute the mic** on either end (turn speaker volume to `0%` or use earphones instead).
  - Stay connected `>= 25s`. **Before hanging up**, open a new tab in the collector Firefox → go to `about:webrtc` → click **Save Page** into the staging folder path printed in your terminal → wait for green detection → hang up → press **Enter**.
- **Messenger Call (Chrome):**
  - Chrome opens two tabs: **keep Tab 1 (`chrome://webrtc-internals`) open** and place your call in Tab 2 (`>= 25s`, mobile data, mic unmuted).
  - **Before hanging up**, switch to Tab 1 → **Create a WebRTC-Internals dump** → click **Download** → wait for green detection → hang up → press **Enter**.
- **Zoom Web (Firefox):**
  - Click **Join from Your Browser** (not the desktop app), stay `>= 25s` (mobile data, mic unmuted), hang up → press **Enter**. _(No WebRTC dump needed.)_
- **YouTube & Public Downloads:** Automated — pick the number of runs and leave it running until finished.
- **Netflix & Spotify (Firefox):** Play 1–3 distinct titles/tracks (`45–60s` each) → press **Enter**.
- **Google Drive & MS Teams / OneDrive Files:** Upload or download a `20 MB` dummy file (wait until 100% done) → press **Enter**. Generate the dummy file once:

  **Windows (PowerShell):**

  ```powershell
  $b = New-Object byte[] (20MB); [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); [IO.File]::WriteAllBytes("$env:USERPROFILE\test_upload_20mb.bin", $b)
  ```

  **Linux:**

  ```bash
  head -c 20M /dev/urandom > ~/test_upload_20mb.bin
  ```

---

## Step 4 — Upload & Clean Up

1. When `ppqos-status` shows **`ALL CLASSES DONE!`**, drag and drop your folder **`exports/<contrib_XX>/`** into `https://drive.google.com/drive/folders/17bS7tgdYlKVfM9LkUY1mOkutl7oMOe93?usp=sharing`.
2. Once I (jonel) confirms your upload, run cleanup (it only uninstalls tools that setup added and restores your NIC offloads):

**Windows (Administrator PowerShell):**

```powershell
powershell -ExecutionPolicy Bypass -File .\cleanup.ps1
```

_(Add `-PurgeExports` to also delete your local `exports/<contrib_XX>/` folder.)_

**Linux (Normal terminal — do NOT use `sudo`):**

```bash
./cleanup.sh
```

_(Add `--purge-exports` to also delete your local `exports/<contrib_XX>/` folder.)_

3. Delete your dummy upload file (`~/test_upload_20mb.bin` on Linux or `%USERPROFILE%\test_upload_20mb.bin` on Windows).

---

## Quick Fixes

| Message                             | What To Do                                                                     |
| :---------------------------------- | :----------------------------------------------------------------------------- |
| **NIC offload check stops capture** | Follow [troubleshooting-nic-offloading.md](troubleshooting-nic-offloading.md). |
| **Active VPN detected**             | Disconnect WARP / WireGuard / Tailscale / OpenVPN and re-run.                  |
| **`[VOIDED]` red banner**           | Nothing was saved and previous runs are safe — just re-run that app.           |
