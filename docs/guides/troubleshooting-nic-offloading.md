# Contributor Guide: Fixing NIC Offloading (`LSO`/`RSC`/`USO`/`URO` & `TSO`/`GSO`/`GRO`/`LRO`)

> **Why did the collector stop and send you here?**
> Before recording traffic, our pre-flight check noticed that your network card still has **TCP or UDP packet offloading** enabled (`LSO`/`RSC`/`USO`/`URO` on Windows, or `TSO`/`GSO`/`GRO`/`LRO` on Linux), and our script could not turn it off automatically.

---

## 1. Plain-English Explanation: What Is NIC Offloading & Why Does It Matter?

On the real internet (and on a real Wi-Fi router), every IP packet has a maximum size limit called the **MTU**, which is **1,500 bytes**.

To save CPU power, modern laptops use hardware shortcuts called **NIC Offloading** for **both TCP and UDP/QUIC**:
- **Sending (`LSO` / `TSO` / `GSO` for TCP; `USO` for Windows 11 UDP/QUIC):** Instead of handing 10 separate `1,500 B` packets to your Wi-Fi card, Windows/Linux hands **one giant `15,000 B` super-packet** to the card and lets the Wi-Fi chip chop it up later.
- **Receiving (`RSC` / `GRO` / `LRO` for TCP; `URO` for Windows 11 UDP/QUIC):** Your Wi-Fi card glues incoming `1,500 B` packets together into **one giant `10,000–65,000 B` super-packet** before showing them to `dumpcap`/`tcpdump`.

**Why this breaks our ML dataset:**
Our machine learning model inspects exact packet payload sizes (`<= 1,500 B` IP MTU) to distinguish video calls, streaming, and file downloads. If TCP or UDP offloading stays ON (especially Windows 11 `USO`/`URO` on 2026 QUIC traffic!), your capture records fake `15,000 B` jumbo packets that never exist on a real router—causing our quality gate to reject those flows!

Turning offloading OFF temporarily is **completely safe**—normal browsing feels identical, and `cleanup` restores everything automatically afterward.

---

## 2. How to Fix It on Windows (10 / 11)

### Step A — Try Elevated PowerShell First (30 seconds)
1. Click **Start**, type `PowerShell`, right-click **Windows PowerShell**, and click **Run as Administrator**.
2. Find the exact name of your active internet adapter (usually `Wi-Fi` or `Ethernet`):
   ```powershell
   Get-NetAdapter | Where-Object Status -eq "Up" | Format-Table Name, InterfaceDescription, Status
   ```
3. Check TCP (`LSO`/`RSC`) **and** Windows 11 UDP (`USO`/`URO`) offload settings (replace `Wi-Fi` with your adapter name):
   ```powershell
   Get-NetAdapterLso -Name "Wi-Fi"
   Get-NetAdapterRsc -Name "Wi-Fi" -ErrorAction SilentlyContinue
   Get-NetAdapterAdvancedProperty -Name "Wi-Fi" | Where-Object RegistryKeyword -match "Uso|Uro|Lso|Rsc" | Format-Table DisplayName, RegistryKeyword, DisplayValue
   ```
   *(Note: If `Get-NetAdapterRsc` says your Ethernet or USB-tethering adapter does not support RSC, that is already safe/OFF!)*
4. Disable TCP and UDP offloading temporarily *(Wi-Fi will reconnect for 2–3 seconds—this is normal)*:
   ```powershell
   Disable-NetAdapterLso -Name "Wi-Fi" -IPv4 -IPv6
   Disable-NetAdapterRsc -Name "Wi-Fi" -IPv4 -IPv6 -ErrorAction SilentlyContinue
   Get-NetAdapterAdvancedProperty -Name "Wi-Fi" | Where-Object RegistryKeyword -match "Uso|Uro" | Set-NetAdapterAdvancedProperty -RegistryValue 0 -ErrorAction SilentlyContinue
   ```
5. Re-run step 3 to verify all listed offload properties show `False` / `Disabled`.

### Step B — If PowerShell Still Shows Enabled (Stubborn Wi-Fi Drivers — Device Manager GUI)
Some Realtek, MediaTek, or Intel Wi-Fi drivers ignore PowerShell commands and only obey **Device Manager**:
1. Press `Win + X` → click **Device Manager** → expand **Network adapters**.
2. Right-click your active Wi-Fi or Ethernet adapter → **Properties** → **Advanced** tab.
3. Set every one of the following that appears on your card to **Disabled**:
   - `Large Send Offload V2 (IPv4)` / `(IPv6)` / `Large Send Offload (IPv4)`
   - `Recv Segment Coalescing (IPv4)` / `(IPv6)` / `RSC`
   - **`UDP Segmentation Offload (IPv4)`** / **`(IPv6)`** *(critical on Windows 11 for YouTube & Google Drive QUIC!)*
   - **`UDP Receive Segment Coalescing Offload (URO)`** *(if present)*
4. Click **OK** (Wi-Fi reconnects for 2–3 seconds), then re-run `ppqos-collect`!

### How to Turn Everything Back ON on Windows (After Finishing)
Running `powershell -ExecutionPolicy Bypass -File .\cleanup.ps1` restores your exact original values from `install_manifest.json`. Manually in Admin PowerShell:
```powershell
Enable-NetAdapterLso -Name "Wi-Fi" -IPv4 -IPv6
Enable-NetAdapterRsc -Name "Wi-Fi" -IPv4 -IPv6 -ErrorAction SilentlyContinue
Get-NetAdapterAdvancedProperty -Name "Wi-Fi" | Where-Object RegistryKeyword -match "Uso|Uro" | Set-NetAdapterAdvancedProperty -RegistryValue 1 -ErrorAction SilentlyContinue
```

---

## 3. How to Fix It on Linux

1. Find your active default-route interface (usually `wlan0`, `wlp*`, or `eth0`/`enp*`):
   ```bash
   ip route show default
   ```
2. Check current offload flags (replace `wlan0` with your interface):
   ```bash
   ethtool -k wlan0 | grep -E "tcp-segmentation-offload|generic-segmentation-offload|generic-receive-offload|large-receive-offload"
   ```
3. Turn off every flag currently showing `on` (skip any flag marked `off [fixed]`—those are already safely disabled in hardware!):
   ```bash
   sudo ethtool -K wlan0 tso off gso off gro off lro off
   ```
   *(If `ethtool` prints a warning that `lro` or `tso` is fixed on your card, re-run with only the flags that were `on`, e.g., `sudo ethtool -K wlan0 gso off gro off`.)*
4. Re-run step 2 to confirm all modifiable flags show `off`.

### How to Turn Everything Back ON on Linux
Our collector and `./cleanup.sh` restore your original flags automatically (and rebooting always resets them to defaults). Manually:
```bash
sudo ethtool -K wlan0 tso on gso on gro on
```

---

## 4. What If My Wi-Fi Driver Physically Refuses to Disable Offloading?
A small number of laptop Wi-Fi chips hard-lock offloading in firmware. If both Step A and Step B fail:
1. **Try Ethernet** (Ethernet adapters almost always allow disabling LSO/RSC/USO cleanly), **OR**
2. **Try USB tethering from your phone**, **OR**
3. Report it to the group lead—**never bypass the check**, because jumbo-frame captures corrupt training data!
