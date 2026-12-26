# kstore

> ***"Artificial intelligence is amazing — don't trust it."***
> kstore was written with the help of an AI: for all its talents, it sometimes gets things wrong, just like humans.
> Check your backups 😊

**kstore is a storage operating system built on Debian 13 "trixie", managed entirely from its own HTTPS web
interface.** Disks, volumes, NFS / SMB / iSCSI / NVMe-over-TCP shares, Active Directory, snapshots, network,
high availability and updates: everything is done in the browser, with a preview of every change and an automatic
rollback if something fails.

[Version française](README.fr.md) · [Releases (ISO, OVA, .deb)](https://github.com/gregoryrochevirt/kstore/releases/latest) · License: AGPL-3.0-or-later

---

## Screenshots

Demo instance with sample data (generic names, documentation addresses), light and dark themes, English and French.

| | |
|---|---|
| **Dashboard**: capacity, health, disks and SMART, sharing services<br>![Dashboard, dark theme](docs/screenshots/dashboard-en-dark.png) | **Dashboard** in French, light theme<br>![Dashboard in French](docs/screenshots/dashboard-fr-light.png) |
| **Disks**: SMART, RAID members and hot spare, ZFS pool, LVM groups<br>![Disks](docs/screenshots/disks-en-light.png) | **Volumes**: thin LVM, XFS, ZFS datasets and zvols, folder and per-user quotas<br>![Volumes](docs/screenshots/volumes-en-dark.png) |
| **NFS / SMB shares**: SMB ACLs and previous versions, NFS exports and their live state<br>![NFS / SMB shares](docs/screenshots/shares-en-light.png) | **iSCSI / NVMe-over-TCP** targets for hypervisors (French)<br>![iSCSI / NVMe](docs/screenshots/block-fr-dark.png) |
| **Snapshots**: scheduled policies with retention, browsable snapshots<br>![Snapshots](docs/screenshots/snapshots-en-dark.png) | **Network**: bonds, VLANs, bridges, trial with automatic rollback<br>![Network](docs/screenshots/network-en-light.png) |
| **Ports and network flows** per deployment option<br>![Ports](docs/screenshots/ports-en-dark.png) | **Ports**, 2-node HA cluster with witness (French)<br>![Ports, HA cluster](docs/screenshots/ports-fr-light.png) |
| **About kstore** page: version, authors, license, update check<br>![About](docs/screenshots/about-en-light.png) | **About** in French, dark theme<br>![About in French](docs/screenshots/about-fr-dark.png) |
| **My account**: password, two-factor authentication with QR code<br>![My account](docs/screenshots/account-en-dark.png) | **First-start wizard** (French): enrollment code, administrator account, two-factor authentication, machine, central access<br>![First-start wizard](docs/screenshots/setup-fr-light.png) |

High availability, captured on a test cluster (addresses masked):

| | |
|---|---|
| **High availability, active / active with witness**<br>![HA active / active](docs/captures/apercu/05-haute-disponibilite-actif-actif.png) | **High availability, 3 nodes**<br>![HA 3 nodes](docs/captures/apercu/21-en-high-availability.png) |

## Features

**Storage**
- Disks with SMART health, LVM (thin pools), ext4 / XFS, mdadm RAID, ZFS (DKMS, from Debian contrib).
- Scheduled snapshots with retention (LVM thin or ZFS), optionally exposed as Windows "Previous Versions".
- Quotas: ZFS dataset limits and reservations, folder quotas, per-user quotas (ZFS, ext4, XFS).
- Compression and deduplication per volume: ZFS (lz4, zstd) or LVM with VDO.
- JBOD (spanned LVM, ZFS without redundancy, or mergerfs), hot spares (RAID and ZFS), SSD cache (ZFS cache/log,
  lvmcache).
- Wizards to **replace a disk** and to **grow an array with bigger disks** one by one; scheduled RAID checks, ZFS
  scrubs and long SMART tests with history.
- **Capacity aggregation**: a head node pools its own disks with disks exported in iSCSI by member nodes and serves
  them on one address; two aggregates can form an active / passive cluster.

**Shares**
- NFS v3 / v4.2 exports, SMB shares with POSIX ACLs (local users or AD groups), iSCSI targets (LIO, CHAP and
  mutual CHAP), NVMe-over-TCP subsystems.
- SMB recycle bin per share (retention, exclusions, size limit) and Windows "Previous Versions" from snapshots.
- **S3-compatible object storage** gateway over HTTPS (buckets = folders of a volume, per-key bucket and read-only
  limits).
- **Off-site replication** to another kstore: scheduled, incremental (ZFS send or snapshot + rsync), resumable,
  over a dedicated restricted SSH, with retention and bandwidth limit.

**Identities and access**
- Local users and groups, Active Directory join (winbind) for shares.
- Web interface sign-in: local account, optional Keycloak / OpenID Connect and optional Active Directory over LDAPS
  (service bind account, nested groups), each with group → role mapping (admin / operator / reader). Sign-in methods
  are enabled in *Access & security*.
- A local break-glass admin account is always available, with optional TOTP two-factor authentication (QR code);
  *My account* page (change password, enable / disable two-factor authentication); API tokens; tamper-evident audit
  log (SHA-256 chained, also sent to syslog).

**Safe changes**
- Every change goes through *desired state → plan → apply*: you see the plan before applying it, destructive steps
  ask for the object name (and a TOTP code), and a failed step undoes everything already done.
- Network changes (bonds, VLANs, MTU, IPv6, static routes, DNS, nftables firewall) are tried first and rolled back
  automatically after 120 s unless you confirm them.
- Encrypted backup / restore of the whole configuration.
- **Configuration file** (YAML or JSON, published JSON schema): export the whole configuration, import it with a
  per-section diff, or let a new machine configure itself on first boot (USB key / CD, URL, VM properties).
  Secrets are never in clear text. The standalone **kstore-config** app (Windows x64 and Linux, offline) creates and
  checks these files with exactly the same rules.

**High availability**
- **Active / passive**: two nodes, synchronous block replication (DRBD, protocol C), floating storage address,
  automatic failover after 5 s of silence, replacement of a lost node. A cluster only serves its replicated disk:
  local storage (RAID, LVM group or ZFS pool on a non-replicated disk) is refused when creating or joining a cluster.
- **Step-by-step maintenance mode**: switchover, then clean stop of the replication, then of the HA link (the
  other node keeps serving without alerts); on exit, HA link first, then resynchronisation, and only then the node
  is back in service. A whole cluster can also be stopped and restarted cleanly. DRBD tuning is adjustable and
  survives reboots.
- **Active / active with witness**: each node serves its own half of the data (addresses A and B) and takes over
  the other half if its peer fails; a small witness node breaks ties.
- **3 nodes without witness**: three replicated resources in a ring, 2-out-of-3 quorum.
- Management, storage and replication networks can be separated; clear diagrams of the cluster and of its cabling
  follow the live state.

**VMware vCenter integration**
- The [kstore vCenter Plugin](https://github.com/gregoryrochevirt/kstore-vcenter) (separate appliance) manages kstore
  from the vSphere Client: NFS and VMFS (iSCSI) datastores, snapshots, capacity, ESXi best practices, and deployment
  of kstore (single node or HA cluster) as VMs or on physical servers through their BMC.
- It uses a dedicated **vSphere API token** (*Access & security*) that only reaches the datastores it created; the
  rest of kstore stays out of its reach. Both nodes of an HA cluster present the same HTTPS certificate.
- The ISO has a **configuration slot** that a deployment tool fills in place (no ISO rebuild), and network cards can
  be designated by MAC address in the configuration file.

**Operations**
- Updates of Debian packages (list, security, hold, live apt log) and of kstore itself, with SHA-256 check and
  automatic return to the previous version if the health check fails. **Nothing is ever installed automatically.**
  kstore checks for a new version once a day (adjustable from 1 to 168 h).
  New installations check the public GitHub releases of this repository (no token needed); a GitLab project, any
  HTTP server or a manually uploaded `.deb` can be used instead.
- Logs page: downloadable support bundle and forwarding to a remote syslog server (UDP, TCP or TLS).
- **E-mail alerts** (SMTP relay, Gmail app password, Microsoft 365 / Outlook.com with OAuth 2.0): one e-mail per
  problem, reminders, "resolved" e-mail, and a scheduled daily or weekly report. **Prometheus metrics** on
  `/metrics` (token protected).
- **USB key edition**: read-only system running in RAM, configuration written only when it changes (about 2 MB per
  hour measured), A/B system images with automatic return to the previous one if an update does not boot. kstore and Debian updates
  (`apt upgrade`) are done from the Updates page, which builds the new image; an `apt` run by hand lives only in RAM
  and is gone after a reboot.
- **QNAP TS-x59 Pro / Pro+** support: front LCD and buttons, status and bay LEDs, fan control from CPU / board / disk
  temperatures, buzzer on critical alerts. On any other machine this service stays inactive.
- Web interface in **English and French** (per-user choice, browser language by default).
- **Light and dark themes**: system theme by default, followed live; Automatic / Light / Dark selector in the top bar
  and on the sign-in page, remembered by the browser; the theme is applied before the first paint (no flash). The
  configuration assistant `kstore-config` and the HTML documents follow the same rules.

## Installation

Download the files from the [latest release](https://github.com/gregoryrochevirt/kstore/releases/latest) and check
them against `SHA256SUMS` (`sha256sum -c SHA256SUMS --ignore-missing`).

| File | Use |
|---|---|
| `kstore-X.Y.Z-amd64.iso` | Installation on a physical machine or a VM (Debian 13 netinst): wizard, configuration file or fully automatic. |
| `kstore-X.Y.Z.ova` | Ready-made virtual machine (built and tested on VMware vSphere). |
| `kstore_X.Y.Z_all.deb` | Package for an existing Debian 13 system; also used for updates. |
| `kstore-X.Y.Z-usb-amd64.img.xz` | Image for a USB key (8 GB or more), BIOS and UEFI. |
| `kstore-config-X.Y.Z-linux-amd64`, `kstore-config-X.Y.Z-windows-x64.exe` | Standalone configuration file editor. |

### ISO

The default boot entry is an **installation wizard** (language, keyboard, time zone, system disk with optional
RAID 1 mirror, management network with DHCP / static IP / VLAN, host name, admin password, optional configuration
file); with a complete configuration file it asks no question at all.

> ⚠️ The **automatic** boot entry asks **no questions**: it erases the **smallest disk** of the machine and installs
> Debian 13 + kstore on it (LVM, GPT, UEFI or BIOS).

1. Boot the machine on the ISO (DHCP network with Internet access to `deb.debian.org`, which provides the packages,
   ZFS included). Secure Boot must be disabled (the ZFS module is unsigned).
2. When installation is finished the machine reboots; the console shows `https://<ip>/` and an **enrollment code**.
3. Open that address: the first-start wizard asks for the code, then creates the administrator account, two-factor
   authentication (TOTP, QR code with the secret written below it, optional), the machine settings (host name, time
   zone, NTP) and, optionally, Keycloak or Active Directory sign-in. The `kstore-ops` console account gets the same
   password.

The installer uses a French locale and keyboard by default; the web interface follows the browser language.
SSH is closed by default (key-only); a maintenance SSH access can be opened temporarily from *Access & security*.
On the console, `kstore-ops` may only run `sudo kstore-ctl reset-admin` and `sudo kstore-ctl enroll-code` (full sudo
only while the maintenance SSH access is open).

### OVA

Import the OVA (built as 4 vCPU / 8 GB RAM / one 40 GB system disk, adjust as needed), add data disks, power it on: each copy regenerates
its SSH host keys, certificate and machine ID. The deployment properties set the host name, IPv4 address / prefix
(empty = DHCP), gateway, DNS, search domain, NTP, administrator username and password, and "Enable two-factor
authentication (TOTP)" (unchecked by default; when checked, the QR code is shown at first sign-in). The administrator
password is also given to the `kstore-ops` console account, used for recovery (`sudo kstore-ctl reset-admin`).
Without a password, the console shows an enrollment code. On VMware, set `disk.EnableUUID = TRUE` (VM powered off)
so that data disks get stable `/dev/disk/by-id` names.

### Debian package

On a fresh Debian 13 system (main + contrib):

```sh
sudo apt install ./kstore_X.Y.Z_all.deb          # all dependencies come from the Debian archive
sudo apt install zfs-dkms zfsutils-linux linux-headers-amd64   # optional, for ZFS
```

kstore takes over networking (netplan + systemd-networkd), Samba, NFS and LIO; install it on a dedicated machine.

## Network ports

Every TCP and UDP port used by kstore (source → destination, direction, service, when needed, encryption, default
value and where to change it), with one diagram per deployment option (standalone kstore, 2-node HA cluster and
witness, replication to a 3rd site, vCenter and the kstore-vcenter plugin) and ready-to-copy firewall rules:
[docs/ports.html](docs/ports.html) (English and French, light and dark themes; French text version:
[docs/ports.md](docs/ports.md)). The same page is in the web interface: **Administration → Ports**.

In short: web interface and API over HTTPS on 443/TCP; NFS 4.1 / 4.2 on 2049/TCP (NFS 3: 111, 20048, 32765,
32803/TCP and 111, 20048, 32765, 32769/UDP, ports fixed by kstore); SMB 445/TCP; iSCSI 3260/TCP; NVMe/TCP
4420/TCP; S3 9000/TCP; high availability: DRBD 7789-7791/TCP, kstore-ha 7795/UDP and TCP, witness 7796/UDP.

## Architecture in short

- `kstore-agent`: root engine, reachable only through a Unix socket, exposing a closed list of operations
  (inspect, plan, apply, roll back).
- `kstore-api`: FastAPI application and vanilla-JS single-page interface, running as an unprivileged user, HTTPS on
  port 443.
- `kstore-ctl`: console tool (`enroll-code`, `reset-admin`, `seal`…).
- Everything comes from the Debian 13 archive: no container, no external repository.

Build from source: `packaging/build-deb.sh` (reproducible `.deb`), `iso/build-iso.sh --profile kstore --deb <deb>
--out <iso>` (installer ISO). Unit tests: `python3 -m pytest -q tests/unit`.

## License and authors

kstore is free software under the **GNU Affero General Public License v3.0 or later** (see [LICENSE](LICENSE)).
Lucide icons are under the ISC license.

Authors: **Gregory Roche and Claude Code**.
