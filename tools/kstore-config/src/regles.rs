//! Règles de validation du fichier de configuration kstore, identiques à celles de kstore :
//! - règles de champ : schéma JSON généré depuis pydantic (schema/kstore-config.schema.json, motifs, bornes, listes
//!   fermées) + « format » kstore-* (validateurs pydantic écrits en code, réécrits ici : formats()) ;
//! - règles de cohérence : validateurs de modèle de kstore/configfile.py et kstore/schema.py (coherence()).
//! Parité vérifiée par le corpus commun tests/config-corpus/corpus.yaml (cargo test et pytest).

use regex::Regex;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::OnceLock;

pub const SCHEMA: &str = include_str!("../schema/kstore-config.schema.json");

fn re(cell: &'static OnceLock<Regex>, motif: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(motif).expect("motif"))
}

// ------------------------------------------------------------------------------------------- formats
pub fn ip(s: &str) -> Option<IpAddr> {
    s.parse::<IpAddr>().ok()
}

/// Adresse avec préfixe facultatif (ipaddress.ip_interface) → (adresse, préfixe).
pub fn ip_iface(s: &str) -> Option<(IpAddr, u8)> {
    match s.split_once('/') {
        None => ip(s).map(|a| (a, if a.is_ipv4() { 32 } else { 128 })),
        Some((a, p)) => {
            let a = ip(a)?;
            if p.is_empty() || !p.chars().all(|c| c.is_ascii_digit()) || p.len() > 3 {
                return None;
            }
            let p: u8 = p.parse().ok()?;
            let max = if a.is_ipv4() { 32 } else { 128 };
            (p <= max).then_some((a, p))
        }
    }
}

fn ipv4_iface(s: &str) -> Option<(Ipv4Addr, u8)> {
    if !s.contains('/') {
        return None;
    }
    match ip_iface(s)? {
        (IpAddr::V4(a), p) => Some((a, p)),
        _ => None,
    }
}

fn dans_reseau(adr: Ipv4Addr, reseau: Ipv4Addr, p: u8) -> bool {
    let m: u32 = if p == 0 { 0 } else { u32::MAX << (32 - p as u32) };
    (u32::from(adr) & m) == (u32::from(reseau) & m)
}

/// Sous-chemin relatif propre (schema.sous_chemin) : renvoie la forme normalisée, ou None.
pub fn sous_chemin(v: &str) -> Option<String> {
    if v.is_empty() || v == "." || v == "/" {
        return Some(String::new());
    }
    if v.starts_with('/') || v.contains('\\') || v.contains('\0') {
        return None;
    }
    let mut pile: Vec<&str> = Vec::new();
    for p in v.split('/') {
        match p {
            "" | "." => {}
            ".." => {
                if matches!(pile.last(), Some(x) if *x != "..") {
                    pile.pop();
                } else {
                    pile.push("..");
                }
            }
            x => pile.push(x),
        }
    }
    let n = if pile.is_empty() { ".".to_string() } else { pile.join("/") };
    if n.starts_with("..") || format!("/{n}/").contains("/../") {
        return None;
    }
    static R: OnceLock<Regex> = OnceLock::new();
    if !re(&R, r"^[A-Za-z0-9_.@ /-]{1,200}$").is_match(&n) {
        return None;
    }
    Some(if n == "." { String::new() } else { n })
}

fn hote_syslog(v: &str) -> bool {
    let v = v.trim();
    if ip(v).is_some() {
        return true;
    }
    if v.is_empty() || v.len() > 253 {
        return false;
    }
    static R: OnceLock<Regex> = OnceLock::new();
    let r = re(&R, r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$");
    v.split('.').all(|l| r.is_match(l))
}

fn pem(v: &str) -> bool {
    if v.trim().is_empty() {
        return true;
    }
    let v = format!("{}\n", v.trim().replace("\r\n", "\n"));
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r"^(?:-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+-----END CERTIFICATE-----\n?)+$").is_match(&v)
}

pub fn formats() -> Vec<(&'static str, fn(&str) -> bool)> {
    vec![
        ("kstore-ip", |s| ip(s).is_some()),
        ("kstore-ipv4", |s| matches!(ip(s), Some(IpAddr::V4(_)))),
        ("kstore-ipv4-iface", |s| ipv4_iface(s).is_some()),
        ("kstore-ip-iface", |s| ip_iface(s).is_some()),
        ("kstore-cidr", |s| ip_iface(s).is_some()),
        ("kstore-route-to", |s| s == "default" || ip_iface(s).is_some()),
        ("kstore-nfs-host", |s| {
            static R: OnceLock<Regex> = OnceLock::new();
            s == "*" || ip_iface(s).is_some() || re(&R, r"^[a-z0-9]([a-z0-9-]{0,62}\.)*[a-z0-9-]{1,63}$").is_match(s)
        }),
        ("kstore-subpath", |s| sous_chemin(s).is_some()),
        ("kstore-smb-share-name", |s| {
            !["global", "homes", "printers", "print$", "ipc$"].contains(&s.to_lowercase().as_str())
        }),
        ("kstore-iface-or-ip", |s| {
            static R: OnceLock<Regex> = OnceLock::new();
            re(&R, r"^[a-z][a-z0-9]{1,14}$").is_match(s) || ip_iface(s).is_some()
        }),
        ("kstore-syslog-host", hote_syslog),
        ("kstore-pem", pem),
    ]
}

// ------------------------------------------------------------------------------------------- accès au document
fn o<'a>(v: &'a Value, k: &str) -> Option<&'a Value> {
    v.get(k).filter(|x| !x.is_null())
}
fn s<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    o(v, k).and_then(|x| x.as_str())
}
fn b(v: &Value, k: &str, defaut: bool) -> bool {
    o(v, k).and_then(|x| x.as_bool()).unwrap_or(defaut)
}
fn arr<'a>(v: &'a Value, k: &str) -> &'a [Value] {
    o(v, k).and_then(|x| x.as_array()).map(|x| x.as_slice()).unwrap_or(&[])
}
fn strs<'a>(v: &'a Value, k: &str) -> Vec<&'a str> {
    arr(v, k).iter().filter_map(|x| x.as_str()).collect()
}

pub struct Erreurs(pub Vec<String>);
impl Erreurs {
    fn add(&mut self, chemin: &str, msg: impl Into<String>) {
        self.0.push(format!("{chemin} : {}", msg.into()));
    }
}

fn uniques<T: std::hash::Hash + Eq + std::fmt::Display>(e: &mut Erreurs, ch: &str, quoi: &str, it: impl IntoIterator<Item = T>) {
    let mut vus = HashSet::new();
    for k in it {
        let txt = k.to_string();
        if !vus.insert(k) {
            e.add(ch, format!("{quoi} en double : {txt}"));
            return;
        }
    }
}

// ------------------------------------------------------------------------------------------- cohérence (configfile.py)
pub fn coherence(doc: &Value, e: &mut Erreurs) {
    if let Some(i) = o(doc, "install") {
        let d = strs(i, "disks");
        if d.iter().collect::<HashSet<_>>().len() != d.len() {
            e.add("install.disks", "disque en double");
        }
        let miroir = b(i, "mirror", false);
        if miroir && d.len() != 2 {
            e.add("install", "miroir : exactement 2 disques");
        }
        if !miroir && d.len() > 1 {
            e.add("install", "un seul disque système sans miroir");
        }
    }
    let mut mgmt_dhcp = false;
    if let Some(n) = o(doc, "network") {
        if let Some(m) = o(n, "management") {
            let mode = s(m, "mode").unwrap_or("dhcp");
            if mode == "static" {
                match s(m, "address").and_then(ipv4_iface) {
                    None => e.add("network.management", "IP fixe : adresse requise"),
                    Some((a, p)) => {
                        if let Some(IpAddr::V4(g)) = s(m, "gateway").and_then(ip) {
                            if !dans_reseau(g, a, p) {
                                e.add("network.management", format!("passerelle {g} hors du réseau"));
                            }
                        }
                    }
                }
            } else {
                mgmt_dhcp = true;
                if o(m, "address").is_some() || o(m, "gateway").is_some() {
                    e.add("network.management", "DHCP : ni adresse ni passerelle");
                }
            }
            if o(n, "full").is_some() {
                e.add("network", "réseau : management OU full, pas les deux");
            }
        }
        if let Some(f) = o(n, "full") {
            let mut tous: Vec<&Value> = Vec::new();
            for k in ["ethernets", "bonds", "bridges", "vlans"] {
                tous.extend(arr(f, k).iter());
            }
            let noms: Vec<&str> = tous.iter().filter_map(|x| s(x, "name")).collect();
            if noms.iter().collect::<HashSet<_>>().len() != noms.len() {
                e.add("network.full", "nom d'interface en double");
            }
            if !tous.iter().any(|x| !arr(x, "addresses").is_empty() || b(x, "dhcp4", false) || b(x, "dhcp6", false)) {
                e.add("network.full", "aucune interface adressée : la machine serait injoignable");
            }
            if tous.iter().filter(|x| o(x, "gateway4").is_some()).count() > 1
                || tous.iter().filter(|x| o(x, "gateway6").is_some()).count() > 1
            {
                e.add("network.full", "une seule passerelle par défaut par famille");
            }
            for v in arr(f, "vlans") {
                if let Some(l) = s(v, "link") {
                    if !noms.contains(&l) {
                        e.add("network.full.vlans", format!("interface parente {l} non déclarée"));
                    }
                }
            }
            if let Some(fw) = o(f, "firewall") {
                if b(fw, "enabled", false) && !arr(fw, "rules").iter().any(|r| s(r, "service") == Some("web")) {
                    e.add("network.full.firewall", "une règle « web » est obligatoire");
                }
            }
        }
    }
    if let Some(oi) = o(doc, "directory").and_then(|d| o(d, "oidc")) {
        if b(oi, "enabled", false) && s(oi, "issuer").unwrap_or("").is_empty() {
            e.add("directory.oidc", "Keycloak activé : issuer requis");
        }
    }
    if let Some(h) = o(doc, "ha") {
        if s(h, "mode") == Some("creer") {
            let mut manque: Vec<&str> = ["cluster", "node", "peer", "peer_ip", "peer_mgmt", "vip"]
                .into_iter()
                .filter(|k| s(h, k).unwrap_or("").is_empty())
                .collect();
            if o(h, "local_ip").is_none() && o(h, "replication").is_none() {
                manque.push("local_ip (ou replication)");
            }
            if !manque.is_empty() {
                e.add("ha", format!("HA (creer) : champs requis : {}", manque.join(", ")));
            }
            if s(h, "node").is_some() && s(h, "node") == s(h, "peer") {
                e.add("ha", "HA : les deux nœuds doivent avoir des noms différents");
            }
            if s(h, "cluster_mode") == Some("aa") && (o(h, "vip_b").is_none() || o(h, "disk_b").is_none()) {
                e.add("ha", "HA actif / actif : vip_b et disk_b requis");
            }
        }
        if o(h, "iface").is_none() && o(h, "vlan").is_none() {
            e.add("ha", "HA : interface de stockage (iface) ou VLAN de stockage requis");
        }
        if o(h, "mgmt_iface").is_none() && o(h, "vlan_mgmt").is_none() {
            e.add("ha", "HA : interface de management (mgmt_iface) ou VLAN de management requis");
        }
        if o(h, "disk").is_none() {
            e.add("ha", "HA : disque répliqué (disk) requis");
        }
        if let Some(r) = o(h, "replication") {
            let i = strs(r, "ifaces");
            if i.iter().collect::<HashSet<_>>().len() != i.len() {
                e.add("ha.replication", "port en double");
            }
        }
        if mgmt_dhcp {
            e.add("", "HA : management en IP fixe requis (pas de DHCP)");
        }
    }
    if let Some(st) = o(doc, "storage") {
        stockage(st, e);
    }
}

// ------------------------------------------------------------------------------------------- cohérence (schema.py)
fn stockage(st: &Value, e: &mut Erreurs) {
    let raids = arr(st, "raids");
    let zpools = arr(st, "zpools");
    let vgs = arr(st, "volume_groups");
    let vols = arr(st, "volumes");
    for (i, r) in raids.iter().enumerate() {
        let d = strs(r, "disks");
        if d.iter().collect::<HashSet<_>>().len() != d.len() {
            e.add(&format!("storage.raids.{i}"), "disque en double");
        }
        let mini = match s(r, "level") { Some("5") => 3, Some("6") | Some("10") => 4, _ => 2 };
        if d.len() < mini {
            e.add(&format!("storage.raids.{i}"), format!("RAID {} : {mini} disques minimum", s(r, "level").unwrap_or("?")));
        }
    }
    for (i, z) in zpools.iter().enumerate() {
        let d = strs(z, "disks");
        if d.iter().any(|x| x.starts_with("/dev/drbd/")) && d.len() != 1 {
            e.add(&format!("storage.zpools.{i}"), "pool sur disque répliqué : un seul périphérique");
        }
        let mini = match s(z, "layout") { Some("mirror") => 2, Some("raidz1") => 3, Some("raidz2") => 4, _ => 1 };
        if d.len() < mini {
            e.add(&format!("storage.zpools.{i}"), format!("{} : {mini} disques minimum", s(z, "layout").unwrap_or("?")));
        }
    }
    for (i, v) in vols.iter().enumerate() {
        let ch = format!("storage.volumes.{i}");
        let nb = ["vg", "disk", "md", "zpool"].iter().filter(|k| s(v, k).is_some_and(|x| !x.is_empty())).count();
        let fs = s(v, "fs").unwrap_or("ext4");
        let taille = o(v, "size_gib").is_some();
        if nb != 1 {
            e.add(&ch, "un seul support : vg, disk, md ou zpool");
            continue;
        }
        if s(v, "vg").is_some() && !taille {
            e.add(&ch, "taille requise pour un volume LVM");
        }
        if b(v, "thin", false) && s(v, "vg").is_none() {
            e.add(&ch, "provisionnement fin : LVM uniquement");
        }
        if s(v, "zpool").is_some() {
            if fs != "zfs" && fs != "none" {
                e.add(&ch, "pool ZFS : fs « zfs » (dataset) ou « none » (zvol)");
            }
            if fs == "none" && !taille {
                e.add(&ch, "zvol : taille requise");
            }
        } else if fs == "zfs" {
            e.add(&ch, "fs zfs : support zpool requis");
        }
    }
    for (i, t) in arr(st, "iscsi_targets").iter().enumerate() {
        let ch = format!("storage.iscsi_targets.{i}");
        let auth = s(t, "auth").unwrap_or("none");
        if (auth == "chap" || auth == "mutual") && (s(t, "chap_user").is_none() || s(t, "chap_secret").is_none()) {
            e.add(&ch, "CHAP : utilisateur et secret requis");
        }
        if auth == "mutual" && (s(t, "mutual_user").is_none() || s(t, "mutual_secret").is_none()) {
            e.add(&ch, "CHAP mutuel : utilisateur et secret de la cible requis");
        }
        let nums: Vec<i64> = arr(t, "luns").iter().filter_map(|l| o(l, "lun").and_then(|x| x.as_i64())).collect();
        if nums.iter().collect::<HashSet<_>>().len() != nums.len() {
            e.add(&ch, "numéro de LUN en double");
        }
        for a in arr(t, "acls") {
            for n in arr(a, "luns").iter().filter_map(|x| x.as_i64()) {
                if !nums.contains(&n) {
                    e.add(&ch, format!("ACL : LUN {n} inexistante"));
                }
            }
        }
    }
    for (i, q) in arr(st, "quotas").iter().enumerate() {
        let ch = format!("storage.quotas.{i}");
        if s(q, "subpath").and_then(sous_chemin).is_some_and(|x| x.is_empty()) {
            e.add(&ch, "quota : sous-dossier requis");
        }
        let soft = o(q, "soft_gib").and_then(|x| x.as_i64()).unwrap_or(0);
        let hard = o(q, "hard_gib").and_then(|x| x.as_i64()).unwrap_or(0);
        if soft > hard {
            e.add(&ch, "limite douce > limite dure");
        }
    }
    if let Some(sl) = o(st, "syslog") {
        if s(sl, "ca").is_some_and(|c| !c.trim().is_empty()) && s(sl, "protocol").unwrap_or("udp") != "tls" {
            e.add("storage.syslog", "certificat d'autorité : seulement avec le protocole TLS");
        }
    }

    // DesiredState._coherence
    let nom = |x: &Value| s(x, "name").unwrap_or("").to_string();
    uniques(e, "storage.raids", "RAID", raids.iter().map(nom));
    uniques(e, "storage.zpools", "pool ZFS", zpools.iter().map(nom));
    uniques(e, "storage.volume_groups", "groupe de volumes", vgs.iter().map(nom));
    uniques(e, "storage.volumes", "volume", vols.iter().map(nom));
    uniques(e, "storage.nfs_exports", "export NFS", arr(st, "nfs_exports").iter().map(|x| {
        let sp = s(x, "subpath").and_then(sous_chemin).unwrap_or_default();
        format!("{}/{}", s(x, "volume").unwrap_or(""), sp).trim_end_matches('/').to_string()
    }));
    uniques(e, "storage.smb_shares", "partage SMB", arr(st, "smb_shares").iter().map(|x| nom(x).to_lowercase()));
    uniques(e, "storage.iscsi_targets", "cible iSCSI", arr(st, "iscsi_targets").iter().map(|x| s(x, "iqn").unwrap_or("").to_string()));
    uniques(e, "storage.nvme_subsystems", "sous-système NVMe", arr(st, "nvme_subsystems").iter().map(|x| s(x, "nqn").unwrap_or("").to_string()));
    uniques(e, "storage.groups", "groupe", arr(st, "groups").iter().map(nom));
    uniques(e, "storage.groups", "GID", arr(st, "groups").iter().map(|x| o(x, "gid").map(|g| g.to_string()).unwrap_or_default()));
    uniques(e, "storage.users", "utilisateur", arr(st, "users").iter().map(nom));
    uniques(e, "storage.users", "UID", arr(st, "users").iter().map(|x| o(x, "uid").map(|g| g.to_string()).unwrap_or_default()));
    uniques(e, "storage.quotas", "quota", arr(st, "quotas").iter().map(|x| {
        format!("{}|{}", s(x, "volume").unwrap_or(""), s(x, "subpath").and_then(sous_chemin).unwrap_or_default())
    }));
    uniques(e, "storage.quotas", "projet de quota", arr(st, "quotas").iter().map(|x| {
        format!("{}|{}", s(x, "volume").unwrap_or(""), o(x, "project_id").map(|g| g.to_string()).unwrap_or_default())
    }));
    uniques(e, "storage.snapshot_policies", "politique de snapshots", arr(st, "snapshot_policies").iter().map(nom));
    uniques(e, "storage.services", "service", arr(st, "services").iter().map(nom));

    let mut utilises: Vec<&str> = Vec::new();
    for r in raids {
        utilises.extend(strs(r, "disks"));
    }
    for z in zpools {
        utilises.extend(strs(z, "disks"));
    }
    for vg in vgs {
        utilises.extend(strs(vg, "pvs").into_iter().filter(|p| p.starts_with("/dev/disk/")));
    }
    utilises.extend(vols.iter().filter_map(|v| s(v, "disk")));
    let mut compte: HashMap<&str, usize> = HashMap::new();
    for d in &utilises {
        *compte.entry(d).or_default() += 1;
    }
    let mut doublons: Vec<&str> = compte.into_iter().filter(|(_, n)| *n > 1).map(|(d, _)| d).collect();
    doublons.sort();
    if !doublons.is_empty() {
        e.add("storage", format!("disque utilisé deux fois : {}", doublons.join(", ")));
    }
    let noms_raid: HashSet<String> = raids.iter().map(nom).collect();
    let mds_pv: Vec<String> = vgs.iter().flat_map(|vg| strs(vg, "pvs")).filter(|p| p.starts_with("/dev/md/")).map(String::from).collect();
    let mds_vol: Vec<String> = vols.iter().filter_map(|v| s(v, "md")).map(String::from).collect();
    for m in mds_pv.iter().map(|p| p.rsplit('/').next().unwrap_or("").to_string()).chain(mds_vol.iter().cloned()) {
        if !noms_raid.contains(&m) {
            e.add("storage", format!("RAID {m} inexistant"));
        }
    }
    let tous_md: HashSet<String> = mds_pv.iter().cloned().chain(mds_vol.iter().map(|m| format!("/dev/md/{m}"))).collect();
    if tous_md.len() != mds_pv.len() + mds_vol.len() {
        e.add("storage", "RAID utilisé deux fois");
    }
    let vg_par_nom: HashMap<String, &Value> = vgs.iter().map(|v| (nom(v), v)).collect();
    let pools: HashSet<String> = zpools.iter().map(nom).collect();
    let vol_par_nom: HashMap<String, &Value> = vols.iter().map(|v| (nom(v), v)).collect();
    let fs = |v: &Value| s(v, "fs").unwrap_or("ext4").to_string();
    for v in vols {
        if let Some(g) = s(v, "vg") {
            match vg_par_nom.get(g) {
                None => e.add("storage.volumes", format!("volume {} : groupe {g} inexistant", nom(v))),
                Some(vg) => {
                    if b(v, "thin", false) && o(vg, "thin_pool").is_none() {
                        e.add("storage.volumes", format!("volume {} : le groupe {g} n'a pas de pool fin", nom(v)));
                    }
                }
            }
        }
        if let Some(z) = s(v, "zpool") {
            if !pools.contains(z) {
                e.add("storage.volumes", format!("volume {} : pool {z} inexistant", nom(v)));
            }
        }
    }
    for x in arr(st, "nfs_exports") {
        let vn = s(x, "volume").unwrap_or("");
        if vol_par_nom.get(vn).map(|v| fs(v) == "none").unwrap_or(true) {
            e.add("storage.nfs_exports", format!("export NFS : volume {vn} absent ou sans système de fichiers"));
        }
    }
    let politiques = arr(st, "snapshot_policies");
    for x in arr(st, "smb_shares") {
        let vn = s(x, "volume").unwrap_or("");
        if vol_par_nom.get(vn).map(|v| fs(v) == "none").unwrap_or(true) {
            e.add("storage.smb_shares", format!("partage {} : volume {vn} absent ou sans système de fichiers", nom(x)));
        }
        if b(x, "shadow_copy", false) && !politiques.iter().any(|p| s(p, "volume") == Some(vn)) {
            e.add("storage.smb_shares", format!("partage {} : « Versions précédentes » sans politique de snapshots", nom(x)));
        }
    }
    let mut bloc: Vec<String> = Vec::new();
    for t in arr(st, "iscsi_targets") {
        for l in arr(t, "luns") {
            let vn = s(l, "volume").unwrap_or("");
            if vol_par_nom.get(vn).map(|v| fs(v) != "none").unwrap_or(true) {
                e.add("storage.iscsi_targets", format!("LUN : volume bloc (fs none) {vn} requis"));
            }
            bloc.push(vn.to_string());
        }
    }
    for n in arr(st, "nvme_subsystems") {
        for ns in arr(n, "namespaces") {
            let vn = s(ns, "volume").unwrap_or("");
            if vol_par_nom.get(vn).map(|v| fs(v) != "none").unwrap_or(true) {
                e.add("storage.nvme_subsystems", format!("namespace : volume bloc (fs none) {vn} requis"));
            }
            bloc.push(vn.to_string());
        }
    }
    if bloc.iter().collect::<HashSet<_>>().len() != bloc.len() {
        e.add("storage", "un volume bloc ne peut être exporté qu'une fois (iSCSI ou NVMe/TCP)");
    }
    let groupes: HashSet<String> = arr(st, "groups").iter().map(nom).collect();
    for u in arr(st, "users") {
        for g in strs(u, "groups").into_iter().chain(s(u, "primary_group")) {
            if !groupes.contains(g) {
                e.add("storage.users", format!("utilisateur {} : groupe {g} non géré par kstore", nom(u)));
            }
        }
    }
    for q in arr(st, "quotas") {
        let vn = s(q, "volume").unwrap_or("");
        let ok = vol_par_nom.get(vn).is_some_and(|v| ["ext4", "xfs"].contains(&fs(v).as_str()) && b(v, "quota", true));
        if !ok {
            e.add("storage.quotas", format!("quota : volume {vn} ext4/xfs avec quotas requis"));
        }
    }
    for p in politiques {
        let vn = s(p, "volume").unwrap_or("");
        let ok = vol_par_nom.get(vn).is_some_and(|v| (s(v, "vg").is_some() && b(v, "thin", false)) || s(v, "zpool").is_some());
        if !ok {
            e.add("storage.snapshot_policies", format!("politique {} : volume LVM fin ou ZFS requis", nom(p)));
        }
    }
}

// ------------------------------------------------------------------------------------------- validation complète
pub struct Validateur {
    v: jsonschema::Validator,
}

/// « champ facultatif » de pydantic = anyOf [X, null] : le message d'erreur d'un anyOf ne dit pas ce qui ne va pas
/// dans X. Réécrit en if null / else X (même langage accepté) pour obtenir les erreurs détaillées de X.
fn sans_anyof_null(s: &mut Value) {
    match s {
        Value::Object(o) => {
            let remplace = o.get("anyOf").and_then(|a| a.as_array()).and_then(|a| {
                let n: Vec<&Value> = a.iter().filter(|b| b.get("type").and_then(|t| t.as_str()) != Some("null")).collect();
                (a.len() == 2 && n.len() == 1).then(|| n[0].clone())
            });
            if let Some(x) = remplace {
                o.remove("anyOf");
                o.insert("if".into(), serde_json::json!({"type": "null"}));
                o.insert("else".into(), x);
            }
            for v in o.values_mut() {
                sans_anyof_null(v);
            }
        }
        Value::Array(a) => a.iter_mut().for_each(sans_anyof_null),
        _ => {}
    }
}

impl Validateur {
    pub fn new() -> Self {
        let mut schema: Value = serde_json::from_str(SCHEMA).expect("schéma embarqué");
        sans_anyof_null(&mut schema);
        let mut opts = jsonschema::options().should_validate_formats(true);
        for (n, f) in formats() {
            opts = opts.with_format(n, f);
        }
        Validateur { v: opts.build(&schema).expect("schéma valide") }
    }

    /// Erreurs du document (vide : valide). Mêmes contrôles d'en-tête que kstore (format, version).
    pub fn erreurs(&self, doc: &Value) -> Vec<String> {
        let mut e = Erreurs(Vec::new());
        if !doc.is_object() {
            e.add("", "document YAML/JSON (dictionnaire) attendu");
            return e.0;
        }
        if doc.get("format").and_then(|x| x.as_str()) != Some("kstore-config") {
            e.add("format", "fichier de configuration kstore non reconnu (format: kstore-config attendu)");
            return e.0;
        }
        if doc.get("version").and_then(|x| x.as_i64()) != Some(1) {
            e.add("version", "version du format non prise en charge (1 attendu)");
            return e.0;
        }
        for er in self.v.iter_errors(doc) {
            let p = er.instance_path().to_string();
            e.add(p.trim_start_matches('/').replace('/', ".").as_str(), er.to_string());
        }
        if e.0.is_empty() {
            coherence(doc, &mut e);
        }
        e.0
    }
}

/// Valeur JSON lue en refusant les clés en double (serde_json garde sinon la dernière sans rien dire ; serde_norway
/// les refuse déjà en YAML, kstore aussi des deux côtés).
struct SansDouble(Value);

impl<'de> serde::Deserialize<'de> for SansDouble {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = SansDouble;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("une valeur JSON")
            }
            fn visit_bool<E>(self, v: bool) -> Result<SansDouble, E> { Ok(SansDouble(Value::Bool(v))) }
            fn visit_i64<E>(self, v: i64) -> Result<SansDouble, E> { Ok(SansDouble(v.into())) }
            fn visit_u64<E>(self, v: u64) -> Result<SansDouble, E> { Ok(SansDouble(v.into())) }
            fn visit_f64<E>(self, v: f64) -> Result<SansDouble, E> {
                Ok(SansDouble(serde_json::Number::from_f64(v).map(Value::Number).unwrap_or(Value::Null)))
            }
            fn visit_str<E>(self, v: &str) -> Result<SansDouble, E> { Ok(SansDouble(Value::String(v.into()))) }
            fn visit_string<E>(self, v: String) -> Result<SansDouble, E> { Ok(SansDouble(Value::String(v))) }
            fn visit_unit<E>(self) -> Result<SansDouble, E> { Ok(SansDouble(Value::Null)) }
            fn visit_none<E>(self) -> Result<SansDouble, E> { Ok(SansDouble(Value::Null)) }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut s: A) -> Result<SansDouble, A::Error> {
                let mut v = Vec::new();
                while let Some(SansDouble(x)) = s.next_element()? {
                    v.push(x);
                }
                Ok(SansDouble(Value::Array(v)))
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(self, mut m: A) -> Result<SansDouble, A::Error> {
                let mut o = serde_json::Map::new();
                while let Some((k, SansDouble(x))) = m.next_entry::<String, SansDouble>()? {
                    if o.contains_key(&k) {
                        return Err(serde::de::Error::custom(format!("clé en double : {k}")));
                    }
                    o.insert(k, x);
                }
                Ok(SansDouble(Value::Object(o)))
            }
        }
        d.deserialize_any(V)
    }
}

pub fn yaml_vers_json(texte: &str) -> Result<Value, String> {
    let t = texte.trim_start_matches('\u{feff}');
    if t.len() > 4 << 20 {
        return Err("fichier trop gros (4 Mio au plus)".into());
    }
    if t.trim_start().starts_with('{') {
        return serde_json::from_str::<SansDouble>(t).map(|v| v.0).map_err(|e| format!("fichier illisible : {e}"));
    }
    let y: serde_norway::Value = serde_norway::from_str(t).map_err(|e| format!("fichier illisible : {e}"))?;
    serde_json::to_value(y).map_err(|e| format!("fichier illisible : {e}"))
}

#[cfg(test)]
mod tests {
    use super::yaml_vers_json;

    #[test]
    fn cle_en_double_refusee() {
        let j = r#"{"format": "kstore-config", "version": 1, "system": {"timezone": "UTC", "timezone": "Europe/Paris"}}"#;
        assert!(yaml_vers_json(j).unwrap_err().contains("double"));
        let y = "format: kstore-config\nversion: 1\nsystem:\n  ntp: []\n  ntp: [pool.ntp.org]\n";
        assert!(yaml_vers_json(y).unwrap_err().contains("duplicate"));
        let ok = r#"{"a": {"b": [1, 2.5, "x", null, true]}, "c": {}}"#;
        assert_eq!(yaml_vers_json(ok).unwrap()["a"]["b"][1], 2.5);
    }
}
