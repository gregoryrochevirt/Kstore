//! « kstore-config installer-env <fichier> » : réponses de l'assistant d'installation de l'ISO (iso/setup/) tirées
//! du fichier, en affectations shell (sh de debian-installer, sans Python). Le fichier est d'abord validé avec les
//! mêmes règles que kstore ; KS_MISSING liste les questions encore à poser (vide : installation sans question).

use serde_json::Value;
use std::net::Ipv4Addr;

fn q(v: &str) -> String {
    format!("'{}'", v.replace('\'', "'\\''"))
}

fn masque(p: u8) -> String {
    let m: u32 = if p == 0 { 0 } else { u32::MAX << (32 - p as u32) };
    Ipv4Addr::from(m).to_string()
}

fn g<'a>(v: &'a Value, chemin: &[&str]) -> Option<&'a Value> {
    let mut x = v;
    for k in chemin {
        x = x.get(*k)?;
        if x.is_null() {
            return None;
        }
    }
    Some(x)
}
fn gs<'a>(v: &'a Value, chemin: &[&str]) -> &'a str {
    g(v, chemin).and_then(|x| x.as_str()).unwrap_or("")
}

pub fn env(doc: &Value, erreurs: &[String]) -> String {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut set = |k: &str, v: String| out.push((k.to_string(), v));
    set("KS_VALID", if erreurs.is_empty() { "1".into() } else { "0".into() });
    set("KS_ERRORS", erreurs.join(" ; "));
    if !erreurs.is_empty() {
        return out.iter().map(|(k, v)| format!("{k}={}\n", q(v))).collect();
    }
    let mut manque = Vec::new();
    set("KS_LANG", gs(doc, &["install", "language"]).into());
    set("KS_KEYMAP", gs(doc, &["install", "keyboard"]).into());
    set("KS_UNATTENDED", if g(doc, &["install", "unattended"]).and_then(|x| x.as_bool()).unwrap_or(false) { "1".into() } else { "0".into() });
    let disques: Vec<&str> = g(doc, &["install", "disks"]).and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|d| d.as_str()).collect()).unwrap_or_default();
    set("KS_DISK1", disques.first().copied().unwrap_or("").into());
    set("KS_DISK2", disques.get(1).copied().unwrap_or("").into());
    set("KS_MIRROR", if g(doc, &["install", "mirror"]).and_then(|x| x.as_bool()).unwrap_or(false) { "1".into() } else { "0".into() });
    set("KS_TZ", gs(doc, &["system", "timezone"]).into());
    let h = gs(doc, &["system", "hostname"]);
    if h.is_empty() {
        manque.push("hostname");
    }
    set("KS_HOSTNAME", h.into());
    // réseau de l'installation : management simple, ou première interface adressée du document complet
    let (mut mode, mut ifc, mut adr, mut gw, mut dns, mut vlan) = (String::new(), String::new(), String::new(), String::new(), Vec::<String>::new(), String::new());
    if let Some(m) = g(doc, &["network", "management"]) {
        mode = m.get("mode").and_then(|x| x.as_str()).unwrap_or("dhcp").into();
        ifc = gs(m, &["interface"]).into();
        adr = gs(m, &["address"]).into();
        gw = gs(m, &["gateway"]).into();
        dns = g(m, &["dns"]).and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|d| d.as_str().map(String::from)).collect()).unwrap_or_default();
        vlan = g(m, &["vlan"]).map(|x| x.to_string()).unwrap_or_default();
    } else if let Some(f) = g(doc, &["network", "full"]) {
        let cand: Vec<&Value> = ["vlans", "ethernets", "bonds", "bridges"].iter()
            .flat_map(|k| f.get(*k).and_then(|x| x.as_array()).map(|a| a.iter().collect::<Vec<_>>()).unwrap_or_default()).collect();
        if let Some(e) = cand.iter().find(|e| e.get("dhcp4").and_then(|x| x.as_bool()).unwrap_or(false)
            || e.get("addresses").and_then(|x| x.as_array()).is_some_and(|a| a.iter().any(|x| x.as_str().is_some_and(|s| !s.contains(':'))))) {
            let dhcp = e.get("dhcp4").and_then(|x| x.as_bool()).unwrap_or(false);
            mode = if dhcp { "dhcp".into() } else { "static".into() };
            if e.get("link").is_some() {
                ifc = gs(e, &["link"]).into();
                vlan = g(e, &["id"]).map(|x| x.to_string()).unwrap_or_default();
            } else {
                ifc = gs(e, &["name"]).into();
            }
            if !dhcp {
                adr = e.get("addresses").and_then(|x| x.as_array()).and_then(|a| a.iter().filter_map(|x| x.as_str()).find(|s| !s.contains(':'))).unwrap_or("").into();
            }
            gw = cand.iter().find_map(|x| x.get("gateway4").and_then(|g| g.as_str())).unwrap_or("").into();
            dns = cand.iter().flat_map(|x| x.get("dns").and_then(|d| d.as_array()).cloned().unwrap_or_default()).filter_map(|d| d.as_str().map(String::from)).collect();
        }
    }
    if mode.is_empty() {
        manque.push("network");
    }
    set("KS_NET_MODE", mode);
    set("KS_NET_IFACE", ifc);
    let (ip, msk) = match adr.split_once('/') {
        Some((a, p)) => (a.to_string(), p.parse::<u8>().map(masque).unwrap_or_default()),
        None => (String::new(), String::new()),
    };
    set("KS_NET_CIDR", adr.clone());
    set("KS_NET_ADDR", ip);
    set("KS_NET_MASK", msk);
    set("KS_NET_GW", gw);
    set("KS_NET_DNS", dns.join(" "));
    set("KS_NET_VLAN", vlan);
    let admin = g(doc, &["admin", "password_hash"]).is_some();
    if !admin {
        manque.push("admin");
    }
    set("KS_ADMIN", if admin { "1".into() } else { "0".into() });
    set("KS_CONSOLE_HASH", gs(doc, &["console", "password_hash"]).into());
    let cles: Vec<String> = g(doc, &["console", "ssh_keys"]).and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|k| k.as_str().map(String::from)).collect()).unwrap_or_default();
    set("KS_SSH_KEYS", cles.join("\n"));
    set("KS_SECRETS", if g(doc, &["secrets"]).is_some() { "1".into() } else { "0".into() });
    set("KS_MISSING", manque.join(" "));
    out.iter().map(|(k, v)| format!("{k}={}\n", q(v))).collect()
}

/// « kstore-config installer-check <règle> <valeur> [<valeur2>] » : contrôle d'une réponse de l'assistant, mêmes
/// règles que kstore (code retour 0 : valide ; message sur stderr sinon).
pub fn check(regle: &str, v: &str, v2: &str) -> Result<(), String> {
    let m = |motif: &str| regex::Regex::new(motif).unwrap().is_match(v);
    match regle {
        "hostname" if m(r"^[a-z][a-z0-9-]{0,14}$") => Ok(()),
        "hostname" => Err("nom d'hôte : minuscules, chiffres et tirets, 15 caractères au plus, commence par une lettre".into()),
        "timezone" if m(r"^[A-Za-z]+(?:/[A-Za-z0-9_+-]+){0,2}$") => Ok(()),
        "timezone" => Err("fuseau horaire invalide (exemple : Europe/Paris)".into()),
        "iface" if v.is_empty() || m(r"^[a-z][a-z0-9.]{1,14}$") => Ok(()),
        "iface" => Err("nom de carte invalide".into()),
        "vlan" if v.is_empty() || v.parse::<u16>().is_ok_and(|n| (1..=4094).contains(&n)) => Ok(()),
        "vlan" => Err("VLAN : 1 à 4094 (vide : aucun)".into()),
        "address" => match v.split_once('/').and_then(|(a, p)| Some((a.parse::<Ipv4Addr>().ok()?, p.parse::<u8>().ok()?))) {
            Some((a, p)) if (1..=32).contains(&p) && !a.is_unspecified() && !a.is_multicast() => Ok(()),
            _ => Err("adresse IPv4 avec préfixe attendue (exemple : 192.0.2.20/24)".into()),
        },
        "gateway" => {
            let g = v.parse::<Ipv4Addr>().map_err(|_| "passerelle : adresse IPv4 attendue".to_string())?;
            let (a, p) = v2.split_once('/').and_then(|(a, p)| Some((a.parse::<Ipv4Addr>().ok()?, p.parse::<u8>().ok()?)))
                .ok_or("adresse invalide")?;
            let msk: u32 = if p == 0 { 0 } else { u32::MAX << (32 - p as u32) };
            if u32::from(g) & msk != u32::from(a) & msk {
                return Err(format!("la passerelle {g} n'est pas dans le réseau de {v2}"));
            }
            Ok(())
        }
        "dns" => {
            for d in v.split_whitespace() {
                d.parse::<std::net::IpAddr>().map_err(|_| format!("serveur DNS {d} : adresse IP attendue"))?;
            }
            if v.split_whitespace().count() > 6 { Err("6 serveurs DNS au plus".into()) } else { Ok(()) }
        }
        "password" if v.chars().count() >= 12 && v.chars().count() <= 256 => Ok(()),
        "password" => Err("mot de passe : 12 caractères minimum".into()),
        "secrets" => {
            // v : fichier de configuration, v2 : fichier contenant la phrase de passe
            let doc = std::fs::read_to_string(v).map_err(|e| e.to_string()).and_then(|t| crate::regles::yaml_vers_json(&t))?;
            let p = std::fs::read_to_string(v2).map_err(|e| e.to_string())?;
            let s = crate::crypto::dechiffrer(doc.get("secrets").ok_or("aucun secret dans le fichier")?, p.trim_end_matches(['\n', '\r']))?;
            let e = crate::crypto::verifier_secrets(&s);
            if e.is_empty() { Ok(()) } else { Err(e.join(" ; ")) }
        }
        "url" if m(r"^https?://[A-Za-z0-9.:\[\]-]+(/[A-Za-z0-9._~%/+=-]*)?$") => Ok(()),
        "url" => Err("URL http:// ou https:// attendue".into()),
        _ => Err(format!("règle inconnue : {regle}")),
    }
}

/// « kstore-config installer-merge [--base <fichier>] --out <fichier> clé=valeur… » : fichier de configuration
/// final de l'installation = fichier chargé (s'il y en a un) + réponses de l'assistant (clés vides ignorées).
/// Validé avec les règles de kstore avant d'être écrit ; copié dans /etc/kstore/install-config.yaml (lu par
/// kstore-ctl firstboot).
pub fn merge(base: Option<Value>, reponses: &[(String, String)]) -> Value {
    let mut d = base.unwrap_or_else(|| serde_json::json!({"format": "kstore-config", "version": 1}));
    let r = |k: &str| reponses.iter().rev().find(|(x, _)| x == k).map(|(_, v)| v.as_str()).filter(|v| !v.is_empty());
    let sect = |d: &mut Value, s: &str| -> serde_json::Map<String, Value> {
        d.get(s).and_then(|x| x.as_object()).cloned().unwrap_or_default()
    };
    let mut ins = sect(&mut d, "install");
    if let Some(v) = r("language") { ins.insert("language".into(), v.into()); }
    if let Some(v) = r("keyboard") { ins.insert("keyboard".into(), v.into()); }
    if let Some(v) = r("disks") {
        ins.insert("disks".into(), v.split_whitespace().map(|x| Value::from(x)).collect::<Vec<_>>().into());
    }
    if let Some(v) = r("mirror") { ins.insert("mirror".into(), (v == "1").into()); }
    if !ins.is_empty() { d["install"] = ins.into(); }
    let mut sys = sect(&mut d, "system");
    if let Some(v) = r("hostname") { sys.insert("hostname".into(), v.into()); }
    if let Some(v) = r("timezone") { sys.insert("timezone".into(), v.into()); }
    if !sys.is_empty() { d["system"] = sys.into(); }
    if let Some(mode) = r("net_mode") {
        let mut m = serde_json::Map::new();
        m.insert("mode".into(), mode.into());
        if let Some(v) = r("net_iface") { m.insert("interface".into(), v.into()); }
        if mode == "static" {
            if let Some(v) = r("net_address") { m.insert("address".into(), v.into()); }
            if let Some(v) = r("net_gateway") { m.insert("gateway".into(), v.into()); }
            if let Some(v) = r("net_dns") {
                m.insert("dns".into(), v.split_whitespace().map(Value::from).collect::<Vec<_>>().into());
            }
        }
        if let Some(v) = r("net_vlan").and_then(|v| v.parse::<u64>().ok()) { m.insert("vlan".into(), v.into()); }
        d["network"] = serde_json::json!({"management": m});
    }
    if let Some(h) = r("admin_hash") {
        let user = g(&d, &["admin", "username"]).and_then(|x| x.as_str()).unwrap_or("kstore-admin").to_string();
        d["admin"] = serde_json::json!({"username": user, "password_hash": h});
    }
    d
}
