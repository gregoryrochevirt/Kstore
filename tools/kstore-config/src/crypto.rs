//! Chiffrement des secrets et hash du mot de passe admin, identiques à kstore (kstore/configfile.py, api/auth.py) :
//! scrypt N=2^15 r=8 p=1 (clé 32 octets), AES-256-GCM, sel 16 octets, nonce 12 octets, AAD « kstore-config-file-1 ».

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde_json::{json, Value};

const AAD: &[u8] = b"kstore-config-file-1";

fn cle(phrase: &str, sel: &[u8]) -> [u8; 32] {
    let p = scrypt::Params::new(15, 8, 1).expect("paramètres scrypt");
    let mut k = [0u8; 32];
    scrypt::scrypt(phrase.as_bytes(), sel, &p, &mut k).expect("scrypt");
    k
}

pub fn aleatoire<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("générateur aléatoire du système");
    b
}

/// Hash scrypt au format de kstore : scrypt$15$8$1$<sel b64>$<hash b64>.
pub fn hash_mot_de_passe(mdp: &str, sel: Option<[u8; 16]>) -> String {
    let sel = sel.unwrap_or_else(aleatoire::<16>);
    let h = cle(mdp, &sel);
    format!("scrypt$15$8$1${}${}", B64.encode(sel), B64.encode(h))
}

pub fn chiffrer(secrets: &Value, phrase: &str, sel: Option<[u8; 16]>, nonce: Option<[u8; 12]>) -> Result<Value, String> {
    if phrase.chars().count() < 12 {
        return Err("phrase de passe : 12 caractères minimum".into());
    }
    let sel = sel.unwrap_or_else(aleatoire::<16>);
    let nonce = nonce.unwrap_or_else(aleatoire::<12>);
    let clair = serde_json::to_vec(secrets).map_err(|e| e.to_string())?;
    let c = Aes256Gcm::new_from_slice(&cle(phrase, &sel)).map_err(|e| e.to_string())?;
    let n = Nonce::try_from(&nonce[..]).map_err(|_| "nonce".to_string())?;
    let ct = c.encrypt(&n, Payload { msg: &clair, aad: AAD }).map_err(|_| "chiffrement impossible".to_string())?;
    Ok(json!({"kdf": "scrypt-n15-r8-p1", "cipher": "AES-256-GCM", "salt": B64.encode(sel),
              "nonce": B64.encode(nonce), "ct": B64.encode(ct)}))
}

pub fn dechiffrer(enc: &Value, phrase: &str) -> Result<Value, String> {
    let champ = |k: &str| -> Result<Vec<u8>, String> {
        B64.decode(enc.get(k).and_then(|x| x.as_str()).ok_or(format!("secrets.{k} absent"))?)
            .map_err(|_| format!("secrets.{k} : base64 invalide"))
    };
    let (sel, nonce, ct) = (champ("salt")?, champ("nonce")?, champ("ct")?);
    let c = Aes256Gcm::new_from_slice(&cle(phrase, &sel)).map_err(|e| e.to_string())?;
    let n = Nonce::try_from(&nonce[..]).map_err(|_| "secrets.nonce : 12 octets attendus".to_string())?;
    let clair = c
        .decrypt(&n, Payload { msg: &ct, aad: AAD })
        .map_err(|_| "phrase de passe incorrecte ou secrets altérés".to_string())?;
    serde_json::from_slice(&clair).map_err(|e| format!("secrets : {e}"))
}

/// Règles de Secrets (kstore/configfile.py) sur le contenu déchiffré.
pub fn verifier_secrets(s: &Value) -> Vec<String> {
    let mut e = Vec::new();
    let Some(o) = s.as_object() else { return vec!["secrets : dictionnaire attendu".into()] };
    let connus = ["admin_totp", "ad_password", "oidc_client_secret", "ha_jeton", "update_token", "chap", "user_passwords"];
    for k in o.keys() {
        if !connus.contains(&k.as_str()) {
            e.push(format!("secrets.{k} : champ inconnu"));
        }
    }
    let re = |m: &str| regex::Regex::new(m).unwrap();
    if let Some(t) = o.get("admin_totp").and_then(|x| x.as_str()) {
        if !re(r"^[A-Z2-7]{16,64}$").is_match(t) {
            e.push("secrets.admin_totp : base32 (16 à 64 caractères)".into());
        }
    }
    if let Some(t) = o.get("ha_jeton").and_then(|x| x.as_str()) {
        if !re(r"^[A-Za-z0-9_=-]{20,8000}$").is_match(t) {
            e.push("secrets.ha_jeton : jeton d'appairage invalide".into());
        }
    }
    for (k, max) in [("ad_password", 256), ("oidc_client_secret", 500), ("update_token", 200)] {
        if let Some(t) = o.get(k).and_then(|x| x.as_str()) {
            if t.is_empty() || t.chars().count() > max {
                e.push(format!("secrets.{k} : 1 à {max} caractères"));
            }
        }
    }
    if let Some(c) = o.get("chap").and_then(|x| x.as_object()) {
        for (r, v) in c {
            let v = v.as_str().unwrap_or("");
            if !re(r"^[a-z][a-z0-9-]{0,62}$").is_match(r) {
                e.push(format!("secrets.chap : référence {r} invalide"));
            }
            if !(12..=16).contains(&v.len()) || !v.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
                e.push(format!("secrets.chap.{r} : 12 à 16 caractères imprimables"));
            }
        }
    }
    if let Some(c) = o.get("user_passwords").and_then(|x| x.as_object()) {
        for (u, v) in c {
            if !re(r"^[a-z_][a-z0-9_-]{0,31}$").is_match(u) {
                e.push(format!("secrets.user_passwords : utilisateur {u} invalide"));
            }
            if !(8..=256).contains(&v.as_str().unwrap_or("").chars().count()) {
                e.push(format!("secrets.user_passwords.{u} : 8 caractères minimum"));
            }
        }
    }
    e
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vecteur() -> Value {
        let p = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/config-corpus/vecteur-secrets.json");
        serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
    }

    #[test]
    fn dechiffre_le_vecteur_de_kstore() {
        let v = vecteur();
        let s = dechiffrer(&v["secrets"], v["passphrase"].as_str().unwrap()).unwrap();
        assert_eq!(s["ad_password"], "Motdepasse1!");
        assert!(dechiffrer(&v["secrets"], "mauvaise-phrase-xx").is_err());
    }

    #[test]
    fn chiffre_comme_kstore() {
        // même sel, même nonce, même texte clair que le vecteur de kstore → même chiffré
        let v = vecteur();
        let clair: Value = serde_json::from_str(v["plaintext"].as_str().unwrap()).unwrap();
        let enc = chiffrer(&clair, v["passphrase"].as_str().unwrap(), Some([1u8; 16]), Some([2u8; 12])).unwrap();
        assert_eq!(enc["ct"], v["secrets"]["ct"]);
        assert_eq!(enc["salt"], v["secrets"]["salt"]);
    }

    #[test]
    fn hash_comme_kstore() {
        // docs/exemples/kstore-config-exemple.yaml : hash de « motdepasse-exemple » calculé par kstore (Python)
        let h = hash_mot_de_passe("motdepasse-exemple", Some(*b"kstore-exemple-1"));
        assert_eq!(h, "scrypt$15$8$1$a3N0b3JlLWV4ZW1wbGUtMQ==$tGuFVduF+BMkrmiGYTVWjQmtAYJVh4cd2lRQyknkY3M=");
    }
}
