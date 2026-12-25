//! Interface locale : serveur HTTP sur 127.0.0.1 seulement, jeton aléatoire exigé sur chaque appel (en-tête
//! X-Kstore-Token) ; aucune écriture de fichier par le serveur (ouverture et enregistrement par le navigateur), aucun
//! accès réseau sortant. Les règles (validation, hash, chiffrement) restent dans le binaire.

use crate::{crypto, en, regles};
use base64::Engine;
use serde_json::{json, Value};
use std::io::Read;
use tiny_http::{Header, Method, Response, Server};

const PAGE: &str = include_str!("../ui/index.html");

/// Réponse JSON ; en anglais (en-tête X-Kstore-Lang: en), les champs « error » et « errors » sont traduits.
fn reponse_l(code: u16, mut corps: Value, anglais: bool) -> Response<std::io::Cursor<Vec<u8>>> {
    if anglais {
        if let Some(Value::String(e)) = corps.get_mut("error") {
            *e = en::traduire(e);
        }
        if let Some(Value::Array(l)) = corps.get_mut("errors") {
            for x in l.iter_mut() {
                if let Value::String(e) = x {
                    *e = en::traduire(e);
                }
            }
        }
    }
    Response::from_data(serde_json::to_vec(&corps).unwrap())
        .with_status_code(code)
        .with_header(Header::from_bytes("Content-Type", "application/json; charset=utf-8").unwrap())
        .with_header(Header::from_bytes("Cache-Control", "no-store").unwrap())
}

fn ouvrir_navigateur(url: &str) {
    #[cfg(windows)]
    let r = std::process::Command::new("rundll32").args(["url.dll,FileProtocolHandler", url]).spawn();
    #[cfg(not(windows))]
    let r = std::process::Command::new("xdg-open").arg(url).spawn();
    if r.is_err() {
        eprintln!("ouvrir dans le navigateur : {url}");
    }
}

pub fn servir(port: u16, nav: bool) -> Result<(), String> {
    let srv = Server::http(("127.0.0.1", port)).map_err(|e| format!("serveur local : {e}"))?;
    let port = srv.server_addr().to_ip().map(|a| a.port()).unwrap_or(port);
    let jeton = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(crypto::aleatoire::<18>());
    let url = format!("http://127.0.0.1:{port}/?t={jeton}");
    println!("kstore-config : interface sur {url}\n(fermer avec Ctrl+C ou le bouton « Quitter »)");
    if nav {
        ouvrir_navigateur(&url);
    }
    let val = regles::Validateur::new();
    for mut req in srv.incoming_requests() {
        let chemin = req.url().split('?').next().unwrap_or("").to_string();
        if req.method() == &Method::Get && chemin == "/" {
            let page = PAGE.replace("@@JETON@@", &jeton).replace("@@VERSION@@", env!("CARGO_PKG_VERSION"));
            let r = Response::from_data(page.into_bytes())
                .with_header(Header::from_bytes("Content-Type", "text/html; charset=utf-8").unwrap())
                .with_header(Header::from_bytes("Content-Security-Policy",
                    "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'self'; frame-ancestors 'none'").unwrap())
                .with_header(Header::from_bytes("X-Frame-Options", "DENY").unwrap());
            let _ = req.respond(r);
            continue;
        }
        let anglais = req.headers().iter().any(|h| h.field.equiv("X-Kstore-Lang") && h.value.as_str().starts_with("en"));
        let reponse = |code: u16, corps: Value| reponse_l(code, corps, anglais);
        let ok_jeton = req.headers().iter().any(|h| h.field.equiv("X-Kstore-Token") && h.value.as_str() == jeton);
        if !ok_jeton || req.method() != &Method::Post {
            let _ = req.respond(reponse(403, json!({"error": "jeton absent ou invalide"})));
            continue;
        }
        let mut corps = String::new();
        if req.as_reader().take(8 << 20).read_to_string(&mut corps).is_err() {
            let _ = req.respond(reponse(400, json!({"error": "requête illisible"})));
            continue;
        }
        let b: Value = serde_json::from_str(&corps).unwrap_or(Value::Null);
        let txt = |k: &str| b.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
        let r = match chemin.as_str() {
            "/api/schema" => reponse(200, serde_json::from_str(regles::SCHEMA).unwrap()),
            "/api/parse" => match regles::yaml_vers_json(&txt("text")) {
                Ok(doc) => reponse(200, json!({"doc": doc, "errors": val.erreurs(&doc)})),
                Err(e) => reponse(200, json!({"doc": null, "errors": [e]})),
            },
            "/api/validate" => {
                let doc = b.get("doc").cloned().unwrap_or(Value::Null);
                reponse(200, json!({"errors": val.erreurs(&doc)}))
            }
            "/api/yaml" => {
                let doc = b.get("doc").cloned().unwrap_or(Value::Null);
                let entete = en::entete_yaml(anglais);
                match serde_norway::to_string(&doc) {
                    Ok(y) => reponse(200, json!({"text": format!("{entete}{y}"), "errors": val.erreurs(&doc)})),
                    Err(e) => reponse(400, json!({"error": e.to_string()})),
                }
            }
            "/api/hash" => {
                let p = txt("password");
                if p.chars().count() < 12 {
                    reponse(400, json!({"error": "mot de passe : 12 caractères minimum"}))
                } else {
                    reponse(200, json!({"hash": crypto::hash_mot_de_passe(&p, None)}))
                }
            }
            "/api/encrypt" => {
                let s = b.get("secrets").cloned().unwrap_or(json!({}));
                let e = crypto::verifier_secrets(&s);
                if !e.is_empty() {
                    reponse(400, json!({"error": e.join(" ; ")}))
                } else {
                    match crypto::chiffrer(&s, &txt("passphrase"), None, None) {
                        Ok(enc) => reponse(200, json!({"secrets": enc})),
                        Err(e) => reponse(400, json!({"error": e})),
                    }
                }
            }
            "/api/decrypt" => match crypto::dechiffrer(b.get("secrets").unwrap_or(&Value::Null), &txt("passphrase")) {
                Ok(s) => reponse(200, json!({"secrets": s})),
                Err(e) => reponse(400, json!({"error": e})),
            },
            "/api/quit" => {
                let _ = req.respond(reponse(200, json!({"ok": true})));
                return Ok(());
            }
            _ => reponse(404, json!({"error": "inconnu"})),
        };
        let _ = req.respond(r);
    }
    Ok(())
}
