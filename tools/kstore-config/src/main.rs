//! kstore-config — appli autonome (hors ligne, indépendante de kstore) pour créer, ouvrir, vérifier et enregistrer
//! le fichier de configuration de kstore (format kstore-config, version 1).
//! Licence AGPL-3.0-or-later. Auteurs : Gregory Roche et Claude Code.
//!
//! Sans argument : interface web locale (127.0.0.1, port libre, navigateur ouvert), formulaires par section générés
//! depuis le schéma publié, validation par les mêmes règles que kstore.

mod crypto;
mod en;
mod installer;
mod regles;
mod ui;

use std::io::{Read, Write};
use std::process::ExitCode;

const AIDE: &str = "kstore-config 1.7.2 — fichier de configuration de kstore (AGPL-3.0-or-later)

Usage :
  kstore-config [ui] [--port N] [--no-browser]   interface locale (formulaires par section)
  kstore-config validate <fichier>               vérifie un fichier (YAML ou JSON) ; code retour 1 si invalide
  kstore-config schema                           affiche le schéma JSON du format
  kstore-config hash-password                    hash scrypt (champ admin.password_hash), mot de passe lu sur stdin
  kstore-config installer-env <fichier>          réponses de l'assistant d'installation de l'ISO (affectations shell)
  kstore-config installer-check <règle> <valeur> [<valeur2>]   contrôle d'une réponse de l'assistant de l'ISO
  kstore-config installer-merge [--base <f>] --out <f> clé=valeur…  fichier final de l'installation
  kstore-config to-json <fichier>                YAML → JSON (contrôle)
  kstore-config --version
";

fn lire(chemin: &str) -> Result<String, String> {
    std::fs::read_to_string(chemin).map_err(|e| format!("{chemin} : {e}"))
}

fn main() -> ExitCode {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let cmd = a.first().map(String::as_str).unwrap_or("ui");
    match cmd {
        "--version" | "-V" => {
            println!("kstore-config {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        "-h" | "--help" | "help" => {
            print!("{AIDE}");
            ExitCode::SUCCESS
        }
        "schema" => {
            print!("{}", regles::SCHEMA);
            ExitCode::SUCCESS
        }
        "validate" | "to-json" | "installer-env" if a.len() == 2 => {
            let doc = match lire(&a[1]).and_then(|t| regles::yaml_vers_json(&t)) {
                Ok(d) => d,
                Err(e) => {
                    if cmd == "installer-env" {
                        print!("{}", installer::env(&serde_json::Value::Null, &[e]));
                    } else {
                        eprintln!("{e}");
                    }
                    return ExitCode::from(1);
                }
            };
            let erreurs = regles::Validateur::new().erreurs(&doc);
            match cmd {
                "to-json" => println!("{}", serde_json::to_string_pretty(&doc).unwrap()),
                "installer-env" => print!("{}", installer::env(&doc, &erreurs)),
                _ => {
                    // sortie en français par défaut, en anglais sous LANG=en* (LC_ALL / LC_MESSAGES prioritaires)
                    let en = en::cli_en();
                    if erreurs.is_empty() {
                        println!("{}", if en { format!("{}: valid", a[1]) } else { format!("{} : valide", a[1]) });
                    }
                    for e in &erreurs {
                        eprintln!("{}", if en { en::traduire(e) } else { e.clone() });
                    }
                }
            }
            if erreurs.is_empty() { ExitCode::SUCCESS } else { ExitCode::from(1) }
        }
        "installer-check" if a.len() >= 3 => match installer::check(&a[1], &a[2], a.get(3).map(String::as_str).unwrap_or("")) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("{e}");
                ExitCode::from(1)
            }
        },
        "installer-merge" => {
            let (mut base, mut out, mut kv) = (None, None, Vec::new());
            let mut i = 1;
            while i < a.len() {
                match a[i].as_str() {
                    "--base" if i + 1 < a.len() => { base = Some(a[i + 1].clone()); i += 1; }
                    "--out" if i + 1 < a.len() => { out = Some(a[i + 1].clone()); i += 1; }
                    x => match x.split_once('=') {
                        Some((k, v)) => kv.push((k.to_string(), v.to_string())),
                        None => { eprintln!("argument inattendu : {x}"); return ExitCode::from(2); }
                    },
                }
                i += 1;
            }
            let Some(out) = out else { eprint!("{AIDE}"); return ExitCode::from(2) };
            let b = match base.as_deref().map(|f| lire(f).and_then(|t| regles::yaml_vers_json(&t))).transpose() {
                Ok(b) => b,
                Err(e) => { eprintln!("{e}"); return ExitCode::from(1); }
            };
            let doc = installer::merge(b, &kv);
            let erreurs = regles::Validateur::new().erreurs(&doc);
            if !erreurs.is_empty() {
                for e in erreurs { eprintln!("{e}"); }
                return ExitCode::from(1);
            }
            let texte = format!("# Fichier de configuration kstore écrit par l'assistant d'installation.\n{}",
                                serde_norway::to_string(&doc).unwrap());
            match std::fs::write(&out, texte) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => { eprintln!("{out} : {e}"); ExitCode::from(1) }
            }
        }
        "hash-password" => {
            let mut s = String::new();
            if std::io::stdin().read_to_string(&mut s).is_err() {
                return ExitCode::from(2);
            }
            let mdp = s.trim_end_matches(['\n', '\r']);
            if mdp.chars().count() < 12 {
                eprintln!("mot de passe : 12 caractères minimum");
                return ExitCode::from(1);
            }
            println!("{}", crypto::hash_mot_de_passe(mdp, None));
            let _ = std::io::stdout().flush();
            ExitCode::SUCCESS
        }
        "ui" | "--port" | "--no-browser" => {
            let mut port = 0u16;
            let mut nav = true;
            let mut i = if cmd == "ui" { 1 } else { 0 };
            while i < a.len() {
                match a[i].as_str() {
                    "--port" if i + 1 < a.len() => {
                        port = a[i + 1].parse().unwrap_or(0);
                        i += 1;
                    }
                    "--no-browser" => nav = false,
                    _ => {}
                }
                i += 1;
            }
            match ui::servir(port, nav) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("{e}");
                    ExitCode::from(1)
                }
            }
        }
        _ => {
            eprint!("{AIDE}");
            ExitCode::from(2)
        }
    }
}
