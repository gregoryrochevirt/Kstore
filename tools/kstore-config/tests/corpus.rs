//! Corpus commun avec kstore (tests/config-corpus/corpus.yaml) : même verdict que pydantic pour chaque cas, et
//! vecteur de chiffrement partagé (tests/config-corpus/vecteur-secrets.json).
use std::path::PathBuf;
use std::process::Command;

fn racine() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

#[test]
fn meme_verdict_que_kstore() {
    let exe = env!("CARGO_BIN_EXE_kstore-config");
    let corpus: serde_json::Value = serde_norway::from_str(
        &std::fs::read_to_string(racine().join("tests/config-corpus/corpus.yaml")).unwrap()).unwrap();
    let dir = std::env::temp_dir().join(format!("kstore-config-corpus-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut ecarts = Vec::new();
    for cas in corpus.as_array().unwrap() {
        let nom = cas["name"].as_str().unwrap();
        let mut doc = serde_json::json!({"format": "kstore-config", "version": 1});
        for (k, v) in cas["doc"].as_object().unwrap() {
            doc[k] = v.clone();
        }
        let f = dir.join(format!("{nom}.json"));
        std::fs::write(&f, serde_json::to_string(&doc).unwrap()).unwrap();
        let o = Command::new(exe).arg("validate").arg(&f).output().unwrap();
        if o.status.success() != cas["valid"].as_bool().unwrap() {
            ecarts.push(format!("{nom} : attendu {}, obtenu {} ({})", cas["valid"], o.status.success(),
                                String::from_utf8_lossy(&o.stderr).trim()));
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    assert!(ecarts.is_empty(), "écarts avec kstore :\n{}", ecarts.join("\n"));
}

#[test]
fn exemple_valide() {
    let exe = env!("CARGO_BIN_EXE_kstore-config");
    let o = Command::new(exe).arg("validate").arg(racine().join("docs/exemples/kstore-config-exemple.yaml")).output().unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let o = Command::new(exe).arg("installer-env").arg(racine().join("docs/exemples/kstore-config-exemple.yaml")).output().unwrap();
    let t = String::from_utf8_lossy(&o.stdout);
    assert!(t.contains("KS_HOSTNAME='kstore-exemple'") && t.contains("KS_NET_MASK='255.255.255.0'")
            && t.contains("KS_NET_VLAN='10'") && t.contains("KS_MISSING=''"), "{t}");
}
