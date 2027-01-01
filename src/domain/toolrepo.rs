use serde::Deserialize;

#[derive(Clone, Debug, Default, Deserialize)]
pub struct ToolEntry {
    #[serde(rename = "type", default)]
    pub kind: u32,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub alias: String,
    #[serde(default)]
    pub alias_zhcn: String,
    #[serde(default)]
    pub ver: String,
    #[serde(default)]
    pub exec: String,
    #[serde(default)]
    pub uri: String,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub category_zhcn: String,
    #[serde(default)]
    pub pkgtype: String,
    #[serde(default)]
    pub pkgtype_zhcn: String,
    #[serde(default)]
    pub descript: String,
    #[serde(default)]
    pub descript_zhcn: String,
    #[serde(default)]
    pub icon: String,
    #[serde(default)]
    pub sha256: String,
}

impl ToolEntry {
    pub fn display_name(&self) -> &str {
        let zh = self.alias_zhcn.trim();
        if !zh.is_empty() {
            zh
        } else if !self.alias.trim().is_empty() {
            self.alias.trim()
        } else {
            self.name.trim()
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct ToolRepo {
    #[serde(default)]
    pub release: String,
    #[serde(default)]
    pub tools: Vec<ToolEntry>,
}

impl ToolRepo {
    pub fn embedded() -> &'static Self {
        static REPO: std::sync::LazyLock<ToolRepo> = std::sync::LazyLock::new(|| {
            let mut repo: ToolRepo =
                serde_json::from_str(include_str!("../../assets/data/toolrepo.json"))
                    .expect("embedded asset assets/data/toolrepo.json must be valid");
            repo.fix_shared_icons();
            repo
        });
        &REPO
    }

    pub fn load(manifest: &std::path::Path) -> Option<Self> {
        let text = std::fs::read_to_string(manifest).ok()?;
        let mut repo: Self = serde_json::from_str(&text).ok()?;
        repo.reconcile();
        Some(repo)
    }

    /// Normalizes a loaded repository and restores embedded aliases missing from older manifests.
    pub(crate) fn reconcile(&mut self) {
        self.fix_shared_icons();
        let embedded = Self::embedded();
        for entry in &embedded.tools {
            if !self
                .tools
                .iter()
                .any(|existing| existing.name.eq_ignore_ascii_case(&entry.name))
            {
                self.tools.push(entry.clone());
            }
        }
    }

    fn fix_shared_icons(&mut self) {
        let shared_processhacker_icon = self
            .tools
            .iter()
            .find(|entry| entry.name.eq_ignore_ascii_case("processhacker64"))
            .map(|entry| entry.icon.trim())
            .filter(|icon| !icon.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| "revtools/processhacker.ico".to_owned());
        for entry in &mut self.tools {
            if entry.name.eq_ignore_ascii_case("processhacker32") && entry.icon.trim().is_empty() {
                entry.icon = shared_processhacker_icon.clone();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_repo_contains_x64dbg_and_ida_64bit_entries() {
        let repo = ToolRepo::embedded();
        let x64dbg = repo
            .tools
            .iter()
            .find(|entry| entry.name == "x64dbg64")
            .expect("x64dbg64 entry");
        assert_eq!(x64dbg.exec, "x64dbg/x64/x64dbg.exe");
        assert_eq!(x64dbg.uri, "x64dbg.zip");
        let ida = repo
            .tools
            .iter()
            .find(|entry| entry.name == "ida64")
            .expect("ida64 entry");
        assert_eq!(ida.exec, "IDA/ida64.exe");
        assert_eq!(ida.uri, "IDA.zip");
    }

    #[test]
    fn load_restores_missing_embedded_entries_from_older_manifests() {
        let dir = tempfile::tempdir().expect("tempdir");
        let manifest = dir.path().join("toolrepo.json");
        std::fs::write(
            &manifest,
            r#"{"release":"old","tools":[{"type":0,"name":"x64dbg32","exec":"x64dbg/x32/x32dbg.exe","uri":"x64dbg.zip"}]}"#,
        )
        .expect("write manifest");
        let repo = ToolRepo::load(&manifest).expect("load manifest");
        assert!(repo.tools.iter().any(|entry| entry.name == "x64dbg64"));
        assert!(repo.tools.iter().any(|entry| entry.name == "ida64"));
    }
}
