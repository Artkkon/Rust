use crate::node_startup;
use std::path::{Path, PathBuf};

#[cfg(windows)]
const NAMES: [&str; 2] = ["decentralhost.exe", "rust.exe"];
#[cfg(not(windows))]
const NAMES: [&str; 2] = ["decentralhost", "rust"];

// The Windows bundle preserves the resources/ prefix of the staged file.
// Prefer that copy over binaries left next to the shell by an older install.
pub(super) fn resolve(
    explicit: Option<PathBuf>,
    resources: Option<&Path>,
    adjacent: Option<&Path>,
    exists: impl Fn(&Path) -> bool,
) -> Result<PathBuf, String> {
    if let Some(path) = explicit {
        return if path.is_absolute() && exists(&path) {
            Ok(path)
        } else {
            Err(
                "DECENTRALHOST_NODE_BIN должен указывать на существующий файл по абсолютному пути."
                    .into(),
            )
        };
    }
    let root = resources.filter(|p| p.is_absolute());
    let beside = adjacent.filter(|p| p.is_absolute());
    let bundled = [root, beside]
        .into_iter()
        .flatten()
        .map(|dir| dir.join("resources").join(NAMES[0]));
    let legacy = [beside, root]
        .into_iter()
        .flatten()
        .flat_map(|dir| NAMES.map(|name| dir.join(name)));
    bundled
        .chain(legacy)
        .find(|path| exists(path))
        .ok_or_else(|| "Файл узла не найден. Проверьте установку DecentralHost.".into())
}

pub(super) fn exit_reason(code: Option<i32>) -> &'static str {
    match code.and_then(|n| u8::try_from(n).ok()) {
        Some(node_startup::OFFERS_UNAVAILABLE) => "offers",
        Some(node_startup::TCP_UNAVAILABLE) => "tcp",
        Some(node_startup::WS_UNAVAILABLE) => "ws",
        _ => "exited",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefer_staged_resource_after_upgrade_and_support_older_layouts() {
        let root = std::env::temp_dir().join("app resources");
        let dir = std::env::temp_dir().join("shell");
        let nested = root.join("resources").join(NAMES[0]);
        let old = dir.join(NAMES[0]);
        let fallback = root.join(NAMES[1]);
        let locate = |available: &[&Path]| {
            resolve(None, Some(&root), Some(&dir), |p| available.contains(&p)).unwrap()
        };
        assert_eq!(locate(&[&old, &nested]), nested);
        assert_eq!(locate(&[&old]), old);
        assert_eq!(locate(&[&fallback]), fallback);
        let packed = dir.join("resources").join(NAMES[0]);
        assert_eq!(
            resolve(None, None, Some(&dir), |p| p == packed).unwrap(),
            packed
        );
    }

    #[test]
    fn explicit_override_is_absolute_and_never_falls_through() {
        let dir = std::env::temp_dir();
        let other = dir.join("another").join(NAMES[0]);
        assert_eq!(
            resolve(Some(other.clone()), Some(&dir), None, |_| true).unwrap(),
            other
        );
        assert!(resolve(Some(other.clone()), Some(&dir), None, |p| p != other).is_err());
        assert!(resolve(Some(NAMES[0].into()), Some(&dir), None, |_| true).is_err());
        assert!(resolve(None, Some(Path::new(".")), None, |_| true).is_err());
        assert!(resolve(None, Some(&dir), Some(&dir), |_| false).is_err());
    }

    #[test]
    fn unknown_and_truncated_exit_codes_never_impersonate_a_specific_failure() {
        assert_eq!(exit_reason(Some(41)), "offers");
        assert_eq!(exit_reason(Some(42)), "tcp");
        assert_eq!(exit_reason(Some(43)), "ws");
        for code in [None, Some(0), Some(1), Some(-1), Some(256 + 41)] {
            assert_eq!(exit_reason(code), "exited");
        }
    }
}
