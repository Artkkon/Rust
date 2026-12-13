//! Disposable client and independent observer identities in a trusted lab tree.
#[path = "observer_local.rs"]
mod local;
include!("../../examples/observer_lab/identity.rs");

// The controller retains only the client wrapping key across the crash.
pub(super) struct ClientWrap(Zeroizing<Key>);
impl ClientWrap {
    pub fn fresh() -> Self {
        Self(random())
    }
    pub fn send(&self, mut pipe: impl Write) {
        pipe.write_all(&self.0[..]).unwrap();
    }
    pub fn receive(mut pipe: impl Read) -> Self {
        let mut key = Zeroizing::new([0; 32]);
        pipe.read_exact(&mut key[..]).unwrap();
        Self(key)
    }
}

fn private(home: &Path, slot: usize) -> std::path::PathBuf {
    home.join("../../private").join(slot.to_string())
}

// Called in a dedicated local process, before any observer endpoint exists.
pub(super) fn enroll(home: &Path, slot: usize) -> io::Result<()> {
    if slot >= CLIENT {
        return Err(invalid());
    }
    let dir = home.join("identity");
    local::directory(&dir)?;
    let wrap = local::initialize(&private(home, slot))?;
    create(&dir, slot, &wrap)?;
    let pins = open(&dir, slot, &wrap)?.public();
    local::publish(&dir, "public", &pins.concat())
}

pub(super) struct Keys {
    pub client: Identity,
    pub signing: [Key; 6],
    pub transport: [Key; 6],
}
impl Keys {
    pub fn create(root: &Path, wrap: ClientWrap) -> io::Result<Self> {
        let client = root.join("client");
        local::directory(&client)?;
        create(&client, CLIENT, &wrap.0)?;
        local::directory(&root.join("../private"))?;
        let mut pins = Vec::new();
        for slot in 0..CLIENT {
            let home = root.join(format!("observer{slot}"));
            local::directory(&home)?;
            super::observer_process::initialize(&home, slot)?;
            pins.extend(exact::<64>(&home.join("identity/public"))?);
        }
        checked::<348>(&client, "roster", &wrap.0, Some(&pins))?;
        Self::reopen(root, wrap)
    }

    pub fn reopen(root: &Path, wrap: ClientWrap) -> io::Result<Self> {
        let dir = root.join("client");
        let client = open(&dir, CLIENT, &wrap.0)?;
        let pins = checked::<348>(&dir, "roster", &wrap.0, None)?;
        let mut signing = [[0; 32]; 6];
        let mut transport = [[0; 32]; 6];
        for (i, pair) in pins.chunks_exact(64).enumerate() {
            signing[i].copy_from_slice(&pair[..32]);
            transport[i].copy_from_slice(&pair[32..]);
        }
        [signing[CLIENT], transport[CLIENT]] = client.public();
        for i in 0..6 {
            if signing[..i].contains(&signing[i]) || transport[..i].contains(&transport[i]) {
                return Err(invalid());
            }
        }
        Ok(Self {
            client,
            signing,
            transport,
        })
    }

    pub fn provision(&self, slot: usize, original: &[u8], mut pipe: impl Write) {
        assert!(slot < CLIENT);
        pipe.write_all(&original[..172]).unwrap();
        for key in self.signing {
            pipe.write_all(&key).unwrap();
        }
        pipe.write_all(&self.transport[CLIENT]).unwrap();
        pipe.write_all(&self.transport[slot]).unwrap();
    }
}

pub(super) struct Local {
    pub identity: Identity,
    pub head: [u8; 172],
    pub signing: [Key; 6],
    pub client_pin: Key,
}

pub(super) fn restart(
    home: &Path,
    slot: usize,
    initial: Option<&mut dyn Read>,
) -> io::Result<Local> {
    if slot >= CLIENT {
        return Err(invalid());
    }
    let wrap = local::unlock(&private(home, slot))?;
    let dir = home.join("identity");
    let identity = open(&dir, slot, &wrap)?;
    let mut config = [0; 172 + 8 * 32];
    let initial = if let Some(pipe) = initial {
        pipe.read_exact(&mut config)?;
        if config[172 + slot * 32..172 + (slot + 1) * 32] != identity.public()[0]
            || config[396..] != identity.public()[1]
        {
            return Err(invalid());
        }
        Some(config.as_slice())
    } else {
        None
    };
    let data = checked::<456>(&dir, "bootstrap", &wrap, initial)?;
    let head = data[..172].try_into().unwrap();
    let signing =
        std::array::from_fn(|i| data[172 + i * 32..172 + (i + 1) * 32].try_into().unwrap());
    let client_pin = data[364..396].try_into().unwrap();
    if signing[slot] != identity.public()[0] || data[396..] != identity.public()[1] {
        return Err(invalid());
    }
    Ok(Local {
        identity,
        head,
        signing,
        client_pin,
    })
}

#[test]
fn encrypted_identity_is_immutable_and_bound_to_key_and_slot() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let wrap = random();
    create(dir, 0, &wrap).unwrap();
    let file = dir.join("0.dhk");
    let original = fs::read(&file).unwrap();
    let id = open(dir, 0, &wrap).unwrap();
    assert!(id.public() == open(dir, 0, &wrap).unwrap().public());
    assert!(!original
        .windows(32)
        .any(|w| w == id.signing.as_bytes() || w == id.transport.as_bytes()));
    assert!(create(dir, 0, &wrap).is_err());
    assert!(open(dir, 0, &random()).is_err());
    let mut moved = original.clone();
    moved[4] = 1;
    fs::write(dir.join("1.dhk"), &moved).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir.join("1.dhk"), fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert!(open(dir, 1, &wrap).is_err());
    for i in [0, 5, 17, 81] {
        let mut bad = original.clone();
        bad[i] ^= 1;
        fs::write(&file, bad).unwrap();
        assert!(open(dir, 0, &wrap).is_err());
    }
    fs::write(&file, &original[..SIZE - 1]).unwrap();
    assert!(open(dir, 0, &wrap).is_err());
    fs::remove_file(&file).unwrap();
    assert!(open(dir, 0, &wrap).is_err());
    assert!(!file.exists());
}

#[cfg(unix)]
#[test]
fn encrypted_identity_rejects_links_and_broad_permissions() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let wrap = random();
    create(dir, 0, &wrap).unwrap();
    let file = dir.join("0.dhk");
    let other = dir.join("other");
    fs::hard_link(&file, &other).unwrap();
    assert!(open(dir, 0, &wrap).is_err());
    fs::remove_file(&other).unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(open(dir, 0, &wrap).is_err());
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    fs::rename(&file, &other).unwrap();
    symlink(other, &file).unwrap();
    assert!(open(dir, 0, &wrap).is_err());
}

#[test]
fn local_restart_needs_no_client_and_rejects_replaced_files() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("run");
    local::directory(&root).unwrap();
    let home = root.join("observer0");
    let keys = Keys::create(&root, ClientWrap::fresh()).unwrap();
    let mut pins = Vec::new();
    keys.provision(0, &[7; 172], &mut pins);
    let first = restart(&home, 0, Some(&mut pins.as_slice())).unwrap();
    let public = first.identity.public();
    drop(first);
    drop(keys);
    fs::remove_dir_all(root.join("client")).unwrap();
    assert!(restart(&home, 0, None).unwrap().identity.public() == public);
    assert!(restart(&home, 0, Some(&mut pins.as_slice())).is_err());
    assert!(enroll(&home, 0).is_err());
    for path in [
        home.join("identity/bootstrap"),
        home.join("identity/0.dhk"),
        private(&home, 0).join("local.key"),
    ] {
        let saved = Zeroizing::new(fs::read(&path).unwrap());
        let mut bad = saved.clone();
        bad[0] ^= 1;
        fs::write(&path, &bad[..]).unwrap();
        assert!(restart(&home, 0, None).is_err());
        fs::write(&path, &saved[..]).unwrap();
    }
    let key = private(&home, 0).join("local.key");
    fs::remove_file(&key).unwrap();
    assert!(restart(&home, 0, None).is_err());
    assert!(!key.exists());
}

#[cfg(unix)]
#[test]
fn local_wrap_must_be_private_and_unlinked() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let tmp = tempfile::tempdir().unwrap();
    let parent = tmp.path().join("private");
    local::directory(&parent).unwrap();
    let dir = parent.join("0");
    local::initialize(&dir).unwrap();
    let file = dir.join("local.key");
    let other = dir.join("alias");
    fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(local::unlock(&dir).is_err());
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(local::unlock(&dir).is_err());
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    fs::hard_link(&file, &other).unwrap();
    assert!(local::unlock(&dir).is_err());
    fs::remove_file(&other).unwrap();
    fs::rename(&file, &other).unwrap();
    symlink(other, file).unwrap();
    assert!(local::unlock(&dir).is_err());
}

#[test]
fn fresh_runs_have_disjoint_pins_and_cannot_recover_each_others_files() {
    let a = tempfile::tempdir().unwrap();
    let b = tempfile::tempdir().unwrap();
    let first = tempfile::tempdir_in(a.path()).unwrap();
    let second = tempfile::tempdir_in(b.path()).unwrap();
    let wrap = ClientWrap::fresh();
    let saved = ClientWrap(Zeroizing::new(*wrap.0));
    let one = Keys::create(first.path(), wrap).unwrap();
    let two = Keys::create(second.path(), ClientWrap::fresh()).unwrap();
    for pin in one.signing.iter().chain(&one.transport) {
        assert!(!two.signing.contains(pin) && !two.transport.contains(pin));
    }
    assert!(Keys::create(first.path(), ClientWrap::fresh()).is_err());
    assert!(Keys::reopen(first.path(), ClientWrap::fresh()).is_err());
    let reloaded = Keys::reopen(first.path(), saved).unwrap();
    assert!(reloaded.signing == one.signing && reloaded.transport == one.transport);
    for slot in 0..CLIENT {
        let home = first.path().join(format!("observer{slot}"));
        let wrap = local::unlock(&private(&home, slot)).unwrap();
        for index in 0..CLIENT {
            let other = first.path().join(format!("observer{index}/identity"));
            assert_eq!(open(&other, index, &wrap).is_ok(), slot == index);
        }
    }
}
