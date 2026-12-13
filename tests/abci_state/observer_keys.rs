//! Single-run custody for the loopback lab. The controller owns six
//! independent wrapping keys. No passphrase or long-lived root is stored.
use chacha20poly1305::{
    aead::{AeadInPlace, KeyInit},
    ChaCha20Poly1305,
};
use ed25519_dalek::SigningKey;
use rand::{rngs::OsRng, RngCore};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::Path,
};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

type Key = [u8; 32];
const CLIENT: usize = 5;
const SIZE: usize = 4 + 1 + 12 + 64 + 16;
const DOMAIN: &[u8] = b"DecentralHost/RecoveryLab/local-identity/v1\0";

pub(super) struct Identity {
    pub signing: SigningKey,
    pub transport: StaticSecret,
}

impl Identity {
    fn public(&self) -> [Key; 2] {
        [
            self.signing.verifying_key().to_bytes(),
            PublicKey::from(&self.transport).to_bytes(),
        ]
    }
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid encrypted observer identity",
    )
}

fn random<const N: usize>() -> Zeroizing<[u8; N]> {
    let mut buf = Zeroizing::new([0; N]);
    OsRng
        .try_fill_bytes(&mut buf[..])
        .expect("OS entropy unavailable");
    buf
}

fn create(dir: &Path, slot: usize, wrap: &Key) -> io::Result<()> {
    let mut data = b"DHK1".to_vec();
    data.push(slot as u8);
    let nonce = random::<12>();
    let mut secrets = random::<64>();
    let aad = [DOMAIN, &data].concat();
    let tag = ChaCha20Poly1305::new(wrap.into())
        .encrypt_in_place_detached((&*nonce).into(), &aad, &mut secrets[..])
        .map_err(|_| invalid())?;
    data.extend_from_slice(&nonce[..]);
    data.extend_from_slice(&secrets[..]);
    data.extend_from_slice(&tag);
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(&data)?;
    tmp.as_file().sync_all()?;
    tmp.persist_noclobber(dir.join(format!("{slot}.dhk")))
        .map_err(|e| e.error)?;
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    Ok(())
}

fn open(dir: &Path, slot: usize, wrap: &Key) -> io::Result<Identity> {
    let path = dir.join(format!("{slot}.dhk"));
    if !fs::symlink_metadata(dir)?.is_dir() || !fs::symlink_metadata(&path)?.is_file() {
        return Err(invalid());
    }
    let file = File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() != SIZE as u64 {
        return Err(invalid());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.mode() & 0o077 != 0 || meta.nlink() != 1 {
            return Err(invalid());
        }
    }
    let mut data = [0; SIZE];
    (&file).read_exact(&mut data)?;
    if &data[..4] != b"DHK1" || data[4] as usize != slot {
        return Err(invalid());
    }
    let aad = [DOMAIN, &data[..5]].concat();
    let mut plain = Zeroizing::new([0; 64]);
    plain.copy_from_slice(&data[17..81]);
    ChaCha20Poly1305::new(wrap.into())
        .decrypt_in_place_detached(
            (&data[5..17]).into(),
            &aad,
            &mut plain[..],
            (&data[81..]).into(),
        )
        .map_err(|_| invalid())?;
    Ok(Identity {
        signing: SigningKey::from_bytes(plain[..32].try_into().unwrap()),
        transport: StaticSecret::from(<Key>::try_from(&plain[32..]).unwrap()),
    })
}

pub(super) struct Wraps([Zeroizing<Key>; 6]);
impl Wraps {
    pub fn fresh() -> Self {
        Self(std::array::from_fn(|_| random()))
    }
    pub fn send(&self, mut pipe: impl Write) {
        for wrap in &self.0 {
            pipe.write_all(&wrap[..]).unwrap();
        }
    }
    pub fn receive(mut pipe: impl Read) -> Self {
        Self(std::array::from_fn(|_| {
            let mut wrap = Zeroizing::new([0; 32]);
            pipe.read_exact(&mut wrap[..]).unwrap();
            wrap
        }))
    }
}

pub(super) struct Keys {
    pub client: Identity,
    pub signing: [Key; 6],
    pub transport: [Key; 6],
    wraps: Wraps,
}
impl Keys {
    pub fn create(root: &Path, wraps: Wraps) -> io::Result<Self> {
        let dir = root.join("observer-keys");
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&dir)?;
        for (i, key) in wraps.0.iter().enumerate() {
            create(&dir, i, key)?;
        }
        Self::reopen(root, wraps)
    }

    pub fn reopen(root: &Path, wraps: Wraps) -> io::Result<Self> {
        let dir = root.join("observer-keys");
        let mut signing = [[0; 32]; 6];
        let mut transport = [[0; 32]; 6];
        for i in 0..6 {
            let [ed, dh] = open(&dir, i, &wraps.0[i])?.public();
            if signing[..i].contains(&ed) || transport[..i].contains(&dh) {
                return Err(invalid());
            }
            signing[i] = ed;
            transport[i] = dh;
        }
        Ok(Self {
            client: open(&dir, CLIENT, &wraps.0[CLIENT])?,
            signing,
            transport,
            wraps,
        })
    }

    pub fn observer(&self, root: &Path, slot: usize) -> Identity {
        open(&root.join("observer-keys"), slot, &self.wraps.0[slot]).unwrap()
    }

    // Only the assigned wrapping key and public pins cross this private pipe.
    pub fn provision(&self, slot: usize, mut pipe: impl Write) {
        assert!(slot < CLIENT);
        pipe.write_all(&self.wraps.0[slot][..]).unwrap();
        for key in self.signing {
            pipe.write_all(&key).unwrap();
        }
        pipe.write_all(&self.transport[CLIENT]).unwrap();
        pipe.write_all(&self.transport[slot]).unwrap();
    }
}

pub(super) fn receive(slot: usize, mut pipe: impl Read) -> (Identity, [Key; 6], Key) {
    assert!(slot < CLIENT);
    let mut wrap = Zeroizing::new([0; 32]);
    pipe.read_exact(&mut wrap[..]).unwrap();
    let local = open(Path::new("../observer-keys"), slot, &wrap).unwrap();
    let mut next = || {
        let mut key = [0; 32];
        pipe.read_exact(&mut key).unwrap();
        key
    };
    let signing: [Key; 6] = std::array::from_fn(|_| next());
    let client = next();
    assert!(local.public() == [signing[slot], next()]);
    (local, signing, client)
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
fn fresh_runs_have_disjoint_pins_and_cannot_recover_each_others_files() {
    let a = tempfile::tempdir().unwrap();
    let b = tempfile::tempdir().unwrap();
    let first = Keys::create(a.path(), Wraps::fresh()).unwrap();
    let other = Keys::create(b.path(), Wraps::fresh()).unwrap();
    for pin in first.signing.iter().chain(&first.transport) {
        assert!(!other.signing.contains(pin) && !other.transport.contains(pin));
    }
    assert!(Keys::create(a.path(), Wraps::fresh()).is_err());
    assert!(Keys::reopen(a.path(), other.wraps).is_err());
    let saved = Keys::reopen(a.path(), first.wraps).unwrap();
    assert!(saved.signing == first.signing && saved.transport == first.transport);
    for slot in 0..CLIENT {
        let mut pipe = Zeroizing::new(Vec::new());
        saved.provision(slot, &mut *pipe);
        assert_eq!(pipe.len(), 32 * (1 + 6 + 2));
        let wrap: &Key = pipe[..32].try_into().unwrap();
        for index in 0..=CLIENT {
            let unlocked = open(&a.path().join("observer-keys"), index, wrap);
            assert_eq!(unlocked.is_ok(), slot == index);
        }
    }
}
