// Shared by the standalone lab and the process harness. The caller supplies local storage.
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

pub(crate) struct Identity {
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

fn exact<const N: usize>(path: &Path) -> io::Result<[u8; N]> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.len() != N as u64 {
        return Err(invalid());
    }
    let mut bytes = [0; N];
    File::open(path)?.read_exact(&mut bytes)?;
    Ok(bytes)
}

// Authenticate a fixed-size public configuration under the local key.
// Each domain is written once, with a fresh nonce and no overwrite.
fn checked<const N: usize>(
    dir: &Path,
    name: &str,
    key: &Key,
    initial: Option<&[u8]>,
) -> io::Result<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new(key.into());
    let aad = [
        b"DecentralHost/RecoveryLab/local-pins/v1\0".as_slice(),
        name.as_bytes(),
    ]
    .concat();
    if let Some(data) = initial {
        if data.len() + 28 != N {
            return Err(invalid());
        }
        let nonce = random::<12>();
        let mut buf = nonce.to_vec();
        buf.extend_from_slice(data);
        let tag = cipher
            .encrypt_in_place_detached((&*nonce).into(), &aad, &mut buf[12..])
            .map_err(|_| invalid())?;
        buf.extend_from_slice(&tag);
        local::publish(dir, name, &buf)?;
    }
    let bytes = exact::<N>(&dir.join(name))?;
    let mut data = bytes[12..N - 16].to_vec();
    cipher
        .decrypt_in_place_detached(
            (&bytes[..12]).into(),
            &aad,
            &mut data,
            (&bytes[N - 16..]).into(),
        )
        .map_err(|_| invalid())?;
    Ok(data)
}
