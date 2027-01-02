use Error::InvalidConfig;
use proxyforge_protocol::{Error, id, token};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};
use uuid::Uuid;

#[derive(Deserialize, Serialize, Clone)]
pub struct Config {
    pub controller: String,
    pub instance_id: String,
    #[serde(default)]
    pub allow_insecure: bool,
    pub ca_file: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
}

fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}
pub fn lock(path: &Path) -> Result<File, Error> {
    DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(parent(path))
        .map_err(|_| InvalidConfig)?;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path.with_extension("lock"))
        .map_err(|_| InvalidConfig)?;
    lock.try_lock().map_err(|_| Error::Busy)?;
    Ok(lock)
}
pub(crate) fn read_private(path: &Path, limit: u64) -> Result<Vec<u8>, Error> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| InvalidConfig)?;
    let meta = file.metadata().map_err(|_| InvalidConfig)?;
    if !meta.is_file() || meta.permissions().mode() & 0o777 != 0o600 || meta.len() > limit {
        return Err(InvalidConfig);
    }
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| InvalidConfig)?;
    if bytes.len() as u64 > limit {
        return Err(InvalidConfig);
    }
    Ok(bytes)
}
impl Config {
    pub fn load(path: &Path) -> Result<Self, Error> {
        let config: Self =
            serde_json::from_slice(&read_private(path, 65536)?).map_err(|_| InvalidConfig)?;
        if !id(&config.instance_id)
            || !config.agent_id.as_deref().is_some_and(id)
            || !config.token.as_deref().is_some_and(|s| token(s, "pfagt_"))
        {
            return Err(InvalidConfig);
        }
        Ok(config)
    }

    pub fn save(&self, path: &Path) -> Result<(), Error> {
        write_private(path, &serde_json::to_vec(self).map_err(|_| InvalidConfig)?)
    }
}
pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    let temp = parent(path).join(format!(".{}", Uuid::new_v4().simple()));
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&temp)
        .map_err(|_| InvalidConfig)?;
    let mut write = || -> std::io::Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&temp, path)?;
        File::open(parent(path))?.sync_all()
    };
    if write().is_err() {
        let _ = fs::remove_file(temp);
        return Err(InvalidConfig);
    }
    Ok(())
}
