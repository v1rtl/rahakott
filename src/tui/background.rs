use std::{
    fs::{self, File},
    io::ErrorKind,
    os::unix::{fs::OpenOptionsExt, process::CommandExt},
    process::{Command, Stdio},
    time::Duration,
};

use anyhow::{Context, Result, bail};
use tokio::{net::UnixStream, time};

use crate::config::Paths;

pub fn lock(paths: &Paths) -> Result<File> {
    fs::create_dir_all(paths.socket.parent().unwrap())?;
    let file = File::options().create(true).append(true).mode(0o600).open(paths.socket.with_extension("lock"))?;
    file.try_lock().context("another rahakott daemon is already running")?;
    Ok(file)
}

pub async fn ensure(paths: &Paths) -> Result<()> {
    match UnixStream::connect(&paths.socket).await {
        Ok(_) => return Ok(()),
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::ConnectionRefused) => {}
        Err(e) => return Err(e.into()),
    }
    let home = paths.socket.parent().unwrap();
    fs::create_dir_all(home)?;
    let path = home.join("daemon.log");
    let log = File::options().create(true).append(true).mode(0o600).open(&path)?;
    let mut child = Command::new(std::env::current_exe()?)
        .arg("--home")
        .arg(home)
        .arg("daemon")
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(log)
        .spawn()
        .context("starting rahakott daemon")?;
    // A competing launch may win the lock, so wait for the socket even if our child exits.
    for _ in 0..100 {
        time::sleep(Duration::from_millis(50)).await;
        if UnixStream::connect(&paths.socket).await.is_ok() {
            std::thread::spawn(move || {
                let _ = child.wait();
            });
            return Ok(());
        }
    }
    let _ = child.try_wait();
    bail!("daemon did not become ready; see {}", path.display())
}
