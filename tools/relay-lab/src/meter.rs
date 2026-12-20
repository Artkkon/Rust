//! Parent-side sampling. A point-in-time RSS and interval CPU, not peaks.
use crate::Result;
use std::time::Duration;
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};
use tokio::time::{sleep_until, Instant};

pub struct Meter {
    system: System,
    pid: Pid,
    since: Instant,
}

impl Meter {
    pub fn start(pid: u32) -> Result<Self> {
        let mut meter = Self {
            system: System::new(),
            pid: Pid::from_u32(pid),
            since: Instant::now(),
        };
        meter.sample()?;
        meter.since = Instant::now();
        Ok(meter)
    }

    fn sample(&mut self) -> Result<(u64, f32)> {
        if self.system.refresh_processes_specifics(
            ProcessesToUpdate::Some(&[self.pid]),
            true,
            ProcessRefreshKind::new().with_cpu().with_memory(),
        ) != 1
        {
            return Err("relay process unavailable");
        }
        let p = self
            .system
            .process(self.pid)
            .ok_or("relay sample unavailable")?;
        if p.memory() == 0 || !p.cpu_usage().is_finite() {
            return Err("relay metrics unavailable");
        }
        Ok((p.memory(), p.cpu_usage()))
    }

    pub async fn finish(&mut self, phase: &str) -> Result<()> {
        // The operation may finish before the OS can provide a fresh CPU reading.
        let window = Duration::from_millis(600).max(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL);
        sleep_until(self.since + window).await;
        let (rss, cpu) = self.sample()?;
        let elapsed = self.since.elapsed().as_millis();
        println!("SAMPLE phase={phase} window_ms={elapsed} rss_bytes={rss} cpu_pct={cpu:.2}");
        self.since = Instant::now();
        Ok(())
    }
}
