//! Local display only. These readings do not grant placement eligibility.
use serde::Serialize;
use std::io::Read;
use std::process::{Command, Stdio};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use sysinfo::{System, MINIMUM_CPU_UPDATE_INTERVAL};

#[derive(Clone, Debug, Serialize)]
pub struct Gpu {
    model: String,
    total_mib: Option<u64>,
    free_mib: Option<u64>,
    usage: Option<f32>,
    temperature_c: Option<f32>,
    power_w: Option<f32>,
}

pub struct Readings {
    pub threads: usize,
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub model: Option<String>,
    pub usage: Option<f32>,
    pub gpu: Option<Gpu>,
}

#[derive(Default)]
pub struct Monitor {
    system: System,
    sampled: Option<Instant>,
    usage: Option<f32>,
    pending: Option<JoinHandle<Option<Gpu>>>,
    requested: Option<Instant>,
    gpu: Option<Gpu>,
}

impl Monitor {
    pub fn sample(&mut self) -> Readings {
        if self
            .sampled
            .is_none_or(|t| t.elapsed() >= MINIMUM_CPU_UPDATE_INTERVAL)
        {
            self.system.refresh_cpu_usage();
            self.usage = self
                .sampled
                .and_then(|_| valid_usage(self.system.global_cpu_usage()));
            self.sampled = Some(Instant::now());
        }
        self.system.refresh_memory();
        self.poll_gpu();
        Readings {
            threads: self.system.cpus().len(),
            model: self
                .system
                .cpus()
                .first()
                .map(|cpu| cpu.brand().trim().to_owned())
                .filter(|s| !s.is_empty()),
            usage: self.usage,
            total_bytes: self.system.total_memory(),
            available_bytes: self.system.available_memory(),
            gpu: self.gpu.clone(),
        }
    }

    fn poll_gpu(&mut self) {
        // Discard a completed result left over from a suspended session.
        let expired = self
            .requested
            .is_some_and(|t| t.elapsed() > Duration::from_secs(15));
        if expired {
            self.gpu = None;
        }
        if let Some(task) = self.pending.take() {
            if !task.is_finished() {
                self.pending = Some(task);
                return;
            }
            let result = task.join().ok().flatten();
            if !expired {
                self.gpu = result;
            }
        }
        // Never block the UI or start overlapping probes on repeated refresh.
        if self
            .requested
            .is_some_and(|t| t.elapsed() < Duration::from_secs(4))
        {
            return;
        }
        self.requested = Some(Instant::now());
        self.pending = thread::Builder::new().spawn(probe).ok();
        if self.pending.is_none() {
            self.gpu = None;
        }
    }
}

fn valid_usage(value: f32) -> Option<f32> {
    (0.0..=100.0).contains(&value).then_some(value)
}

fn parse_gpu(output: &str) -> Option<Gpu> {
    let mut lines = output.lines();
    let row = lines.next()?;
    if row.chars().any(char::is_control) {
        return None;
    }
    let mut fields = row.split(',').map(str::trim);
    let model = fields.next()?;
    let total = fields.next()?;
    let free = fields.next()?;
    let (usage, temperature_c, power_w) = match fields.next() {
        None => (None, None, None),
        Some(load) => (
            load.parse().ok().and_then(valid_usage),
            fields
                .next()?
                .parse()
                .ok()
                .filter(|v| (-50.0..=150.0).contains(v)),
            fields
                .next()?
                .parse::<f32>()
                .ok()
                .filter(|v| v.is_finite() && *v >= 0.0),
        ),
    };
    if model.is_empty() || model.len() > 200 || fields.next().is_some() || lines.next().is_some() {
        return None;
    }
    let total_mib = total.parse::<u64>().ok().filter(|v| *v > 0);
    let free_mib = free
        .parse::<u64>()
        .ok()
        .filter(|v| total_mib.is_some_and(|max| *v <= max));
    Some(Gpu {
        model: model.to_owned(),
        total_mib,
        free_mib,
        usage,
        temperature_c,
        power_w,
    })
}

fn probe() -> Option<Gpu> {
    let extended =
        "--query-gpu=name,memory.total,memory.free,utilization.gpu,temperature.gpu,power.draw";
    query(extended, true)
}

fn query(fields: &str, fallback: bool) -> Option<Gpu> {
    // Use fixed driver locations, never the working directory or a shell.
    #[cfg(windows)]
    let mut command = {
        use std::os::windows::process::CommandExt;
        let root = std::path::PathBuf::from(std::env::var_os("SystemRoot")?);
        if !root.is_absolute() {
            return None;
        }
        let mut cmd = Command::new(root.join("System32/nvidia-smi.exe"));
        cmd.creation_flags(0x08000000); // CREATE_NO_WINDOW
        cmd
    };
    #[cfg(not(windows))]
    let mut command = Command::new("/usr/bin/nvidia-smi");
    let mut child = command
        .args(["--id=0", fields, "--format=csv,noheader,nounits"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .ok()?;
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => break,
            // Older drivers may reject the entire query for one unsupported field.
            Ok(Some(_)) if fallback => {
                return query("--query-gpu=name,memory.total,memory.free", false)
            }
            Ok(Some(_)) => return None,
            Ok(None) if start.elapsed() < Duration::from_secs(2) => {
                thread::sleep(Duration::from_millis(40))
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
    let mut output = String::new();
    child
        .stdout
        .take()?
        .take(1025)
        .read_to_string(&mut output)
        .ok()?;
    if output.len() > 1024 {
        return None;
    }
    parse_gpu(&output)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn driver_csv_and_partial_readings() {
        let gpu = parse_gpu("NVIDIA GeForce RTX 4070, 12282, 0\r\n").unwrap();
        assert_eq!(gpu.model, "NVIDIA GeForce RTX 4070");
        assert_eq!((gpu.total_mib, gpu.free_mib), (Some(12282), Some(0)));
        for row in ["GPU, 20, 21", "GPU, N/A, 0", "GPU, 0, 0", "GPU, 20, [N/A]"] {
            assert_eq!(parse_gpu(row).unwrap().free_mib, None);
        }
    }
    #[test]
    fn reject_ambiguous_driver_responses() {
        for row in [
            "",
            ",1,1",
            "GPU,1",
            "GPU,1,1,1",
            "GPU,1,1\nGPU,2,2",
            "GPU\t,1,1",
        ] {
            assert!(parse_gpu(row).is_none());
        }
    }
    #[test]
    fn first_sample_needs_a_baseline() {
        let mut monitor = Monitor::default();
        // Keep this test independent of vendor drivers.
        monitor.requested = Some(Instant::now());
        let first = monitor.sample();
        assert_eq!(first.usage, None);
        thread::sleep(MINIMUM_CPU_UPDATE_INTERVAL + Duration::from_millis(100));
        monitor.requested = Some(Instant::now());
        let next = monitor.sample();
        assert!(next.threads > 0);
        assert!(next.usage.is_some());
    }

    #[test]
    fn independent_gpu_metrics() {
        let gpu = parse_gpu("RTX 4070, 12282, 10520, 0, 37, 23.45").unwrap();
        assert_eq!(
            (gpu.usage, gpu.temperature_c, gpu.power_w),
            (Some(0.0), Some(37.0), Some(23.45))
        );
        let gpu = parse_gpu("GPU, 20, 0, 101, N/A, NaN").unwrap();
        assert_eq!(
            (gpu.usage, gpu.temperature_c, gpu.power_w),
            (None, None, None)
        );
        assert_eq!(gpu.free_mib, Some(0));
        assert_eq!(parse_gpu("GPU,20,5,50,40,[N/A]").unwrap().usage, Some(50.0));
        assert!(parse_gpu("GPU,20,5,50,40").is_none());
    }

    #[test]
    fn temperature_accepts_decimals_and_keeps_other_sensors_independent() {
        for (raw, expected) in [
            ("37", Some(37.0)),
            ("37.00", Some(37.0)),
            ("37.50", Some(37.5)),
            ("0", Some(0.0)),
            ("-50", Some(-50.0)),
            ("150", Some(150.0)),
            ("-50.1", None),
            ("150.1", None),
            ("N/A", None),
            ("[N/A]", None),
            ("NaN", None),
            ("inf", None),
            ("", None),
            ("37x", None),
        ] {
            let gpu = parse_gpu(&format!("GPU, 12282, 10520, 0, {raw}, 28.90\r\n")).unwrap();
            assert_eq!(gpu.temperature_c, expected, "{raw}");
            assert_eq!((gpu.usage, gpu.power_w), (Some(0.0), Some(28.9)));
        }
    }

    #[test]
    fn cpu_usage_bounds() {
        for v in [f32::NAN, f32::INFINITY, -1.0, 100.1] {
            assert_eq!(valid_usage(v), None);
        }
        for v in [0.0, 12.5, 100.0] {
            assert_eq!(valid_usage(v), Some(v));
        }
    }
}
