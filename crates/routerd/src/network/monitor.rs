use super::*;
use serde_json::{json, Value};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::process::Command;

model!(Counters {
    device: String,
    rx_bytes: u64,
    tx_bytes: u64,
    rx_packets: u64,
    tx_packets: u64,
    rx_errors: u64,
    tx_errors: u64,
    rx_drops: u64,
    tx_drops: u64
});
model!(Sample {timestamp:u64,links:Vec<Counters>});

pub(crate) fn sample(c: &RouterConfig) -> Option<Sample> {
    let raw = std::fs::read_to_string("/proc/net/dev").ok()?;
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_millis() as u64;
    Some(Sample {
        timestamp,
        links: parse(c, &raw),
    })
}

fn parse(c: &RouterConfig, raw: &str) -> Vec<Counters> {
    raw.lines()
        .filter_map(|line| {
            let (name, fields) = line.rsplit_once(':')?;
            let device = name.trim();
            if !c.interfaces.values().any(|i| i.device == device)
                && !(device == "gwppp0" && c.network.as_ref()?.access.as_ref()?.pppoe.is_some())
            {
                return None;
            }
            let f = fields
                .split_whitespace()
                .map(str::parse::<u64>)
                .collect::<Result<Vec<_>, _>>()
                .ok()?;
            if f.len() < 16 {
                return None;
            }
            Some(Counters {
                device: device.into(),
                rx_bytes: f[0],
                rx_packets: f[1],
                rx_errors: f[2],
                rx_drops: f[3],
                tx_bytes: f[8],
                tx_packets: f[9],
                tx_errors: f[10],
                tx_drops: f[11],
            })
        })
        .collect()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Probe {
    pub tool: String,
    pub target: String,
}

impl Probe {
    pub(crate) fn validate(&self) -> Result<()> {
        let ip = self.target.parse::<IpAddr>().is_ok();
        ensure!(
            match self.tool.as_str() {
                "ping" | "traceroute" | "route" => ip,
                "dns" => hostname(&self.target),
                _ => false,
            },
            "use an IP address for ping, traceroute or route, or a hostname for dns"
        );
        Ok(())
    }
    pub(crate) async fn run(self) -> Result<Value> {
        static LIMIT: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);
        let _permit = LIMIT.try_acquire()?;
        let (bin, args): (&str, &[&str]) = match self.tool.as_str() {
            "ping" => ("ping", &["-n", "-c", "3", "-W", "1"]),
            "traceroute" => ("traceroute", &["-n", "-m", "16", "-q", "1", "-w", "1"]),
            "route" => {
                return Ok(
                    match tokio::time::timeout(
                        Duration::from_secs(10),
                        super::drift::lookup(self.target.parse()?),
                    )
                    .await?
                    {
                        Ok(output) => json!({"success":true,"output":output}),
                        Err(e) => json!({"success":false,"output":e.to_string()}),
                    },
                )
            }
            "dns" => (
                "dig",
                &["+time=2", "+tries=1", "+noall", "+answer", "+comments"],
            ),
            _ => anyhow::bail!("unsupported diagnostic"),
        };
        let output = tokio::time::timeout(
            Duration::from_secs(12),
            Command::new(bin)
                .args(args)
                .arg(self.target)
                .kill_on_drop(true)
                .output(),
        )
        .await??;
        let mut text = output.stdout;
        text.extend(output.stderr);
        text.truncate(16384);
        Ok(json!({"success":output.status.success(),"output":String::from_utf8_lossy(&text)}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reads_link_counters_and_rejects_arbitrary_arguments() {
        let c = RouterConfig::sample();
        let links = parse(&c, "eth0: 12 2 0 1 0 0 0 0 42 3 1 2 0 0 0 0\nlo: 0 0");
        assert_eq!(
            (links[0].rx_bytes, links[0].tx_bytes, links[0].tx_drops),
            (12, 42, 2)
        );
        for (tool, target) in [
            ("dns", "-f"),
            ("ping", "localhost; true"),
            ("sh", "1.1.1.1"),
            ("route", "default"),
        ] {
            assert!(Probe {
                tool: tool.into(),
                target: target.into()
            }
            .validate()
            .is_err());
        }
    }
}
