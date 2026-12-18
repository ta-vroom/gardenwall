use anyhow::{Context, Result};
use clap::Parser;
use routerd::{
    cli::{run_with_loader, CtlArgs},
    types::RouterConfig,
};
use std::path::Path;

/// Manage Gardenwall. Local configuration files may be CBOR or trusted Pkl modules.
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[command(flatten)]
    args: CtlArgs,
}

fn load(path: &Path) -> Result<RouterConfig> {
    if path.extension().is_none_or(|ext| ext != "pkl") {
        return RouterConfig::load_cbor(path);
    }
    let value = pklr::eval_to_json(&path.canonicalize()?)
        .map_err(|e| anyhow::anyhow!("{e}"))
        .with_context(|| format!("evaluating {}", path.display()))?;
    let config: RouterConfig = serde_json::from_value(value)?;
    config.validate()?;
    Ok(config)
}

#[tokio::main]
async fn main() -> Result<()> {
    run_with_loader(Cli::parse().args, load).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config_dir() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config")
    }

    #[test]
    fn declarative_examples_match_native_defaults() {
        assert_eq!(
            load(&config_dir().join("router.pkl")).unwrap(),
            RouterConfig::sample()
        );
        let tmp = tempfile::tempdir().unwrap();
        for base in [config_dir(), config_dir().join("../image/factory")] {
            for entry in std::fs::read_dir(base).unwrap() {
                let path = entry.unwrap().path();
                if path.extension().is_some_and(|ext| ext == "pkl") {
                    std::fs::copy(&path, tmp.path().join(path.file_name().unwrap())).unwrap();
                }
            }
        }
        let cfg = load(&tmp.path().join("router.pkl")).unwrap();
        assert_eq!(cfg, RouterConfig::factory("eth0", "eth1"));
        let snapshot = tmp.path().join("router.cbor");
        std::fs::write(&snapshot, cfg.to_cbor().unwrap()).unwrap();
        assert_eq!(load(&snapshot).unwrap(), cfg);
    }
    #[test]
    fn pklr_enforces_schema_cross_field_constraints() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        std::fs::copy(config_dir().join("schema.pkl"), dir.join("schema.pkl")).unwrap();

        let eval = |name: &str, body: &str| -> std::result::Result<serde_json::Value, String> {
            let p = dir.join(format!("{name}.pkl"));
            std::fs::write(&p, body).unwrap();
            pklr::eval_to_json(&p).map_err(|e| e.to_string())
        };

        let valid = r#"
amends "schema.pkl"

interfaces {
  ["wan0"] {
    device = "eth0"
    addresses = new { "203.0.113.2/30" }
    zone = "wan"
  }
  ["lan0"] {
    device = "eth1"
    addresses = new { "10.10.0.1/24" }
    zone = "lan"
    fastPath = true
  }
}

routing {
  asn = 65001
  routerId = "10.10.0.1"
  prefixLists = new {
    new {
      name = "PL_IN"
      entries = new {
        new { seq = 10; action = "permit"; prefix = "10.0.0.0/8"; ge = 8; le = 24 }
      }
    }
  }
  routeMaps = new {
    new {
      name = "RM_IN"
      rules = new {
        new { seq = 10; action = "permit"; matchPrefixList = "PL_IN"; setLocalPref = 200 }
      }
    }
  }
  neighbors = new {
    new { peerIp = "203.0.113.1"; remoteAsn = 64512; importPolicy = "RM_IN"; exportPolicy = "RM_IN" }
  }
}

firewallRules = new {
  new { name = "ssh"; chain = "input"; action = "accept"; srcCidr = "10.0.0.0/8"; dstPort = 22; protocol = "tcp" }
  new { name = "ping"; chain = "input"; action = "accept"; srcCidr = "10.0.0.0/8"; protocol = "icmp" }
}

snatRules = new {
  new { outboundInterface = "wan0"; srcCidr = "10.10.0.0/24" }
}
"#;
        let json = eval("valid", valid).expect("valid config should pass pklr constraints");
        let parsed: RouterConfig =
            serde_json::from_value(json).expect("hidden fields must be omitted from JSON");
        assert_eq!(parsed.routing.prefix_lists.len(), 1);

        let base_ifaces = r#"
amends "schema.pkl"
interfaces {
  ["wan0"] { device = "eth0"; addresses = new { "203.0.113.2/30" }; zone = "wan" }
}
routing { asn = 65001; routerId = "10.10.0.1" }
"#;

        let cases: &[(&str, &str)] = &[
            (
                "empty_ifaces",
                r#"
amends "schema.pkl"
interfaces {}
routing { asn = 65001; routerId = "10.10.0.1" }
"#,
            ),
            (
                "unknown_snat_iface",
                r#"
amends "schema.pkl"
interfaces {
  ["wan0"] { device = "eth0"; addresses = new { "203.0.113.2/30" }; zone = "wan" }
}
routing { asn = 65001; routerId = "10.10.0.1" }
snatRules = new { new { outboundInterface = "missing"; srcCidr = "10.0.0.0/8" } }
"#,
            ),
            (
                "snat_on_fastpath",
                r#"
amends "schema.pkl"
interfaces {
  ["wan0"] { device = "eth0"; addresses = new { "203.0.113.2/30" }; zone = "wan"; fastPath = true }
}
routing { asn = 65001; routerId = "10.10.0.1" }
snatRules = new { new { outboundInterface = "wan0"; srcCidr = "10.0.0.0/8" } }
"#,
            ),
            (
                "unknown_import_policy",
                r#"
amends "schema.pkl"
interfaces { ["wan0"] { device = "eth0"; addresses = new { "203.0.113.2/30" }; zone = "wan" } }
routing {
  asn = 65001; routerId = "10.10.0.1"
  neighbors = new { new { peerIp = "203.0.113.1"; remoteAsn = 64512; importPolicy = "NO_SUCH_RM" } }
}
"#,
            ),
            (
                "unknown_export_policy",
                r#"
amends "schema.pkl"
interfaces { ["wan0"] { device = "eth0"; addresses = new { "203.0.113.2/30" }; zone = "wan" } }
routing {
  asn = 65001; routerId = "10.10.0.1"
  neighbors = new { new { peerIp = "203.0.113.1"; remoteAsn = 64512; exportPolicy = "NO_SUCH_RM" } }
}
"#,
            ),
            (
                "unknown_prefix_list_ref",
                r#"
amends "schema.pkl"
interfaces { ["wan0"] { device = "eth0"; addresses = new { "203.0.113.2/30" }; zone = "wan" } }
routing {
  asn = 65001; routerId = "10.10.0.1"
  routeMaps = new {
    new { name = "RM"; rules = new { new { seq = 10; action = "permit"; matchPrefixList = "MISSING_PL" } } }
  }
}
"#,
            ),
            (
                "dup_prefix_list_name",
                r#"
amends "schema.pkl"
interfaces { ["wan0"] { device = "eth0"; addresses = new { "203.0.113.2/30" }; zone = "wan" } }
routing {
  asn = 65001; routerId = "10.10.0.1"
  prefixLists = new { new { name = "PL" }; new { name = "PL" } }
}
"#,
            ),
            (
                "dup_route_map_name",
                r#"
amends "schema.pkl"
interfaces { ["wan0"] { device = "eth0"; addresses = new { "203.0.113.2/30" }; zone = "wan" } }
routing {
  asn = 65001; routerId = "10.10.0.1"
  routeMaps = new { new { name = "RM" }; new { name = "RM" } }
}
"#,
            ),
            (
                "dup_pl_seq",
                r#"
amends "schema.pkl"
interfaces { ["wan0"] { device = "eth0"; addresses = new { "203.0.113.2/30" }; zone = "wan" } }
routing {
  asn = 65001; routerId = "10.10.0.1"
  prefixLists = new {
    new {
      name = "PL"
      entries = new {
        new { seq = 10; action = "permit"; prefix = "10.0.0.0/8" }
        new { seq = 10; action = "deny"; prefix = "192.168.0.0/16" }
      }
    }
  }
}
"#,
            ),
            (
                "dup_rm_seq",
                r#"
amends "schema.pkl"
interfaces { ["wan0"] { device = "eth0"; addresses = new { "203.0.113.2/30" }; zone = "wan" } }
routing {
  asn = 65001; routerId = "10.10.0.1"
  routeMaps = new {
    new {
      name = "RM"
      rules = new {
        new { seq = 10; action = "permit" }
        new { seq = 10; action = "deny" }
      }
    }
  }
}
"#,
            ),
            (
                "ge_gt_le",
                r#"
amends "schema.pkl"
interfaces { ["wan0"] { device = "eth0"; addresses = new { "203.0.113.2/30" }; zone = "wan" } }
routing {
  asn = 65001; routerId = "10.10.0.1"
  prefixLists = new {
    new { name = "PL"; entries = new { new { seq = 10; action = "permit"; prefix = "10.0.0.0/8"; ge = 25; le = 24 } } }
  }
}
"#,
            ),
            (
                "ge_lt_plen",
                r#"
amends "schema.pkl"
interfaces { ["wan0"] { device = "eth0"; addresses = new { "203.0.113.2/30" }; zone = "wan" } }
routing {
  asn = 65001; routerId = "10.10.0.1"
  prefixLists = new {
    new { name = "PL"; entries = new { new { seq = 10; action = "permit"; prefix = "10.10.0.0/16"; ge = 8 } } }
  }
}
"#,
            ),
            (
                "le_gt_32",
                r#"
amends "schema.pkl"
interfaces { ["wan0"] { device = "eth0"; addresses = new { "203.0.113.2/30" }; zone = "wan" } }
routing {
  asn = 65001; routerId = "10.10.0.1"
  prefixLists = new {
    new { name = "PL"; entries = new { new { seq = 10; action = "permit"; prefix = "10.10.0.0/16"; le = 33 } } }
  }
}
"#,
            ),
            (
                "fw_port_icmp",
                r#"
amends "schema.pkl"
interfaces { ["wan0"] { device = "eth0"; addresses = new { "203.0.113.2/30" }; zone = "wan" } }
routing { asn = 65001; routerId = "10.10.0.1" }
firewallRules = new {
  new { name = "bad"; chain = "input"; action = "drop"; srcCidr = "10.0.0.0/8"; dstPort = 80; protocol = "icmp" }
}
"#,
            ),
            (
                "fw_port_any",
                r#"
amends "schema.pkl"
interfaces { ["wan0"] { device = "eth0"; addresses = new { "203.0.113.2/30" }; zone = "wan" } }
routing { asn = 65001; routerId = "10.10.0.1" }
firewallRules = new {
  new { name = "bad"; chain = "input"; action = "drop"; srcCidr = "10.0.0.0/8"; dstPort = 80; protocol = "any" }
}
"#,
            ),
        ];

        let _ = base_ifaces;
        for (name, body) in cases {
            assert!(
                eval(name, body).is_err(),
                "expected pklr to reject invalid config case '{name}'"
            );
        }
    }
}
