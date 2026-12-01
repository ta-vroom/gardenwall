#[cfg(test)]
mod tests {
    use crate::types::RouterConfig;
    use std::path::PathBuf;

    #[test]
    fn pklr_evaluates_router_pkl_smoke() {
        let pkl_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("config/router.pkl");
        let json = pklr::eval_to_json(&pkl_path).expect("pklr eval_to_json should succeed");
        let cfg: RouterConfig =
            serde_json::from_value(json).expect("RouterConfig deserialization should succeed");
        assert!(cfg.interfaces.contains_key("wan0"));
        assert!(cfg.interfaces.contains_key("lan0"));
        assert_eq!(cfg.routing.asn, 65001);
        assert_eq!(cfg.xdp_blocklist.len(), 2);
    }
}
