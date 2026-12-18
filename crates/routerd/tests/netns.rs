//! Executed only by scripts/tests/netns.sh after unshare has isolated networking.
use routerd::{netlink, nftables, types::RouterConfig};

#[tokio::test]
#[ignore = "requires the disposable devices set up by scripts/tests/netns.sh"]
async fn real_interfaces_drift_and_reapply() {
    let parent = std::env::var("GARDENWALL_PARENT_NETNS").expect("run via just integration");
    assert_ne!(
        std::fs::read_link("/proc/self/ns/net").unwrap(),
        std::path::PathBuf::from(parent)
    );
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config");
    let (cfg, _) = RouterConfig::load_from_pkl_sync(dir.join("router.pkl"), &dir).unwrap();
    let mut changed = cfg.clone();
    changed.interfaces.get_mut("wan0").unwrap().addresses = vec!["192.0.2.10/24".into()];
    netlink::reconcile_interfaces(&changed).await.unwrap();
    netlink::check_interfaces(&changed).await.unwrap();
    assert!(netlink::check_interfaces(&cfg).await.is_err());

    // Simulate networkd owning the current lease across a routerd apply.
    let mut dhcp = cfg.clone();
    dhcp.interfaces.get_mut("wan0").unwrap().addresses.clear();
    netlink::reconcile_interfaces(&dhcp).await.unwrap();
    netlink::check_interfaces(&dhcp).await.unwrap();
    netlink::check_interfaces(&changed).await.unwrap();

    netlink::reconcile_interfaces(&cfg).await.unwrap();
    netlink::check_interfaces(&cfg).await.unwrap();
    assert!(netlink::check_interfaces(&changed).await.is_err());
    nftables::run_nft(&cfg, true).await.unwrap();
    nftables::sync_nftables(&cfg).await.unwrap();
}
