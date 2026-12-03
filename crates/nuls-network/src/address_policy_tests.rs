use super::*;

#[test]
fn mapped_ipv4_uses_underlying_destination_policy() {
    for host in [
        "127.0.0.1",
        "10.0.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "192.0.2.1",
        "198.18.0.1",
        "0.0.0.0",
        "224.0.0.1",
        "255.255.255.255",
    ] {
        let mapped = PeerAddr::new(TransportType::Tcp, format!("::ffff:{host}"), 18001).unwrap();
        assert!(mapped.validate_routable().is_err(), "{host}");
        assert_eq!(mapped.host, host);
        // Public fields cannot bypass the validation/canonical dial boundary.
        let direct = PeerAddr {
            transport: TransportType::Tcp,
            host: format!("::ffff:{host}"),
            port: 18001,
        };
        assert!(direct.validate_routable().is_err(), "{host}");
        assert_eq!(
            direct.socket_addr().unwrap(),
            format!("{host}:18001").parse::<SocketAddr>().unwrap()
        );
    }
    let public = PeerAddr::from_addr_string(TransportType::Tcp, "[::ffff:8.8.8.8]:18001").unwrap();
    public.validate_routable().unwrap();
    assert_eq!(
        public,
        PeerAddr::from_addr_string(TransportType::Tcp, "8.8.8.8:18001").unwrap()
    );
    assert_eq!(public.addr_string(), "8.8.8.8:18001");
}

#[test]
fn mapped_private_bind_has_same_mesh_policy_as_ipv4_bind() {
    let config = NodeRuntimeConfig {
        magic_number: DEFAULT_MAGIC_NUMBER,
        chain_id: 1,
        genesis_hash: NulsHash::default(),
        node_id: PeerId::default(),
        protocol_version: DEFAULT_PROTOCOL_VERSION,
        best_height: 0,
        best_hash: NulsHash::default(),
        advertised_addr: PeerAddr::new(TransportType::Tcp, "10.0.0.1", 18001).unwrap(),
        supports_consensus: true,
        bind_addr: "[::ffff:10.0.0.1]:18001".parse().unwrap(),
        max_addresses_per_source: MAX_ADDR_RESPONSE,
        snap_sync_provider: None,
        block_message_handler: None,
        transaction_message_handler: None,
        evidence_message_handler: None,
    };
    assert!(config.permits_private_peer_addrs());
}
