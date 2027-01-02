use proxyforge_agent::transport::Controller;
use proxyforge_protocol::{Error, HEARTBEAT};
use serde_json::json;

#[test]
fn origins_and_limits() {
    for s in [
        "https://a@example.com",
        "https://example.com:0",
        "https://example.com/?x",
        "https://example.com/#",
        "https://example.com/../",
        "http://example.com",
        "file:///tmp",
    ] {
        assert!(Controller::new(s, true, None).is_err())
    }
    assert!(Controller::new("http://127.0.0.1", false, None).is_err());
    let client = Controller::new("https://example.com/", false, None).unwrap();
    assert_eq!(client.origin, "https://example.com");
    assert_eq!(
        client.post("/unknown", &json!({}), None),
        Err(Error::InvalidProtocol)
    );
    assert_eq!(
        client.post(HEARTBEAT, &json!("x".repeat(16384)), None),
        Err(Error::AgentConnectionError)
    );
}
