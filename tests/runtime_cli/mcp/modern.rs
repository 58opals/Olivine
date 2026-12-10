//! MCP 2026-07-28 over the native stdio executable.
use super::*;

pub(super) const META: &str = r#""_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}"#;

pub(crate) fn frame(id: &str, method: &str, params: &str) -> String {
    let extra = if params.is_empty() { "" } else { "," };
    format!(
        r#"{{"jsonrpc":"2.0","id":{id},"method":"{method}","params":{{{META}{extra}{params}}}}}"#
    )
}

pub(crate) fn call_frame(id: &str, tool: &str, arguments: &str) -> String {
    frame(
        id,
        "tools/call",
        &format!(r#""name":"{tool}","arguments":{arguments}"#),
    )
}

pub(crate) fn send(bridge: &mut Bridge, frame: &str) {
    bridge.send(&format!("{frame}\n"));
}

pub(crate) fn result<'a>(reply: &'a Value, id: &str) -> &'a Value {
    assert_eq!(member(reply, "id"), &object(id.as_bytes()));
    let result = member(reply, "result");
    assert_eq!(string(result, "resultType"), "complete");
    result
}

fn assert_private_zero_ttl(result: &Value) {
    assert_eq!(integer(result, "ttlMs"), 0);
    assert_eq!(string(result, "cacheScope"), "private");
}

fn assert_no_cache_fields(result: &Value) {
    let Value::Object(fields) = result else {
        panic!("expected result object")
    };
    assert!(
        !fields
            .iter()
            .any(|(key, _)| matches!(key.as_str(), "ttlMs" | "cacheScope"))
    );
}

#[test]
fn direct_calls_discovery_and_legacy_handshake_remain_independent() {
    let missing = Temporary::new();
    let mut bridge = Bridge::spawn(bridge_command(
        &missing.0,
        Profile::Chipnet,
        WALLET,
        RECOVERY,
    ));
    let partial = frame("0", "tools/list", "")
        .replace(r#","io.modelcontextprotocol/clientCapabilities":{}"#, "");
    send(&mut bridge, &partial);
    assert_eq!(
        integer(member(&object(&bridge.line()), "error"), "code"),
        -32602
    );
    let direct = call_frame("1", "list_wallets", "{}");
    send(&mut bridge, &direct);
    let denied = object(&bridge.line());
    let result_data = result(&denied, "1");
    assert_no_cache_fields(result_data);
    assert_eq!(
        string(
            member(member(result_data, "structuredContent"), "error"),
            "code"
        ),
        "unavailable"
    );
    assert!(!String::from_utf8_lossy(&encode(&denied, Limits::WIRE).unwrap()).contains(WALLET));

    // A modern client can advertise optional capabilities and still decode
    // discovery without any legacy initialization fields.
    let discover = r#"{"jsonrpc":"2.0","id":"discovery","method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"Sample","title":"Sample","version":"1"},"io.modelcontextprotocol/clientCapabilities":{"elicitation":{"form":{},"url":{}}}}}}"#;
    send(&mut bridge, discover);
    let reply = object(&bridge.line());
    let response = result(&reply, r#""discovery""#);
    assert_private_zero_ttl(response);
    let supported = member(response, "supportedVersions").clone();
    let versions: Vec<_> = array(&supported).iter().map(text).collect();
    assert_eq!(versions, ["2026-07-28", "2025-11-25"]);
    assert_eq!(
        string(
            member(
                member(response, "_meta"),
                "io.modelcontextprotocol/serverInfo"
            ),
            "name"
        ),
        "Olivine"
    );
    assert!(!String::from_utf8_lossy(&encode(&reply, Limits::WIRE).unwrap()).contains(WALLET));
    let modern_tools = frame("2", "tools/list", "");
    send(&mut bridge, &modern_tools);
    let response = object(&bridge.line());
    let response = result(&response, "2");
    assert_private_zero_ttl(response);
    let tools = array(member(response, "tools"));
    assert_eq!(tools.len(), 14);
    for (method, field, count) in [
        ("resources/list", "resources", 0),
        ("resources/templates/list", "resourceTemplates", 1),
    ] {
        send(&mut bridge, &frame("3", method, ""));
        let reply = object(&bridge.line());
        let response = result(&reply, "3");
        assert_private_zero_ttl(response);
        assert_eq!(array(member(response, field)).len(), count);
    }
    let read_only: Vec<_> = tools
        .iter()
        .filter(|tool| member(member(tool, "annotations"), "readOnlyHint") == &Value::Bool(true))
        .map(|tool| string(tool, "name"))
        .collect();
    assert_eq!(
        read_only,
        [
            "list_wallets",
            "list_accounts",
            "get_balance",
            "list_transactions",
            "list_utxos",
            "list_incoming_payments",
            "get_sync_status",
            "get_operation",
        ]
    );

    let unsupported = modern_tools.replace("2026-07-28", "2030-01-13");
    send(&mut bridge, &unsupported);
    let reply = object(&bridge.line());
    let error = member(&reply, "error");
    assert_eq!(member(&reply, "id"), &Value::Number("2".into()));
    assert_eq!(integer(error, "code"), -32022);
    assert_eq!(string(member(error, "data"), "requested"), "2030-01-13");
    assert_eq!(member(member(error, "data"), "supported"), &supported);
    for malformed in [
        modern_tools.replace(r#","io.modelcontextprotocol/clientCapabilities":{}"#, ""),
        modern_tools.replace(r#""io.modelcontextprotocol/protocolVersion":"2026-07-28","#, ""),
        modern_tools.replace(r#""io.modelcontextprotocol/clientCapabilities":{}"#, r#""io.modelcontextprotocol/clientCapabilities":[]"#),
        modern_tools.replace(META, ""),
        modern_tools.replace(r#""io.modelcontextprotocol/clientCapabilities":{}"#, r#""io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":17,"version":"1"}"#),
    ] {
        send(&mut bridge, &malformed);
        let error = object(&bridge.line());
        assert_eq!(member(&error, "id"), &Value::Number("2".into()));
        assert_eq!(integer(member(&error, "error"), "code"), -32602);
    }
    let valid_info = modern_tools.replace(r#""io.modelcontextprotocol/clientCapabilities":{}"#,
        r#""io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"Local client","version":"1"}"#);
    send(&mut bridge, &valid_info);
    result(&object(&bridge.line()), "2");

    let legacy = fixture();
    bridge.initialize(member(&legacy, "frames"));
    send(
        &mut bridge,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
    );
    let legacy = object(&bridge.line());
    let legacy_result = member(&legacy, "result");
    assert_no_cache_fields(legacy_result);
    let legacy_tools = array(member(legacy_result, "tools"));
    for (legacy, modern) in legacy_tools.iter().zip(tools) {
        for field in ["name", "description", "inputSchema"] {
            assert_eq!(member(legacy, field), member(modern, field));
        }
    }
    // A completed legacy handshake also cannot supply a modern field.
    send(&mut bridge, &partial);
    assert_eq!(
        integer(member(&object(&bridge.line()), "error"), "code"),
        -32602
    );
    bridge.finish_cleanly();
    assert!(fs::read_dir(&missing.0).unwrap().next().is_none());
}

#[test]
fn only_successful_modern_resource_reads_include_cache_policy() {
    let runtime = Fixture::new(Profile::Chipnet);
    let server = runtime.start();
    unlock(&runtime);
    let uri = format!("olivine://incoming-payments/{WALLET}/{ACCOUNT}");
    let params = format!(r#""uri":"{uri}""#);

    let mut bridge = Bridge::spawn(real_command(&runtime, &runtime.directory, "2"));
    send(&mut bridge, &frame("41", "resources/read", &params));
    let reply = object(&bridge.line());
    let response = result(&reply, "41");
    assert_private_zero_ttl(response);
    let [content] = array(member(response, "contents")) else {
        panic!("expected one receipt page")
    };
    assert_eq!(string(content, "uri"), uri);

    bridge.initialize(member(&fixture(), "frames"));
    send(
        &mut bridge,
        &format!(r#"{{"jsonrpc":"2.0","id":42,"method":"resources/read","params":{{{params}}}}}"#),
    );
    let reply = object(&bridge.line());
    let read = member(&reply, "result");
    assert_no_cache_fields(read);
    let [content] = array(member(read, "contents")) else {
        panic!("expected one legacy receipt page")
    };
    assert_eq!(string(content, "uri"), uri);
    bridge.finish_cleanly();

    let mut rejected = Bridge::spawn(real_command(&runtime, &runtime.directory, "1"));
    send(&mut rejected, &frame("43", "resources/read", &params));
    let reply = object(&rejected.line());
    let error = member(&reply, "error");
    assert_eq!(integer(error, "code"), -32602);
    assert_no_cache_fields(error);
    rejected.finish_cleanly();
    lock(&runtime);
    stop_locked(&runtime, server);
}
