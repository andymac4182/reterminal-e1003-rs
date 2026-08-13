// The firmware package is binary-only, so include its self-contained network
// module here to give the pure security/deadline/lifecycle tests a normal
// libtest harness without changing the production binary target.
#[allow(dead_code)]
#[path = "../src/network.rs"]
mod network;

#[test]
fn source_wires_terminal_sessions_and_root_anti_framing_headers() {
    let source = include_str!("../src/network.rs");
    assert!(source.contains("httpd_sess_set_recv_override("));
    assert!(source.contains("lwip_shutdown("));
    assert!(source.contains("response_headers.push(CONNECTION_CLOSE_HEADER)"));
    assert!(source.contains("&ROOT_RESPONSE_HEADERS"));
    assert!(source.contains("(\"content-security-policy\", \"frame-ancestors 'none'\")"));
    assert!(source.contains("(\"x-frame-options\", \"DENY\")"));
}

#[test]
fn source_wires_generation_safe_deadlines_and_shutdowns() {
    let source = include_str!("../src/network.rs");
    assert!(source.contains("httpd_sess_set_send_override("));
    assert!(source.contains("response_deadline_for("));
    assert!(source.contains("Some(deadline_http_recv)"));
    assert!(source.contains("begin_http_receive_deadline("));
    assert!(source.contains("begin_websocket_receive_deadline("));
    assert!(source.contains("install_websocket_send_observer("));
    assert!(source.contains("complete_websocket_frame("));
    assert!(source.contains("direct_checked_websocket_shutdown("));
    assert!(source.contains("install_session_generation("));
    assert!(source.contains("forget_http_session(session)"));
    assert!(source.contains("session_generation_matches("));
    assert!(!source.contains("queue_checked_session_shutdown("));
    assert!(!source.contains("esp_idf_svc::sys::httpd_sess_trigger_close("));
}

#[test]
fn websocket_pending_bytes_cannot_supply_a_false_deadline_reset() {
    let source = include_str!("../src/network.rs");
    assert!(source.contains("if !self.synchronized"));
    assert!(source.contains("if self.saw_native_receive"));
    assert!(source.contains("Some(websocket_http_send)"));
    assert!(source.contains("byte & 0x8f == 0x8a"));
}

#[test]
fn source_brackets_setup_token_rng_with_the_idf_entropy_window() {
    let source = include_str!("../src/main.rs");
    let token = source
        .find("fn random_setup_token()")
        .expect("setup token generator");
    let tail = &source[token..];
    let enable = tail
        .find("BootloaderRandomGuard::enable()")
        .expect("entropy guard activation");
    let fill = tail
        .find("sys::esp_fill_random(")
        .expect("setup token random fill");
    assert!(enable < fill);

    let guard = source
        .find("impl Drop for BootloaderRandomGuard")
        .expect("entropy guard drop");
    assert!(source[guard..].contains("sys::bootloader_random_disable();"));
    assert!(source.contains("const _: unsafe extern \"C\" fn() = sys::bootloader_random_enable;"));
    assert!(source.contains("const _: unsafe extern \"C\" fn() = sys::bootloader_random_disable;"));
}

#[test]
fn websocket_expiry_shutdown_precedes_all_detached_sends() {
    let source = include_str!("../src/network.rs");
    let broadcaster = source
        .find("fn run_ws_broadcaster(")
        .expect("WebSocket broadcaster");
    let tail = &source[broadcaster..];
    let shutdown = tail
        .find("direct_checked_websocket_shutdown(server, session, generation)")
        .expect("direct checked shutdown");
    let detached_send = tail
        .find("for mut send in pending")
        .expect("detached sends");
    assert!(shutdown < detached_send);
    assert!(!tail[..detached_send].contains("FrameType::Close"));
}

#[test]
fn websocket_close_hook_precedes_header_tracking_and_http_routes() {
    let source = include_str!("../src/network.rs");
    let ws_hook = source
        .find("server.ws_handler(&ws_path")
        .expect("WebSocket close hook registration");
    let watchdog = source
        .find("HeaderWatchdog::spawn(http_server_handle)")
        .expect("header watchdog startup");
    let root = source
        .find("server.fn_handler::<anyhow::Error, _>(\"/\", Method::Get")
        .expect("root handler registration");
    assert!(ws_hook < watchdog);
    assert!(watchdog < root);
}
