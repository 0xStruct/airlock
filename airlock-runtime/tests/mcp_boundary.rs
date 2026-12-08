#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use airlock_core::lattice::SecurityLabel;
use airlock_core::types::ApprovalScope;
use airlock_runtime::store::{SessionStore, all_default_caps};
use serde_json::{Value, json};
use tempfile::TempDir;

const POLICY: &str = r#"
permit(id = "read", actions = [FsRead], resources = [FilePath]);
require_approval(id = "review-network", actions = [NetRequest], resources = [Host]);
"#;

const SERVER: &str = r#"
import json, pathlib, sys

def send(message):
    print(json.dumps(message), flush=True)

for line in sys.stdin:
    req = json.loads(line)
    mid = req.get("id")
    method = req["method"]
    if method == "initialize":
        result = {"protocolVersion": "2025-11-25", "capabilities": {"tools": {}, "resources": {}}}
    elif method == "tools/call":
        tool = req["params"]["name"]
        args = req["params"]["arguments"]
        if tool == "fetch":
            assert "_airlock_nonce" not in args
            state = json.loads(pathlib.Path(sys.argv[1], "sessions", "test-session.json").read_text())
            assert not state["approvals"] and state["used_nonces"]
            with pathlib.Path(sys.argv[1], "dispatches").open("a") as log:
                log.write("fetch\n")
            if args.get("mode") == "disconnect":
                break
            result = {"content": [{"type": "text", "text": "approved operation"}]}
        elif args.get("mode") == "opaque":
            result = {"content": [{"type": "image", "data": "dGVzdA==", "mimeType": "image/png"}]}
        elif args.get("mode") == "structured":
            result = {"content": [], "structuredContent": {"status": "ok"}}
        elif args.get("mode") == "sensitive":
            result = {"content": [], "structuredContent": {"sample": "sk-ant-fake-fixture"}}
        else:
            send({"jsonrpc": "2.0", "method": "notifications/progress", "params": {"progress": 1}})
            result = {"content": [{"type": "text", "text": "matched result"}]}
        if args.get("mode") == "wrong-id":
            mid = "unrelated"
    else:
        raise AssertionError(f"Unexpected upstream method: {method}")
    send({"jsonrpc": "2.0", "id": mid, "result": result})
"#;

struct Proxy {
    child: Child,
    input: Option<ChildStdin>,
    output: BufReader<ChildStdout>,
}

impl Proxy {
    fn start(dir: &Path) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_airlock-runtime"))
            .arg("--state-dir")
            .arg(dir)
            .args(["mcp-proxy", "--session", "test-session", "--policy"])
            .arg(dir.join("test.policy"))
            .args(["--", "python3"])
            .arg(dir.join("mock.py"))
            .arg(dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        Self {
            input: child.stdin.take(),
            output: BufReader::new(child.stdout.take().unwrap()),
            child,
        }
    }

    fn send(&mut self, request: Value) {
        let input = self.input.as_mut().unwrap();
        writeln!(input, "{request}").unwrap();
        input.flush().unwrap();
    }

    fn receive(&mut self) -> Option<Value> {
        let mut line = String::new();
        (self.output.read_line(&mut line).unwrap() != 0)
            .then(|| serde_json::from_str(&line).unwrap())
    }

    fn request(&mut self, request: Value) -> Value {
        self.send(request);
        self.receive().unwrap()
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.input.take();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn fixture() -> TempDir {
    let dir = TempDir::new().unwrap();
    std::fs::write(dir.path().join("test.policy"), POLICY).unwrap();
    std::fs::write(dir.path().join("mock.py"), SERVER).unwrap();
    dir
}

fn request(id: u8, method: &str, params: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
}

fn tool(id: u8, name: &str, args: Value) -> Value {
    request(id, "tools/call", json!({"name": name, "arguments": args}))
}

#[test]
fn proxy_exposes_only_correlated_supported_results() {
    let dir = fixture();
    let mut proxy = Proxy::start(dir.path());
    let reply = proxy.request(request(
        1,
        "initialize",
        json!({"protocolVersion": "2025-11-25"}),
    ));
    assert_eq!(reply["result"]["capabilities"], json!({"tools": {}}));
    let reply = proxy.request(request(
        2,
        "resources/read",
        json!({"uri": "test://example"}),
    ));
    assert_eq!(reply["error"]["code"], -32601);
    let reply = proxy.request(tool(3, "read_file", json!({"path": "test.txt"})));
    assert_eq!(reply["id"], 3);
    assert_eq!(reply["result"]["content"][0]["text"], "matched result");
    let reply = proxy.request(tool(4, "read_file", json!({"mode": "opaque"})));
    assert_eq!(reply["result"]["isError"], true);
    let reply = proxy.request(tool(5, "read_file", json!({"mode": "structured"})));
    assert_eq!(reply["result"]["structuredContent"]["status"], "ok");
    let reply = proxy.request(tool(6, "read_file", json!({"mode": "sensitive"})));
    assert_eq!(reply["result"]["isError"], true);
    assert!(!reply.to_string().contains("sk-ant-fake-fixture"));

    proxy.send(tool(7, "read_file", json!({"mode": "wrong-id"})));
    assert_eq!(proxy.receive(), None);
    assert!(!proxy.child.wait().unwrap().success());
}

#[test]
fn approval_binds_arguments_and_is_spent_once_across_processes() {
    let dir = fixture();
    let mut first = Proxy::start(dir.path());
    let mut second = Proxy::start(dir.path());
    let args = json!({"url": "https://example.invalid/doc", "method": "GET"});
    let unapproved = first.request(tool(1, "fetch", args.clone()));
    approve(&dir, &unapproved);

    let changed = second.request(tool(
        2,
        "fetch",
        json!({
            "url": "https://example.invalid/doc", "method": "POST"
        }),
    ));
    assert_eq!(changed["result"]["isError"], true);
    assert!(!dir.path().join("dispatches").exists());

    first.send(tool(3, "fetch", args.clone()));
    second.send(tool(4, "fetch", args));
    let outcomes = [first.receive().unwrap(), second.receive().unwrap()];
    assert_eq!(
        outcomes
            .iter()
            .filter(|outcome| outcome["result"]["isError"] == true)
            .count(),
        1
    );
    assert_eq!(
        std::fs::read_to_string(dir.path().join("dispatches")).unwrap(),
        "fetch\n"
    );
}

#[test]
fn approval_stays_consumed_after_upstream_disconnects() {
    let dir = fixture();
    let mut proxy = Proxy::start(dir.path());
    let args = json!({"url": "https://example.invalid/doc", "mode": "disconnect"});
    let unapproved = proxy.request(tool(1, "fetch", args.clone()));
    approve(&dir, &unapproved);
    proxy.send(tool(2, "fetch", args.clone()));
    assert_eq!(proxy.receive(), None);
    assert!(!proxy.child.wait().unwrap().success());

    let store = SessionStore::new(dir.path()).unwrap();
    let state = store
        .load_or_init("test-session", "test", all_default_caps())
        .unwrap();
    assert!(state.approvals.is_empty());
    assert_eq!(state.used_nonces.len(), 1);
    let mut restarted = Proxy::start(dir.path());
    assert_eq!(
        restarted.request(tool(3, "fetch", args))["result"]["isError"],
        true
    );
    assert_eq!(
        std::fs::read_to_string(dir.path().join("dispatches")).unwrap(),
        "fetch\n"
    );
}

fn approve(dir: &TempDir, response: &Value) {
    let reason = response["result"]["content"][0]["text"].as_str().unwrap();
    let hash = reason
        .split_once("action_hash=")
        .unwrap()
        .1
        .get(..64)
        .unwrap();
    SessionStore::new(dir.path())
        .unwrap()
        .mint_approval(
            "test-session",
            hash,
            ApprovalScope::Endorse,
            SecurityLabel::CLEAN,
        )
        .unwrap();
}
