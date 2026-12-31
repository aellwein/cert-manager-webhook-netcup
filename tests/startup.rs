//! The webhook as the chart starts it, against a fake of the Kubernetes API.

use std::{
    fs,
    net::TcpListener,
    path::Path,
    process::{Child, Command, Stdio},
    time::Duration,
};

use rcgen::{CertificateParams, KeyPair};
use rustls::crypto::aws_lc_rs;
use serde_json::json;
use tempfile::TempDir;
use tokio::time;
use wiremock::{Mock, MockServer, ResponseTemplate, matchers::path};

const BINARY: &str = env!("CARGO_BIN_EXE_cert-manager-webhook-netcup");

/// The webhook, which is killed if a test fails before it is stopped.
struct Webhook(Child);

impl Drop for Webhook {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A cluster with the settings of authentication, which the server reads before it serves.
async fn cluster(ca: &str) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(path(
        "/api/v1/namespaces/kube-system/configmaps/extension-apiserver-authentication",
    ))
    .respond_with(ResponseTemplate::new(200).set_body_json(json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": { "name": "extension-apiserver-authentication" },
        "data": {
            "requestheader-client-ca-file": ca,
            "requestheader-username-headers": r#"["X-Remote-User"]"#,
        },
    })))
    .mount(&server)
    .await;
    server
}

/// Writes a serving certificate, and a kubeconfig that leads to `cluster`.
fn write_files(directory: &Path, pem: &str, key: &str, cluster: &str) {
    fs::write(directory.join("tls.crt"), pem).unwrap();
    fs::write(directory.join("tls.key"), key).unwrap();
    let kubeconfig = json!({
        "apiVersion": "v1",
        "kind": "Config",
        "current-context": "fake",
        "clusters": [{ "name": "fake", "cluster": { "server": cluster } }],
        "users": [{ "name": "fake", "user": {} }],
        "contexts": [{ "name": "fake", "context": { "cluster": "fake", "user": "fake" } }],
    });
    fs::write(directory.join("kubeconfig"), kubeconfig.to_string()).unwrap();
}

#[tokio::test]
async fn serves_with_the_arguments_of_the_chart_and_stops_on_sigterm() {
    let _ = aws_lc_rs::default_provider().install_default();
    let key = KeyPair::generate().unwrap();
    let certificate = CertificateParams::new(vec!["localhost".to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap()
        .pem();
    let cluster = cluster(&certificate).await;
    let directory = TempDir::new().unwrap();
    write_files(
        directory.path(),
        &certificate,
        &key.serialize_pem(),
        &cluster.uri(),
    );
    let http = reqwest::Client::builder()
        .tls_danger_accept_invalid_certs(true)
        .no_proxy()
        .build()
        .unwrap();

    // Each way of logging.
    for logging in [&[][..], &["-v=4"], &["-v=6", "--logging-format=json"]] {
        // A port that was free a moment ago.
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let child = Command::new(BINARY)
            .arg(format!(
                "--tls-cert-file={}/tls.crt",
                directory.path().display()
            ))
            .arg(format!(
                "--tls-private-key-file={}/tls.key",
                directory.path().display()
            ))
            .arg(format!("--secure-port={port}"))
            .arg("--bind-address=127.0.0.1")
            .args(logging)
            .env("GROUP_NAME", "com.netcup.webhook")
            .env("KUBECONFIG", directory.path().join("kubeconfig"))
            .env("NO_PROXY", "*")
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let mut webhook = Webhook(child);

        let healthz = format!("https://127.0.0.1:{port}/healthz");
        time::timeout(Duration::from_secs(30), async {
            while !matches!(http.get(&healthz).send().await, Ok(answer) if answer.status() == 200) {
                assert!(webhook.0.try_wait().unwrap().is_none(), "it has stopped");
                time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();

        let id = webhook.0.id().to_string();
        assert!(Command::new("kill").arg(&id).status().unwrap().success());
        let status = time::timeout(Duration::from_secs(30), async {
            loop {
                if let Some(status) = webhook.0.try_wait().unwrap() {
                    return status;
                }
                time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();
        assert!(status.success(), "{status}");
    }
}

#[test]
fn does_not_start_without_a_group_name() {
    let output = Command::new(BINARY)
        .env_remove("GROUP_NAME")
        .output()
        .unwrap();

    assert!(!output.status.success());
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(error.contains("GROUP_NAME must be specified"), "{error}");
}
