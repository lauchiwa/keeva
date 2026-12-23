use super::*;
use crate::http::{
    HttpMethod, HttpTransport, HttpWireFailure, HttpWireRequest, HttpWireResponse, SliceWireBody,
};
use std::sync::Mutex;

fn connection() -> ConnectionRecord {
    ConnectionRecord {
        connection_id: "synthetic-dropbox".into(),
        kind: ConnectionKind::Dropbox,
        display_name: "Synthetic Dropbox".into(),
        webdav_base_url: None,
        dropbox_account_id: Some("synthetic-account".into()),
        keychain_account: "remote-connection-v1:synthetic-dropbox".into(),
    }
}

fn secret() -> DropboxSecret {
    DropboxSecret {
        access_token: Zeroizing::new("synthetic-access".into()),
        refresh_token: Zeroizing::new("synthetic-refresh".into()),
        expires_at_ms: 60_000,
    }
}

fn response(status: u16, body: &[u8]) -> HttpResponse {
    HttpResponse {
        status,
        headers: Vec::new(),
        body: Zeroizing::new(body.to_vec()),
    }
}

fn header<'a>(request: &'a HttpRequest, name: &str) -> Option<&'a str> {
    request
        .headers
        .iter()
        .find(|header| header.name.eq_ignore_ascii_case(name))
        .map(|header| header.value.as_str())
}

#[derive(Default)]
struct CapturingTransport {
    api_args: Mutex<Vec<String>>,
}

impl HttpTransport for CapturingTransport {
    fn send_once(
        &self,
        request: &HttpWireRequest<'_>,
    ) -> Result<HttpWireResponse, HttpWireFailure> {
        let api_arg = request
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("Dropbox-API-Arg"))
            .map(|(_, value)| value.to_string())
            .expect("Dropbox request must include its API argument header");
        self.api_args.lock().unwrap().push(api_arg);
        Ok(HttpWireResponse {
            status: 200,
            headers: Vec::new(),
            body: Box::new(SliceWireBody::from_slice(&[])),
        })
    }
}

fn source() -> VaultSource {
    VaultSource::Dropbox {
        connection_id: "synthetic-dropbox".into(),
        file_id: "id:synthetic-file".into(),
        path_display: "/Team/Synthetic.kdbx".into(),
    }
}

const FILE_METADATA: &[u8] =
    br#"{".tag":"file","id":"id:synthetic-file","rev":"synthetic-revision"}"#;

#[test]
fn metadata_request_is_bounded_authenticated_and_nonmutating() {
    let request = metadata_request(&connection(), &secret(), &source()).unwrap();
    let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
    assert!(
        request.method == HttpMethod::Post
            && request.url.as_str() == "https://api.dropboxapi.com/2/files/get_metadata"
            && !request.mutating
            && body == serde_json::json!({"path": "id:synthetic-file"})
            && request.max_response_bytes == MAX_METADATA_BYTES as u64
            && request.connect_timeout_ms == 10_000
            && request.total_timeout_ms == 30_000
            && header(&request, "Authorization") == Some("Bearer synthetic-access")
            && header(&request, "Content-Type") == Some("application/json")
            && header(&request, "Accept-Encoding") == Some("identity")
    );
    const {
        assert!(METADATA_CHECK_MIN_BYTES == 256 * 1024);
    }
    for token in [
        String::new(),
        "invalid\ntoken".into(),
        "a".repeat(16 * 1024 + 1),
    ] {
        let mut invalid_secret = secret();
        invalid_secret.access_token = Zeroizing::new(token);
        assert!(matches!(
            metadata_request(&connection(), &invalid_secret, &source()),
            Err(RemoteError::AuthExpired)
        ));
    }
}

#[test]
fn metadata_version_preserves_valid_file_revision() {
    for status in [200, 201, 299] {
        let version =
            parse_metadata_version(&connection(), &source(), response(status, FILE_METADATA))
                .unwrap();
        assert!(version == RemoteVersion("synthetic-revision".into()));
    }
    let max_revision = "a".repeat(16 * 1024);
    let body = serde_json::to_vec(&serde_json::json!({
        ".tag": "file", "id": "id:synthetic-file", "rev": max_revision,
    }))
    .unwrap();
    assert!(
        parse_metadata_version(&connection(), &source(), response(200, &body)).unwrap()
            == RemoteVersion(max_revision)
    );
}

#[test]
fn metadata_version_rejects_missing_mismatched_or_invalid_file_metadata() {
    for body in [
        b"".as_slice(),
        b"not-json",
        br#"{}"#,
        br#"{"id":"id:synthetic-file","rev":"synthetic-revision"}"#,
        br#"{".tag":"folder","id":"id:synthetic-file","rev":"synthetic-revision"}"#,
        br#"{".tag":"unknown","id":"id:synthetic-file","rev":"synthetic-revision"}"#,
        br#"{".tag":"file","rev":"synthetic-revision"}"#,
        br#"{".tag":"file","id":"id:another-file","rev":"synthetic-revision"}"#,
        br#"{".tag":"file","id":"id:synthetic-file"}"#,
        br#"{".tag":"file","id":"id:synthetic-file","rev":""}"#,
        br#"{".tag":"file","id":"id:synthetic-file","rev":"invalid\nrevision"}"#,
    ] {
        assert!(matches!(
            parse_metadata_version(&connection(), &source(), response(200, body)),
            Err(RemoteError::InvalidResponse)
        ));
    }
    let body = serde_json::to_vec(&serde_json::json!({
        ".tag": "file", "id": "id:synthetic-file", "rev": "a".repeat(16 * 1024 + 1),
    }))
    .unwrap();
    assert!(matches!(
        parse_metadata_version(&connection(), &source(), response(200, &body)),
        Err(RemoteError::InvalidResponse)
    ));
    assert!(matches!(
        parse_metadata_version(
            &connection(),
            &source(),
            response(200, br#"{".tag":"deleted"}"#)
        ),
        Err(RemoteError::NotFound)
    ));
}

#[test]
fn metadata_version_classifies_status_and_enforces_body_bound() {
    for status in [401, 403] {
        assert!(matches!(
            parse_metadata_version(&connection(), &source(), response(status, b"")),
            Err(RemoteError::AuthExpired)
        ));
    }
    assert!(matches!(
        parse_metadata_version(&connection(), &source(), response(409, b"")),
        Err(RemoteError::NotFound)
    ));
    for status in [429, 500, 503, 599] {
        assert!(matches!(
            parse_metadata_version(&connection(), &source(), response(status, b"")),
            Err(RemoteError::NetworkUnavailable)
        ));
    }
    for status in [199, 300, 400, 404, 600] {
        assert!(matches!(
            parse_metadata_version(&connection(), &source(), response(status, b"")),
            Err(RemoteError::InvalidResponse)
        ));
    }
    let mut boundary = FILE_METADATA.to_vec();
    boundary.resize(MAX_METADATA_BYTES, b' ');
    assert!(parse_metadata_version(&connection(), &source(), response(200, &boundary)).is_ok());
    boundary.push(b' ');
    for status in [200, 401, 409, 503] {
        assert!(matches!(
            parse_metadata_version(&connection(), &source(), response(status, &boundary)),
            Err(RemoteError::TooLarge)
        ));
    }
}

#[test]
fn cached_source_read_preserves_download_identity_and_online_mode() {
    let read = source_read_from_cached(
        &connection(),
        &source(),
        Zeroizing::new(vec![1, 2, 3]),
        RemoteVersion("synthetic-revision".into()),
    )
    .unwrap();
    let identity = read.file.identity.unwrap();
    assert!(
        read.file.bytes.as_slice() == [1, 2, 3]
            && identity.scope == "dropbox:synthetic-dropbox"
            && identity.value == "id:synthetic-file"
            && read.file.writable == Some(true)
            && read.remote_version == Some(RemoteVersion("synthetic-revision".into()))
            && read.mode == SourceMode::Online
    );
}

#[test]
fn cached_source_read_rejects_invalid_revision_and_oversized_database() {
    for revision in [
        String::new(),
        "invalid\nrevision".into(),
        "a".repeat(16 * 1024 + 1),
    ] {
        assert!(matches!(
            source_read_from_cached(
                &connection(),
                &source(),
                Zeroizing::new(vec![1]),
                RemoteVersion(revision)
            ),
            Err(RemoteError::InvalidResponse)
        ));
    }
    assert!(matches!(
        source_read_from_cached(
            &connection(),
            &source(),
            Zeroizing::new(vec![0; crate::kdbx::MAX_DATABASE_BYTES + 1]),
            RemoteVersion("synthetic-revision".into()),
        ),
        Err(RemoteError::TooLarge)
    ));
}

#[test]
fn metadata_and_cached_reads_validate_connection_and_source() {
    let mut invalid_connection = connection();
    invalid_connection.kind = ConnectionKind::WebDav;
    assert!(matches!(
        metadata_request(&invalid_connection, &secret(), &source()),
        Err(RemoteError::InvalidConnection)
    ));
    assert!(matches!(
        parse_metadata_version(&invalid_connection, &source(), response(200, FILE_METADATA)),
        Err(RemoteError::InvalidConnection)
    ));
    assert!(matches!(
        source_read_from_cached(
            &invalid_connection,
            &source(),
            Zeroizing::new(vec![1]),
            RemoteVersion("synthetic-revision".into()),
        ),
        Err(RemoteError::InvalidConnection)
    ));
    for (connection_id, file_id, path_display) in [
        ("another-connection", "id:synthetic-file", "/Synthetic.kdbx"),
        ("synthetic-dropbox", "not-an-id", "/Synthetic.kdbx"),
        ("synthetic-dropbox", "id:invalid\nfile", "/Synthetic.kdbx"),
        ("synthetic-dropbox", "id:synthetic-file", "relative.kdbx"),
    ] {
        let invalid_source = VaultSource::Dropbox {
            connection_id: connection_id.into(),
            file_id: file_id.into(),
            path_display: path_display.into(),
        };
        assert!(matches!(
            metadata_request(&connection(), &secret(), &invalid_source),
            Err(RemoteError::InvalidPath)
        ));
        assert!(matches!(
            parse_metadata_version(&connection(), &invalid_source, response(200, FILE_METADATA)),
            Err(RemoteError::InvalidPath)
        ));
        assert!(matches!(
            source_read_from_cached(
                &connection(),
                &invalid_source,
                Zeroizing::new(vec![1]),
                RemoteVersion("synthetic-revision".into()),
            ),
            Err(RemoteError::InvalidPath)
        ));
    }
}

#[test]
fn create_upload_receipt_preserves_file_identity_path_and_revision() {
    let created = parse_upload_create(response(
        200,
        br#"{"id":"id:synthetic-created","path_display":"/Team/Synthetic.kdbx","rev":"synthetic-revision"}"#,
    ))
    .expect("successful creation receipt must provide validated file metadata");
    assert!(
        created.file_id == "id:synthetic-created"
            && created.path_display == "/Team/Synthetic.kdbx"
            && created.rev == RemoteVersion("synthetic-revision".into()),
        "creation must preserve stable file identity, display path and exact remote revision"
    );
    let debug = format!("{created:?}");
    assert!(
        !debug.contains("synthetic-created")
            && !debug.contains("/Team/")
            && !debug.contains("synthetic-revision"),
        "creation receipt Debug must redact remote metadata"
    );
    let lower = parse_upload_create(response(
        201,
        br#"{"id":"id:synthetic-lower","path_lower":"/team/synthetic.kdbx","rev":"synthetic-lower-revision"}"#,
    ))
    .unwrap();
    assert!(
        lower.path_display == "/team/synthetic.kdbx",
        "lower path metadata must remain available when display path is absent"
    );
}

#[test]
fn create_upload_receipt_rejects_conflicts_and_unvalidated_success() {
    use super::super::RemoteWriteError as WriteError;
    assert!(
        matches!(
            parse_upload_create(response(
                409,
                br#"{"error":{".tag":"path","reason":{".tag":"conflict"}}}"#
            )),
            Err(WriteError::Conflict)
        ),
        "a same-name conflict must never become a successful creation"
    );
    for status in [401, 403] {
        assert!(
            matches!(
                parse_upload_create(response(status, b"")),
                Err(WriteError::Failed(RemoteError::AuthExpired))
            ),
            "expired authorization must fail the creation receipt"
        );
    }
    for status in [500, 503, 599] {
        assert!(
            matches!(
                parse_upload_create(response(status, b"")),
                Err(WriteError::OutcomeUncertain)
            ),
            "a server error after a write must retain an uncertain outcome"
        );
    }
    for status in [300, 400, 404, 429, 600] {
        assert!(
            matches!(
                parse_upload_create(response(status, b"")),
                Err(WriteError::Failed(_))
            ),
            "other unsuccessful responses must be explicit failures"
        );
    }
    for body in [
        b"".as_slice(),
        br#"{}"#,
        br#"{"id":"synthetic-invalid","path_display":"/Synthetic.kdbx","rev":"synthetic-revision"}"#,
        br#"{"id":"id:synthetic","path_display":"/Synthetic.kdbx","rev":""}"#,
        br#"{"id":"id:synthetic","path_display":"/Synthetic.kdbx","rev":"invalid\nrevision"}"#,
        br#"{"id":"id:synthetic","rev":"synthetic-revision"}"#,
        br#"{"id":"id:synthetic","path_display":"","rev":"synthetic-revision"}"#,
        br#"{"id":"id:synthetic","path_display":"/","rev":"synthetic-revision"}"#,
        br#"{"id":"id:synthetic","path_display":"/team/","rev":"synthetic-revision"}"#,
        br#"{"id":"id:synthetic","path_display":"/team/../Synthetic.kdbx","rev":"synthetic-revision"}"#,
        br#"{"id":"id:synthetic","path_display":"relative.kdbx","rev":"synthetic-revision"}"#,
    ] {
        assert!(
            matches!(
                parse_upload_create(response(200, body)),
                Err(WriteError::Failed(RemoteError::InvalidResponse))
            ),
            "a successful status without validated file metadata must not become success"
        );
    }
    assert!(
        matches!(
            parse_upload_create(response(409, b"not-json")),
            Err(WriteError::Failed(RemoteError::InvalidResponse))
        ),
        "an invalid conflict receipt must not pretend to prove a same-name conflict"
    );
    assert!(
        matches!(
            parse_upload_create(response(
                409,
                br#"{"error":{".tag":"path","reason":{".tag":"not_found"}}}"#
            )),
            Err(WriteError::Failed(RemoteError::Unsupported))
        ),
        "a different Dropbox path error must not become a same-name conflict"
    );
    let oversized = vec![0; MAX_METADATA_BYTES + 1];
    assert!(
        matches!(
            parse_upload_create(response(200, &oversized)),
            Err(WriteError::Failed(RemoteError::TooLarge))
        ),
        "creation receipt metadata must stay within its shared byte limit"
    );
    assert!(
        matches!(
            parse_upload_create(response(503, &oversized)),
            Err(WriteError::OutcomeUncertain)
        ),
        "bounded parsing must not erase uncertainty after a server write failure"
    );
}

#[test]
fn create_upload_requires_non_overwrite_mode_and_valid_input() {
    let request = upload_create_request(
        &connection(),
        &secret(),
        "/team/Synthetic.kdbx",
        Zeroizing::new(vec![1, 2, 3]),
    )
    .expect("safe new vault upload must produce a conditional request");
    let arg: serde_json::Value =
        serde_json::from_str(header(&request, "Dropbox-API-Arg").unwrap()).unwrap();
    assert!(
        request.method == HttpMethod::Post
            && request.url.as_str() == "https://content.dropboxapi.com/2/files/upload"
            && request.mutating
            && request.body.as_slice() == [1, 2, 3]
            && header(&request, "Content-Type") == Some("application/octet-stream")
            && header(&request, "Accept-Encoding") == Some("identity")
            && header(&request, "Authorization").is_some()
            && arg["path"] == "/team/Synthetic.kdbx"
            && arg["mode"] == "add"
            && arg["autorename"] == false
            && arg["strict_conflict"] == true,
        "creation must send candidate bytes with add mode and reject overwrite or automatic rename"
    );
    assert!(
        request.max_response_bytes == MAX_METADATA_BYTES as u64
            && request.connect_timeout_ms == 10_000
            && request.total_timeout_ms == 120_000,
        "creation request must carry bounded metadata and whole-request budgets"
    );
    for path in [
        "",
        "/",
        "relative",
        "//team/file.kdbx",
        "/team/../file.kdbx",
        "/team/",
    ] {
        assert!(
            matches!(
                upload_create_request(&connection(), &secret(), path, Zeroizing::new(vec![1])),
                Err(RemoteError::InvalidPath)
            ),
            "creation upload must target a valid file path instead of a directory"
        );
    }
    let mut invalid_connection = connection();
    invalid_connection.kind = ConnectionKind::WebDav;
    assert!(
        matches!(
            upload_create_request(
                &invalid_connection,
                &secret(),
                "/Synthetic.kdbx",
                Zeroizing::new(vec![1])
            ),
            Err(RemoteError::InvalidConnection)
        ),
        "creation upload must reject another provider's connection"
    );
    let mut invalid_secret = secret();
    invalid_secret.access_token = Zeroizing::new("invalid\ntoken".into());
    assert!(
        matches!(
            upload_create_request(
                &connection(),
                &invalid_secret,
                "/Synthetic.kdbx",
                Zeroizing::new(vec![1])
            ),
            Err(RemoteError::AuthExpired)
        ),
        "creation upload must reject an unsafe access token"
    );
    assert!(
        matches!(
            upload_create_request(
                &connection(),
                &secret(),
                "/Synthetic.kdbx",
                Zeroizing::new(vec![0; crate::kdbx::MAX_DATABASE_BYTES + 1])
            ),
            Err(RemoteError::TooLarge)
        ),
        "creation upload must reject a database above the shared size limit"
    );
}

#[test]
fn upload_create_api_arg_escapes_unicode_and_passes_shared_http_validation() {
    let paths = [
        ("/", "我的密码库", "/我的密码库.kdbx"),
        ("/团队/重要🔐", "密码库", "/团队/重要🔐/密码库.kdbx"),
    ];
    for (folder, name, expected_path) in paths {
        let (path, _) = join_vault_path(folder, name).unwrap();
        assert_eq!(path, expected_path);
        let request = upload_create_request(
            &connection(),
            &secret(),
            &path,
            Zeroizing::new(vec![1, 2, 3]),
        )
        .unwrap();
        let encoded = header(&request, "Dropbox-API-Arg")
            .expect("create request must include its API argument header")
            .to_owned();
        assert!(
            encoded.bytes().all(|byte| (0x20..0x7f).contains(&byte)),
            "Dropbox API argument header must contain only visible ASCII"
        );
        let decoded: serde_json::Value = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded["path"].as_str(), Some(expected_path));

        let transport = CapturingTransport::default();
        let (result, _) = crate::http::execute(request, &transport, &crate::SystemClock::default());
        assert!(
            result.is_ok(),
            "shared HTTP policy must accept the encoded Dropbox API argument"
        );
        assert_eq!(
            transport.api_args.lock().unwrap().as_slice(),
            std::slice::from_ref(&encoded)
        );
    }
}

#[test]
fn dropbox_api_arg_escapes_delete_and_passes_shared_http_validation() {
    let path = format!("/Synthetic{}Vault.kdbx", '\u{007f}');
    let value = serde_json::json!({"path": path});
    let api_arg = dropbox_api_arg(&value).unwrap();
    assert!(
        api_arg
            .value
            .bytes()
            .all(|byte| (0x20..0x7f).contains(&byte)),
        "Dropbox API argument must encode the delete control byte"
    );
    let decoded: serde_json::Value = serde_json::from_str(&api_arg.value).unwrap();
    assert_eq!(decoded["path"].as_str(), Some(path.as_str()));
    let encoded = api_arg.value.to_string();

    let mut request = upload_create_request(
        &connection(),
        &secret(),
        "/Synthetic.kdbx",
        Zeroizing::new(vec![1, 2, 3]),
    )
    .unwrap();
    let header = request
        .headers
        .iter_mut()
        .find(|header| header.name == "Dropbox-API-Arg")
        .unwrap();
    header.value = api_arg.value;
    let transport = CapturingTransport::default();
    let (result, _) = crate::http::execute(request, &transport, &crate::SystemClock::default());
    assert!(
        result.is_ok(),
        "shared HTTP policy must accept the encoded delete byte"
    );
    assert_eq!(
        transport.api_args.lock().unwrap().as_slice(),
        std::slice::from_ref(&encoded)
    );
}

#[test]
fn create_vault_path_normalizes_folder_and_rejects_unsafe_names() {
    let (path, file_name) = join_vault_path("/team/", "  Synthetic.KDBX  ")
        .expect("safe new vault name must join the selected directory");
    assert!(
        path == "/team/Synthetic.KDBX" && file_name == "Synthetic.KDBX",
        "existing database suffix must remain single and unchanged"
    );
    let (path, file_name) = join_vault_path("/", "保险库").unwrap();
    assert!(
        path == "/保险库.kdbx" && file_name == "保险库.kdbx",
        "root directory must retain the Unicode filename"
    );
    for name in ["", "  ", ".", "..", "vault..old", "a/b", "a\\b", "a\nb"] {
        assert!(
            matches!(
                join_vault_path("/team", name),
                Err(RemoteError::InvalidPath)
            ),
            "unsafe new vault name must fail before any request"
        );
    }
    for name in ["a".repeat(251), "界".repeat(84)] {
        assert!(
            matches!(
                join_vault_path("/team", &name),
                Err(RemoteError::InvalidPath)
            ),
            "the completed database filename must fit its byte limit"
        );
    }
    for folder in ["relative", "//team", "/team/../other", "/team\\other"] {
        assert!(
            matches!(
                join_vault_path(folder, "Synthetic"),
                Err(RemoteError::InvalidPath)
            ),
            "selected directory must be a valid absolute Dropbox path"
        );
    }
}
