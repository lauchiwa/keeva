//! Dropbox protocol facts. Authorization and persistence remain owned by Core.

mod auth;

use crate::http::{HttpHeader, HttpRequest, HttpResponse};
use serde::Deserialize;
use zeroize::Zeroizing;

pub use auth::REDIRECT_URI;
use auth::valid_token;
pub(crate) use auth::{
    Authorization, MAX_METADATA_BYTES, current_account_request, metadata_status,
    parse_current_account, parse_tokens, refresh_request, request,
};

use super::{
    DropboxSecret, RemoteEntry, RemoteEntryKind, RemoteError, RemoteVersion, SourceMode,
    SourceRead, VaultSource, join_vault_path_with,
};
use crate::connections::{ConnectionKind, ConnectionRecord};
use keeva_platform::{FileIdentity, FileRead};

/// Cached databases at least this large benefit from a revision check before download.
pub const METADATA_CHECK_MIN_BYTES: u64 = 256 * 1024;

pub(crate) fn normalize_folder(path: &str) -> Result<String, RemoteError> {
    if path == "/" || path.is_empty() {
        return Ok(String::new());
    }
    if path.len() > 16 * 1024
        || !path.starts_with('/')
        || path.starts_with("//")
        || path.chars().any(char::is_control)
        || path.contains('\\')
        || path.split('/').any(|segment| matches!(segment, "." | ".."))
    {
        return Err(RemoteError::InvalidPath);
    }
    Ok(path.trim_end_matches('/').to_owned())
}

/// Join a safe database filename below the selected Dropbox directory.
pub(crate) fn join_vault_path(
    folder_path: &str,
    name: &str,
) -> Result<(String, String), RemoteError> {
    join_vault_path_with(
        folder_path,
        name,
        RemoteError::InvalidPath,
        normalize_folder,
        |_, _| Ok(()),
    )
}

fn validate_connection(connection: &ConnectionRecord) -> Result<(), RemoteError> {
    if connection.kind != ConnectionKind::Dropbox
        || connection.connection_id.is_empty()
        || !connection
            .dropbox_account_id
            .as_deref()
            .is_some_and(valid_token)
    {
        return Err(RemoteError::InvalidConnection);
    }
    Ok(())
}

pub(crate) fn validate_source(
    connection: &ConnectionRecord,
    source: &VaultSource,
) -> Result<(), RemoteError> {
    validate_connection(connection)?;
    match source {
        VaultSource::Dropbox {
            connection_id,
            file_id,
            path_display,
        } if connection_id == &connection.connection_id
            && file_id.starts_with("id:")
            && valid_token(file_id) =>
        {
            normalize_folder(path_display)?;
            Ok(())
        }
        _ => Err(RemoteError::InvalidPath),
    }
}

pub(crate) fn list_request(
    secret: &DropboxSecret,
    folder: &str,
    cursor: Option<&str>,
) -> Result<HttpRequest, RemoteError> {
    if !valid_token(&secret.access_token) {
        return Err(RemoteError::AuthExpired);
    }
    let (url, body) = if let Some(cursor) = cursor {
        if !valid_token(cursor) {
            return Err(RemoteError::InvalidResponse);
        }
        (
            "https://api.dropboxapi.com/2/files/list_folder/continue",
            serde_json::json!({"cursor":cursor}),
        )
    } else {
        (
            "https://api.dropboxapi.com/2/files/list_folder",
            serde_json::json!({"path":normalize_folder(folder)?,"recursive":false,"limit":2000}),
        )
    };
    Ok(request(
        url,
        Zeroizing::new(serde_json::to_vec(&body).map_err(|_| RemoteError::InvalidResponse)?),
        Some(&secret.access_token),
        MAX_METADATA_BYTES,
        false,
    ))
}

#[derive(Deserialize)]
struct ListResponse {
    entries: Vec<ListEntry>,
    cursor: Zeroizing<String>,
    has_more: bool,
}

#[derive(Deserialize)]
struct ListEntry {
    #[serde(rename = ".tag")]
    tag: String,
    name: String,
    #[serde(default)]
    path_display: Option<String>,
    #[serde(default)]
    path_lower: Option<String>,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    rev: Option<String>,
}

pub(crate) struct ListPage {
    pub entries: Vec<RemoteEntry>,
    pub entry_count: usize,
    pub cursor: Option<Zeroizing<String>>,
}

pub(crate) fn parse_list(response: HttpResponse) -> Result<ListPage, RemoteError> {
    metadata_status(&response)?;
    let list: ListResponse =
        serde_json::from_slice(&response.body).map_err(|_| RemoteError::InvalidResponse)?;
    if list.entries.len() > 5000 {
        return Err(RemoteError::TooLarge);
    }
    if list.has_more && !valid_token(&list.cursor) {
        return Err(RemoteError::InvalidResponse);
    }
    let entry_count = list.entries.len();
    let mut entries = Vec::new();
    for item in list.entries {
        if item.tag == "deleted" {
            continue;
        }
        if item.tag != "folder" && item.tag != "file" {
            return Err(RemoteError::InvalidResponse);
        }
        let path = item
            .path_display
            .or(item.path_lower)
            .ok_or(RemoteError::InvalidResponse)?;
        normalize_folder(&path).map_err(|_| RemoteError::InvalidResponse)?;
        if item.name.is_empty()
            || item.name.chars().any(char::is_control)
            || item.name.contains('/')
        {
            return Err(RemoteError::InvalidResponse);
        }
        let file_id = item
            .id
            .filter(|id| id.starts_with("id:") && valid_token(id))
            .ok_or(RemoteError::InvalidResponse)?;
        let kind = if item.tag == "folder" {
            RemoteEntryKind::Folder
        } else if item.name.to_ascii_lowercase().ends_with(".kdbx") {
            RemoteEntryKind::Vault
        } else {
            continue;
        };
        let remote_version = if kind == RemoteEntryKind::Vault {
            Some(RemoteVersion(
                item.rev
                    .filter(|rev| valid_token(rev))
                    .ok_or(RemoteError::InvalidResponse)?,
            ))
        } else {
            None
        };
        entries.push(RemoteEntry {
            path,
            display_name: item.name,
            kind,
            remote_version,
            file_id: Some(file_id),
        });
    }
    Ok(ListPage {
        entries,
        entry_count,
        cursor: list.has_more.then_some(list.cursor),
    })
}

pub(crate) fn metadata_request(
    connection: &ConnectionRecord,
    secret: &DropboxSecret,
    source: &VaultSource,
) -> Result<HttpRequest, RemoteError> {
    validate_source(connection, source)?;
    if !valid_token(&secret.access_token) {
        return Err(RemoteError::AuthExpired);
    }
    let VaultSource::Dropbox { file_id, .. } = source else {
        return Err(RemoteError::InvalidPath);
    };
    Ok(request(
        "https://api.dropboxapi.com/2/files/get_metadata",
        Zeroizing::new(
            serde_json::to_vec(&serde_json::json!({"path": file_id}))
                .map_err(|_| RemoteError::InvalidResponse)?,
        ),
        Some(&secret.access_token),
        MAX_METADATA_BYTES,
        false,
    ))
}

#[derive(Deserialize)]
struct MetadataResponse {
    #[serde(rename = ".tag")]
    tag: String,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    rev: Option<String>,
}

pub(crate) fn parse_metadata_version(
    connection: &ConnectionRecord,
    source: &VaultSource,
    response: HttpResponse,
) -> Result<RemoteVersion, RemoteError> {
    validate_source(connection, source)?;
    if response.body.len() > MAX_METADATA_BYTES {
        return Err(RemoteError::TooLarge);
    }
    match response.status {
        200..=299 => {}
        401 | 403 => return Err(RemoteError::AuthExpired),
        409 => return Err(RemoteError::NotFound),
        429 | 500..=599 => return Err(RemoteError::NetworkUnavailable),
        _ => return Err(RemoteError::InvalidResponse),
    }
    let file: MetadataResponse =
        serde_json::from_slice(&response.body).map_err(|_| RemoteError::InvalidResponse)?;
    if file.tag == "deleted" {
        return Err(RemoteError::NotFound);
    }
    if file.tag != "file" {
        return Err(RemoteError::InvalidResponse);
    }
    let VaultSource::Dropbox { file_id, .. } = source else {
        return Err(RemoteError::InvalidPath);
    };
    if file.id.as_ref() != Some(file_id) {
        return Err(RemoteError::InvalidResponse);
    }
    let revision = file
        .rev
        .filter(|revision| valid_token(revision))
        .ok_or(RemoteError::InvalidResponse)?;
    Ok(RemoteVersion(revision))
}

pub(crate) fn source_read_from_cached(
    connection: &ConnectionRecord,
    source: &VaultSource,
    bytes: Zeroizing<Vec<u8>>,
    version: RemoteVersion,
) -> Result<SourceRead, RemoteError> {
    validate_source(connection, source)?;
    if bytes.len() > crate::kdbx::MAX_DATABASE_BYTES {
        return Err(RemoteError::TooLarge);
    }
    if !valid_token(&version.0) {
        return Err(RemoteError::InvalidResponse);
    }
    let VaultSource::Dropbox { file_id, .. } = source else {
        return Err(RemoteError::InvalidPath);
    };
    Ok(SourceRead {
        file: FileRead {
            bytes,
            identity: Some(FileIdentity {
                scope: format!("dropbox:{}", connection.connection_id),
                value: file_id.clone(),
            }),
            writable: Some(true),
        },
        remote_version: Some(version),
        mode: SourceMode::Online,
    })
}

pub(crate) fn download_request(
    connection: &ConnectionRecord,
    secret: &DropboxSecret,
    source: &VaultSource,
) -> Result<HttpRequest, RemoteError> {
    validate_source(connection, source)?;
    if !valid_token(&secret.access_token) {
        return Err(RemoteError::AuthExpired);
    }
    let VaultSource::Dropbox { file_id, .. } = source else {
        return Err(RemoteError::InvalidPath);
    };
    let mut request = request(
        "https://content.dropboxapi.com/2/files/download",
        Zeroizing::new(Vec::new()),
        Some(&secret.access_token),
        crate::kdbx::MAX_DATABASE_BYTES,
        false,
    );
    request
        .headers
        .retain(|header| header.name != "Content-Type");
    request
        .headers
        .push(dropbox_api_arg(&serde_json::json!({"path":file_id}))?);
    Ok(request)
}

/// Serialize Dropbox arguments as ASCII-only JSON for use in HTTP headers.
fn dropbox_api_arg(value: &serde_json::Value) -> Result<HttpHeader, RemoteError> {
    let json =
        Zeroizing::new(serde_json::to_string(value).map_err(|_| RemoteError::InvalidResponse)?);
    let mut escaped = String::with_capacity(json.len());
    for character in json.chars() {
        let code_point = character as u32;
        if code_point <= 0x7e {
            escaped.push(character);
        } else if code_point <= 0xffff {
            escaped.push_str(&format!("\\u{code_point:04x}"));
        } else {
            let scalar = code_point - 0x10000;
            let high_surrogate = 0xd800 + (scalar >> 10);
            let low_surrogate = 0xdc00 + (scalar & 0x3ff);
            escaped.push_str(&format!("\\u{high_surrogate:04x}\\u{low_surrogate:04x}"));
        }
    }
    Ok(HttpHeader {
        name: "Dropbox-API-Arg".into(),
        value: Zeroizing::new(escaped),
    })
}

#[derive(Deserialize)]
struct FileMetadata {
    id: String,
    rev: String,
    #[serde(default)]
    path_display: Option<String>,
    #[serde(default)]
    path_lower: Option<String>,
}

pub(crate) fn parse_download(
    connection: &ConnectionRecord,
    source: &VaultSource,
    response: HttpResponse,
) -> Result<SourceRead, RemoteError> {
    validate_source(connection, source)?;
    if response.body.len() > crate::kdbx::MAX_DATABASE_BYTES {
        return Err(RemoteError::TooLarge);
    }
    match response.status {
        200..=299 => {}
        401 | 403 => return Err(RemoteError::AuthExpired),
        409 => return Err(RemoteError::NotFound),
        429 | 500..=599 => return Err(RemoteError::NetworkUnavailable),
        _ => return Err(RemoteError::InvalidResponse),
    }
    if response.headers.iter().any(|header| {
        header.name.eq_ignore_ascii_case("content-encoding")
            && !header.value.eq_ignore_ascii_case("identity")
    }) {
        return Err(RemoteError::InvalidResponse);
    }
    let mut metadata = response
        .headers
        .iter()
        .filter(|header| header.name.eq_ignore_ascii_case("dropbox-api-result"));
    let header = metadata.next().ok_or(RemoteError::InvalidResponse)?;
    if metadata.next().is_some() || header.value.len() > MAX_METADATA_BYTES {
        return Err(RemoteError::InvalidResponse);
    }
    let file: FileMetadata =
        serde_json::from_str(&header.value).map_err(|_| RemoteError::InvalidResponse)?;
    let VaultSource::Dropbox { file_id, .. } = source else {
        return Err(RemoteError::InvalidPath);
    };
    if file.id != *file_id || !valid_token(&file.rev) {
        return Err(RemoteError::InvalidResponse);
    }
    Ok(SourceRead {
        file: FileRead {
            bytes: response.body,
            identity: Some(FileIdentity {
                scope: format!("dropbox:{}", connection.connection_id),
                value: file.id,
            }),
            writable: Some(true),
        },
        remote_version: Some(RemoteVersion(file.rev)),
        mode: SourceMode::Online,
    })
}

pub(crate) fn upload_request(
    connection: &ConnectionRecord,
    secret: &DropboxSecret,
    source: &VaultSource,
    version: &RemoteVersion,
    bytes: Zeroizing<Vec<u8>>,
) -> Result<HttpRequest, RemoteError> {
    validate_source(connection, source)?;
    if !valid_token(&secret.access_token) {
        return Err(RemoteError::AuthExpired);
    }
    if !valid_token(&version.0) {
        return Err(RemoteError::Unsupported);
    }
    if bytes.len() > crate::kdbx::MAX_DATABASE_BYTES {
        return Err(RemoteError::TooLarge);
    }
    let VaultSource::Dropbox { file_id, .. } = source else {
        return Err(RemoteError::InvalidPath);
    };
    let mut request = request(
        "https://content.dropboxapi.com/2/files/upload",
        bytes,
        Some(&secret.access_token),
        MAX_METADATA_BYTES,
        true,
    );
    if let Some(header) = request
        .headers
        .iter_mut()
        .find(|header| header.name == "Content-Type")
    {
        header.value = Zeroizing::new("application/octet-stream".into());
    }
    request.headers.push(dropbox_api_arg(&serde_json::json!({
        "path": file_id,
        "mode": {".tag": "update", "update": version.0},
        "autorename": false,
        "strict_conflict": true,
    }))?);
    Ok(request)
}

/// Create only; Dropbox must reject an existing target without renaming it.
pub(crate) fn upload_create_request(
    connection: &ConnectionRecord,
    secret: &DropboxSecret,
    remote_path: &str,
    bytes: Zeroizing<Vec<u8>>,
) -> Result<HttpRequest, RemoteError> {
    validate_connection(connection)?;
    if !valid_token(&secret.access_token) {
        return Err(RemoteError::AuthExpired);
    }
    if bytes.len() > crate::kdbx::MAX_DATABASE_BYTES {
        return Err(RemoteError::TooLarge);
    }
    let path = normalize_folder(remote_path)?;
    if path.is_empty() || remote_path.ends_with('/') {
        return Err(RemoteError::InvalidPath);
    }
    let mut request = request(
        "https://content.dropboxapi.com/2/files/upload",
        bytes,
        Some(&secret.access_token),
        MAX_METADATA_BYTES,
        true,
    );
    if let Some(header) = request
        .headers
        .iter_mut()
        .find(|header| header.name == "Content-Type")
    {
        header.value = Zeroizing::new("application/octet-stream".into());
    }
    request.headers.push(dropbox_api_arg(&serde_json::json!({
        "path": path,
        "mode": "add",
        "autorename": false,
        "strict_conflict": true,
    }))?);
    Ok(request)
}

pub(crate) struct DropboxCreatedFile {
    pub file_id: String,
    pub path_display: String,
    pub rev: RemoteVersion,
}

impl std::fmt::Debug for DropboxCreatedFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DropboxCreatedFile").finish_non_exhaustive()
    }
}

/// A receipt is not authenticated readback; the session must verify the created file.
pub(crate) fn parse_upload_create(
    response: HttpResponse,
) -> Result<DropboxCreatedFile, super::RemoteWriteError> {
    use super::RemoteWriteError as WriteError;
    classify_upload(&response)?;
    let file: FileMetadata = serde_json::from_slice(&response.body)
        .map_err(|_| WriteError::Failed(RemoteError::InvalidResponse))?;
    if !file.id.starts_with("id:") || !valid_token(&file.id) || !valid_token(&file.rev) {
        return Err(WriteError::Failed(RemoteError::InvalidResponse));
    }
    let path = file
        .path_display
        .or(file.path_lower)
        .ok_or(WriteError::Failed(RemoteError::InvalidResponse))?;
    if path.is_empty() || path.ends_with('/') {
        return Err(WriteError::Failed(RemoteError::InvalidResponse));
    }
    let path =
        normalize_folder(&path).map_err(|_| WriteError::Failed(RemoteError::InvalidResponse))?;
    Ok(DropboxCreatedFile {
        file_id: file.id,
        path_display: path,
        rev: RemoteVersion(file.rev),
    })
}

pub(crate) fn classify_upload(response: &HttpResponse) -> Result<(), super::RemoteWriteError> {
    use super::RemoteWriteError as WriteError;
    if (500..=599).contains(&response.status) {
        return Err(WriteError::OutcomeUncertain);
    }
    if response.body.len() > MAX_METADATA_BYTES {
        return Err(WriteError::Failed(RemoteError::TooLarge));
    }
    match response.status {
        200..=299 => Ok(()),
        401 | 403 => Err(WriteError::Failed(RemoteError::AuthExpired)),
        409 => {
            let error: serde_json::Value = serde_json::from_slice(&response.body)
                .map_err(|_| WriteError::Failed(RemoteError::InvalidResponse))?;
            if error["error"][".tag"] == "path" && error["error"]["reason"][".tag"] == "conflict" {
                Err(WriteError::Conflict)
            } else {
                Err(WriteError::Failed(RemoteError::Unsupported))
            }
        }
        _ => Err(WriteError::Failed(RemoteError::Unsupported)),
    }
}

#[cfg(test)]
mod tests;
