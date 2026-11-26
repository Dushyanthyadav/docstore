use std::path::{Component, Path, PathBuf};

use axum::{
    Json,
    body::Body,
    extract::{Multipart, Path as AxumPath, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::Response,
};
use chrono::{DateTime, Utc};
use serde::Serialize;
use sha2::{Digest, Sha256};
use tokio::{fs::OpenOptions, io::AsyncWriteExt};
use tokio_util::io::ReaderStream;
use uuid::Uuid;

use crate::{AppState, auth::AuthUser, error::AppError};

/// Maximum single document size: 25 MiB (matches PostgreSQL `CHECK` constraint).
pub const MAX_FILE_BYTES: usize = 25 * 1024 * 1024;
/// Maximum number of documents per user.
const MAX_DOCS_PER_USER: i64 = 50;

#[derive(Serialize, sqlx::FromRow)]
pub struct DocumentRecord {
    pub id: Uuid,
    pub original_filename: String,
    pub content_type: String,
    pub size_bytes: i64,
    pub sha256_hex: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Serialize)]
pub struct DocumentListResponse {
    pub documents: Vec<DocumentRecord>,
    pub storage_used_bytes: i64,
    pub storage_max_bytes: i64,
}

/// `GET /api/documents` — Lists ONLY the authenticated user's own documents
/// along with server storage usage against the 500 MiB cap.
pub async fn list_documents(
    State(state): State<AppState>,
    user: AuthUser,
) -> Result<Json<DocumentListResponse>, AppError> {
    user.require_scope("docs:read")?;

    let docs: Vec<DocumentRecord> = sqlx::query_as(
        r#"
        SELECT id, original_filename, content_type, size_bytes, sha256_hex, created_at
        FROM documents
        WHERE owner_id = $1
        ORDER BY created_at DESC
        "#,
    )
    .bind(&user.user_id)
    .fetch_all(&state.db)
    .await?;

    let (global_used_bytes,): (i64,) = sqlx::query_as(
        "SELECT COALESCE(SUM(size_bytes), 0)::BIGINT FROM documents",
    )
    .fetch_one(&state.db)
    .await?;

    Ok(Json(DocumentListResponse {
        documents: docs,
        storage_used_bytes: global_used_bytes,
        storage_max_bytes: state.config.max_total_storage_bytes,
    }))
}

/// `POST /api/documents` — Streams a multipart upload safely to private storage.
/// Enforces:
/// 1. Valid session + `X-CSRF-Token` header
/// 2. Logto `docs:write` RBAC scope
/// 3. Global 500 MiB server storage cap (both streaming pre-check AND transactional lock check!)
/// 4. Strict filename sanitization + executable extension blocklist
/// 5. Streaming chunk size limit + `0600` non-executable file permissions + `SHA-256` checksum
pub async fn upload_document(
    State(state): State<AppState>,
    user: AuthUser,
    headers: HeaderMap,
    mut multipart: Multipart,
) -> Result<(StatusCode, Json<DocumentRecord>), AppError> {
    user.verify_csrf(&headers)?;
    user.require_scope("docs:write")?;

    let max_global_bytes = state.config.max_total_storage_bytes;

    // Fast pre-flight quota check before accepting upload bytes
    let (user_doc_count, global_used_bytes): (i64, i64) = sqlx::query_as(
        r#"
        SELECT
            COUNT(*) FILTER (WHERE owner_id = $1),
            COALESCE(SUM(size_bytes), 0)::BIGINT
        FROM documents
        "#,
    )
    .bind(&user.user_id)
    .fetch_one(&state.db)
    .await?;

    if user_doc_count >= MAX_DOCS_PER_USER {
        return Err(AppError::BadRequest(format!(
            "Document limit reached (max {MAX_DOCS_PER_USER} documents per account)"
        )));
    }
    if global_used_bytes >= max_global_bytes {
        return Err(AppError::PayloadTooLarge(
            "Server 500 MiB storage capacity is full",
        ));
    }

    let mut field = loop {
        match multipart
            .next_field()
            .await
            .map_err(|_| AppError::BadRequest("Malformed multipart upload".into()))?
        {
            Some(f) if f.name() == Some("file") => break f,
            Some(_) => continue,
            None => return Err(AppError::BadRequest("Missing 'file' field in upload".into())),
        }
    };

    let raw_filename = field
        .file_name()
        .ok_or_else(|| AppError::BadRequest("Uploaded file must have a filename".into()))?;
    let safe_filename = sanitize_filename(raw_filename)?;
    validate_allowed_extension(&safe_filename)?;

    let doc_id = Uuid::new_v4();
    let storage_key = Uuid::new_v4().to_string();
    let dest_path = safe_storage_path(&state.config.storage_dir, &storage_key)?;

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&dest_path)
        .await?;

    let mut total_bytes: usize = 0;
    let mut hasher = Sha256::new();
    let mut sniff_buf: Vec<u8> = Vec::with_capacity(512);

    let stream_result: Result<(), AppError> = async {
        while let Some(chunk) = field.chunk().await.map_err(|_| {
            AppError::PayloadTooLarge("Upload interrupted or exceeded maximum allowed size (25 MiB)")
        })? {
            total_bytes = total_bytes.saturating_add(chunk.len());
            if total_bytes > MAX_FILE_BYTES {
                return Err(AppError::PayloadTooLarge(
                    "File exceeds maximum size of 25 MiB",
                ));
            }
            if global_used_bytes + (total_bytes as i64) > max_global_bytes {
                return Err(AppError::PayloadTooLarge(
                    "Upload exceeds the server's 500 MiB total storage limit",
                ));
            }

            if sniff_buf.len() < 512 {
                let needed = (512 - sniff_buf.len()).min(chunk.len());
                sniff_buf.extend_from_slice(&chunk[..needed]);
            }

            hasher.update(&chunk);
            file.write_all(&chunk).await?;
        }

        if total_bytes == 0 {
            return Err(AppError::BadRequest("Cannot upload an empty (0-byte) file".into()));
        }

        file.flush().await?;
        file.sync_all().await?;
        Ok(())
    }
    .await;

    if let Err(err) = stream_result {
        let _ = tokio::fs::remove_file(&dest_path).await;
        return Err(err);
    }

    let content_type = detect_safe_content_type(&safe_filename, &sniff_buf);
    let sha256_hex = hex::encode(hasher.finalize());

    // SECURITY: Serialize concurrent quota checks via a PostgreSQL advisory transaction lock
    // so two simultaneous uploads can NEVER race past the 500 MiB disk cap!
    let tx_result: Result<DocumentRecord, AppError> = async {
        let mut tx = state.db.begin().await?;

        sqlx::query("SELECT pg_advisory_xact_lock(7189201)")
            .execute(&mut *tx)
            .await?;

        let (current_total,): (i64,) =
            sqlx::query_as("SELECT COALESCE(SUM(size_bytes), 0)::BIGINT FROM documents")
                .fetch_one(&mut *tx)
                .await?;

        if current_total + (total_bytes as i64) > max_global_bytes {
            return Err(AppError::PayloadTooLarge(
                "Upload exceeds the server's 500 MiB total storage limit",
            ));
        }

        let record: DocumentRecord = sqlx::query_as(
            r#"
            INSERT INTO documents (
                id, owner_id, original_filename, storage_key, content_type, size_bytes, sha256_hex
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7)
            RETURNING id, original_filename, content_type, size_bytes, sha256_hex, created_at
            "#,
        )
        .bind(doc_id)
        .bind(&user.user_id)
        .bind(&safe_filename)
        .bind(&storage_key)
        .bind(content_type)
        .bind(total_bytes as i64)
        .bind(&sha256_hex)
        .fetch_one(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(record)
    }
    .await;

    match tx_result {
        Ok(record) => {
            tracing::info!(
                user_id = %user.user_id,
                doc_id = %record.id,
                bytes = record.size_bytes,
                "Stored user document safely"
            );
            Ok((StatusCode::CREATED, Json(record)))
        }
        Err(err) => {
            let _ = tokio::fs::remove_file(&dest_path).await;
            Err(err)
        }
    }
}

/// `GET /api/documents/{id}/download` — Streams a document to its verified owner ONLY.
pub async fn download_document(
    State(state): State<AppState>,
    user: AuthUser,
    AxumPath(doc_id): AxumPath<Uuid>,
) -> Result<Response, AppError> {
    user.require_scope("docs:read")?;

    let row: Option<(String, String, String, i64)> = sqlx::query_as(
        r#"
        SELECT original_filename, storage_key, content_type, size_bytes
        FROM documents
        WHERE id = $1 AND owner_id = $2
        "#,
    )
    .bind(doc_id)
    .bind(&user.user_id)
    .fetch_optional(&state.db)
    .await?;

    let (original_filename, storage_key, content_type, size_bytes) =
        row.ok_or(AppError::NotFound("Document not found"))?;

    let file_path = safe_storage_path(&state.config.storage_dir, &storage_key)?;
    let file = tokio::fs::File::open(&file_path).await.map_err(|e| {
        tracing::error!(error = ?e, doc_id = %doc_id, "Backing storage file missing");
        AppError::NotFound("Document not found")
    })?;

    let stream = ReaderStream::new(file);
    let body = Body::from_stream(stream);

    let disposition = build_content_disposition(&original_filename);

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CONTENT_LENGTH, size_bytes.to_string())
        .header(header::CONTENT_DISPOSITION, disposition)
        .header(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("sandbox"),
        )
        .header(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        )
        .header(
            header::CACHE_CONTROL,
            HeaderValue::from_static("private, no-store"),
        )
        .body(body)
        .map_err(|e| AppError::Internal(format!("Response build error: {e}")))
}

/// `DELETE /api/documents/{id}` — Deletes metadata & backing file ONLY if owned by `user`.
pub async fn delete_document(
    State(state): State<AppState>,
    user: AuthUser,
    headers: HeaderMap,
    AxumPath(doc_id): AxumPath<Uuid>,
) -> Result<StatusCode, AppError> {
    user.verify_csrf(&headers)?;
    user.require_scope("docs:write")?;

    let deleted: Option<(String,)> = sqlx::query_as(
        r#"
        DELETE FROM documents
        WHERE id = $1 AND owner_id = $2
        RETURNING storage_key
        "#,
    )
    .bind(doc_id)
    .bind(&user.user_id)
    .fetch_optional(&state.db)
    .await?;

    let (storage_key,) = deleted.ok_or(AppError::NotFound("Document not found"))?;

    if let Ok(path) = safe_storage_path(&state.config.storage_dir, &storage_key) {
        if let Err(err) = tokio::fs::remove_file(&path).await {
            tracing::warn!(error = ?err, %doc_id, "Failed to remove file from storage dir");
        }
    }

    tracing::info!(user_id = %user.user_id, %doc_id, "Deleted user document");
    Ok(StatusCode::NO_CONTENT)
}

pub fn sanitize_filename(raw: &str) -> Result<String, AppError> {
    let basename = raw.rsplit(['/', '\\']).next().unwrap_or("").trim();

    let cleaned: String = basename
        .chars()
        .filter(|c| !c.is_control() && *c != '"' && *c != ';' && *c != '\\' && *c != '/')
        .take(200)
        .collect();

    let trimmed = cleaned.trim().trim_start_matches('.');
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        return Err(AppError::BadRequest("Invalid filename".into()));
    }

    Ok(trimmed.to_string())
}

pub fn validate_allowed_extension(filename: &str) -> Result<(), AppError> {
    const ALLOWED: &[&str] = &[
        "pdf", "txt", "md", "csv", "json", "png", "jpg", "jpeg", "webp", "doc", "docx", "xls",
        "xlsx", "ppt", "pptx", "odt", "ods", "rtf", "zip",
    ];

    let ext = Path::new(filename)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();

    if ALLOWED.contains(&ext.as_str()) {
        Ok(())
    } else {
        Err(AppError::BadRequest(format!(
            "Unsupported file type '.{ext}'. Allowed types: {}",
            ALLOWED.join(", ")
        )))
    }
}

pub fn detect_safe_content_type(filename: &str, head: &[u8]) -> &'static str {
    if head.starts_with(b"%PDF-") {
        return "application/pdf";
    }
    if head.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        return "image/png";
    }
    if head.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return "image/jpeg";
    }
    if head.len() >= 12 && &head[0..4] == b"RIFF" && &head[8..12] == b"WEBP" {
        return "image/webp";
    }
    if head.starts_with(b"PK\x03\x04") {
        let ext = Path::new(filename)
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase());
        return match ext.as_deref() {
            Some("docx") => {
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
            }
            Some("xlsx") => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            Some("pptx") => {
                "application/vnd.openxmlformats-officedocument.presentationml.presentation"
            }
            _ => "application/zip",
        };
    }

    let ext = Path::new(filename)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase());
    match ext.as_deref() {
        Some("txt" | "md") if std::str::from_utf8(head).is_ok() => "text/plain; charset=utf-8",
        Some("csv") if std::str::from_utf8(head).is_ok() => "text/csv; charset=utf-8",
        Some("json") if std::str::from_utf8(head).is_ok() => "application/json",
        _ => "application/octet-stream",
    }
}

pub fn safe_storage_path(storage_dir: &Path, storage_key: &str) -> Result<PathBuf, AppError> {
    if Uuid::parse_str(storage_key).is_err() {
        return Err(AppError::Internal("Refused non-UUID storage key".into()));
    }
    let key_path = Path::new(storage_key);
    let mut components = key_path.components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(_)), None) => Ok(storage_dir.join(key_path)),
        _ => Err(AppError::Internal("Invalid storage path component".into())),
    }
}

fn build_content_disposition(filename: &str) -> String {
    let ascii_fallback: String = filename
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ' ') {
                c
            } else {
                '_'
            }
        })
        .collect();

    let utf8_encoded: String = filename
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_') {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect();

    format!("attachment; filename=\"{ascii_fallback}\"; filename*=UTF-8''{utf8_encoded}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_path_traversal_filenames_are_neutralized() {
        assert_eq!(sanitize_filename("../../etc/passwd").unwrap(), "passwd");
        assert_eq!(
            sanitize_filename("C:\\Users\\evil\\..\\secret.pdf").unwrap(),
            "secret.pdf"
        );
        assert_eq!(sanitize_filename(".bashrc").unwrap(), "bashrc");
        assert!(sanitize_filename("..").is_err());
        assert!(sanitize_filename("///").is_err());
        assert_eq!(
            sanitize_filename("report\r\nSet-Cookie: evil=1.pdf").unwrap(),
            "reportSet-Cookie: evil=1.pdf"
        );
    }

    #[test]
    fn test_dangerous_extensions_blocked() {
        assert!(validate_allowed_extension("invoice.pdf").is_ok());
        assert!(validate_allowed_extension("notes.TXT").is_ok());
        assert!(validate_allowed_extension("xss.html").is_err());
        assert!(validate_allowed_extension("xss.svg").is_err());
        assert!(validate_allowed_extension("payload.js").is_err());
        assert!(validate_allowed_extension("malware.exe").is_err());
        assert!(validate_allowed_extension("shell.sh").is_err());
    }

    #[test]
    fn test_safe_storage_path_blocks_traversal() {
        let dir = Path::new("/tmp/storage");
        let valid_uuid = Uuid::new_v4().to_string();
        assert!(safe_storage_path(dir, &valid_uuid).is_ok());
        assert!(safe_storage_path(dir, "../etc/passwd").is_err());
        assert!(safe_storage_path(dir, "not-a-uuid").is_err());
    }

    #[test]
    fn test_magic_byte_detection_ignores_spoofed_html() {
        let ct = detect_safe_content_type("fake.pdf", b"<html><script>alert(1)</script>");
        assert_eq!(ct, "application/octet-stream");

        let real_pdf = detect_safe_content_type("real.pdf", b"%PDF-1.7 ...");
        assert_eq!(real_pdf, "application/pdf");
    }
}
