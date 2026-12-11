//! The local CTS1 surface over UniFFI: path, absence and key errors stay distinct.

use super::*;

/// The local CTS1 surface keeps path assembly, absence and key errors distinct: a bad id or a
/// legacy cache is refused, a missing file is `None`, the wrong key is `InvalidKeyData`, and a
/// valid file reads chunk by chunk. Collapsing any of these hides a corrupt file or invents one.
#[test]
fn local_media_ffi_keeps_path_absence_and_key_errors_distinct() {
    use construct_store::sealed_file;

    let root = tempfile::tempdir().unwrap();
    let database = root.path().join("db");
    let cache = root.path().join("files").join("media");
    std::fs::create_dir_all(&cache).unwrap();
    let id = "00000000-0000-4000-8000-000000000078";
    let key = [9u8; 32];

    let path = local_media_path(database.to_string_lossy().into_owned(), id.to_string()).unwrap();
    assert_eq!(std::path::Path::new(&path), database.join("media").join(id));
    assert!(matches!(
        local_media_path(
            database.to_string_lossy().into_owned(),
            "../../escape".to_string()
        ),
        Err(CryptoError::InvalidCiphertext)
    ));

    assert!(
        open_local_media(
            database.to_string_lossy().into_owned(),
            id.to_string(),
            key.to_vec(),
            cache.to_string_lossy().into_owned(),
        )
        .unwrap()
        .is_none(),
        "a missing copy is absent, not an error"
    );

    let sealed = sealed_file::seal(b"three bytes", &key, &sealed_file::media_context(id)).unwrap();
    std::fs::create_dir_all(database.join("media")).unwrap();
    std::fs::write(&path, &sealed).unwrap();

    assert!(matches!(
        open_local_media(
            database.to_string_lossy().into_owned(),
            id.to_string(),
            vec![7u8; 16],
            cache.to_string_lossy().into_owned(),
        ),
        Err(CryptoError::InvalidKeyData)
    ));
    let reader = open_local_media(
        database.to_string_lossy().into_owned(),
        id.to_string(),
        key.to_vec(),
        cache.to_string_lossy().into_owned(),
    )
    .unwrap()
    .expect("the file is there");
    assert_eq!(reader.next_chunk().unwrap().unwrap(), b"three bytes");
    assert_eq!(reader.next_chunk().unwrap(), None);

    assert!(matches!(
        open_local_media(
            cache.to_string_lossy().into_owned(),
            id.to_string(),
            key.to_vec(),
            cache.to_string_lossy().into_owned(),
        ),
        Err(CryptoError::InvalidCiphertext)
    ));

    std::fs::write(&path, b"not a CTS1 file").unwrap();
    assert!(matches!(
        open_local_media(
            database.to_string_lossy().into_owned(),
            id.to_string(),
            key.to_vec(),
            cache.to_string_lossy().into_owned(),
        ),
        Err(CryptoError::DecryptionFailed { .. })
    ));
}
