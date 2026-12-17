//! Timestamp mutation without exposing wire types or requiring data access.
use std::time::SystemTime;

use super::{
    Directory, File, FileCloseAuthority, OpenInfo, OpenKind, Operation, ReplayPolicy, Resource,
    Share, SharePath,
};
use crate::{Error, runtime::port::RuntimeResource};

/// Optional timestamps. Unspecified fields remain unchanged; values are rounded down to 100 ns.
/// Change time is maintained by the server and is intentionally not copied.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MetadataUpdate {
    pub created: Option<SystemTime>,
    pub accessed: Option<SystemTime>,
    pub written: Option<SystemTime>,
}

/// Open an existing file or directory with attribute access only.
/// Reparse points are opened without following and rejected.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MetadataOpenOptions {
    write: bool,
    background_cleanup: bool,
}
impl MetadataOpenOptions {
    /// Keep CLOSE running if the caller stops waiting. Dropping the handle
    /// also schedules cleanup.
    pub const fn with_background_cleanup(mut self) -> Self {
        self.background_cleanup = true;
        self
    }

    pub const fn write_attributes(mut self, write: bool) -> Self {
        self.write = write;
        self
    }
}

impl Share {
    /// Opens a path for metadata access. Returns [`Error::Backpressure`]
    /// if the share's cleanup capacity is full.
    pub fn open_metadata<'a>(
        &'a self,
        path: &SharePath,
        options: MetadataOpenOptions,
    ) -> Operation<'a, Resource> {
        let path = path.clone();
        Operation::new(move |context| {
            Box::pin(async move {
                context.remaining()?;
                if context.replay != ReplayPolicy::Never {
                    return Err(Error::UnsupportedOperation(
                        "metadata open permits only ReplayPolicy::Never".into(),
                    ));
                }
                let resource = self
                    .inner
                    .runtime
                    .open_metadata_resource(
                        path.as_create_name(),
                        options.write,
                        options.background_cleanup,
                        context.request_deadline,
                    )
                    .await?;
                self.record_resource_open();
                Ok(match resource {
                    RuntimeResource::File(inner) => Resource::File(Box::new(File {
                        inner,
                        close_authority: FileCloseAuthority::new(),
                        info: OpenInfo::new(OpenKind::File, path.as_str()),
                    })),
                    RuntimeResource::Directory(inner) => Resource::Directory(Directory {
                        inner,
                        close_authority: FileCloseAuthority::new(),
                        info: OpenInfo::new(OpenKind::Directory, path.as_str()),
                    }),
                    RuntimeResource::Pipe(inner) => Resource::Pipe(super::Pipe {
                        inner,
                        close_authority: FileCloseAuthority::new(),
                        info: OpenInfo::new(OpenKind::Pipe, path.as_str()),
                    }),
                })
            })
        })
        .with_initial_request_deadline()
    }
}

impl Resource {
    pub fn set_metadata(&self, update: MetadataUpdate) -> Operation<'_, ()> {
        Operation::new(move |context| {
            Box::pin(async move {
                context.remaining()?;
                match self {
                    Resource::File(file) => {
                        file.inner
                            .set_metadata(update.created, update.accessed, update.written)
                            .await
                    }
                    Resource::Directory(dir) => {
                        dir.inner
                            .set_metadata(update.created, update.accessed, update.written)
                            .await
                    }
                    Resource::Pipe(_) => Err(Error::UnsupportedOperation(
                        "pipe timestamps are unsupported".into(),
                    )),
                }
            })
        })
    }
}

impl File {
    /// Sets the file's timestamps.
    ///
    /// Needs `FILE_WRITE_ATTRIBUTES` access: open with
    /// [`FileOpenOptions::write_attributes`](super::FileOpenOptions::write_attributes),
    /// [`FileOpenOptions::write`](super::FileOpenOptions::write),
    /// [`FileOpenOptions::create_new`](super::FileOpenOptions::create_new), or
    /// [`FileOpenOptions::overwrite`](super::FileOpenOptions::overwrite).
    pub fn set_metadata(&self, update: MetadataUpdate) -> Operation<'_, ()> {
        Operation::new(move |context| {
            Box::pin(async move {
                context.remaining()?;
                self.inner
                    .set_metadata(update.created, update.accessed, update.written)
                    .await
            })
        })
    }
}
impl Directory {
    /// Sets the directory's timestamps.
    ///
    /// Needs `FILE_WRITE_ATTRIBUTES` access: open with
    /// [`DirectoryOpenOptions::write_attributes`](super::DirectoryOpenOptions::write_attributes)
    /// or [`DirectoryOpenOptions::create_new`](super::DirectoryOpenOptions::create_new).
    pub fn set_metadata(&self, update: MetadataUpdate) -> Operation<'_, ()> {
        Operation::new(move |context| {
            Box::pin(async move {
                context.remaining()?;
                self.inner
                    .set_metadata(update.created, update.accessed, update.written)
                    .await
            })
        })
    }
}

#[cfg(test)]
mod release_tests {
    use super::*;
    use crate::{
        SigningPolicy,
        domain::{Credentials, DomainClient, FileOpenOptions, SecuritySelection},
    };
    use std::time::Duration;

    #[tokio::test]
    #[ignore = "requires the signed Samba fixture from python/tests/run-samba.sh"]
    async fn background_cleanup_capacity_rejects_opens_until_a_slot_is_released() {
        let address = std::env::var("SMB_TEST_LOW_CREDITS_ADDRESS").unwrap();
        let user = std::env::var("SMB_TEST_USERNAME").unwrap();
        let password = std::env::var("SMB_TEST_PASSWORD").unwrap();
        let client = DomainClient::with_signing_policy(SigningPolicy::Required);
        let session = client
            .authenticate(&address, Credentials::ntlm(user, password))
            .await
            .unwrap();
        let share = session.connect_share("files").await.unwrap();
        let path = SharePath::new(format!("cleanup-{}", smb_dtyp::Guid::generate())).unwrap();
        let creator = share
            .open_file(&path, FileOpenOptions::create_new())
            .await
            .unwrap();
        let options = FileOpenOptions::open_existing().with_background_cleanup();
        let mut held = Vec::new();
        for _ in 0..64 {
            held.push(share.open_file(&path, options).await.unwrap());
        }

        // Bound the test, while leaving the public operations without deadlines.
        let wait = Duration::from_secs(1);
        let extra = tokio::time::timeout(wait, share.open_file(&path, options)).await;
        let metadata = tokio::time::timeout(
            wait,
            share.open_metadata(&path, MetadataOpenOptions::default()),
        )
        .await;
        let security = tokio::time::timeout(
            wait,
            share.query_security(&path, SecuritySelection::default()),
        )
        .await;

        held.pop().unwrap().close().await.unwrap();
        share
            .open_file(&path, options)
            .await
            .unwrap()
            .close()
            .await
            .unwrap();
        for file in held {
            file.close().await.unwrap();
        }
        creator.delete().await.unwrap();
        creator.close().await.unwrap();
        share.close().await.unwrap();
        client.close().await;

        assert!(
            matches!(extra, Ok(Err(Error::Backpressure(_)))),
            "the 65th open must return Backpressure"
        );
        assert!(
            matches!(metadata, Ok(Err(Error::Backpressure(_)))),
            "metadata open must return Backpressure"
        );
        assert!(
            matches!(security, Ok(Err(Error::Backpressure(_)))),
            "security query must return Backpressure"
        );
    }

    #[tokio::test]
    #[ignore = "requires the signed Samba fixture from python/tests/run-samba.sh"]
    async fn parked_metadata_open_does_not_block_share_close() {
        let address = std::env::var("SMB_TEST_LOW_CREDITS_ADDRESS").unwrap();
        let user = std::env::var("SMB_TEST_USERNAME").unwrap();
        let password = std::env::var("SMB_TEST_PASSWORD").unwrap();
        let client = DomainClient::with_signing_policy(SigningPolicy::Required);
        let session = client
            .authenticate(&address, Credentials::ntlm(user, password))
            .await
            .unwrap();
        let share = session.connect_share("files").await.unwrap();
        let sibling = session.connect_share("encrypted").await.unwrap();
        let mut open = Box::pin(
            share
                .open_metadata(
                    &SharePath::new("test-directory").unwrap(),
                    MetadataOpenOptions::default(),
                )
                .timeout(Duration::from_millis(200)),
        );
        assert!(futures_util::poll!(&mut open).is_pending());
        tokio::time::sleep(Duration::from_millis(350)).await;
        let report = tokio::time::timeout(Duration::from_secs(1), share.close()).await;
        drop(open);
        assert!(report.unwrap().unwrap().first_teardown_cause().is_none());
        let resource = sibling
            .open_metadata(
                &SharePath::new("test-directory").unwrap(),
                MetadataOpenOptions::default(),
            )
            .await
            .unwrap();
        let Resource::Directory(directory) = resource else {
            panic!("expected directory")
        };
        directory.close().await.unwrap();
        sibling.close().await.unwrap();
        client.close().await;
    }
}
