use super::{CloseOutcome, Credentials, DomainClient, FileOpenOptions, SharePath};
use crate::{Error, SigningPolicy, error::NetworkFailure};
use std::{net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

#[tokio::test]
#[ignore = "requires the signed Samba fixture from python/tests/run-samba.sh"]
async fn close_can_be_awaited_again_after_a_background_close_times_out() {
    let address = std::env::var("SMB_TEST_LOW_CREDITS_ADDRESS").unwrap();
    let user = std::env::var("SMB_TEST_USERNAME").unwrap();
    let password = std::env::var("SMB_TEST_PASSWORD").unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = listener.local_addr().unwrap().to_string();
    let (seen, pending) = tokio::sync::oneshot::channel();
    let (resume, released) = tokio::sync::oneshot::channel();
    let relay = tokio::spawn(async move {
        let (mut downstream, _) = listener.accept().await.unwrap();
        let mut upstream = TcpStream::connect(address).await.unwrap();
        let (mut client_read, mut client_write) = downstream.split();
        let (mut server_read, mut server_write) = upstream.split();
        tokio::select! {
            _ = tokio::io::copy(&mut client_read, &mut server_write) => {}
            _ = async {
                loop {
                    let length = server_read.read_u32().await.unwrap();
                    let mut frame = vec![0; length as usize];
                    server_read.read_exact(&mut frame).await.unwrap();
                    if frame.starts_with(b"\xfeSMB")
                        && frame.get(12..14) == Some(&(smb_msg::Command::Close as u16).to_le_bytes())
                        && frame.get(8..12) == Some(&[0; 4])
                    {
                        seen.send(()).unwrap();
                        released.await.unwrap();
                        client_write.write_u32(length).await.unwrap();
                        client_write.write_all(&frame).await.unwrap();
                        let _ = tokio::io::copy(&mut server_read, &mut client_write).await;
                        break;
                    }
                    client_write.write_u32(length).await.unwrap();
                    client_write.write_all(&frame).await.unwrap();
                }
            } => {}
        }
    });
    let client = DomainClient::with_signing_policy(SigningPolicy::Required);
    let session = client
        .authenticate(&endpoint, Credentials::ntlm(user, password))
        .await
        .unwrap();
    let share = session.connect_share("files").await.unwrap();
    let path = SharePath::new(format!("close-{}", smb_dtyp::Guid::generate())).unwrap();
    let file = share
        .open_file(
            &path,
            FileOpenOptions::create_new().with_background_cleanup(),
        )
        .await
        .unwrap();
    file.delete().await.unwrap();

    let (first, seen) = tokio::join!(
        file.close().timeout(Duration::from_secs(1)),
        tokio::time::timeout(Duration::from_secs(2), pending),
    );
    seen.unwrap().unwrap();
    assert!(
        matches!(first, Err(Error::OperationTimeout(..))),
        "{first:?}"
    );
    resume.send(()).unwrap();
    let second = tokio::time::timeout(Duration::from_secs(2), file.close())
        .await
        .unwrap();
    assert!(matches!(second, Ok(CloseOutcome::Confirmed)), "{second:?}");
    assert!(matches!(
        file.close().await,
        Ok(CloseOutcome::AlreadyClosed)
    ));
    share.close().await.unwrap();
    client.close().await;
    relay.abort();
}

#[tokio::test]
#[ignore = "requires the signed Samba fixture from python/tests/run-samba.sh"]
async fn flush_refusal_has_the_same_error_with_or_without_deadline() {
    let address = std::env::var("SMB_TEST_LOW_CREDITS_ADDRESS").unwrap();
    let user = std::env::var("SMB_TEST_USERNAME").unwrap();
    let password = std::env::var("SMB_TEST_PASSWORD").unwrap();
    let client = DomainClient::with_signing_policy(SigningPolicy::Required);
    let session = client
        .authenticate(&address, Credentials::ntlm(user, password))
        .await
        .unwrap();
    let share = session.connect_share("files").await.unwrap();
    let name = SharePath::new(format!("flush-{}", smb_dtyp::Guid::generate())).unwrap();
    share
        .open_file(&name, FileOpenOptions::create_new())
        .await
        .unwrap()
        .close()
        .await
        .unwrap();
    let read_only = share
        .open_file(&name, FileOpenOptions::open_existing())
        .await
        .unwrap();
    let untimed = read_only.flush().await.unwrap_err();
    let timed = read_only
        .flush()
        .timeout(Duration::from_secs(5))
        .await
        .unwrap_err();
    read_only.close().await.unwrap();
    let writable = share
        .open_file(&name, FileOpenOptions::open_existing().delete(true))
        .await
        .unwrap();
    writable.delete().await.unwrap();
    writable.close().await.unwrap();
    share.close().await.unwrap();
    client.close().await;
    assert!(matches!(untimed, Error::IoError(_)), "{untimed:?}");
    assert!(matches!(timed, Error::IoError(_)), "{timed:?}");
}

#[tokio::test]
#[ignore = "requires the signed Samba fixture from python/tests/run-samba.sh"]
async fn flush_disconnect_keeps_outcome_and_network_failure_with_or_without_deadline() {
    let address: SocketAddr = std::env::var("SMB_TEST_LOW_CREDITS_ADDRESS")
        .unwrap()
        .parse()
        .unwrap();
    let user = std::env::var("SMB_TEST_USERNAME").unwrap();
    let password = std::env::var("SMB_TEST_PASSWORD").unwrap();
    let credentials = || Credentials::ntlm(&user, &password);
    let observer = DomainClient::with_signing_policy(SigningPolicy::Required);
    let session = observer
        .authenticate(&address.to_string(), credentials())
        .await
        .unwrap();
    let share = session.connect_share("files").await.unwrap();
    let path = SharePath::new(format!("flush-disconnect-{}", smb_dtyp::Guid::generate())).unwrap();
    share
        .open_file(&path, FileOpenOptions::create_new())
        .await
        .unwrap()
        .close()
        .await
        .unwrap();

    let mut results = Vec::new();
    for timed in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = listener.local_addr().unwrap().to_string();
        let relay = tokio::spawn(async move {
            let (mut downstream, _) = listener.accept().await.unwrap();
            let mut upstream = TcpStream::connect(address).await.unwrap();
            let (mut client_read, mut client_write) = downstream.split();
            let (mut server_read, mut server_write) = upstream.split();
            tokio::select! {
                result = tokio::io::copy(&mut client_read, &mut server_write) => {
                    result.unwrap();
                    false
                }
                dropped = async {
                    loop {
                        let length = server_read.read_u32().await.unwrap();
                        let mut frame = vec![0; length as usize];
                        server_read.read_exact(&mut frame).await.unwrap();
                        if frame.starts_with(b"\xfeSMB")
                            && frame.get(12..14) == Some(&(smb_msg::Command::Flush as u16).to_le_bytes())
                            && frame.get(8..12) == Some(&[0; 4])
                        {
                            break true;
                        }
                        client_write.write_u32(length).await.unwrap();
                        client_write.write_all(&frame).await.unwrap();
                    }
                } => dropped,
            }
        });
        let client = DomainClient::with_signing_policy(SigningPolicy::Required);
        let session = client
            .authenticate(&proxy_address, credentials())
            .await
            .unwrap();
        let remote_share = session.connect_share("files").await.unwrap();
        let file = remote_share
            .open_file(&path, FileOpenOptions::open_existing().write(true))
            .await
            .unwrap();
        let flush = file.flush();
        let flush = if timed {
            flush.timeout(Duration::from_secs(5))
        } else {
            flush
        };
        results.push(
            tokio::time::timeout(Duration::from_secs(6), flush)
                .await
                .unwrap()
                .unwrap_err(),
        );
        assert!(
            relay.await.unwrap(),
            "the relay must drop a successful FLUSH reply"
        );
        client.close().await;
    }
    let cleanup = share
        .open_file(&path, FileOpenOptions::open_existing().delete(true))
        .await
        .unwrap();
    cleanup.delete().await.unwrap();
    cleanup.close().await.unwrap();
    share.close().await.unwrap();
    observer.close().await;
    for error in results {
        assert!(error.outcome_unknown(), "{error:?}");
        assert_eq!(
            error.network_failure(),
            Some(NetworkFailure::ConnectionLost)
        );
    }
}
