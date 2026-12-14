use std::{collections::HashMap, net::SocketAddr, sync::Arc};

use smb_transport::{TransportError, utils::TransportUtils};
use tokio::sync::RwLock;

use crate::connection::{Connection, ConnectionConfig};

use super::config::ClientConfig;

/// Connection owner used by the domain runtime.
///
/// Session, Share, and Resource lifecycles live above this type. This module
/// only deduplicates physical server connections and closes those it owns.
pub struct Client {
    config: ClientConfig,
    connections: RwLock<HashMap<(String, SocketAddr), Arc<Connection>>>,
}

impl Client {
    pub fn new(config: ClientConfig) -> Self {
        Self {
            config,
            connections: RwLock::new(HashMap::new()),
        }
    }

    pub async fn connect(&self, server: &str) -> crate::Result<Arc<Connection>> {
        let endpoint = server.to_owned();
        let addresses = tokio::task::spawn_blocking(move || {
            TransportUtils::resolve_socket_addresses(&endpoint)
        })
        .await??;
        let mut addresses = addresses.into_iter().peekable();
        while let Some(address) = addresses.next() {
            match self.connect_address(server, address).await {
                Err(crate::Error::TransportError(
                    TransportError::IoError(_) | TransportError::Timeout(_),
                )) if addresses.peek().is_some() => {}
                result => return result,
            }
        }
        Err(TransportError::InvalidAddress(server.to_owned()).into())
    }

    async fn connect_address(
        &self,
        server: &str,
        mut server_address: SocketAddr,
    ) -> crate::Result<Arc<Connection>> {
        if server_address.port() == 0 {
            let config = &self.config.connection;
            server_address.set_port(
                config
                    .port
                    .unwrap_or_else(|| config.transport.default_port()),
            );
        }
        let key = (server_identity(server).to_ascii_lowercase(), server_address);
        if let Some(connection) = self.connections.read().await.get(&key).cloned() {
            return Ok(connection);
        }

        let connection = Arc::new(Connection::build(
            &key.0,
            server_address,
            self.config.client_guid,
            ConnectionConfig {
                ..self.config.connection.clone()
            },
        )?);
        connection.connect().await?;

        let mut connections = self.connections.write().await;
        if let Some(existing) = connections.get(&key).cloned() {
            drop(connections);
            connection.close().await.ok();
            return Ok(existing);
        }
        connections.insert(key, connection.clone());
        Ok(connection)
    }

    pub async fn close(&self) -> crate::Result<()> {
        let connections = {
            let mut owned = self.connections.write().await;
            owned
                .drain()
                .map(|(_, connection)| connection)
                .collect::<Vec<_>>()
        };
        let mut first_error = None;
        for connection in connections {
            if let Err(error) = connection.close().await {
                first_error.get_or_insert(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    }
}

impl Default for Client {
    fn default() -> Self {
        Self::new(ClientConfig::default())
    }
}

/// The DNS name or IP literal is also the server identity used by SMB.
fn server_identity(endpoint: &str) -> &str {
    if let Some(bracketed) = endpoint.strip_prefix('[')
        && let Some((host, _)) = bracketed.split_once(']')
    {
        return host;
    }
    if endpoint.bytes().filter(|&byte| byte == b':').count() == 1
        && let Some((host, _)) = endpoint.split_once(':')
    {
        return host;
    }
    endpoint
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_identity_is_independent_of_explicit_port() {
        assert_eq!(server_identity("server.example:1445"), "server.example");
        assert_eq!(server_identity("[::1]:1445"), "::1");
        assert_eq!(server_identity("::1"), "::1");
    }

    #[tokio::test]
    #[ignore = "requires the two signed Samba endpoints from python/tests/run-samba.sh"]
    async fn distinct_samba_ports_use_distinct_connections() {
        let second = std::env::var("SMB_TEST_LOW_CREDITS_ADDRESS").unwrap();
        let client = Client::default();
        let first = client.connect("127.0.0.1:1445").await.unwrap();
        let other = client.connect(&second).await.unwrap();
        assert!(!Arc::ptr_eq(&first, &other));
        assert!(Arc::ptr_eq(&other, &client.connect(&second).await.unwrap()));
        let named = client.connect("localhost:1445").await.unwrap();
        assert!(!Arc::ptr_eq(&first, &named));
        client.close().await.unwrap();
    }
}
