/// Specifies the transport protocol to be used for the connection.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub enum TransportConfig {
    /// Use TCP transport protocol.
    #[default]
    Tcp,

    #[cfg(feature = "netbios-transport")]
    /// Use NetBIOS over TCP transport protocol.
    NetBios,
}

impl TransportConfig {
    pub const fn default_port(&self) -> u16 {
        match self {
            Self::Tcp => crate::TcpTransport::DEFAULT_PORT,
            #[cfg(feature = "netbios-transport")]
            Self::NetBios => crate::NetBiosTransport::DEFAULT_PORT,
        }
    }
}
