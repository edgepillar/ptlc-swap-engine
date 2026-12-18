//! The `https://` side of the client: TLS 1.3 to a server that must
//! present the pinned certificate.

use std::{io, sync::Arc};

use rustls::{
    CertificateError, ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme,
    StreamOwned,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{CryptoProvider, ring, verify_tls12_signature, verify_tls13_signature},
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use sha2::{Digest, Sha256};

use super::{Deadline, HttpError};

/// Accepts exactly the server certificate whose DER encoding has the
/// SHA-256 digest `pin`, and checks the handshake signature with that
/// certificate's key, so a server must hold the matching private key.
/// Certificate authorities, intermediates, the host name and the validity
/// period play no part.
#[derive(Debug)]
struct Pinned {
    pin: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if Sha256::digest(end_entity.as_ref())[..] == self.pin[..] {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            certificate,
            signature,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            certificate,
            signature,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// The name the handshake gives `host`: an IP address, or a DNS name that
/// the client sends in the clear as SNI.
pub(super) fn server_name(host: &str) -> Result<ServerName<'static>, HttpError> {
    ServerName::try_from(host.to_owned()).map_err(|_| HttpError::Url)
}

fn failed(error: rustls::Error) -> HttpError {
    HttpError::Tls(io::Error::new(io::ErrorKind::InvalidData, error))
}

/// Complete a TLS 1.3 handshake with `host` over `socket`, which keeps
/// the request's deadline, and return the stream to send the request on.
pub(super) fn open(
    host: &str,
    pin: [u8; 32],
    mut socket: Deadline,
) -> Result<StreamOwned<ClientConnection, Deadline>, HttpError> {
    let provider = Arc::new(ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(failed)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Pinned { pin, provider }))
        .with_no_client_auth();
    let mut connection =
        ClientConnection::new(Arc::new(config), server_name(host)?).map_err(failed)?;
    while connection.is_handshaking() {
        let (read, written) =
            connection
                .complete_io(&mut socket)
                .map_err(|error| match error.kind() {
                    // The deadline, not the handshake, ended it.
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => HttpError::Io(error),
                    _ => HttpError::Tls(error),
                })?;
        if read == 0 && written == 0 && connection.is_handshaking() {
            return Err(HttpError::Tls(io::ErrorKind::UnexpectedEof.into()));
        }
    }
    Ok(StreamOwned::new(connection, socket))
}
