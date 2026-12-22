use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyModule};
use std::net::IpAddr;

use crate::core::cryptography::Key;
use crate::library::{AwgLibrary, TcpEvent};

use super::common::PY_API_VERSION;

#[pyclass]
pub struct PyAmneziaNode {
    library: AwgLibrary,
}

fn py_error(error: impl ToString) -> PyErr {
    PyRuntimeError::new_err(error.to_string())
}

fn event_to_python<'py>(
    py: Python<'py>,
    event: TcpEvent,
) -> (String, u32, Option<Bound<'py, PyBytes>>) {
    match event {
        TcpEvent::Connected(id) => ("connected".into(), id, None),
        TcpEvent::Data(id, data) => ("data".into(), id, Some(PyBytes::new(py, &data))),
        TcpEvent::Closed(id) => ("closed".into(), id, None),
        TcpEvent::Error(id, message) => (
            "error".into(),
            id,
            Some(PyBytes::new(py, message.as_bytes())),
        ),
    }
}

#[pymethods]
impl PyAmneziaNode {
    #[new]
    fn new(py: Python<'_>, iface_json: &str, peers_json: &str) -> PyResult<Self> {
        let iface = iface_json.to_owned();
        let peers = peers_json.to_owned();
        let library = py
            .detach(move || AwgLibrary::from_json(&iface, &peers))
            .map_err(PyValueError::new_err)?;
        Ok(Self { library })
    }

    fn get_peer_stats(&self, public_key_b64: &str) -> PyResult<Option<(u64, u64, i64)>> {
        let key = Key::try_from_base64(public_key_b64).map_err(PyValueError::new_err)?;
        if let Some(peer) = self.library.node().peers_by_public_key.get(&key) {
            Ok(Some((
                peer.rx_bytes.load(std::sync::atomic::Ordering::Relaxed),
                peer.tx_bytes.load(std::sync::atomic::Ordering::Relaxed),
                peer.last_handshake_time
                    .load(std::sync::atomic::Ordering::Relaxed),
            )))
        } else {
            Ok(None)
        }
    }

    fn send_ip_packet(&self, py: Python<'_>, packet: &[u8]) -> PyResult<()> {
        let packet = packet.to_vec();
        py.detach(|| self.library.send_ip_packet(&packet))
            .map_err(py_error)
    }

    fn receive_ip_packet<'py>(&self, py: Python<'py>) -> Option<Bound<'py, PyBytes>> {
        self.library
            .receive_ip_packet()
            .map(|packet| PyBytes::new(py, &packet))
    }

    /// Legacy hostname-capable entry point. This may use the host resolver.
    fn tcp_connect(&self, py: Python<'_>, host: String, port: u16) -> PyResult<u32> {
        py.detach(|| self.library.tcp_connect(&host, port))
            .map_err(py_error)
    }

    /// Numeric-only entry point for callers that resolve names themselves
    /// (e.g. through the tunnel). No host DNS lookup is performed here.
    fn tcp_connect_ip(&self, py: Python<'_>, ip: String, port: u16) -> PyResult<u32> {
        let parsed: IpAddr = ip
            .parse()
            .map_err(|_| PyValueError::new_err(format!("invalid IP address: {ip}")))?;
        py.detach(|| self.library.tcp_connect_ip(parsed, port))
            .map_err(py_error)
    }

    fn tcp_send(&self, py: Python<'_>, conn_id: u32, data: &[u8]) -> PyResult<()> {
        let data = data.to_vec();
        py.detach(|| self.library.tcp_send(conn_id, &data))
            .map(|_| ())
            .map_err(py_error)
    }

    fn tcp_close(&self, py: Python<'_>, conn_id: u32) -> PyResult<()> {
        py.detach(|| self.library.tcp_close(conn_id))
            .map_err(py_error)
    }

    fn poll_tcp_event<'py>(
        &self,
        py: Python<'py>,
    ) -> PyResult<Option<(String, u32, Option<Bound<'py, PyBytes>>)>> {
        Ok(self
            .library
            .poll_tcp_event()
            .map(|event| event_to_python(py, event)))
    }

    /// Wait for an event without holding the GIL. This preserves the old
    /// poll_tcp_event() API while avoiding a hot Python-side polling loop.
    #[pyo3(signature = (timeout_ms=250))]
    fn wait_tcp_event<'py>(
        &self,
        py: Python<'py>,
        timeout_ms: u64,
    ) -> PyResult<Option<(String, u32, Option<Bound<'py, PyBytes>>)>> {
        let event = py
            .detach(|| self.library.wait_tcp_event(timeout_ms))
            .map_err(py_error)?;
        Ok(event.map(|event| event_to_python(py, event)))
    }

    fn start_socks5(&self, py: Python<'_>, bind: String) -> PyResult<u16> {
        py.detach(|| self.library.start_socks5(&bind))
            .map(|addr| addr.port())
            .map_err(py_error)
    }

    fn raw_rx_dropped(&self) -> u64 {
        self.library.stats().raw_rx_dropped
    }

    fn shutdown(&self, py: Python<'_>) {
        py.detach(|| self.library.shutdown());
    }
}

impl Drop for PyAmneziaNode {
    fn drop(&mut self) {
        self.library.shutdown();
    }
}

#[pyfunction]
#[pyo3(signature = (level="info", color=true))]
fn init_logging(level: &str, color: bool) -> PyResult<bool> {
    Ok(super::common::init_logging(level, color))
}

#[pyfunction]
fn binding_info() -> String {
    super::common::binding_info()
}

#[pymodule]
fn nblib_awg(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PyAmneziaNode>()?;
    m.add_function(wrap_pyfunction!(init_logging, m)?)?;
    m.add_function(wrap_pyfunction!(binding_info, m)?)?;
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    m.add("PY_API_VERSION", PY_API_VERSION)?;
    Ok(())
}
