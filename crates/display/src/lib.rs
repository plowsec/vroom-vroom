//! Display channel between the (sandboxed) VMM and the viewer process.
//!
//! - Pixels: one shared-memory framebuffer (a slot per guest monitor),
//!   created by the VMM before it sandboxes itself, passed once to the
//!   viewer with SCM_RIGHTS.
//!   Format: 32-bit little endian XRGB (bytes B,G,R,X).
//! - Everything else: small framed messages on a unix stream.
//!
//! The viewer treats the VMM as untrusted: sizes are validated against the
//! mapping, strings are capped and UTF-8 checked.

mod fb;
mod proto;

pub use fb::{SharedFb, MAX_HEADS, MAX_HEIGHT, MAX_WIDTH};
/// fd passing helpers; errors mapped to this crate's error type.
pub fn send_fd(sock: &std::os::unix::net::UnixStream, fd: std::os::fd::RawFd) -> Result<()> {
    vroom_ipc::send_fd(sock, fd).map_err(ipc_err)
}

/// Send `payload` with `fd` attached.
pub fn send_fd_with(sock: &std::os::unix::net::UnixStream, payload: &[u8], fd: std::os::fd::RawFd) -> Result<()> {
    vroom_ipc::send_fd_with(sock, payload, fd).map_err(ipc_err)
}

pub fn recv_fd(sock: &std::os::unix::net::UnixStream) -> Result<std::os::fd::OwnedFd> {
    vroom_ipc::recv_fd(sock).map_err(ipc_err)
}

fn ipc_err(e: vroom_ipc::Error) -> Error {
    match e {
        vroom_ipc::Error::Io(e) => Error::Io(e),
        vroom_ipc::Error::Proto(m) => Error::Proto(m),
    }
}
pub use proto::{
    usb_label_ok, CameraCmd, CameraSource, CameraState, Command, Decoder, Forward, GuestApp, GuestCursor, GuestWindow, NetKind, NetLive, NetPort, ToViewer, ToVmm, TouchPoint, UsbDev, UsbHow, UsbPort, WindowOp,
    CAMERA_PIXELS_MAX, CAMERA_SIDE_MAX, CURSOR_MAX, FILES_PORT0,
    DRAG_ITEMS_MAX, FORWARDS_MAX, NET_PORTS_MAX, POINTER_MAX, SCALE_MAX, SCALE_MIN, TOUCH_FINGERS, USB_PORTS_MAX,
};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("i/o: {0}")]
    Io(#[from] std::io::Error),
    #[error("protocol: {0}")]
    Proto(&'static str),
}

pub type Result<T> = std::result::Result<T, Error>;
