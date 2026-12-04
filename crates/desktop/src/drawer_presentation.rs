//! Portable boundary around the native auxiliary-window presentation adapter.
#[cfg(target_os = "macos")]
#[path = "native_drawer.rs"]
mod native;

#[derive(Debug, PartialEq, Eq)]
pub enum Status {
    Waiting,
    Animating,
    Open,
    Closed,
    Fallback(String),
    Unavailable(String),
}

pub struct Presenter {
    #[cfg(target_os = "macos")]
    inner: native::NativeDrawer,
}
impl Default for Presenter {
    fn default() -> Self {
        Self {
            #[cfg(target_os = "macos")]
            inner: native::NativeDrawer::new(),
        }
    }
}
impl Presenter {
    pub fn shutdown(&mut self) {
        #[cfg(target_os = "macos")]
        {
            let _ = self.inner.shutdown();
        }
    }
    pub fn title(&self) -> &str {
        #[cfg(target_os = "macos")]
        {
            self.inner.creation_title()
        }
        #[cfg(not(target_os = "macos"))]
        {
            "报文详情"
        }
    }
    pub fn native_animation(&self) -> bool {
        cfg!(target_os = "macos")
    }
    pub fn update(&mut self, frame: &eframe::Frame, open: bool, content_ready: bool) -> Status {
        #[cfg(target_os = "macos")]
        {
            match self.inner.update(frame, open, content_ready) {
                native::DrawerStatus::Waiting => Status::Waiting,
                native::DrawerStatus::Animating => Status::Animating,
                native::DrawerStatus::Open => Status::Open,
                native::DrawerStatus::Closed => Status::Closed,
                native::DrawerStatus::Fallback(e) => Status::Fallback(e),
                native::DrawerStatus::Unavailable(e) => Status::Unavailable(e),
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (frame, content_ready);
            if open {
                Status::Open
            } else {
                Status::Closed
            }
        }
    }
}
