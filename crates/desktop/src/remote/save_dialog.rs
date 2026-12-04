use super::{Link, Remote, Segment};
use eframe::egui;
use std::{
    future::Future,
    path::PathBuf,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, Wake, Waker},
};

type PathChoice = Pin<Box<dyn Future<Output = Option<PathBuf>> + Send>>;

pub(super) struct SaveDialog {
    source: String,
    session: String,
    segment: Segment,
    selection: Selection,
}

enum Selection {
    Choosing(PathChoice),
    Selected(PathBuf),
}

struct Repaint(egui::Context);

impl Wake for Repaint {
    fn wake(self: Arc<Self>) {
        self.0.request_repaint();
    }
}

impl Remote {
    pub(crate) fn drive_save_dialog(&mut self, ctx: &egui::Context, parent: &eframe::Frame) {
        self.poll_save_dialog(ctx);
        if let Some(segment) = self.save_intent.take() {
            self.begin_save_dialog(segment, parent, ctx);
        }
    }

    fn begin_save_dialog(&mut self, segment: Segment, parent: &eframe::Frame, ctx: &egui::Context) {
        if self.save_dialog.is_some() || !self.ready() || self.session.is_empty() {
            return;
        }
        let picker = rfd::AsyncFileDialog::new()
            .set_parent(parent)
            .set_title("保存远端封存片段")
            .add_filter("PCAP", &["pcap"])
            .set_file_name(format!("{}-part-{}.pcap", self.session, segment.number));
        self.save_dialog = Some(SaveDialog {
            source: self.source.clone(),
            session: self.session.clone(),
            segment,
            selection: Selection::Choosing(Box::pin(async move {
                picker.save_file().await.map(|file| file.path().to_owned())
            })),
        });
        ctx.request_repaint();
    }

    pub(super) fn poll_save_dialog(&mut self, ctx: &egui::Context) {
        if let Some((segment, path)) = self.take_save_destination(ctx) {
            self.start_download(segment, path, ctx);
        }
    }

    fn take_save_destination(&mut self, ctx: &egui::Context) -> Option<(Segment, PathBuf)> {
        let mut dialog = self.save_dialog.take()?;
        if self.link != Link::Available
            || dialog.source != self.source
            || dialog.session != self.session
        {
            return None;
        }

        if let Selection::Choosing(future) = &mut dialog.selection {
            let waker = Waker::from(Arc::new(Repaint(ctx.clone())));
            match future.as_mut().poll(&mut Context::from_waker(&waker)) {
                Poll::Pending => {}
                Poll::Ready(Some(path)) => dialog.selection = Selection::Selected(path),
                Poll::Ready(None) => return None,
            }
        }

        if self.ready() {
            if let Selection::Selected(path) = dialog.selection {
                return Some((dialog.segment, path));
            }
        }
        self.save_dialog = Some(dialog);
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::remote::{Op, Pending};
    use serde_json::json;
    use std::{future, sync::Mutex};

    fn available_remote() -> Remote {
        Remote {
            source: "capture-host".into(),
            session: "recording".into(),
            link: Link::Available,
            ..Remote::default()
        }
    }

    fn choice(
        remote: &Remote,
        future: impl Future<Output = Option<PathBuf>> + Send + 'static,
    ) -> SaveDialog {
        SaveDialog {
            source: remote.source.clone(),
            session: remote.session.clone(),
            segment: Segment {
                number: 2,
                bytes: 1234,
            },
            selection: Selection::Choosing(Box::pin(future)),
        }
    }

    #[test]
    fn selection_waits_for_callback_and_the_in_flight_rpc_then_dispatches_once() {
        let mut remote = available_remote();
        let ctx = egui::Context::default();
        let path = PathBuf::from("same.pcap");
        let result = Arc::new(Mutex::new(None));
        let received_waker = Arc::new(Mutex::new(None));
        remote.save_dialog = Some(choice(
            &remote,
            future::poll_fn({
                let result = result.clone();
                let received_waker = received_waker.clone();
                move |context| match result.lock().unwrap().take() {
                    Some(value) => Poll::Ready(value),
                    None => {
                        *received_waker.lock().unwrap() = Some(context.waker().clone());
                        Poll::Pending
                    }
                }
            }),
        ));
        assert!(remote.take_save_destination(&ctx).is_none());
        assert!(remote.save_dialog.is_some());
        remote.pending = Some(Pending {
            op: Op::Status,
            args: json!({}),
        });
        *result.lock().unwrap() = Some(Some(path.clone()));
        received_waker.lock().unwrap().take().unwrap().wake();
        assert!(remote.take_save_destination(&ctx).is_none());
        assert!(remote.save_dialog.is_some());
        remote.pending = None;
        let accepted = remote.take_save_destination(&ctx).unwrap();
        assert_eq!(accepted.0.number, 2);
        assert_eq!(accepted.0.bytes, 1234);
        assert_eq!(accepted.1, path);
        assert!(remote.take_save_destination(&ctx).is_none());
    }

    #[test]
    fn cancelled_or_stale_dialog_cannot_start_a_download() {
        let mut remote = available_remote();
        let ctx = egui::Context::default();
        remote.save_dialog = Some(choice(&remote, future::ready(None)));
        remote.poll_save_dialog(&ctx);
        assert!(remote.save_dialog.is_none());
        assert!(remote.pending.is_none());

        for target in ["session", "host", "disconnect"] {
            remote = available_remote();
            remote.save_dialog = Some(choice(&remote, future::ready(Some("wrong.pcap".into()))));
            match target {
                "session" => remote.session = "other".into(),
                "host" => remote.source = "other".into(),
                _ => remote.disconnect(),
            }
            remote.poll_save_dialog(&ctx);
            assert!(remote.save_dialog.is_none());
            assert!(remote.pending.is_none());
        }
    }
}
