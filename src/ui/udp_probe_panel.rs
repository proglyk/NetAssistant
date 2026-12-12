//! UDP slot-check bench. Reads tab state and dispatches through the app.

use gpui_kit::component::scroll::ScrollableElement;
use gpui_kit::component::{ActiveTheme as _, StyledExt, Theme};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use rust_i18n::t;

use crate::app::NetAssistantApp;
use crate::session_udp::probe::{
    CHECKS, CheckId, InconclusiveReason, Observation, ProbeRow, Verdict,
};
use crate::ui::connection_tab::ConnectionTabState;

pub struct UdpProbePanel<'a> {
    tab_id: String,
    tab_state: &'a ConnectionTabState,
}

impl<'a> UdpProbePanel<'a> {
    pub fn new(tab_id: String, tab_state: &'a ConnectionTabState) -> Self {
        Self { tab_id, tab_state }
    }

    pub fn render(
        self,
        _window: &mut Window,
        cx: &mut Context<NetAssistantApp>,
    ) -> impl IntoElement {
        let theme = cx.theme().clone();
        let running = self.tab_state.udp_probe_running;
        let tab_id = self.tab_id.clone();
        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .w_full()
            .bg(theme.background)
            .p_3()
            .gap_2()
            .child(
                div()
                    .text_lg()
                    .font_semibold()
                    .text_color(theme.foreground)
                    .child(t!("udp_probe.title").to_string()),
            )
            .child(self.buttons(&theme, running, tab_id, cx))
            .child(self.table(&theme, cx))
            .child(
                div().flex_1().min_h_0().overflow_hidden().child(
                    div()
                        .size_full()
                        .overflow_y_scrollbar()
                        .flex()
                        .flex_col()
                        .gap_1()
                        .children(self.tab_state.udp_probe_log.iter().map(|line| {
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child(line.clone())
                        })),
                ),
            )
    }

    fn buttons(
        &self,
        theme: &Theme,
        running: bool,
        tab_id: String,
        cx: &mut Context<NetAssistantApp>,
    ) -> impl IntoElement {
        let all: Vec<CheckId> = CHECKS.iter().map(|spec| spec.id).collect();
        div()
            .flex()
            .gap_2()
            .child(action_button(
                theme,
                t!("udp_probe.run_all").to_string(),
                running,
                cx,
                {
                    let tab_id = tab_id.clone();
                    move |app, cx| app.start_udp_probe(tab_id.clone(), all.clone(), cx)
                },
            ))
            .child(action_button(
                theme,
                t!("udp_probe.stop").to_string(),
                false,
                cx,
                {
                    let tab_id = tab_id.clone();
                    move |app, cx| app.stop_udp_probe(tab_id.clone(), cx)
                },
            ))
    }

    fn table(&self, theme: &Theme, cx: &mut Context<NetAssistantApp>) -> impl IntoElement {
        let running = self.tab_state.udp_probe_running;
        let mut column = div().flex().flex_col().gap_2();
        for row in &self.tab_state.udp_probe_rows {
            column = column.child(self.row(theme, row, running, self.tab_id.clone(), cx));
        }
        column
    }

    fn row(
        &self,
        theme: &Theme,
        row: &ProbeRow,
        running: bool,
        tab_id: String,
        cx: &mut Context<NetAssistantApp>,
    ) -> impl IntoElement {
        let id = row.id;
        div()
            .flex()
            .flex_col()
            .gap_1()
            .p_2()
            .border_1()
            .border_color(theme.border)
            .rounded_md()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .flex_1()
                            .font_semibold()
                            .text_color(theme.foreground)
                            .child(title_of(id)),
                    )
                    .child(action_button(
                        theme,
                        t!("udp_probe.run").to_string(),
                        running,
                        cx,
                        move |app, cx| app.start_udp_probe(tab_id.clone(), vec![id], cx),
                    )),
            )
            .child(muted(theme, expect_of(id)))
            .child(muted(theme, observed(row)))
            .child(
                div()
                    .flex()
                    .gap_2()
                    .text_sm()
                    .text_color(theme.foreground)
                    .child(verdict_of(row.verdict))
                    .child(elapsed_of(row.elapsed_ms)),
            )
    }
}

fn action_button<F>(
    theme: &Theme,
    label: String,
    disabled: bool,
    cx: &mut Context<NetAssistantApp>,
    on_click: F,
) -> impl IntoElement
where
    F: Fn(&mut NetAssistantApp, &mut Context<NetAssistantApp>) + 'static,
{
    div()
        .px_2()
        .py_1()
        .rounded_md()
        .text_xs()
        .when(!disabled, |this| {
            this.cursor_pointer()
                .bg(theme.primary)
                .text_color(theme.primary_foreground)
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |app, _, _, cx| on_click(app, cx)),
                )
        })
        .when(disabled, |this| {
            this.bg(theme.secondary).text_color(theme.muted_foreground)
        })
        .child(label)
}

fn muted(theme: &Theme, text: String) -> impl IntoElement {
    div()
        .text_xs()
        .text_color(theme.muted_foreground)
        .child(text)
}

fn title_of(id: CheckId) -> String {
    match id {
        CheckId::C01 => t!("udp_probe.c01_title").to_string(),
        CheckId::C02 => t!("udp_probe.c02_title").to_string(),
        CheckId::C14 => t!("udp_probe.c14_title").to_string(),
    }
}

fn expect_of(id: CheckId) -> String {
    match id {
        CheckId::C01 => t!("udp_probe.c01_expect").to_string(),
        CheckId::C02 => t!("udp_probe.c02_expect").to_string(),
        CheckId::C14 => t!("udp_probe.c14_expect").to_string(),
    }
}

fn yn(value: bool) -> String {
    if value {
        t!("udp_probe.yes").to_string()
    } else {
        t!("udp_probe.no").to_string()
    }
}

fn observed(row: &ProbeRow) -> String {
    match row.observation {
        None => String::new(),
        Some(Observation::C01 {
            challenge2,
            session_ok2,
            close_key1,
            close_key2,
        }) => t!(
            "udp_probe.obs_c01",
            challenge2 = yn(challenge2),
            session_ok2 = yn(session_ok2),
            close_key1 = yn(close_key1),
            close_key2 = yn(close_key2)
        )
        .to_string(),
        Some(Observation::C02 { closes, retried }) => t!(
            "udp_probe.obs_c02",
            c0 = yn(closes[0]),
            c1 = yn(closes[1]),
            c2 = yn(closes[2]),
            retried = yn(retried)
        )
        .to_string(),
        Some(Observation::C14 {
            session_id,
            key_is_second_challenge,
        }) => {
            let session_id = session_id
                .map(|id| id.to_string())
                .unwrap_or_else(|| "—".to_string());
            t!(
                "udp_probe.obs_c14",
                session_id = session_id,
                key_ok = yn(key_is_second_challenge)
            )
            .to_string()
        }
    }
}

fn verdict_of(verdict: Option<Verdict>) -> String {
    let Some(verdict) = verdict else {
        return String::new();
    };
    match verdict {
        Verdict::Pass => t!("udp_probe.verdict_pass").to_string(),
        Verdict::Fail => t!("udp_probe.verdict_fail").to_string(),
        Verdict::Reproduced => t!("udp_probe.verdict_reproduced").to_string(),
        Verdict::NotReproduced => t!("udp_probe.verdict_not_reproduced").to_string(),
        Verdict::Inconclusive(reason) => {
            let reason = match reason {
                InconclusiveReason::TabConnected => t!("udp_probe.reason_tab"),
                InconclusiveReason::RateLimited => t!("udp_probe.reason_rate"),
                InconclusiveReason::MaxSessions => t!("udp_probe.reason_max"),
                InconclusiveReason::CloseLost => t!("udp_probe.reason_close"),
                InconclusiveReason::NoHandshake => t!("udp_probe.reason_handshake"),
            };
            format!("{} {}", t!("udp_probe.verdict_inconclusive"), reason)
        }
    }
}

fn elapsed_of(elapsed_ms: Option<u64>) -> String {
    elapsed_ms
        .map(|ms| format!("{:.1}", ms as f64 / 1000.0))
        .unwrap_or_default()
}
