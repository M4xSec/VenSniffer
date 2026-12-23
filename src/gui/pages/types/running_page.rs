use crate::gui::types::message::Message;
use crate::translations::translations::{notifications_translation, overview_translation};
use crate::translations::translations_2::inspect_translation;
use crate::utils::types::icon::Icon;
use crate::{Language, StyleType};
use serde::{Deserialize, Serialize};

/// This enum defines the current running page.
#[derive(PartialEq, Eq, Clone, Copy, Debug, Serialize, Deserialize, Default)]
pub enum RunningPage {
    /// Overview page.
    #[default]
    Overview,
    /// Inspect page.
    Inspect,
    /// Notifications page.
    Notifications,
    /// Every captured packet, taken apart.
    Packets,
    /// All inbound, outbound and listening sockets of the host.
    Connections,
    /// Process tree with parent / child relationships.
    Processes,
    /// Compromise indicators, persistence inventory and security timeline.
    Threats,
}

impl RunningPage {
    pub const ALL: [RunningPage; 7] = [
        RunningPage::Overview,
        RunningPage::Inspect,
        RunningPage::Packets,
        RunningPage::Connections,
        RunningPage::Processes,
        RunningPage::Threats,
        RunningPage::Notifications,
    ];

    pub fn get_tab_label(&self, language: Language) -> &str {
        match self {
            RunningPage::Overview => overview_translation(language),
            RunningPage::Inspect => inspect_translation(language),
            RunningPage::Notifications => notifications_translation(language),
            RunningPage::Packets => "Packets",
            RunningPage::Connections => "Connections",
            RunningPage::Processes => "Processes",
            RunningPage::Threats => "Threats",
        }
    }

    pub fn next(self) -> Self {
        let i = Self::ALL.iter().position(|p| *p == self).unwrap_or(0);
        Self::ALL[(i + 1) % Self::ALL.len()]
    }

    pub fn previous(self) -> Self {
        let i = Self::ALL.iter().position(|p| *p == self).unwrap_or(0);
        Self::ALL[(i + Self::ALL.len() - 1) % Self::ALL.len()]
    }

    pub fn icon<'a>(self) -> iced::widget::Text<'a, StyleType> {
        match self {
            RunningPage::Overview => Icon::Overview,
            RunningPage::Inspect => Icon::Inspect,
            RunningPage::Notifications => Icon::Notification,
            RunningPage::Packets => Icon::Packet,
            RunningPage::Connections => Icon::Waves,
            RunningPage::Processes => Icon::Generals,
            RunningPage::Threats => Icon::Warning,
        }
        .to_text()
    }

    pub fn action(self) -> Message {
        Message::ChangeRunningPage(self)
    }
}

#[cfg(test)]
mod tests {
    use crate::RunningPage;

    #[test]
    fn test_previous_running_page() {
        assert_eq!(RunningPage::Overview.previous(), RunningPage::Notifications);
        assert_eq!(RunningPage::Notifications.previous(), RunningPage::Threats);
        assert_eq!(RunningPage::Threats.previous(), RunningPage::Processes);
        assert_eq!(RunningPage::Processes.previous(), RunningPage::Connections);
        assert_eq!(RunningPage::Connections.previous(), RunningPage::Packets);
        assert_eq!(RunningPage::Packets.previous(), RunningPage::Inspect);
        assert_eq!(RunningPage::Inspect.previous(), RunningPage::Overview);
    }

    #[test]
    fn test_next_running_page() {
        let mut page = RunningPage::Overview;
        let mut seen = vec![page];
        for _ in 0..6 {
            page = page.next();
            seen.push(page);
        }
        assert_eq!(seen, RunningPage::ALL.to_vec());
        assert_eq!(page.next(), RunningPage::Overview);
    }
}
