use crate::gui::pages::types::running_page::RunningPage;
use crate::gui::pages::types::settings_page::SettingsPage;
use crate::gui::types::config_window::ConfigWindow;
use crate::gui::types::export_pcap::ExportPcap;
#[cfg(not(test))]
use crate::gui::types::favorite::FavoriteKey;
use crate::gui::types::favorite::Favorites;
use crate::gui::types::filters::Filters;
use crate::gui::types::ipfix_socket::MyIpfixSocket;
use crate::gui::types::settings::Settings;
use crate::networking::types::capture_context::CaptureSourcePicklist;
use crate::networking::types::config_device::ConfigDevice;
use crate::networking::types::data_representation::DataRepr;
#[cfg(not(test))]
use crate::networking::types::program::Program;
#[cfg(not(test))]
use crate::networking::types::service::Service;
use crate::report::types::sort_type::SortType;
#[cfg(not(test))]
use crate::utils::error_logger::{ErrorLogger, Location};
#[cfg(not(test))]
use crate::{VENSNIFFER_LOWERCASE, location};
#[cfg(not(test))]
use confy::ConfyError;
use serde::{Deserialize, Deserializer, Serialize};

pub static CONF: std::sync::LazyLock<Conf> = std::sync::LazyLock::new(Conf::load);

/// Application configurations structure
///
/// This structure holds all the configuration parameters for the application,
/// and is serialized/deserialized using `confy` crate to store/load from disk.
///
/// ### IMPORTANT NOTE
///
/// In order to load it in a robust, fault-tolerant, backward-compatible way,
/// there are various constraints to be satisfied when deserializing:
/// - missing fields must be filled with default values
///   - the main struct and all nested structs must implement `Default` and be annotated with `#[serde(default)]`
///   - this populates missing fields from the struct's `Default` implementation
/// - invalid fields must be replaced with default values
///   - all fields must be annotated with `#[serde(deserialize_with = "deserialize_or_default")]`
///   - this populates invalid fields from the field's type `Default` implementation
/// - extra fields must be ignored
///   - this is the default behavior of `serde`
/// - right after deserialization, certain fields must be sanitized
///   - this is to ensure that fields deserialized correctly but with "weird" values are fixed
#[derive(Serialize, Deserialize, Default, Clone, PartialEq, Debug)]
#[serde(default)]
#[allow(clippy::struct_excessive_bools)] // independent user preferences, not a state machine
pub struct Conf {
    /// Capture source picklist, to select the source of the capture
    #[serde(deserialize_with = "deserialize_or_default")]
    pub capture_source_picklist: CaptureSourcePicklist,
    /// Import path for PCAP file
    #[serde(deserialize_with = "deserialize_or_default")]
    pub import_pcap_path: String,
    /// Remembers the last opened setting page
    #[serde(deserialize_with = "deserialize_or_default")]
    pub last_opened_setting: SettingsPage,
    /// Remembers the last opened running page
    #[serde(deserialize_with = "deserialize_or_default")]
    pub last_opened_page: RunningPage,
    /// Data representation
    #[serde(deserialize_with = "deserialize_or_default")]
    pub data_repr: DataRepr,
    /// Host sort type (overview page)
    #[serde(deserialize_with = "deserialize_or_default")]
    pub host_sort_type: SortType,
    /// Service sort type (overview page)
    #[serde(deserialize_with = "deserialize_or_default")]
    pub service_sort_type: SortType,
    /// Program sort type (overview page)
    #[serde(deserialize_with = "deserialize_or_default")]
    pub program_sort_type: SortType,
    /// Report sort type (inspect page)
    #[serde(deserialize_with = "deserialize_or_default")]
    pub report_sort_type: SortType,
    /// Host favorites filter (overview page)
    #[serde(deserialize_with = "deserialize_or_default")]
    pub host_favorites_filter: bool,
    /// Service favorites filter (overview page)
    #[serde(deserialize_with = "deserialize_or_default")]
    pub service_favorites_filter: bool,
    /// Program favorites filter (overview page)
    #[serde(deserialize_with = "deserialize_or_default")]
    pub program_favorites_filter: bool,
    // ---------------------------------------------------------------------------------------------
    /// Window configuration, such as size and position
    #[serde(deserialize_with = "deserialize_or_default")]
    pub window: ConfigWindow,
    /// Last selected network device name
    #[serde(deserialize_with = "deserialize_or_default")]
    pub device: ConfigDevice,
    /// IPFIX collector configuration (bind address and port)
    #[serde(deserialize_with = "deserialize_or_default")]
    pub ipfix_socket: MyIpfixSocket,
    /// BPF filter program to be applied to the capture
    #[serde(deserialize_with = "deserialize_or_default")]
    pub filters: Filters,
    /// Information about PCAP file export
    #[serde(deserialize_with = "deserialize_or_default")]
    pub export_pcap: ExportPcap,
    /// Parameters from settings pages
    #[serde(deserialize_with = "deserialize_or_default")]
    pub settings: Settings,
    /// Favorite hosts, services, and programs
    #[serde(deserialize_with = "deserialize_or_default")]
    pub favorites: Favorites,
    /// Security indicators the user reviewed and dismissed
    #[serde(deserialize_with = "deserialize_or_default")]
    pub security_dismissed: Vec<String>,
    /// No sound or desktop notification for new high / critical indicators
    #[serde(default, deserialize_with = "deserialize_or_default")]
    pub security_alerts_muted: bool,
    /// Seconds of traffic shown by the overview chart (30, 60 or 300; 0 = the default, 30)
    #[serde(default, deserialize_with = "deserialize_or_default")]
    pub chart_window_secs: u32,
    /// Whole packets are not kept for the Packets page
    #[serde(default, deserialize_with = "deserialize_or_default")]
    pub packets_off: bool,
    /// Megabytes of packets kept (0 = the default, 256)
    #[serde(default, deserialize_with = "deserialize_or_default")]
    pub packets_limit_mb: u32,
    /// Packet filters the user saved
    #[serde(default, deserialize_with = "deserialize_or_default")]
    pub packets_filters: Vec<String>,
    /// TLS key log file used to decrypt the user's own traffic
    #[serde(default, deserialize_with = "deserialize_or_default")]
    pub packets_keylog: String,
}

/// Memory for packets when the user never changed it
pub const DEFAULT_PACKETS_MB: u32 = 256;

impl Conf {
    pub(crate) const FILE_NAME: &'static str = "conf";

    /// This should only be used directly to load fresh configurations;
    /// use `CONF` instead to access the initial instance
    #[cfg(not(test))]
    fn load() -> Self {
        let mut conf = if let Ok(conf) = confy::load::<Conf>(VENSNIFFER_LOWERCASE, Self::FILE_NAME)
        {
            conf
        } else {
            let _ = Conf::default().store();
            Conf::default()
        };

        // sanitize Conf...
        conf.sanitize();

        conf
    }

    #[cfg(not(test))]
    pub fn store(&self) -> Result<(), ConfyError> {
        confy::store(VENSNIFFER_LOWERCASE, Self::FILE_NAME, self).log_err(location!())
    }

    #[cfg(not(test))]
    fn sanitize(&mut self) {
        // move old configurations to the larger default text size, then check validity
        self.settings.migrate_scale_factor();
        if !crate::gui::types::settings::SCALE_FACTOR_RANGE.contains(&self.settings.scale_factor) {
            self.settings.scale_factor = crate::gui::types::settings::DEFAULT_SCALE_FACTOR;
        }

        // refresh intervals edited by hand (or from an older version) back into slider range
        self.settings.refresh_ms =
            crate::utils::refresh_rate::sanitize_refresh_ms(self.settings.refresh_ms);
        self.settings.tables_refresh_ms =
            crate::utils::refresh_rate::sanitize_refresh_ms(self.settings.tables_refresh_ms);
        self.settings.inspect_refresh_ms = crate::utils::refresh_rate::sanitize_inspect_refresh_ms(
            self.settings.inspect_refresh_ms,
        );

        if !crate::chart::types::traffic_chart::CHART_WINDOWS.contains(&self.chart_window_secs) {
            self.chart_window_secs = 0;
        }

        if self.packets_limit_mb != 0 {
            self.packets_limit_mb = self.packets_limit_mb.clamp(64, 2048);
        }

        // sanitize window parameters
        self.window.sanitize(self.settings.scale_factor);

        // check sound volume validity
        if !(0..=100).contains(&self.settings.notifications.volume) {
            self.settings.notifications.volume = 50;
        }

        // Service::NotApplicable is not allowed in favorites
        self.favorites
            .remove(&FavoriteKey::Service(Service::NotApplicable));

        // Program::NotApplicable is not allowed in favorites
        self.favorites
            .remove(&FavoriteKey::Program(Program::NotApplicable));
    }
}

#[allow(clippy::unnecessary_wraps)]
pub(crate) fn deserialize_or_default<'de, T, D>(deserializer: D) -> Result<T, D::Error>
where
    T: Deserialize<'de> + Default,
    D: Deserializer<'de>,
{
    Ok(T::deserialize(deserializer).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use crate::gui::types::conf::Conf;

    impl Conf {
        pub fn test_path() -> String {
            format!("{}/{}.toml", env!("CARGO_MANIFEST_DIR"), Self::FILE_NAME)
        }

        pub fn load() -> Self {
            confy::load_path::<Conf>(Conf::test_path()).unwrap_or_else(|_| Conf::default())
        }

        pub fn store(&self) -> Result<(), confy::ConfyError> {
            confy::store_path(Conf::test_path(), self)
        }
    }
}
